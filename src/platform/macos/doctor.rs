//! macOS diagnostics: GlobalProtect mode, resolver scoping, pf health, ports, and a live pktap
//! capture showing which process/interface actually carries a lab-domain lookup.

use std::net::ToSocketAddrs;
use std::time::Duration;

use crate::config::Config;
use crate::platform::cmd::{run, run_with};
use crate::platform::doctor::DoctorSection;
use crate::platform::macos_parse::{
    ResolverSection, is_globalprotect_process, parse_pktap_line, parse_route_gateway, parse_route_interface,
    parse_scutil_dns,
};
use crate::platform::pfrules::ANCHOR;
use crate::upstream::address::ServerAddress;

const IANA_SPECIAL: [&str; 7] = ["internal", "test", "lan", "local", "home.arpa", "corp", "localdomain"];

fn macos_major() -> u32 {
    run("/usr/bin/sw_vers", &["-productVersion"])
        .stdout
        .trim()
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0)
}

pub fn run_doctor(cfg: &Config) -> Vec<DoctorSection> {
    let mut tags: Vec<&str> = Vec::new();
    let routed: Vec<String> = crate::engine::Engine::build(cfg.clone())
        .map(|e| e.routed_domains.into_iter().filter(|d| d != crate::engine::SELFTEST_SUFFIX).collect())
        .unwrap_or_default();
    let port = cfg.listen.addresses.first().map(|a| a.port()).unwrap_or(53535);

    // --- System and GlobalProtect -------------------------------------------------------
    let mut sys = DoctorSection::new("macOS and GlobalProtect");
    let ver = sys.capture("/usr/bin/sw_vers", &[]);
    sys.capture("/usr/bin/uname", &["-m"]);
    sys.info("macOS", ver.stdout.lines().find(|l| l.contains("ProductVersion")).unwrap_or("").trim());
    let gp_app = std::path::Path::new("/Applications/GlobalProtect.app").exists();
    let gp_version = sys
        .capture(
            "/usr/bin/defaults",
            &["read", "/Applications/GlobalProtect.app/Contents/Info.plist", "CFBundleShortVersionString"],
        )
        .stdout
        .trim()
        .to_string();
    let pangps = run("/usr/bin/pgrep", &["-x", "PanGPS"]).ok();
    let sysext = sys.capture("/usr/bin/systemextensionsctl", &["list"]);
    let gp_sysext: Vec<&str> = sysext.stdout.lines().filter(|l| l.to_ascii_lowercase().contains("paloalto")).collect();
    let kext = run("/usr/bin/kmutil", &["showloaded"]).stdout.to_ascii_lowercase().contains("paloalto");
    let nc = sys.capture("/usr/sbin/scutil", &["--nc", "list"]);
    if !gp_app && !pangps {
        sys.ok("GlobalProtect not present", "");
        tags.push("CLEAN");
    } else {
        sys.info(
            "GlobalProtect",
            format!(
                "version {}; daemon {}",
                if gp_version.is_empty() { "?" } else { &gp_version },
                if pangps { "running" } else { "not running" }
            ),
        );
        if gp_sysext.iter().any(|l| l.contains("activated enabled")) {
            sys.warn(
                "GlobalProtect system extension is active",
                gp_sysext.join("\n"),
                "Its split-tunnel providers can scope DNS questions to the VPN resolver; /etc/resolver and supplemental resolvers are then ignored. pf mode handles this.",
            );
        } else if kext {
            sys.info(
                "GlobalProtect uses its legacy kernel extension",
                "per-domain resolvers usually work in this mode",
            );
            tags.push("GP_LEGACY");
        } else if !gp_sysext.is_empty() {
            sys.info("GlobalProtect system extension present but not active", gp_sysext.join("\n"));
            tags.push("GP_LEGACY");
        }
        let vpn_lines: Vec<&str> =
            nc.stdout.lines().filter(|l| l.to_ascii_lowercase().contains("globalprotect")).collect();
        if !vpn_lines.is_empty() {
            sys.info("Network Extension configurations from GlobalProtect", vpn_lines.join("\n"));
        }
    }

    // --- Resolver configuration -----------------------------------------------------------
    let mut res = DoctorSection::new("Resolver configuration");
    let dns_text = res.capture("/usr/sbin/scutil", &["--dns"]).stdout;
    let resolvers = parse_scutil_dns(&dns_text);
    let service_specific: Vec<_> = resolvers.iter().filter(|r| r.section == ResolverSection::ServiceSpecific).collect();
    if !service_specific.is_empty() {
        tags.push("GP_SCOPED");
        res.warn(
            "VPN service-specific resolvers are present",
            service_specific
                .iter()
                .map(|r| format!("{} via {}", r.nameservers.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", "), r.if_name.clone().unwrap_or_default()))
                .collect::<Vec<_>>()
                .join("\n"),
            "Lookups scoped to this VPN service skip per-domain resolvers; keep pf in the interception mode (mode = \"auto\" or \"pf\").",
        );
    }
    let ours: Vec<_> =
        resolvers.iter().filter(|r| r.nameservers.iter().any(|n| n.port() == port && n.ip().is_loopback())).collect();
    if ours.is_empty() {
        res.info(
            "No ItsAlwaysDNS supplemental resolvers in the DNS configuration",
            "expected only in supplemental/auto mode",
        );
    } else {
        res.ok(
            "ItsAlwaysDNS supplemental resolvers present",
            ours.iter().filter_map(|r| r.domain.clone()).collect::<Vec<_>>().join(", "),
        );
    }
    let defaults: Vec<String> = resolvers
        .iter()
        .filter(|r| r.section == ResolverSection::Main && r.domain.is_none())
        .flat_map(|r| r.nameservers.iter().map(|n| format!("{n} ({})", r.if_name.clone().unwrap_or_default())))
        .collect();
    res.info("Default resolvers", defaults.join("\n"));
    let files = res.capture("/bin/ls", &["-l", "/etc/resolver"]);
    if files.ok() && files.stdout.lines().count() > 1 {
        res.info("/etc/resolver files", files.stdout.trim());
    }
    if macos_major() >= 26 {
        let private: Vec<&String> =
            routed.iter().filter(|d| IANA_SPECIAL.iter().any(|t| d.ends_with(&format!(".{t}")) || *d == *t)).collect();
        if !private.is_empty() {
            tags.push("TLD_REGRESSION");
            res.warn(
                "Routed domains under private TLDs on macOS 26+",
                private.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
                "macOS 26 has a reported regression for per-domain resolvers under non-IANA TLDs; pf mode is unaffected.",
            );
        }
    }
    let profiles = run_with("/usr/bin/profiles", &["show", "-type", "configuration"], None, Duration::from_secs(10));
    let ptext = profiles.stdout.to_ascii_lowercase();
    if ptext.contains("dnssettings") || ptext.contains("dnsproxy") {
        tags.push("ENCRYPTED_DNS");
        res.warn(
            "A configuration profile manages DNS (encrypted DNS settings or a DNS proxy)",
            "com.apple.dnsSettings.managed / com.apple.dnsProxy.managed payloads take DNS away from port 53",
            "Ask IT which profile this is; pf cannot see encrypted DNS.",
        );
    }

    // --- pf ----------------------------------------------------------------------------------
    let mut pf = DoctorSection::new("pf (packet filter)");
    let info = pf.capture("/sbin/pfctl", &["-s", "info"]);
    let enabled = info.stdout.contains("Status: Enabled");
    let nat = pf.capture("/sbin/pfctl", &["-s", "nat"]).stdout;
    let rules = pf.capture("/sbin/pfctl", &["-s", "rules"]).stdout;
    let lo0 = pf.capture("/sbin/pfctl", &["-s", "Interfaces", "-i", "lo0", "-v"]).stdout;
    let anchors = pf.capture("/sbin/pfctl", &["-s", "Anchors", "-v"]).stdout;
    let ours_rules = pf.capture("/sbin/pfctl", &["-a", ANCHOR, "-s", "rules"]).stdout;
    pf.capture("/sbin/pfctl", &["-s", "References"]);
    let pf_wanted =
        matches!(cfg.interception.mode, crate::config::InterceptMode::Auto | crate::config::InterceptMode::Pf);
    let mut blocked = false;
    if !info.ok() {
        pf.warn("Cannot read pf state", info.stderr.trim(), "Run doctor with sudo");
    } else {
        if enabled {
            pf.ok("pf is enabled", "")
        } else {
            pf.info("pf is disabled", "ItsAlwaysDNS enables it (reference-counted) in pf mode")
        }
        if nat.contains("rdr-anchor \"com.apple/*\"") && rules.contains("anchor \"com.apple/*\"") {
            pf.ok("Main ruleset evaluates the com.apple anchors", "");
        } else {
            blocked = true;
            pf.fail(
                "Main ruleset does not evaluate anchor \"com.apple/*\"",
                "",
                "Reload the stock rules: sudo pfctl -f /etc/pf.conf",
            );
        }
        if lo0.contains("(skip)") {
            blocked = true;
            pf.fail(
                "pf skips lo0",
                "`set skip on lo0` stops the redirect",
                "Remove `set skip on lo0` from the active ruleset",
            );
        }
        if ours_rules.contains("route-to") {
            pf.ok("ItsAlwaysDNS anchor is loaded", ANCHOR);
        } else if pf_wanted {
            pf.warn("ItsAlwaysDNS anchor is empty", "", "Is the daemon running? `itsalwaysdns status`");
        }
        for (needle, what) in
            [("com.apple.internet-sharing", "Internet Sharing"), ("warp", "Cloudflare WARP"), ("sshuttle", "sshuttle")]
        {
            if anchors.to_ascii_lowercase().contains(needle) {
                pf.warn(
                    format!("{what} pf anchor present"),
                    "Other pf users can interfere with redirection",
                    "ItsAlwaysDNS rules are `quick`; if lookups fail, test with it disabled",
                );
            }
        }
    }
    if blocked && pf_wanted {
        tags.push("PF_BLOCKED");
    }

    // --- Ports and routing --------------------------------------------------------------------
    let mut ports = DoctorSection::new("Ports and routing");
    let lsof = ports.capture(
        "/usr/sbin/lsof",
        &["-nP", "-iUDP:53", "-iTCP:53", &format!("-iUDP:{port}"), &format!("-iTCP:{port}")],
    );
    if lsof.stdout.contains("mDNSResp") && lsof.stdout.contains(":53 ") {
        ports.warn(
            "mDNSResponder is listening on port 53 (Internet Sharing)",
            "",
            "Fine with the default listen port 53535; do not move ItsAlwaysDNS to 53",
        );
    }
    if lsof.stdout.lines().any(|l| l.contains(&format!(":{port}")) && !l.starts_with("itsalways"))
        && !lsof.stdout.contains("itsalways")
    {
        ports.fail(format!("Something else is using port {port}"), lsof.stdout.trim(), "Change [listen] addresses");
    }
    let def = ports.capture("/sbin/route", &["-n", "get", "default"]).stdout;
    ports.info("Default route", format!("via {}", parse_route_interface(&def).unwrap_or_else(|| "?".into())));
    for s in cfg.servers.iter().filter(|s| s.enabled) {
        if let Ok(ServerAddress::Udp(a) | ServerAddress::Tcp(a)) = ServerAddress::parse(&s.address) {
            let r = ports.capture("/sbin/route", &["-n", "get", &a.ip().to_string()]).stdout;
            ports.info(
                format!("Route to {} ({})", s.name, a.ip()),
                format!(
                    "interface {}, gateway {}",
                    parse_route_interface(&r).unwrap_or_else(|| "?".into()),
                    parse_route_gateway(&r).unwrap_or_else(|| "direct".into())
                ),
            );
        }
    }

    // --- Live tests -----------------------------------------------------------------------------
    let mut live = DoctorSection::new("Live lookups");
    let target = crate::guard::HIJACK_PROBE_TARGET;
    match crate::guard::hijack_probe_blocking(target, Duration::from_secs(2)) {
        Some(detail) => {
            tags.push("DNS_HIJACK");
            live.fail(
                format!("Port 53 is hijacked: {target} answered"),
                detail,
                "No program on this Mac can reach a DNS server directly, so pf mode would loop. Ask IT to add the lab zones to Prisma Access \"Resolve Internal Domains\" (check `route -n get <lab DNS IP>` shows utun), or run a relay in the lab on a port other than 53 and set `address = \"<ip>:<port>\"`.",
            );
        }
        None => live.ok(
            format!("Port 53 is not hijacked ({target} did not answer)"),
            "direct DNS queries leave this Mac unmodified",
        ),
    }
    let mut nonce = [0u8; 4];
    rand::fill(&mut nonce);
    let canary = format!("{}.{}", hex::encode(nonce), crate::engine::SELFTEST_SUFFIX);
    match (canary.as_str(), 0).to_socket_addrs() {
        Ok(addrs) if addrs.clone().any(|a| crate::engine::is_selftest_answer(&a.ip())) => {
            live.ok("Self-test: the OS resolver reaches ItsAlwaysDNS", canary)
        }
        Ok(_) | Err(_) => live.fail(
            "Self-test: the OS resolver does NOT reach ItsAlwaysDNS",
            canary,
            "Check the pf and resolver sections above; `sudo itsalwaysdns status`",
        ),
    }
    if let Some(domain) = routed.first() {
        let mut n2 = [0u8; 4];
        rand::fill(&mut n2);
        let probe = format!("iad-doctor-{}.{domain}", hex::encode(n2));
        let capture = std::thread::spawn(|| {
            run_with(
                "/usr/sbin/tcpdump",
                &["-n", "-l", "-k", "INPD", "-i", "pktap,all", "port", "53"],
                None,
                Duration::from_secs(10),
            )
        });
        std::thread::sleep(Duration::from_millis(900));
        let lookup =
            run_with("/usr/bin/dscacheutil", &["-q", "host", "-a", "name", &probe], None, Duration::from_secs(8));
        let cap = capture.join().unwrap_or_default();
        live.raw.push((format!("tcpdump (pktap) while resolving {probe}"), cap.stdout.clone()));
        live.raw.push((format!("dscacheutil -q host -a name {probe}"), lookup.stdout.clone()));
        let lines: Vec<_> = cap.stdout.lines().filter(|l| l.contains(&probe)).filter_map(parse_pktap_line).collect();
        if cap.stdout.trim().is_empty() && !cap.stderr.is_empty() && !cap.stderr.contains("listening on") {
            live.info("Packet capture unavailable", cap.stderr.trim());
        } else if lines.is_empty() {
            tags.push("GP_INPROCESS?");
            live.warn(
                format!("No port-53 packet for {probe} was seen on any interface"),
                "The lookup never left as a normal DNS packet: a Network Extension (VPN DNS proxy or app proxy) handled it in-process.",
                "pf cannot catch these. Options: ask IT to add the lab zones to Prisma Access \"Resolve Internal Domains\" (only if Prisma Access can reach the lab DNS servers), or use the NEDNSProxyProvider build (see docs/macos.md).",
            );
        } else {
            let summary: Vec<String> = lines
                .iter()
                .map(|p| {
                    format!(
                        "{} on {} {}",
                        p.process.clone().unwrap_or_else(|| "?".into()),
                        p.interface.as_deref().unwrap_or("?"),
                        if p.outbound { "(out)" } else { "(in)" }
                    )
                })
                .collect();
            if lines.iter().any(|p| p.process.as_deref().is_some_and(is_globalprotect_process)) {
                tags.push("GP_DNSPROXY");
                live.info(
                    "GlobalProtect re-sends DNS through its own process",
                    "pf still catches these packets and routes them by name",
                );
            }
            live.ok(format!("Port-53 traffic for {probe} is visible to pf"), summary.join("\n"));
        }
    } else {
        live.info("No routed domains configured", "add [[rule]] entries to test a lab lookup");
    }

    // --- Verdict ----------------------------------------------------------------------------------
    let mut verdict = DoctorSection::new("Classification");
    if tags.is_empty() {
        tags.push("UNKNOWN");
    }
    let advice = if tags.contains(&"DNS_HIJACK") {
        "Something (GlobalProtect's DNS proxy?) answers every port-53 query on this Mac, including ItsAlwaysDNS's own: do not use pf mode here (the daemon refuses it). Use Prisma Access \"Resolve Internal Domains\", or a lab relay on a non-53 port."
    } else if tags.contains(&"PF_BLOCKED") {
        "pf cannot redirect on this Mac: fix the pf findings, or try mode = \"override\" (experimental)."
    } else if tags.contains(&"GP_INPROCESS?") {
        "GlobalProtect handles DNS in-process: pf and resolver tricks cannot see it. Ask IT to add the lab zones to Prisma Access \"Resolve Internal Domains\" (needs Prisma Access to reach the lab DNS servers)."
    } else if tags.contains(&"GP_SCOPED") || tags.contains(&"GP_DNSPROXY") {
        "Use mode = \"auto\" (pf + supplemental). Per-domain resolvers alone will not work here."
    } else {
        "mode = \"auto\" (pf + supplemental) or \"supplemental\" should both work."
    };
    verdict.info(tags.join(" "), advice);
    let mut out = vec![verdict, sys, res, pf, ports, live];
    out.retain(|s| !s.findings.is_empty() || !s.raw.is_empty());
    out
}
