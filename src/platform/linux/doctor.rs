//! `itsalwaysdns doctor` on Linux: elevation, service, systemd-resolved (status, our drop-in,
//! resolv.conf mode, competing routing domains), port owners and live resolution tests.

use std::path::Path;
use std::time::Duration;

use super::parse::{self, ResolvConfMode};
use super::{cmd, resolved, service};
use crate::config::{Config, InterceptMode};
use crate::engine::{SELFTEST_ADDR, SELFTEST_SUFFIX};
use crate::platform::doctor::DoctorSection;
use crate::platform::resolve_auto;

pub fn run(cfg: &Config) -> Vec<DoctorSection> {
    let status = service::status();
    let resolved_mode = resolve_auto(cfg.interception.mode).contains(&InterceptMode::Resolved);
    vec![
        elevation(),
        service_section(&status),
        resolved_section(cfg, resolved_mode, &status),
        listener_section(cfg, &status),
        resolution_section(cfg, resolved_mode, &status),
    ]
}

fn elevation() -> DoctorSection {
    let mut sec = DoctorSection::new("Elevation");
    if super::is_elevated() {
        sec.ok("Running as root", "");
    } else {
        sec.warn(
            "Not running as root",
            "Owners of other listening sockets cannot be identified.",
            "Re-run with sudo for a complete report.",
        );
    }
    sec
}

fn service_section(status: &str) -> DoctorSection {
    let mut sec = DoctorSection::new("Service");
    match status {
        "running" => sec.ok("itsalwaysdns.service is running", ""),
        "not installed" => sec.info(
            "Service is not installed",
            "Fine when running `itsalwaysdns run` in a terminal; otherwise install it with `sudo itsalwaysdns install`.",
        ),
        other => sec.warn(
            format!("itsalwaysdns.service is {other}"),
            "",
            "Start it with `sudo systemctl start itsalwaysdns`; if it stops again, see `journalctl -u itsalwaysdns`.",
        ),
    }
    if status != "not installed" {
        sec.capture("systemctl", &["status", "itsalwaysdns", "--no-pager", "-n", "20"]);
    }
    sec
}

fn resolved_section(cfg: &Config, resolved_mode: bool, status: &str) -> DoctorSection {
    let mut sec = DoctorSection::new("systemd-resolved");
    let active = resolved::active();
    if active {
        sec.ok(
            "systemd-resolved is running",
            resolved::systemd_version().map(|v| format!("systemd {v}")).unwrap_or_default(),
        );
    } else if resolved_mode {
        sec.fail(
            "systemd-resolved is not running",
            "Interception mode \"resolved\" needs it.",
            "`sudo systemctl enable --now systemd-resolved`, or set [interception] mode = \"none\" and point your resolver at ItsAlwaysDNS yourself.",
        );
    } else {
        sec.info("systemd-resolved is not running", "");
    }

    let link = std::fs::read_link("/etc/resolv.conf").ok().map(|p| p.display().to_string());
    let content = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    match parse::resolv_conf_mode(link.as_deref(), &content) {
        ResolvConfMode::Stub => sec.ok("/etc/resolv.conf uses the systemd-resolved stub", link.unwrap_or_default()),
        ResolvConfMode::Uplink => sec.warn(
            "/etc/resolv.conf lists the upstream servers directly",
            "Programs that read it (glibc, Go, curl) bypass systemd-resolved and therefore ItsAlwaysDNS.",
            "sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
        ),
        ResolvConfMode::Foreign if resolved_mode => sec.warn(
            "/etc/resolv.conf is not managed by systemd-resolved",
            "Programs that read it bypass systemd-resolved and therefore ItsAlwaysDNS.",
            "sudo ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf (or configure NetworkManager with dns=systemd-resolved)",
        ),
        ResolvConfMode::Foreign => sec.info("/etc/resolv.conf is not managed by systemd-resolved", ""),
    }
    sec.raw.push(("cat /etc/resolv.conf".into(), content));

    let domains = parse::routed_domains(cfg);
    let dropin = std::fs::read_to_string(resolved::DROPIN).ok();
    if resolved_mode {
        let (expected_body, _) = parse::resolved_dropin(&cfg.listen.addresses, &domains, false);
        let (expected_full, _) = parse::resolved_dropin(&cfg.listen.addresses, &domains, true);
        match &dropin {
            Some(t) if *t == expected_body || *t == expected_full => sec
                .ok(format!("{} matches the config", resolved::DROPIN), format!("{} routed domain(s)", domains.len())),
            Some(_) => sec.warn(
                format!("{} differs from the config", resolved::DROPIN),
                "The daemon rewrites it within a few seconds after a config change.",
                "If it persists, restart the service: `sudo systemctl restart itsalwaysdns`.",
            ),
            None if status == "running" => sec.fail(
                format!("{} is missing although ItsAlwaysDNS runs", resolved::DROPIN),
                "",
                "See `journalctl -u itsalwaysdns` for the interception error.",
            ),
            None => sec.warn(
                format!("{} is missing", resolved::DROPIN),
                "It exists only while ItsAlwaysDNS runs.",
                "Start ItsAlwaysDNS.",
            ),
        }
    } else if dropin.is_some() {
        sec.warn(
            format!("Leftover {} while not in resolved mode", resolved::DROPIN),
            "",
            "Remove it with `sudo itsalwaysdns panic`.",
        );
    }
    if let Some(t) = &dropin {
        sec.raw.push((format!("cat {}", resolved::DROPIN), t.clone()));
    }

    if let Some(st) = resolved::status() {
        if dropin.is_some() {
            let missing: Vec<String> = cfg
                .listen
                .addresses
                .iter()
                .filter(|a| {
                    let want = parse::parse_dns_server(&parse::resolved_server(a), 0);
                    !want.is_some_and(|w| st.global.servers.iter().any(|s| s.ip() == w.ip() && s.port() == w.port()))
                })
                .map(|a| a.to_string())
                .collect();
            if !missing.is_empty() {
                sec.fail(
                    "systemd-resolved has not loaded the drop-in",
                    format!("global DNS servers lack {}", missing.join(", ")),
                    "sudo systemctl restart systemd-resolved",
                );
            }
        }
        for l in &st.links {
            if l.scope.domains.iter().any(|d| d == "~.") {
                sec.info(
                    format!("Link {} claims every name (~.)", l.name),
                    "Typical for full-tunnel VPNs. ItsAlwaysDNS's routing domains are more specific and still win; other names go to this link's DNS.",
                );
            }
            let shadowed: Vec<String> = l
                .scope
                .domains
                .iter()
                .map(|d| d.trim_start_matches('~').trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| domains.iter().any(|r| d != r && d.ends_with(&format!(".{r}"))))
                .collect();
            if !shadowed.is_empty() {
                sec.warn(
                    format!("Link {} has domains more specific than routed ones", l.name),
                    format!("{}: names under them go to that link, not ItsAlwaysDNS", shadowed.join(", ")),
                    "Route those names explicitly in a rule, or remove the domains from that connection.",
                );
            }
        }
    }
    let others: Vec<String> = std::fs::read_dir(resolved::DROPIN_DIR)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "conf") && p != Path::new(resolved::DROPIN))
        .map(|p| p.display().to_string())
        .collect();
    if !others.is_empty() {
        sec.info("Other systemd-resolved drop-ins", others.join("\n"));
    }
    sec.capture("resolvectl", &["status", "--no-pager"]);
    sec
}

fn listener_section(cfg: &Config, status: &str) -> DoctorSection {
    let mut sec = DoctorSection::new("Listener");
    let udp = sec.capture("ss", &["-H", "-lunp"]);
    sec.capture("ss", &["-H", "-ltnp"]);
    if !udp.ok() {
        sec.warn("Could not list listening sockets", udp.stderr.trim().to_string(), "Install iproute2 (`ss`).");
        return sec;
    }
    parse::listener_findings(&mut sec, &cfg.listen.addresses, &parse::parse_ss(&udp.stdout), status == "running");
    sec
}

fn query(name: &str) -> cmd::Output {
    cmd::run_with("resolvectl", &["query", "--no-pager", name], None, Duration::from_secs(8))
}

fn nonce() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("doctor-{:x}", (t as u64) ^ ((std::process::id() as u64) << 32))
}

fn first_line(s: &str) -> String {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string()
}

fn resolution_section(cfg: &Config, resolved_mode: bool, status: &str) -> DoctorSection {
    let mut sec = DoctorSection::new("Resolution tests");
    let canary = SELFTEST_ADDR.to_string();
    let fix = if status != "running" {
        "Start ItsAlwaysDNS, wait a few seconds, then run doctor again."
    } else if resolved_mode {
        "Check the systemd-resolved section above; `resolvectl flush-caches` and retry."
    } else {
        "Interception is off (mode = none): point your resolver at the [listen] address."
    };

    let name = format!("{}.{SELFTEST_SUFFIX}", nonce());
    let out = query(&name);
    sec.raw.push((format!("resolvectl query {name}"), format!("{}{}", out.stdout, out.stderr)));
    if out.stdout.contains(&canary) {
        sec.ok("Self-test name resolved through systemd-resolved to ItsAlwaysDNS", first_line(&out.stdout));
    } else {
        sec.fail(
            "Self-test name did not reach ItsAlwaysDNS via systemd-resolved",
            first_line(&format!("{}{}", out.stdout, out.stderr)),
            fix,
        );
    }

    let name = format!("{}.{SELFTEST_SUFFIX}", nonce());
    let out = cmd::run_with("getent", &["ahostsv4", &name], None, Duration::from_secs(8));
    sec.raw.push((format!("getent ahostsv4 {name}"), out.stdout.clone()));
    if out.stdout.contains(&canary) {
        sec.ok("Applications (glibc / nsswitch) reach ItsAlwaysDNS", first_line(&out.stdout));
    } else {
        sec.fail(
            "Applications (glibc / nsswitch) do not reach ItsAlwaysDNS",
            if out.code == Some(2) { "name not found".to_string() } else { first_line(&out.stderr) },
            "Make /etc/resolv.conf point at the systemd-resolved stub (see above) and check /etc/nsswitch.conf has `dns` or `resolve` for hosts.",
        );
    }

    for d in parse::routed_domains(cfg).into_iter().filter(|d| d != SELFTEST_SUFFIX && parse::valid_domain(d)).take(10)
    {
        let out = query(&d);
        sec.raw.push((format!("resolvectl query {d}"), format!("{}{}", out.stdout, out.stderr)));
        if out.ok() {
            sec.ok(format!("{d} resolves"), first_line(&out.stdout));
        } else {
            sec.info(
                format!("{d}: no answer"),
                format!(
                    "{}\nA bare domain often has no address record; resolve a real host under it to confirm.",
                    first_line(&format!("{}{}", out.stderr, out.stdout))
                ),
            );
        }
    }
    sec
}
