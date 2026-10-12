//! Pure parsers, generators and report logic for the Linux backend (`resolvectl status`,
//! `ip -j addr`, `ip -j route get`, resolv.conf, nmcli, `ss`, systemd unit / resolved drop-in /
//! autostart files, doctor findings). No OS access here, so the unit tests run on any
//! development machine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use crate::config::{Action, Config};
use crate::engine::SELFTEST_SUFFIX;
use crate::netstate::{InterfaceInfo, NetSnapshot};
use crate::platform::doctor::DoctorSection;
use crate::rules::{self, Pattern};

/// Domains the per-domain modes route for this config (same derivation as the engine).
pub fn routed_domains(cfg: &Config) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for r in cfg.rules.iter().filter(|r| r.enabled && r.action != Action::System) {
        let mut patterns: Vec<String> =
            r.domains.iter().flat_map(|d| rules::split_patterns(d)).map(str::to_string).collect();
        for f in &r.domain_files {
            patterns.extend(rules::read_pattern_file(f).unwrap_or_default());
        }
        for p in patterns {
            if let Some(d) = Pattern::parse(&p).ok().and_then(|p| p.routing_domain().map(str::to_string)) {
                out.insert(d);
            }
        }
    }
    out.insert(SELFTEST_SUFFIX.to_string());
    out.into_iter().collect()
}

/// How /etc/resolv.conf relates to systemd-resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvConfMode {
    /// Points at the 127.0.0.53 stub: every glibc lookup goes through resolved.
    Stub,
    /// resolved's "uplink" file: programs query the upstream servers directly, bypassing resolved.
    Uplink,
    /// Something else (static file, NetworkManager, dnsmasq...).
    Foreign,
}

pub fn resolv_conf_mode(link_target: Option<&str>, content: &str) -> ResolvConfMode {
    if let Some(t) = link_target {
        if t.ends_with("systemd/resolve/stub-resolv.conf") {
            return ResolvConfMode::Stub;
        }
        if t.ends_with("systemd/resolve/resolv.conf") {
            return ResolvConfMode::Uplink;
        }
    }
    let (servers, _) = parse_resolv_conf(content);
    if !servers.is_empty() && servers.iter().all(|s| is_stub(&s.ip())) {
        ResolvConfMode::Stub
    } else {
        ResolvConfMode::Foreign
    }
}

/// Findings for the configured listen addresses and other port-53 owners (`ss` output).
pub fn listener_findings(sec: &mut DoctorSection, listen: &[SocketAddr], sockets: &[SsSocket], service_running: bool) {
    let ours = |s: &SsSocket| s.process == "itsalwaysdns";
    let mut seen = Vec::new();
    for addr in listen {
        if seen.contains(addr) {
            continue;
        }
        seen.push(*addr);
        let owners: Vec<&SsSocket> = sockets.iter().filter(|s| s.covers(addr)).collect();
        if let Some(me) = owners.iter().find(|s| ours(s)) {
            sec.ok(format!("{addr} is served by ItsAlwaysDNS"), format!("pid {}", me.pid));
        } else if let Some(other) = owners.first() {
            let who = if other.process.is_empty() {
                "another process (run doctor as root to see which)".to_string()
            } else {
                format!("{} (pid {})", other.process, other.pid)
            };
            sec.fail(
                format!("{addr} is taken by {who}"),
                "ItsAlwaysDNS cannot listen there while another program holds the port.",
                "Stop that program (e.g. `systemctl disable --now dnsmasq`) or change [listen] addresses.",
            );
        } else if service_running {
            sec.fail(
                format!("Nothing listens on {addr}"),
                "The service runs but has no socket there.",
                "Check `journalctl -u itsalwaysdns` and restart the service.",
            );
        } else {
            sec.warn(
                format!("Nothing listens on {addr}"),
                "",
                "Start ItsAlwaysDNS (`systemctl start itsalwaysdns` or `itsalwaysdns run`).",
            );
        }
    }
    let mut others: Vec<String> = sockets
        .iter()
        .filter(|s| s.port == 53 && !ours(s) && s.process != "systemd-resolve" && !listen.iter().any(|a| s.covers(a)))
        .map(|s| match s.process.as_str() {
            "" => format!("{}:53 (unknown process)", s.address),
            p => format!("{}:53 {p} (pid {})", s.address, s.pid),
        })
        .collect();
    others.sort();
    others.dedup();
    if !others.is_empty() {
        sec.info("Other DNS software listens on port 53", others.join("\n"));
    }
}

/// systemd-resolved's stub listeners; never real upstreams.
pub fn is_stub(ip: &IpAddr) -> bool {
    *ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)) || *ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54))
}

/// A plain DNS name usable as a resolved routing domain.
pub fn valid_domain(d: &str) -> bool {
    let d = d.trim_end_matches('.');
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63)
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Whether `addr` is one of the daemon's listeners (wildcard listeners own every loopback IP).
pub fn is_own(addr: &SocketAddr, own: &[SocketAddr]) -> bool {
    own.iter().any(|o| {
        o.port() == addr.port()
            && (o.ip() == addr.ip()
                || (o.ip().is_unspecified() && addr.ip().is_loopback() && o.is_ipv4() == addr.is_ipv4()))
    })
}

fn loopback_for(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    }
}

/// `DNS=` entry for a listener: `127.0.0.1:53535`, `[::1]:53535`, or the bare IP for port 53.
pub fn resolved_server(addr: &SocketAddr) -> String {
    let ip = loopback_for(addr.ip());
    match (ip, addr.port()) {
        (ip, 53) => ip.to_string(),
        (IpAddr::V4(v4), p) => format!("{v4}:{p}"),
        (IpAddr::V6(v6), p) => format!("[{v6}]:{p}"),
    }
}

pub const DROPIN_HEADER: &str = "# Managed by ItsAlwaysDNS: sends the domains below to its local listener.\n# Removed automatically when ItsAlwaysDNS stops; do not edit.\n";

/// Contents of the systemd-resolved drop-in. Invalid domain strings are skipped (returned).
pub fn resolved_dropin(listen: &[SocketAddr], domains: &[String], full_capture: bool) -> (String, Vec<String>) {
    let mut servers: Vec<String> = Vec::new();
    for a in listen {
        let s = resolved_server(a);
        if !servers.contains(&s) {
            servers.push(s);
        }
    }
    let mut routing: Vec<String> = Vec::new();
    let mut skipped = Vec::new();
    for d in domains {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_domain(&d) {
            skipped.push(d);
            continue;
        }
        let entry = format!("~{d}");
        if !routing.contains(&entry) {
            routing.push(entry);
        }
    }
    if full_capture {
        routing.push("~.".into());
    }
    let text = format!("{DROPIN_HEADER}[Resolve]\nDNS={}\nDomains={}\n", servers.join(" "), routing.join(" "));
    (text, skipped)
}

/// Parses a server as printed by resolvectl / resolv.conf: `10.0.0.1`, `10.0.0.1:5353`,
/// `[fe80::1%2]:53`, `fe80::1%enp0s3`, optionally followed by `#tls-name`.
pub fn parse_dns_server(token: &str, default_scope: u32) -> Option<SocketAddr> {
    let t = token.trim().split('#').next()?.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(sa) = t.parse::<SocketAddr>() {
        return Some(sa);
    }
    let (host, port) = match t.strip_prefix('[') {
        Some(rest) => {
            let (h, p) = rest.split_once(']')?;
            (h, p.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(53))
        }
        None => match t.parse::<Ipv4Addr>() {
            Ok(v4) => return Some(SocketAddr::new(IpAddr::V4(v4), 53)),
            Err(_) => match t.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') => (h, p.parse().ok()?),
                _ => (t, 53),
            },
        },
    };
    let (addr, zone) = match host.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (host, None),
    };
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), port)),
        IpAddr::V6(v6) => {
            let link_local = v6.segments()[0] & 0xffc0 == 0xfe80;
            let scope = zone.and_then(|z| z.parse().ok()).unwrap_or(if link_local { default_scope } else { 0 });
            Some(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope)))
        }
    }
}

/// One DNS scope of `resolvectl status` (the global section or a link).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Scope {
    pub current: Option<SocketAddr>,
    pub servers: Vec<SocketAddr>,
    /// As printed: routing-only domains keep their `~`.
    pub domains: Vec<String>,
    pub default_route: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkScope {
    pub index: u32,
    pub name: String,
    pub scope: Scope,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResolvedStatus {
    pub global: Scope,
    pub links: Vec<LinkScope>,
}

fn is_key(k: &str) -> bool {
    let k = k.trim();
    k.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && k.chars().all(|c| c.is_ascii_alphabetic() || c == ' ' || c == '.' || c == '-')
}

/// Parses `resolvectl status --no-pager` (systemd 239+ formats; continuation lines included).
pub fn parse_resolvectl_status(text: &str) -> ResolvedStatus {
    let mut st = ResolvedStatus::default();
    let mut in_link: Option<usize> = None;
    let mut last_key = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            if line.trim() == "Global" {
                in_link = None;
                last_key.clear();
                continue;
            }
            if let Some(rest) = line.strip_prefix("Link ") {
                let (idx, name) = rest.split_once(' ').unwrap_or((rest, ""));
                st.links.push(LinkScope {
                    index: idx.trim().parse().unwrap_or(0),
                    name: name.trim().trim_start_matches('(').trim_end_matches(')').to_string(),
                    scope: Scope::default(),
                });
                in_link = Some(st.links.len() - 1);
                last_key.clear();
                continue;
            }
        }
        let (key, value) = match line.split_once(": ").or_else(|| line.strip_suffix(':').map(|k| (k, ""))) {
            Some((k, v)) if is_key(k) => {
                last_key = k.trim().to_string();
                (last_key.clone(), v.trim())
            }
            _ => (last_key.clone(), line.trim()),
        };
        let (scope, scope_index) = match in_link {
            Some(i) => {
                let link = &mut st.links[i];
                (&mut link.scope, link.index)
            }
            None => (&mut st.global, 0),
        };
        match key.as_str() {
            "Current DNS Server" => scope.current = parse_dns_server(value, scope_index),
            "DNS Servers" => {
                scope.servers.extend(value.split_whitespace().filter_map(|t| parse_dns_server(t, scope_index)))
            }
            "DNS Domain" => scope.domains.extend(value.split_whitespace().map(str::to_string)),
            "DefaultRoute setting" => scope.default_route = Some(value == "yes"),
            "Protocols" => {
                if value.split_whitespace().any(|p| p == "+DefaultRoute") {
                    scope.default_route = Some(true);
                } else if value.split_whitespace().any(|p| p == "-DefaultRoute") {
                    scope.default_route = Some(false);
                }
            }
            _ => {}
        }
    }
    st
}

/// nameserver and search entries of a resolv.conf.
pub fn parse_resolv_conf(text: &str) -> (Vec<SocketAddr>, Vec<String>) {
    let mut servers = Vec::new();
    let mut search = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("nameserver") => servers.extend(parts.next().and_then(|s| parse_dns_server(s, 0))),
            Some("search") | Some("domain") => {
                for d in parts {
                    let d = d.trim_end_matches('.').to_string();
                    if !d.is_empty() && !search.contains(&d) {
                        search.push(d);
                    }
                }
            }
            _ => {}
        }
    }
    (servers, search)
}

/// One interface from `ip -j addr`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IpLink {
    pub index: u32,
    pub name: String,
    pub up: bool,
    pub loopback: bool,
    pub addresses: Vec<IpAddr>,
}

pub fn parse_ip_addr_json(text: &str) -> Vec<IpLink> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|it| {
            let name = it.get("ifname")?.as_str()?.to_string();
            let flags: Vec<&str> = it
                .get("flags")
                .and_then(|f| f.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let oper = it.get("operstate").and_then(|o| o.as_str()).unwrap_or("UNKNOWN");
            let up = oper == "UP" || (oper == "UNKNOWN" && flags.contains(&"UP") && flags.contains(&"LOWER_UP"));
            let addresses = it
                .get("addr_info")
                .and_then(|a| a.as_array())
                .map(|a| a.iter().filter_map(|ai| ai.get("local")?.as_str()?.parse().ok()).collect())
                .unwrap_or_default();
            Some(IpLink {
                index: it.get("ifindex").and_then(|i| i.as_u64()).unwrap_or(0) as u32,
                name,
                up,
                loopback: flags.contains(&"LOOPBACK"),
                addresses,
            })
        })
        .collect()
}

/// Output device of `ip -j route get <ip>`.
pub fn parse_route_get_json(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    v.as_array()?.first()?.get("dev")?.as_str().map(str::to_string)
}

/// Splits one line of nmcli terse output (`:` separated, `\:` and `\\` escaped).
pub fn split_terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            c => out.last_mut().unwrap().push(c),
        }
    }
    out
}

/// `nmcli -t -f DEVICE,ACTIVE,SSID device wifi list --rescan no` → (device, ssid) of active networks.
pub fn parse_nmcli_wifi(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(split_terse)
        .filter(|f| f.len() >= 3 && f[1] == "yes" && !f[2].is_empty())
        .map(|f| (f[0].clone(), f[2].clone()))
        .collect()
}

/// A socket from `ss -H -l[u|t]np`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SsSocket {
    pub address: String,
    pub port: u16,
    pub process: String,
    pub pid: u32,
}

impl SsSocket {
    /// Whether this socket receives traffic for `addr`.
    pub fn covers(&self, addr: &SocketAddr) -> bool {
        if self.port != addr.port() {
            return false;
        }
        if self.address == "*" {
            return true;
        }
        match self.address.parse::<IpAddr>() {
            Ok(ip) => ip == addr.ip() || (ip.is_unspecified() && (ip.is_ipv6() || addr.is_ipv4())),
            Err(_) => false,
        }
    }
}

pub fn parse_ss(text: &str) -> Vec<SsSocket> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 || fields[0] == "State" || fields[0] == "Netid" {
            continue;
        }
        let Some((addr, port)) = fields[3].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        let addr = addr.split('%').next().unwrap_or(addr).to_string();
        let users = fields[5..].join(" ");
        let process = users.split("((\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("").to_string();
        let pid = users
            .split("pid=")
            .nth(1)
            .map(|s| s.chars().take_while(|c| c.is_ascii_digit()).collect::<String>())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        out.push(SsSocket { address: addr, port, process, pid });
    }
    out
}

/// systemd major version from `systemctl --version` ("systemd 252 (252.22-1~deb12u1)").
pub fn systemd_version(text: &str) -> Option<u32> {
    let first = text.lines().next()?;
    let mut parts = first.split_whitespace();
    (parts.next()? == "systemd").then_some(())?;
    parts.next()?.parse().ok()
}

/// Quotes one ExecStart argument (C-style escapes; `%` and `$` are systemd specifiers).
pub fn systemd_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn unit_file(exe: &str, config: &str) -> String {
    format!(
        "# Installed by `itsalwaysdns install`.\n[Unit]\nDescription=ItsAlwaysDNS per-domain DNS router\nAfter=network.target systemd-resolved.service\nBefore=nss-lookup.target\nWants=nss-lookup.target\n\n[Service]\nType=simple\nExecStart={} run --config {}\nRestart=always\nRestartSec=2\nUser=root\nTimeoutStopSec=20\n\n[Install]\nWantedBy=multi-user.target\n",
        systemd_quote(exe),
        systemd_quote(config)
    )
}

/// Quotes an Exec= value of a .desktop file when it needs it.
pub fn desktop_quote(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c)) {
        return s.to_string();
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        if c == '%' {
            out.push('%');
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub fn tray_desktop(exe: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=ItsAlwaysDNS\nComment=ItsAlwaysDNS status and controls\nExec={}\nIcon=network-workgroup\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n",
        desktop_quote(exe)
    )
}

/// Builds the snapshot from collected parts.
pub fn build_snapshot(
    links: &[IpLink],
    default_dev: Option<&str>,
    resolved: Option<&ResolvedStatus>,
    resolv_conf: Option<(Vec<SocketAddr>, Vec<String>)>,
    ssids: &[(String, String)],
    own: &[SocketAddr],
) -> NetSnapshot {
    let mut snap = NetSnapshot::default();
    for l in links.iter().filter(|l| !l.loopback) {
        let scope =
            resolved.and_then(|r| r.links.iter().find(|s| s.name == l.name || (s.index != 0 && s.index == l.index)));
        let (servers, suffixes) = match scope {
            Some(s) => {
                let mut servers: Vec<SocketAddr> = s.scope.current.into_iter().collect();
                for x in &s.scope.servers {
                    if !servers.contains(x) {
                        servers.push(*x);
                    }
                }
                let suffixes = s
                    .scope
                    .domains
                    .iter()
                    .map(|d| d.trim_start_matches('~').trim_end_matches('.').to_string())
                    .filter(|d| !d.is_empty())
                    .collect();
                (servers, suffixes)
            }
            None => (Vec::new(), Vec::new()),
        };
        snap.interfaces.push(InterfaceInfo {
            name: l.name.clone(),
            label: None,
            up: l.up,
            addresses: l.addresses.clone(),
            dns_servers: servers.into_iter().filter(|s| !is_own(s, own)).collect(),
            dns_suffixes: suffixes,
            ssid: ssids.iter().find(|(dev, _)| *dev == l.name).map(|(_, s)| s.clone()),
            is_default: l.up && default_dev == Some(l.name.as_str()),
        });
    }
    let real = |list: &[SocketAddr]| -> Vec<SocketAddr> {
        list.iter().filter(|s| !is_own(s, own) && !is_stub(&s.ip())).copied().collect()
    };
    let mut system = snap.interfaces.iter().find(|i| i.is_default).map(|i| real(&i.dns_servers)).unwrap_or_default();
    if let Some(r) = resolved {
        if system.is_empty() {
            system = real(&r.global.servers);
        }
        snap.search_domains = r
            .global
            .domains
            .iter()
            .filter(|d| !d.starts_with('~'))
            .map(|d| d.trim_end_matches('.').to_string())
            .collect();
    }
    if system.is_empty() {
        system = snap
            .interfaces
            .iter()
            .filter(|i| i.up)
            .map(|i| real(&i.dns_servers))
            .find(|l| !l.is_empty())
            .unwrap_or_default();
    }
    if let Some((servers, search)) = resolv_conf {
        if system.is_empty() {
            // Keep the stub when nothing better is known.
            system = servers.into_iter().filter(|s| !is_own(s, own)).collect();
        }
        if snap.search_domains.is_empty() {
            snap.search_domains = search;
        }
    }
    snap.system_dns = system;
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOLVECTL_NEW: &str = "Global
           Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
    resolv.conf mode: stub
         DNS Servers: 127.0.0.1:53535 [::1]:53535
Fallback DNS Servers: 1.1.1.1#cloudflare-dns.com 8.8.8.8#dns.google
          DNS Domain: ~corp.example ~selftest.itsalwaysdns.internal home.arpa

Link 2 (enp0s3)
    Current Scopes: DNS
         Protocols: +DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1 fe80::1%2
        DNS Domain: lan

Link 5 (tun0)
    Current Scopes: DNS
         Protocols: -DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 10.8.0.1
       DNS Servers: 10.8.0.1 10.8.0.2
        DNS Domain: ~corp.example

Link 6 (docker0)
Current Scopes: none
     Protocols: -DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
";

    const RESOLVECTL_OLD: &str = "Global
       LLMNR setting: no
MulticastDNS setting: no
  DNSOverTLS setting: no
      DNSSEC setting: no
    DNSSEC supported: no
          DNSSEC NTA: 10.in-addr.arpa
                      16.172.in-addr.arpa
                      corp

Link 2 (enp0s3)
      Current Scopes: DNS
DefaultRoute setting: yes
       LLMNR setting: yes
MulticastDNS setting: no
  Current DNS Server: 10.0.2.3
         DNS Servers: 10.0.2.3
                      10.0.2.4
                      fe80::1%enp0s3
          DNS Domain: ~.
";

    const IP_ADDR: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8},{"family":"inet6","local":"::1","prefixlen":128}]},{"ifindex":2,"ifname":"enp0s3","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","addr_info":[{"family":"inet","local":"192.168.1.20","prefixlen":24,"broadcast":"192.168.1.255"},{"family":"inet6","local":"fe80::a00:27ff:fe4e:66a1","prefixlen":64}]},{"ifindex":3,"ifname":"wlp2s0","flags":["NO-CARRIER","BROADCAST","MULTICAST","UP"],"operstate":"DOWN","addr_info":[]},{"ifindex":5,"ifname":"tun0","flags":["POINTOPOINT","MULTICAST","NOARP","UP","LOWER_UP"],"operstate":"UNKNOWN","addr_info":[{"family":"inet","local":"10.8.0.6","peer":"10.8.0.5","prefixlen":32}]}]"#;

    #[test]
    fn dropin() {
        let listen: Vec<SocketAddr> = vec!["127.0.0.1:53535".parse().unwrap(), "[::1]:53535".parse().unwrap()];
        let (text, skipped) =
            resolved_dropin(&listen, &["corp.example".into(), "Lab.Example.".into(), "bad name".into()], false);
        assert!(text.starts_with(DROPIN_HEADER));
        assert!(
            text.contains("[Resolve]\nDNS=127.0.0.1:53535 [::1]:53535\nDomains=~corp.example ~lab.example\n"),
            "{text}"
        );
        assert_eq!(skipped, vec!["bad name"]);
        let (text, _) = resolved_dropin(&["0.0.0.0:53".parse().unwrap()], &["a.example".into()], true);
        assert!(text.contains("DNS=127.0.0.1\nDomains=~a.example ~.\n"), "{text}");
        assert_eq!(resolved_server(&"[::]:53".parse().unwrap()), "::1");
    }

    #[test]
    fn dns_server_tokens() {
        assert_eq!(parse_dns_server("10.0.0.1", 0), Some("10.0.0.1:53".parse().unwrap()));
        assert_eq!(parse_dns_server("127.0.0.1:53535", 0), Some("127.0.0.1:53535".parse().unwrap()));
        assert_eq!(parse_dns_server("[::1]:53535", 0), Some("[::1]:53535".parse().unwrap()));
        assert_eq!(parse_dns_server("1.1.1.1#cloudflare-dns.com", 0), Some("1.1.1.1:53".parse().unwrap()));
        assert_eq!(parse_dns_server("2001:db8::53", 0), Some("[2001:db8::53]:53".parse().unwrap()));
        match parse_dns_server("fe80::1%enp0s3", 2) {
            Some(SocketAddr::V6(v6)) => assert_eq!((v6.port(), v6.scope_id()), (53, 2)),
            other => panic!("{other:?}"),
        }
        match parse_dns_server("[fe80::1%7]:5353", 0) {
            Some(SocketAddr::V6(v6)) => assert_eq!((v6.port(), v6.scope_id()), (5353, 7)),
            other => panic!("{other:?}"),
        }
        assert_eq!(parse_dns_server("", 0), None);
        assert_eq!(parse_dns_server("nonsense", 0), None);
    }

    #[test]
    fn resolvectl_status_new_format() {
        let st = parse_resolvectl_status(RESOLVECTL_NEW);
        assert_eq!(
            st.global.servers,
            vec!["127.0.0.1:53535".parse::<SocketAddr>().unwrap(), "[::1]:53535".parse().unwrap()]
        );
        assert_eq!(st.global.domains, vec!["~corp.example", "~selftest.itsalwaysdns.internal", "home.arpa"]);
        assert_eq!(st.links.len(), 3);
        assert_eq!((st.links[0].index, st.links[0].name.as_str()), (2, "enp0s3"));
        assert_eq!(st.links[0].scope.current, Some("192.168.1.1:53".parse().unwrap()));
        assert_eq!(st.links[0].scope.servers.len(), 2);
        assert_eq!(st.links[0].scope.default_route, Some(true));
        assert_eq!(st.links[1].scope.default_route, Some(false));
        assert_eq!(st.links[1].scope.domains, vec!["~corp.example"]);
        assert!(st.links[2].scope.servers.is_empty());
    }

    #[test]
    fn resolvectl_status_old_format() {
        let st = parse_resolvectl_status(RESOLVECTL_OLD);
        assert!(st.global.servers.is_empty());
        let l = &st.links[0];
        assert_eq!(l.scope.default_route, Some(true));
        assert_eq!(l.scope.servers.len(), 3, "{:?}", l.scope.servers);
        assert_eq!(l.scope.domains, vec!["~."]);
    }

    #[test]
    fn resolv_conf() {
        let (s, d) = parse_resolv_conf(
            "# generated\nnameserver 127.0.0.53\nnameserver 10.0.0.1 # corp\noptions edns0 trust-ad\nsearch corp.example lan.\n",
        );
        assert_eq!(s, vec!["127.0.0.53:53".parse::<SocketAddr>().unwrap(), "10.0.0.1:53".parse().unwrap()]);
        assert_eq!(d, vec!["corp.example", "lan"]);
    }

    #[test]
    fn ip_json() {
        let links = parse_ip_addr_json(IP_ADDR);
        assert_eq!(links.len(), 4);
        assert!(links[0].loopback);
        assert!(links[1].up && links[1].addresses.len() == 2);
        assert!(!links[2].up);
        assert!(links[3].up, "tun devices report UNKNOWN operstate");
        assert!(parse_ip_addr_json("garbage").is_empty());
        assert_eq!(
            parse_route_get_json(
                r#"[{"dst":"1.1.1.1","gateway":"192.168.1.1","dev":"enp0s3","prefsrc":"192.168.1.20","flags":[],"uid":1000,"cache":[]}]"#
            ),
            Some("enp0s3".into())
        );
        assert_eq!(parse_route_get_json("[]"), None);
    }

    #[test]
    fn nmcli() {
        assert_eq!(split_terse(r"wlp2s0:yes:Cafe\: Guest\\5G"), vec!["wlp2s0", "yes", r"Cafe: Guest\5G"]);
        let v = parse_nmcli_wifi("wlp2s0:no:Neighbor\nwlp2s0:yes:Office\n:no:\n");
        assert_eq!(v, vec![("wlp2s0".to_string(), "Office".to_string())]);
    }

    #[test]
    fn ss_output() {
        let text =
            "UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*    users:((\"systemd-resolve\",pid=612,fd=13))
UNCONN 0      0          127.0.0.1:53535     0.0.0.0:*    users:((\"itsalwaysdns\",pid=1234,fd=7))
UNCONN 0      0              [::1]:53535        [::]:*    users:((\"itsalwaysdns\",pid=1234,fd=8))
UNCONN 0      0            0.0.0.0:5353      0.0.0.0:*
LISTEN 0      4096               *:53               *:*    users:((\"dnsmasq\",pid=99,fd=4))
";
        let socks = parse_ss(text);
        assert_eq!(socks.len(), 5);
        assert_eq!(
            socks[0],
            SsSocket { address: "127.0.0.53".into(), port: 53, process: "systemd-resolve".into(), pid: 612 }
        );
        assert_eq!(socks[2].address, "::1");
        assert_eq!(socks[3].process, "");
        assert!(socks[1].covers(&"127.0.0.1:53535".parse().unwrap()));
        assert!(socks[4].covers(&"127.0.0.1:53".parse().unwrap()));
        assert!(!socks[0].covers(&"127.0.0.1:53".parse().unwrap()));
        assert!(parse_ss("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n").is_empty());
    }

    #[test]
    fn versions_and_files() {
        assert_eq!(systemd_version("systemd 252 (252.22-1~deb12u1)\n+PAM +AUDIT"), Some(252));
        assert_eq!(systemd_version("nope"), None);
        let unit = unit_file("/usr/local/bin/itsalwaysdns", "/etc/itsalwaysdns/my 100% config.toml");
        assert!(
            unit.contains(
                "ExecStart=\"/usr/local/bin/itsalwaysdns\" run --config \"/etc/itsalwaysdns/my 100%% config.toml\"\n"
            ),
            "{unit}"
        );
        assert!(unit.contains("Restart=always") && unit.contains("WantedBy=multi-user.target"));
        assert_eq!(systemd_quote(r#"a"b\c$d"#), r#""a\"b\\c$$d""#);
        assert!(tray_desktop("/usr/local/bin/itsalwaysdns-tray").contains("\nExec=/usr/local/bin/itsalwaysdns-tray\n"));
        assert_eq!(desktop_quote("/opt/my app/tray"), "\"/opt/my app/tray\"");
    }

    #[test]
    fn snapshot() {
        let own: Vec<SocketAddr> = vec!["127.0.0.1:53535".parse().unwrap(), "[::1]:53535".parse().unwrap()];
        let links = parse_ip_addr_json(IP_ADDR);
        let st = parse_resolvectl_status(RESOLVECTL_NEW);
        let ssids = vec![("wlp2s0".to_string(), "Office".to_string())];
        let snap = build_snapshot(&links, Some("enp0s3"), Some(&st), None, &ssids, &own);
        assert_eq!(snap.interfaces.len(), 3);
        let eth = snap.find("enp0s3").unwrap();
        assert!(eth.is_default);
        assert_eq!(eth.dns_suffixes, vec!["lan"]);
        assert_eq!(snap.system_dns[0], "192.168.1.1:53".parse::<SocketAddr>().unwrap());
        assert_eq!(snap.search_domains, vec!["home.arpa"]);
        assert!(snap.has_dns_suffix("corp.example"), "routing domain of the VPN link counts");
        assert_eq!(snap.find("wlp2s0").unwrap().ssid.as_deref(), Some("Office"));
        assert!(snap.interfaces.iter().all(|i| i.dns_servers.iter().all(|d| !is_own(d, &own))));

        // No resolved: resolv.conf, and the stub is kept when it is all there is.
        let snap = build_snapshot(
            &links,
            Some("enp0s3"),
            None,
            Some(parse_resolv_conf("nameserver 127.0.0.53\nsearch lan\n")),
            &[],
            &own,
        );
        assert_eq!(snap.system_dns, vec!["127.0.0.53:53".parse::<SocketAddr>().unwrap()]);
        assert_eq!(snap.search_domains, vec!["lan"]);
        // The stub is skipped when the real upstreams are known.
        let snap = build_snapshot(
            &links,
            Some("tun0"),
            Some(&st),
            Some(parse_resolv_conf("nameserver 127.0.0.53\n")),
            &[],
            &own,
        );
        assert_eq!(snap.system_dns[0], "10.8.0.1:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn doctor_helpers() {
        use crate::platform::doctor::Level;
        let cfg = Config::parse(
            r#"
            [listen]
            addresses = ["127.0.0.1:53535", "[::1]:53535"]
            [[server]]
            name = "lab"
            address = "10.0.10.53"
            [[rule]]
            domains = ["corp.example", "=db.lab.example", "*"]
            target = "lab"
            "#,
        )
        .unwrap();
        assert_eq!(routed_domains(&cfg), vec!["corp.example", "db.lab.example", SELFTEST_SUFFIX]);

        assert_eq!(resolv_conf_mode(Some("../run/systemd/resolve/stub-resolv.conf"), ""), ResolvConfMode::Stub);
        assert_eq!(resolv_conf_mode(Some("/run/systemd/resolve/resolv.conf"), ""), ResolvConfMode::Uplink);
        assert_eq!(resolv_conf_mode(None, "nameserver 127.0.0.53\noptions edns0\n"), ResolvConfMode::Stub);
        assert_eq!(resolv_conf_mode(None, "nameserver 192.168.1.1\n"), ResolvConfMode::Foreign);

        let socks = parse_ss(
            "UNCONN 0 0 127.0.0.1:53535 0.0.0.0:* users:((\"itsalwaysdns\",pid=10,fd=7))\nUNCONN 0 0 [::1]:53535 [::]:* users:((\"dnsmasq\",pid=11,fd=4))\nUNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=5,fd=13))\nUNCONN 0 0 10.0.3.1:53 0.0.0.0:* users:((\"dnsmasq\",pid=12,fd=6))\n",
        );
        let mut sec = DoctorSection::new("Listener");
        listener_findings(&mut sec, &cfg.listen.addresses, &socks, true);
        let levels: Vec<Level> = sec.findings.iter().map(|f| f.level).collect();
        assert_eq!(levels, vec![Level::Ok, Level::Fail, Level::Info], "{:?}", sec.findings);
        assert!(sec.findings[2].detail.contains("10.0.3.1:53 dnsmasq"));
        assert!(!sec.findings[2].detail.contains("systemd-resolve"));
    }

    #[test]
    fn own_and_domains() {
        assert!(is_own(&"127.0.0.1:53535".parse().unwrap(), &["0.0.0.0:53535".parse().unwrap()]));
        assert!(!is_own(&"127.0.0.53:53".parse().unwrap(), &["127.0.0.1:53".parse().unwrap()]));
        assert!(valid_domain("corp.example") && !valid_domain("a b") && !valid_domain("x\nDNS=1.2.3.4"));
    }
}
