//! Parsers for macOS tool output (`scutil --dns`, `ifconfig`, `route get`, `networksetup`,
//! `ipconfig getsummary`, `launchctl print`, pktap `tcpdump`). Pure and compiled everywhere so
//! they are unit-tested on every build host.

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverSection {
    /// "DNS configuration" — the unscoped list mDNSResponder normally uses.
    Main,
    /// "DNS configuration (for scoped queries)" — per-interface sets.
    Scoped,
    /// "(for service-specific queries)" — VPN ServiceID-scoped resolvers (GlobalProtect sysext).
    ServiceSpecific,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScutilResolver {
    pub section: ResolverSection,
    pub domain: Option<String>,
    pub nameservers: Vec<SocketAddr>,
    pub search: Vec<String>,
    pub if_index: Option<u32>,
    pub if_name: Option<String>,
    pub flags: String,
    pub order: Option<u32>,
    pub service_identifier: Option<u32>,
    pub options: Option<String>,
}

impl ScutilResolver {
    fn new(section: ResolverSection) -> Self {
        ScutilResolver {
            section,
            domain: None,
            nameservers: vec![],
            search: vec![],
            if_index: None,
            if_name: None,
            flags: String::new(),
            order: None,
            service_identifier: None,
            options: None,
        }
    }
}

pub fn parse_scutil_dns(text: &str) -> Vec<ScutilResolver> {
    let mut out = Vec::new();
    let mut section = ResolverSection::Main;
    let mut cur: Option<ScutilResolver> = None;
    let mut port: Option<u16> = None;
    let mut ips: Vec<IpAddr> = Vec::new();
    let finish = |cur: &mut Option<ScutilResolver>,
                  ips: &mut Vec<IpAddr>,
                  port: &mut Option<u16>,
                  out: &mut Vec<ScutilResolver>| {
        if let Some(mut r) = cur.take() {
            r.nameservers = ips.drain(..).map(|ip| SocketAddr::new(ip, port.unwrap_or(53))).collect();
            *port = None;
            out.push(r);
        }
    };
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("DNS configuration") {
            finish(&mut cur, &mut ips, &mut port, &mut out);
            section = if t.contains("scoped") {
                ResolverSection::Scoped
            } else if t.contains("service-specific") {
                ResolverSection::ServiceSpecific
            } else {
                ResolverSection::Main
            };
            continue;
        }
        if t.starts_with("resolver #") {
            finish(&mut cur, &mut ips, &mut port, &mut out);
            cur = Some(ScutilResolver::new(section));
            continue;
        }
        let Some(r) = cur.as_mut() else { continue };
        let Some((k, v)) = t.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.starts_with("nameserver") {
            // IPv6 values contain ':' — everything after the first " : " separator is the value.
            let value = t.split_once(" : ").map(|(_, v)| v.trim()).unwrap_or(v);
            if let Ok(ip) = value.split('%').next().unwrap_or("").parse::<IpAddr>() {
                ips.push(ip);
            }
        } else if k.starts_with("search domain") {
            r.search.push(v.to_string());
        } else {
            match k {
                "domain" => r.domain = Some(v.trim_end_matches('.').to_ascii_lowercase()),
                "port" => port = v.parse().ok(),
                "flags" => r.flags = v.to_string(),
                "order" => r.order = v.parse().ok(),
                "options" => r.options = Some(v.to_string()),
                "service_identifier" => r.service_identifier = v.split_whitespace().next().and_then(|n| n.parse().ok()),
                "if_index" => {
                    let mut parts = v.split_whitespace();
                    r.if_index = parts.next().and_then(|n| n.parse().ok());
                    r.if_name = parts.next().map(|n| n.trim_matches(|c| c == '(' || c == ')').to_string());
                }
                _ => {}
            }
        }
    }
    finish(&mut cur, &mut ips, &mut port, &mut out);
    out
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct IfconfigRow {
    pub name: String,
    pub up: bool,
    pub addresses: Vec<IpAddr>,
    /// `status: active|inactive` when the driver reports it.
    pub active: Option<bool>,
    pub pointopoint: bool,
}

pub fn parse_ifconfig(text: &str) -> Vec<IfconfigRow> {
    let mut out: Vec<IfconfigRow> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(char::is_whitespace) && line.contains(": flags=") {
            let name = line.split(':').next().unwrap_or("").to_string();
            let flags = line.split('<').nth(1).and_then(|s| s.split('>').next()).unwrap_or("");
            let has = |f: &str| flags.split(',').any(|x| x == f);
            out.push(IfconfigRow {
                name,
                up: has("UP") && has("RUNNING"),
                pointopoint: has("POINTOPOINT"),
                ..Default::default()
            });
            continue;
        }
        let Some(row) = out.last_mut() else { continue };
        let t = line.trim();
        let mut parts = t.split_whitespace();
        match parts.next() {
            Some("inet") | Some("inet6") => {
                if let Some(a) = parts.next().and_then(|a| a.split('%').next()).and_then(|a| a.parse().ok()) {
                    row.addresses.push(a);
                }
            }
            Some("status:") => row.active = parts.next().map(|s| s == "active"),
            _ => {}
        }
    }
    out
}

/// `route -n get default` → interface name.
pub fn parse_route_interface(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("interface:").map(|v| v.trim().to_string()))
}

/// `route -n get <ip>` → gateway.
pub fn parse_route_gateway(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("gateway:").map(|v| v.trim().to_string()))
}

/// `networksetup -listallhardwareports` → (port name, device).
pub fn parse_hardware_ports(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut port: Option<String> = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("Hardware Port:") {
            port = Some(p.trim().to_string());
        } else if let (Some(d), Some(p)) = (line.strip_prefix("Device:"), port.take()) {
            out.push((p, d.trim().to_string()));
        }
    }
    out
}

/// `ipconfig getsummary <if>` → SSID (None when absent or redacted).
pub fn parse_ssid(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix("SSID :").or_else(|| t.strip_prefix("SSID:")).map(|v| v.trim().to_string())
        })
        .filter(|s| !s.is_empty() && s != "<redacted>")
}

/// `launchctl print <domain>/<label>` → "running", "not running", ...
pub fn parse_launchctl_state(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("state = ").map(|v| v.trim().to_string()))
}

/// One pktap-annotated tcpdump line (`tcpdump -n -k INPD -i pktap,all port 53`).
#[derive(Debug, Clone, PartialEq)]
pub struct PktapLine {
    pub interface: Option<String>,
    pub process: Option<String>,
    pub outbound: bool,
    pub text: String,
}

/// Parses the metadata in parentheses, e.g. `(utun4, proc mDNSResponder:310, svc BE, out, so)`.
/// Which fields appear depends on the `-k` flags and the macOS release (with `-k NP` macOS 26
/// prints only `(proc mDNSResponder:467, eproc dscacheutil:65765)`), so every field is optional.
/// Without a direction field, a packet sent to port 53 counts as outbound.
pub fn parse_pktap_line(line: &str) -> Option<PktapLine> {
    let open = line.find('(')?;
    let close = line[open..].find(')')? + open;
    let meta = &line[open + 1..close];
    let text = line[close + 1..].trim().to_string();
    let (mut interface, mut process, mut direction) = (None, None, None);
    for f in meta.split(',').map(str::trim) {
        if let Some(p) = f.strip_prefix("proc ") {
            process = Some(p.split(':').next().unwrap_or(p).to_string());
        } else if f == "out" || f == "in" {
            direction = Some(f == "out");
        } else if interface.is_none()
            && !f.is_empty()
            && !f.contains(' ')
            && f.chars().all(|c| c.is_ascii_alphanumeric())
        {
            interface = Some(f.to_string());
        }
    }
    let outbound = direction.unwrap_or_else(|| {
        text.split_once(" > ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|dst| dst.trim_end_matches(':').ends_with(".53"))
    });
    Some(PktapLine { interface, process, outbound, text })
}

/// True for a GlobalProtect process name as pktap prints it. pktap truncates names to 16
/// characters, so the system extension `com.paloaltonetworks.GlobalProtect.client.extension`
/// shows up as `com.paloaltonetw` (or `com.paloaltonet`).
pub fn is_globalprotect_process(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("globalprotect") || n.contains("pangp") || n.starts_with("com.paloalto")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCUTIL: &str = "\
DNS configuration

resolver #1
  search domain[0] : corp.example
  nameserver[0] : 10.10.0.53
  nameserver[1] : fd00::53
  if_index : 24 (utun4)
  flags    : Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  order    : 300000

resolver #3
  domain   : lab.example
  nameserver[0] : 127.0.0.1
  port     : 53535
  flags    : Request A records, Request AAAA records
  order    : 100

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : home
  nameserver[0] : 192.168.1.1
  if_index : 15 (en0)
  flags    : Scoped, Request A records

DNS configuration (for service-specific queries)

resolver #1
  nameserver[0] : 10.10.0.53
  if_index : 24 (utun4)
  service_identifier : 3
  flags    : Service-specific, Request A records
";

    #[test]
    fn scutil_dns() {
        let rs = parse_scutil_dns(SCUTIL);
        assert_eq!(rs.len(), 5);
        assert_eq!(rs[0].section, ResolverSection::Main);
        assert_eq!(rs[0].nameservers, vec!["10.10.0.53:53".parse().unwrap(), "[fd00::53]:53".parse().unwrap()]);
        assert_eq!(rs[0].search, vec!["corp.example"]);
        assert_eq!(rs[0].if_name.as_deref(), Some("utun4"));
        assert_eq!(rs[1].domain.as_deref(), Some("local"));
        assert_eq!(rs[2].nameservers, vec!["127.0.0.1:53535".parse().unwrap()]);
        assert_eq!(rs[2].order, Some(100));
        assert_eq!(rs[3].section, ResolverSection::Scoped);
        assert_eq!(rs[3].if_index, Some(15));
        assert_eq!(rs[4].section, ResolverSection::ServiceSpecific);
        assert_eq!(rs[4].service_identifier, Some(3));
    }

    #[test]
    fn ifconfig() {
        let text = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1c2b:3c4d:5e6f:7a8b%en0 prefixlen 64 secured scopeid 0xf
\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
\tstatus: active
en5: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tstatus: inactive
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400
\tinet 10.20.30.40 --> 10.20.30.40 netmask 0xffffffff
bridge0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500
";
        let rows = parse_ifconfig(text);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[1].name, "en0");
        assert!(rows[1].up);
        assert_eq!(rows[1].active, Some(true));
        assert!(rows[1].addresses.contains(&"192.168.1.20".parse().unwrap()));
        assert_eq!(rows[2].active, Some(false));
        assert!(rows[3].pointopoint);
        assert_eq!(rows[3].addresses, vec!["10.20.30.40".parse::<IpAddr>().unwrap()]);
        assert!(!rows[4].up);
    }

    #[test]
    fn small_parsers() {
        let route = "   route to: default\ndestination: default\n    gateway: 10.20.30.1\n  interface: utun4\n";
        assert_eq!(parse_route_interface(route).as_deref(), Some("utun4"));
        assert_eq!(parse_route_gateway(route).as_deref(), Some("10.20.30.1"));
        let hw = "\nHardware Port: Wi-Fi\nDevice: en0\nEthernet Address: aa\n\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\n";
        assert_eq!(
            parse_hardware_ports(hw),
            vec![("Wi-Fi".into(), "en0".into()), ("Thunderbolt Bridge".into(), "bridge0".into())]
        );
        assert_eq!(parse_ssid("<dictionary> {\n  BSSID : x\n  SSID : Office Net\n}"), Some("Office Net".into()));
        assert_eq!(parse_ssid("  SSID : <redacted>"), None);
        assert_eq!(parse_launchctl_state("system/x = {\n\tstate = running\n"), Some("running".into()));
        let p = parse_pktap_line(
            "12:00:00.1 (utun4, proc mDNSResponder:310, svc BE, out, so) IP 10.20.30.40.5000 > 10.10.0.53.53: 1+ A?",
        )
        .unwrap();
        assert_eq!(p.interface.as_deref(), Some("utun4"));
        assert_eq!(p.process.as_deref(), Some("mDNSResponder"));
        assert!(p.outbound);
        // macOS 26 output with `-k NP` (names and addresses replaced): no interface or direction fields.
        let q = "11:51:54.109906 (proc mDNSResponder:467, eproc dscacheutil:65765) IP 10.8.0.5.55573 > 10.0.0.53.53: 40464+ A? x.lab.example. (49)";
        let p = parse_pktap_line(q).unwrap();
        assert_eq!(p.interface, None);
        assert_eq!(p.process.as_deref(), Some("mDNSResponder"));
        assert!(p.outbound);
        let a = "11:51:54.154868 (proc mDNSResponder:467, eproc dscacheutil:65765) IP 10.0.0.53.53 > 10.8.0.5.55573: 40464 NXDomain 0/1/0 (124)";
        assert!(!parse_pktap_line(a).unwrap().outbound);
        let gp = "12:01:24.531594 (utun8, proc com.paloaltonet:67571, out) IP 10.8.0.5.63799 > 10.0.0.53.53: 39959+ A? x.lab.example. (42)";
        let p = parse_pktap_line(gp).unwrap();
        assert_eq!(p.interface.as_deref(), Some("utun8"));
        assert!(p.outbound);
        assert!(is_globalprotect_process(p.process.as_deref().unwrap()));
        assert!(is_globalprotect_process("com.paloaltonetw"));
        assert!(is_globalprotect_process("PanGPS"));
        assert!(!is_globalprotect_process("mDNSResponder"));
    }
}

/// Values of an array key in `scutil` `show <key>` output, e.g. ServerAddresses.
pub fn parse_scutil_show_array(text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let t = line.trim();
        if !inside {
            if t.starts_with(key) && t.contains("<array>") {
                inside = true;
            }
            continue;
        }
        if t.starts_with('}') {
            break;
        }
        if let Some((_, v)) = t.split_once(" : ") {
            out.push(v.trim().to_string());
        }
    }
    out
}

/// A scalar key in `scutil` `show <key>` output.
pub fn parse_scutil_show_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let t = l.trim();
        let (k, v) = t.split_once(" : ")?;
        (k.trim() == key && !v.contains("<array>") && !v.contains("<dictionary>")).then(|| v.trim().to_string())
    })
}

#[cfg(test)]
mod show_tests {
    use super::*;

    #[test]
    fn scutil_show() {
        let text = "<dictionary> {\n  ServerAddresses : <array> {\n    0 : 10.0.0.53\n    1 : 10.0.0.54\n  }\n  ServerPort : 53535\n  PrimaryService : ABC-123\n}\n";
        assert_eq!(parse_scutil_show_array(text, "ServerAddresses"), vec!["10.0.0.53", "10.0.0.54"]);
        assert_eq!(parse_scutil_show_value(text, "ServerPort").as_deref(), Some("53535"));
        assert_eq!(parse_scutil_show_value(text, "PrimaryService").as_deref(), Some("ABC-123"));
        assert_eq!(parse_scutil_show_value(text, "ServerAddresses"), None);
    }
}
