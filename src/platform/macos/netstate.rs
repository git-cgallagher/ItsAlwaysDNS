//! macOS network state from `ifconfig`, `scutil --dns`, `route`, `networksetup`, `ipconfig`.

use std::net::{IpAddr, SocketAddr};

use crate::netstate::{InterfaceInfo, NetSnapshot};
use crate::platform::cmd::run;
use crate::platform::macos_parse::{
    ResolverSection, parse_hardware_ports, parse_ifconfig, parse_route_interface, parse_scutil_dns, parse_ssid,
};

fn routable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

pub fn collect(own: &[SocketAddr]) -> NetSnapshot {
    let rows = parse_ifconfig(&run("/sbin/ifconfig", &["-a"]).stdout);
    let resolvers = parse_scutil_dns(&run("/usr/sbin/scutil", &["--dns"]).stdout);
    let default_if = parse_route_interface(&run("/sbin/route", &["-n", "get", "default"]).stdout);
    let ports = parse_hardware_ports(&run("/usr/sbin/networksetup", &["-listallhardwareports"]).stdout);
    let gp_running = run("/usr/bin/pgrep", &["-x", "PanGPS"]).ok();
    let is_own = |a: &SocketAddr| own.iter().any(|o| o == a || (o.port() == a.port() && a.ip().is_loopback()));

    let mut interfaces = Vec::new();
    for row in rows.iter().filter(|r| r.name != "lo0") {
        let addresses: Vec<IpAddr> = row.addresses.clone();
        let up = row.up && row.active != Some(false) && addresses.iter().any(routable);
        let scoped: Vec<_> = resolvers
            .iter()
            .filter(|r| r.if_name.as_deref() == Some(row.name.as_str()) && r.domain.is_none())
            .collect();
        let mut dns_servers: Vec<SocketAddr> = Vec::new();
        let mut dns_suffixes: Vec<String> = Vec::new();
        for r in &scoped {
            for ns in &r.nameservers {
                if !is_own(ns) && !dns_servers.contains(ns) {
                    dns_servers.push(*ns);
                }
            }
            for s in &r.search {
                if !dns_suffixes.contains(s) {
                    dns_suffixes.push(s.clone());
                }
            }
        }
        let port_name = ports.iter().find(|(_, d)| *d == row.name).map(|(p, _)| p.clone());
        let is_wifi = port_name.as_deref().is_some_and(|p| p.contains("Wi-Fi") || p.contains("AirPort"));
        let is_default = default_if.as_deref() == Some(row.name.as_str());
        let label = port_name.or_else(|| {
            (row.pointopoint && up && row.name.starts_with("utun") && (is_default || !dns_servers.is_empty())).then(
                || {
                    if gp_running { "GlobalProtect".to_string() } else { "VPN".to_string() }
                },
            )
        });
        let ssid = if is_wifi && up {
            parse_ssid(&run("/usr/sbin/ipconfig", &["getsummary", &row.name]).stdout)
        } else {
            None
        };
        interfaces.push(InterfaceInfo {
            name: row.name.clone(),
            label,
            up,
            addresses,
            dns_servers,
            dns_suffixes,
            ssid,
            is_default,
        });
    }

    let saved = super::override_dns::saved_originals();
    let mut system_dns: Vec<SocketAddr> = if !saved.is_empty() {
        saved
    } else {
        resolvers
            .iter()
            .filter(|r| r.section == ResolverSection::Main && r.domain.is_none())
            .flat_map(|r| r.nameservers.iter().copied())
            .collect()
    };
    system_dns.retain(|a| !is_own(a));
    system_dns.dedup();
    let search_domains = resolvers
        .iter()
        .filter(|r| r.section == ResolverSection::Main && r.domain.is_none())
        .flat_map(|r| r.search.iter().cloned())
        .collect();
    NetSnapshot { interfaces, system_dns, search_domains, collected_ms: 0 }
}
