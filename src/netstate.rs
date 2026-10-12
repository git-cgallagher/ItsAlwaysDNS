//! Snapshot of the machine's network state: interfaces, their DNS servers and suffixes, the
//! system resolvers, Wi-Fi SSID. Collected by the platform layer, consumed by rule conditions
//! ("only while the VPN adapter is up"), the "default" target and the bypass fallback.

use std::net::{IpAddr, SocketAddr};

use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct InterfaceInfo {
    pub name: String,
    /// Friendlier label where the OS has one (Windows adapter description, macOS service name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub up: bool,
    pub addresses: Vec<IpAddr>,
    pub dns_servers: Vec<SocketAddr>,
    pub dns_suffixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    pub is_default: bool,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct NetSnapshot {
    pub interfaces: Vec<InterfaceInfo>,
    /// Resolvers the OS uses by default (never including ItsAlwaysDNS's own listeners).
    pub system_dns: Vec<SocketAddr>,
    pub search_domains: Vec<String>,
    pub collected_ms: u64,
}

/// Case-insensitive glob with `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn go(p: &[u8], t: &[u8]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some(b'*'), _) => go(&p[1..], t) || (!t.is_empty() && go(p, &t[1..])),
            (Some(b'?'), Some(_)) => go(&p[1..], &t[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => go(&p[1..], &t[1..]),
            _ => false,
        }
    }
    go(pattern.as_bytes(), text.as_bytes())
}

impl NetSnapshot {
    pub fn find(&self, name: &str) -> Option<&InterfaceInfo> {
        self.interfaces.iter().find(|i| {
            i.name.eq_ignore_ascii_case(name) || i.label.as_deref().is_some_and(|l| l.eq_ignore_ascii_case(name))
        })
    }

    /// Any up interface whose name or label matches `glob`.
    pub fn interface_up(&self, glob: &str) -> bool {
        self.interfaces
            .iter()
            .any(|i| i.up && (glob_match(glob, &i.name) || i.label.as_deref().is_some_and(|l| glob_match(glob, l))))
    }

    /// Whether the interface a rule is bound to is usable. A name that no longer exists counts as
    /// down (VPN adapters vanish when disconnected); a local IP nobody owns, or a snapshot that
    /// has not been collected yet, counts as up so we never skip rules we cannot evaluate.
    pub fn is_up_or_unknown(&self, name: &str) -> bool {
        if self.interfaces.is_empty() {
            return true;
        }
        if let Ok(ip) = name.parse::<IpAddr>() {
            let mut owners = self.interfaces.iter().filter(|i| i.addresses.contains(&ip)).peekable();
            return owners.peek().is_none() || owners.any(|i| i.up);
        }
        self.find(name).is_some_and(|i| i.up)
    }

    pub fn has_dns_suffix(&self, suffix: &str) -> bool {
        let want = suffix.trim().trim_matches('.').to_ascii_lowercase();
        let hit = |s: &String| s.trim_matches('.').eq_ignore_ascii_case(&want);
        self.search_domains.iter().any(hit)
            || self.interfaces.iter().filter(|i| i.up).any(|i| i.dns_suffixes.iter().any(hit))
    }

    pub fn ssid(&self) -> Option<&str> {
        self.interfaces.iter().filter(|i| i.up).find_map(|i| i.ssid.as_deref())
    }

    /// DNS servers configured on `iface`, or the default interface / system resolvers.
    pub fn dns_for(&self, iface: Option<&str>) -> Vec<SocketAddr> {
        match iface {
            Some(name) => self.find(name).map(|i| i.dns_servers.clone()).unwrap_or_default(),
            None => {
                if !self.system_dns.is_empty() {
                    return self.system_dns.clone();
                }
                self.interfaces.iter().find(|i| i.is_default).map(|i| i.dns_servers.clone()).unwrap_or_default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob_match("utun*", "utun4"));
        assert!(glob_match("PANGP*", "pangp virtual ethernet adapter"));
        assert!(glob_match("en?", "en0"));
        assert!(!glob_match("en?", "en10"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn snapshot_queries() {
        let snap = NetSnapshot {
            interfaces: vec![
                InterfaceInfo {
                    name: "en0".into(),
                    up: true,
                    addresses: vec!["192.168.1.20".parse().unwrap()],
                    dns_servers: vec!["192.168.1.1:53".parse().unwrap()],
                    ssid: Some("Office".into()),
                    is_default: false,
                    ..Default::default()
                },
                InterfaceInfo {
                    name: "utun4".into(),
                    label: Some("GlobalProtect".into()),
                    up: true,
                    dns_servers: vec!["10.0.0.53:53".parse().unwrap()],
                    dns_suffixes: vec!["corp.example".into()],
                    is_default: true,
                    ..Default::default()
                },
                InterfaceInfo { name: "en5".into(), up: false, ..Default::default() },
            ],
            system_dns: vec![],
            search_domains: vec![],
            collected_ms: 0,
        };
        assert!(snap.interface_up("utun*"));
        assert!(snap.interface_up("global*"));
        assert!(!snap.interface_up("en5"));
        assert!(snap.has_dns_suffix("Corp.Example."));
        assert_eq!(snap.ssid(), Some("Office"));
        assert_eq!(snap.dns_for(None), vec!["10.0.0.53:53".parse().unwrap()]);
        assert_eq!(snap.dns_for(Some("en0")), vec!["192.168.1.1:53".parse().unwrap()]);
        assert!(snap.is_up_or_unknown("GlobalProtect"));
        assert!(!snap.is_up_or_unknown("en5"));
        assert!(!snap.is_up_or_unknown("nope"));
    }
}
