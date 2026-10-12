//! Network state from the IP Helper API (`GetAdaptersAddresses`, `GetBestInterfaceEx`): no child
//! processes except a best-effort `netsh wlan show interfaces` while a Wi-Fi adapter is up.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetBestInterfaceEx, IF_TYPE_IEEE80211,
    IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

use super::adapter::{self, SavedState};
use super::{cmd, reg};
use crate::netstate::{InterfaceInfo, NetSnapshot};

/// One network adapter as reported by `GetAdaptersAddresses`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Adapter {
    /// `{GUID}` (stable across renames; keys the Tcpip registry settings).
    pub guid: String,
    pub index: u32,
    /// Friendly name ("Wi-Fi", "Ethernet 2").
    pub name: String,
    /// Driver description ("PANGP Virtual Ethernet Adapter").
    pub description: String,
    pub if_type: u32,
    pub up: bool,
    pub addresses: Vec<IpAddr>,
    pub dns_servers: Vec<SocketAddr>,
    pub dns_suffixes: Vec<String>,
}

impl Adapter {
    pub fn is_loopback(&self) -> bool {
        self.if_type == IF_TYPE_SOFTWARE_LOOPBACK
    }

    pub fn is_wifi(&self) -> bool {
        self.if_type == IF_TYPE_IEEE80211
    }

    /// Teredo, 6to4, IP-HTTPS and similar pseudo-interfaces (VPN adapters are not of this type).
    pub fn is_tunnel_pseudo(&self) -> bool {
        self.if_type == IF_TYPE_TUNNEL
    }

    /// GlobalProtect's virtual adapter.
    pub fn is_globalprotect(&self) -> bool {
        let d = self.description.to_ascii_lowercase();
        d.contains("pangp") || d.contains("globalprotect")
    }
}

/// Windows fills unset IPv6 DNS with the deprecated site-local well-known resolvers
/// (fec0:0:0:ffff::1-3); they never answer, so they are not real servers.
pub fn is_placeholder_dns(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[..4] == [0xfec0, 0, 0, 0xffff] && s[4..7] == [0, 0, 0] && (1..=3).contains(&s[7])
        }
        IpAddr::V4(_) => false,
    }
}

fn wide_ptr_to_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *p.add(len) != 0 && len < 4096 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

fn ansi_ptr_to_string(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p.cast()).to_string_lossy().into_owned() }
}

unsafe fn sockaddr_to_ip(sa: &SOCKET_ADDRESS) -> Option<(IpAddr, u32)> {
    if sa.lpSockaddr.is_null() {
        return None;
    }
    unsafe {
        match (*sa.lpSockaddr).sa_family {
            AF_INET => {
                let sin = &*(sa.lpSockaddr as *const SOCKADDR_IN);
                Some((IpAddr::V4(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes())), 0))
            }
            AF_INET6 => {
                let sin6 = &*(sa.lpSockaddr as *const SOCKADDR_IN6);
                Some((IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte)), sin6.Anonymous.sin6_scope_id))
            }
            _ => None,
        }
    }
}

/// All adapters (up or not) except none: callers filter.
pub fn adapters() -> io::Result<Vec<Adapter>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut rc = ERROR_BUFFER_OVERFLOW;
    for _ in 0..5 {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if rc != ERROR_BUFFER_OVERFLOW {
            break;
        }
    }
    if rc == ERROR_NO_DATA {
        return Ok(Vec::new());
    }
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let a = unsafe { &*cur };
        let v4_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let mut adapter = Adapter {
            guid: ansi_ptr_to_string(a.AdapterName),
            index: if v4_index != 0 { v4_index } else { a.Ipv6IfIndex },
            name: wide_ptr_to_string(a.FriendlyName),
            description: wide_ptr_to_string(a.Description),
            if_type: a.IfType,
            up: a.OperStatus == IfOperStatusUp,
            ..Default::default()
        };
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            let ua = unsafe { &*u };
            if let Some((ip, _)) = unsafe { sockaddr_to_ip(&ua.Address) } {
                adapter.addresses.push(ip);
            }
            u = ua.Next;
        }
        let mut d = a.FirstDnsServerAddress;
        while !d.is_null() {
            let da = unsafe { &*d };
            if let Some((ip, scope)) = unsafe { sockaddr_to_ip(&da.Address) }
                && !is_placeholder_dns(&ip)
            {
                adapter.dns_servers.push(match ip {
                    IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, scope)),
                    IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), 53),
                });
            }
            d = da.Next;
        }
        let suffix = wide_ptr_to_string(a.DnsSuffix);
        if !suffix.is_empty() {
            adapter.dns_suffixes.push(suffix);
        }
        let mut s = a.FirstDnsSuffix;
        while !s.is_null() {
            let sa = unsafe { &*s };
            let text = {
                let end = sa.String.iter().position(|&c| c == 0).unwrap_or(sa.String.len());
                String::from_utf16_lossy(&sa.String[..end])
            };
            if !text.is_empty() && !adapter.dns_suffixes.iter().any(|x| x.eq_ignore_ascii_case(&text)) {
                adapter.dns_suffixes.push(text);
            }
            s = sa.Next;
        }
        out.push(adapter);
        cur = a.Next;
    }
    Ok(out)
}

/// Interface index of the best route towards the internet (VPN adapters win while a full
/// tunnel is up). Computes the route only; nothing is sent.
pub fn default_index() -> Option<u32> {
    unsafe {
        let mut idx = 0u32;
        let mut v4: SOCKADDR_IN = std::mem::zeroed();
        v4.sin_family = AF_INET;
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes([8, 8, 8, 8]);
        if GetBestInterfaceEx(&v4 as *const SOCKADDR_IN as *const SOCKADDR, &mut idx) == ERROR_SUCCESS && idx != 0 {
            return Some(idx);
        }
        let mut v6: SOCKADDR_IN6 = std::mem::zeroed();
        v6.sin6_family = AF_INET6;
        v6.sin6_addr.u.Byte = "2001:4860:4860::8888".parse::<Ipv6Addr>().ok()?.octets();
        if GetBestInterfaceEx(&v6 as *const SOCKADDR_IN6 as *const SOCKADDR, &mut idx) == ERROR_SUCCESS && idx != 0 {
            return Some(idx);
        }
    }
    None
}

/// One interface block of `netsh wlan show interfaces`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WlanInfo {
    pub name: String,
    pub guid: String,
    pub ssid: Option<String>,
}

fn looks_like_guid(s: &str) -> bool {
    let s = s.trim_matches(|c| c == '{' || c == '}');
    s.len() == 36
        && s.chars()
            .enumerate()
            .all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() })
}

/// Parses `netsh wlan show interfaces`. Field names are localized, so the interface name is
/// taken positionally (first field of a block), the GUID by its shape, and the SSID from the
/// line whose label is exactly "SSID" (never "BSSID"/"AP BSSID").
pub fn parse_wlan(text: &str) -> Vec<WlanInfo> {
    let mut out = Vec::new();
    let mut cur: Option<WlanInfo> = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            if line.trim().is_empty()
                && let Some(c) = cur.take()
            {
                out.push(c);
            }
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let c = cur.get_or_insert_with(|| WlanInfo { name: value.to_string(), ..Default::default() });
        if looks_like_guid(value) {
            c.guid = value.trim_matches(|ch| ch == '{' || ch == '}').to_ascii_lowercase();
        } else if key.eq_ignore_ascii_case("SSID") && !value.is_empty() {
            c.ssid = Some(value.to_string());
        }
    }
    out.extend(cur);
    out.retain(|w| !w.name.is_empty());
    out
}

fn wlan_ssids() -> Vec<WlanInfo> {
    let out = cmd::run_with("netsh", &["wlan", "show", "interfaces"], None, Duration::from_secs(3));
    if out.ok() { parse_wlan(&out.stdout) } else { Vec::new() }
}

/// System-wide DNS search suffixes (policy list, local list, primary DNS suffix).
pub fn search_list() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |items: Vec<String>| {
        for s in items {
            let s = s.trim().trim_end_matches('.').to_string();
            if !s.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                out.push(s);
            }
        }
    };
    add(reg::read_list(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "SearchList").unwrap_or_default());
    add(reg::read_list(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "SearchList").unwrap_or_default());
    add(reg::read_list(r"SOFTWARE\Policies\Microsoft\System\DNSClient", "PrimaryDnsSuffix").unwrap_or_default());
    add(reg::read_list(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "Domain").unwrap_or_default());
    out
}

/// Whether `addr` is one of the daemon's listeners (wildcard listeners own every loopback IP).
pub fn is_own(addr: &SocketAddr, own: &[SocketAddr]) -> bool {
    own.iter().any(|o| {
        o.port() == addr.port()
            && (o.ip() == addr.ip()
                || (o.ip().is_unspecified() && addr.ip().is_loopback() && o.is_ipv4() == addr.is_ipv4()))
    })
}

/// Builds the snapshot from collected parts (pure; unit-tested).
pub fn build_snapshot(
    adapters: &[Adapter],
    default_index: Option<u32>,
    saved: Option<&SavedState>,
    wlan: &[WlanInfo],
    search_domains: Vec<String>,
    own: &[SocketAddr],
) -> NetSnapshot {
    let mut snap = NetSnapshot { search_domains, ..Default::default() };
    for a in adapters.iter().filter(|a| !a.is_loopback()) {
        let mut dns = a.dns_servers.clone();
        // Adapter mode points every adapter at us; report what it had before instead.
        if let Some(entry) = saved.and_then(|s| s.find(&a.guid))
            && (dns.is_empty() || dns.iter().all(|d| is_own(d, own) || d.ip().is_loopback()))
        {
            dns = entry.servers().into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
        }
        dns.retain(|d| !is_own(d, own));
        let ssid = if a.up && a.is_wifi() {
            let guid = a.guid.trim_matches(|c| c == '{' || c == '}').to_ascii_lowercase();
            wlan.iter()
                .find(|w| (!w.guid.is_empty() && w.guid == guid) || w.name.eq_ignore_ascii_case(&a.name))
                .and_then(|w| w.ssid.clone())
        } else {
            None
        };
        snap.interfaces.push(InterfaceInfo {
            name: a.name.clone(),
            label: (!a.description.is_empty() && a.description != a.name).then(|| a.description.clone()),
            up: a.up,
            addresses: a.addresses.clone(),
            dns_servers: dns,
            dns_suffixes: a.dns_suffixes.clone(),
            ssid,
            is_default: a.up && default_index.is_some_and(|i| i == a.index),
        });
    }
    snap.system_dns = snap
        .interfaces
        .iter()
        .find(|i| i.is_default)
        .map(|i| i.dns_servers.clone())
        .filter(|d| !d.is_empty())
        .or_else(|| snap.interfaces.iter().find(|i| i.up && !i.dns_servers.is_empty()).map(|i| i.dns_servers.clone()))
        .unwrap_or_default();
    snap
}

pub fn collect(own: &[SocketAddr]) -> NetSnapshot {
    let list = match adapters() {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("GetAdaptersAddresses failed: {e}");
            return NetSnapshot::default();
        }
    };
    let wlan = if list.iter().any(|a| a.up && a.is_wifi()) { wlan_ssids() } else { Vec::new() };
    let saved = adapter::load_state().map(|mut s| {
        adapter::refresh_dhcp(&mut s);
        s
    });
    let mut snap = build_snapshot(&list, default_index(), saved.as_ref(), &wlan, search_list(), own);
    snap.collected_ms = crate::querylog::now_ms();
    snap
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::adapter::SavedAdapter;

    const NETSH: &str = "
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Dual Band Wireless-AC 8265
    GUID                   : 02830ee4-d212-4324-a28f-e5bb030e787a
    Physical address       : 18:1d:ea:47:72:a0
    Interface type         : Primary
    State                  : connected
    SSID                   : Daedalus
    AP BSSID               : 8c:ed:e1:de:28:92
    Band                   : 5 GHz
    Channel                : 157
    Profile                : Daedalus
";

    const NETSH_DE: &str = "
Es ist 2 Schnittstelle auf dem System vorhanden:

    Name                   : WLAN
    Beschreibung           : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID                   : 11111111-2222-3333-4444-555555555555
    Status                 : Verbunden
    SSID                   : Büro: 5G
    BSSID                  : 8c:ed:e1:de:28:92

    Name                   : WLAN 2
    Beschreibung           : USB Wi-Fi
    GUID                   : aaaaaaaa-2222-3333-4444-555555555555
    Status                 : Getrennt
";

    #[test]
    fn parses_netsh() {
        let w = parse_wlan(NETSH);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].name, "Wi-Fi");
        assert_eq!(w[0].guid, "02830ee4-d212-4324-a28f-e5bb030e787a");
        assert_eq!(w[0].ssid.as_deref(), Some("Daedalus"));

        let w = parse_wlan(NETSH_DE);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].name, "WLAN");
        assert_eq!(w[0].ssid.as_deref(), Some("Büro: 5G"));
        assert_eq!(w[1].name, "WLAN 2");
        assert_eq!(w[1].ssid, None);
        assert!(
            parse_wlan("The Wireless AutoConfig Service (wlansvc) is not running.").iter().all(|w| w.ssid.is_none())
        );
    }

    #[test]
    fn placeholder_dns() {
        assert!(is_placeholder_dns(&"fec0:0:0:ffff::1".parse().unwrap()));
        assert!(is_placeholder_dns(&"fec0:0:0:ffff::3".parse().unwrap()));
        assert!(!is_placeholder_dns(&"fec0:0:0:ffff::4".parse().unwrap()));
        assert!(!is_placeholder_dns(&"2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn own_listeners() {
        let own: Vec<SocketAddr> = vec!["127.0.0.1:53".parse().unwrap(), "[::]:53".parse().unwrap()];
        assert!(is_own(&"127.0.0.1:53".parse().unwrap(), &own));
        assert!(is_own(&"[::1]:53".parse().unwrap(), &own));
        assert!(!is_own(&"127.0.0.2:53".parse().unwrap(), &own));
        assert!(!is_own(&"127.0.0.1:5353".parse().unwrap(), &own));
    }

    fn sample() -> Vec<Adapter> {
        vec![
            Adapter {
                guid: "{02830EE4-D212-4324-A28F-E5BB030E787A}".into(),
                index: 2,
                name: "Wi-Fi".into(),
                description: "Intel(R) Dual Band Wireless-AC 8265".into(),
                if_type: IF_TYPE_IEEE80211,
                up: true,
                addresses: vec!["192.168.1.20".parse().unwrap()],
                dns_servers: vec!["192.168.1.1:53".parse().unwrap()],
                dns_suffixes: vec!["lan".into()],
            },
            Adapter {
                guid: "{AAAAAAAA-0000-0000-0000-000000000001}".into(),
                index: 23,
                name: "Ethernet 3".into(),
                description: "PANGP Virtual Ethernet Adapter".into(),
                if_type: 6,
                up: true,
                addresses: vec!["10.20.0.5".parse().unwrap()],
                dns_servers: vec!["10.0.0.53:53".parse().unwrap(), "127.0.0.1:53".parse().unwrap()],
                dns_suffixes: vec!["corp.example".into()],
            },
            Adapter {
                guid: "{L}".into(),
                index: 1,
                name: "Loopback Pseudo-Interface 1".into(),
                if_type: 24,
                up: true,
                ..Default::default()
            },
        ]
    }

    #[test]
    fn snapshot_from_adapters() {
        let own: Vec<SocketAddr> = vec!["127.0.0.1:53".parse().unwrap()];
        let wlan = parse_wlan(NETSH);
        let snap = build_snapshot(&sample(), Some(23), None, &wlan, vec!["corp.example".into()], &own);
        assert_eq!(snap.interfaces.len(), 2);
        assert_eq!(snap.interfaces[0].ssid.as_deref(), Some("Daedalus"));
        assert!(!snap.interfaces[0].is_default);
        let vpn = &snap.interfaces[1];
        assert!(vpn.is_default);
        assert_eq!(vpn.label.as_deref(), Some("PANGP Virtual Ethernet Adapter"));
        assert_eq!(vpn.dns_servers, vec!["10.0.0.53:53".parse::<SocketAddr>().unwrap()]);
        assert_eq!(snap.system_dns, vec!["10.0.0.53:53".parse::<SocketAddr>().unwrap()]);
        assert!(snap.interface_up("PANGP*"));
        assert!(snap.has_dns_suffix("corp.example"));
    }

    #[test]
    fn snapshot_reports_saved_servers_in_adapter_mode() {
        let own: Vec<SocketAddr> = vec!["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()];
        let mut list = sample();
        list[0].dns_servers = vec!["127.0.0.1:53".parse().unwrap(), "[::1]:53".parse().unwrap()];
        let saved = SavedState {
            adapters: vec![SavedAdapter {
                guid: "{02830EE4-D212-4324-A28F-E5BB030E787A}".into(),
                name: "Wi-Fi".into(),
                v4: vec!["192.168.1.1".parse().unwrap()],
                ..Default::default()
            }],
        };
        let snap = build_snapshot(&list, Some(2), Some(&saved), &[], vec![], &own);
        assert_eq!(snap.system_dns, vec!["192.168.1.1:53".parse::<SocketAddr>().unwrap()]);
        // Without saved state our own listener is never reported.
        let snap = build_snapshot(&list, Some(2), None, &[], vec![], &own);
        assert!(snap.interfaces[0].dns_servers.is_empty());
        assert_eq!(snap.system_dns, vec!["10.0.0.53:53".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    #[ignore = "depends on this machine's adapters; run with --ignored"]
    fn live_collection() {
        let t = std::time::Instant::now();
        let snap = collect(&["127.0.0.1:53".parse().unwrap()]);
        let took = t.elapsed();
        assert!(snap.interfaces.iter().any(|i| i.up && !i.name.is_empty()), "{snap:#?}");
        assert!(snap.interfaces.iter().all(|i| i.dns_servers.iter().all(|d| !is_placeholder_dns(&d.ip()))));
        assert!(took < Duration::from_secs(3), "collection took {took:?}");
        eprintln!("collected in {took:?}: {snap:#?}");
    }
}
