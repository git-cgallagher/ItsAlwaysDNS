//! Network state from `ip -j addr`, `ip -j route get`, `resolvectl status` (or resolv.conf),
//! and a best-effort Wi-Fi SSID (`iwgetid`, else `nmcli`).

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use super::cmd;
use super::parse::{self, IpLink};
use crate::netstate::NetSnapshot;

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = cmd::run_with(program, args, None, Duration::from_secs(3));
    out.ok().then_some(out.stdout)
}

fn default_device() -> Option<String> {
    run("ip", &["-j", "route", "get", "1.1.1.1"]).and_then(|t| parse::parse_route_get_json(&t)).or_else(|| {
        run("ip", &["-j", "-6", "route", "get", "2606:4700:4700::1111"]).and_then(|t| parse::parse_route_get_json(&t))
    })
}

fn is_wireless(name: &str) -> bool {
    let base = Path::new("/sys/class/net").join(name);
    base.join("wireless").exists() || base.join("phy80211").exists()
}

fn ssids(links: &[IpLink]) -> Vec<(String, String)> {
    let wifi: Vec<&IpLink> = links.iter().filter(|l| l.up && is_wireless(&l.name)).collect();
    if wifi.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut iwgetid_missing = false;
    for l in &wifi {
        let o = cmd::run_with("iwgetid", &[l.name.as_str(), "--raw"], None, Duration::from_secs(2));
        if o.ok() {
            let ssid = o.stdout.trim();
            if !ssid.is_empty() {
                out.push((l.name.clone(), ssid.to_string()));
            }
        } else if o.code.is_none() && !o.timed_out {
            iwgetid_missing = true;
            break;
        }
    }
    if iwgetid_missing {
        if let Some(text) =
            run("nmcli", &["-t", "-f", "DEVICE,ACTIVE,SSID", "device", "wifi", "list", "--rescan", "no"])
        {
            out = parse::parse_nmcli_wifi(&text);
        }
    }
    out
}

fn resolv_conf() -> Option<(Vec<SocketAddr>, Vec<String>)> {
    ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|t| parse::parse_resolv_conf(&t))
}

pub fn collect(own: &[SocketAddr]) -> NetSnapshot {
    let links = run("ip", &["-j", "addr"]).map(|t| parse::parse_ip_addr_json(&t)).unwrap_or_default();
    let default_dev = default_device();
    let status = super::resolved::status();
    let ssids = ssids(&links);
    let mut snap = parse::build_snapshot(&links, default_dev.as_deref(), status.as_ref(), resolv_conf(), &ssids, own);
    snap.collected_ms = crate::querylog::now_ms();
    snap
}
