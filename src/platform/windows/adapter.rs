//! Adapter interception: points every active adapter (VPN adapters included) at the listener
//! with `Set-DnsClientServerAddress`, after saving each adapter's original servers to a state
//! file so `remove` / `panic` can put them back (DHCP-assigned ones are reset to automatic).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::netstate::{self, Adapter};
use super::{listener_ips, ps, reg};
use crate::netstate::glob_match;
use crate::platform::{InterceptPlan, Interceptor, paths};

/// Original DNS settings of one adapter.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedAdapter {
    pub guid: String,
    pub name: String,
    /// IPv4 servers before interception (static or DHCP-assigned).
    #[serde(default)]
    pub v4: Vec<IpAddr>,
    #[serde(default)]
    pub v6: Vec<IpAddr>,
    /// The IPv4 servers were configured manually (otherwise: automatic / DHCP).
    #[serde(default)]
    pub static_v4: bool,
    #[serde(default)]
    pub static_v6: bool,
}

impl SavedAdapter {
    pub fn servers(&self) -> Vec<IpAddr> {
        self.v4.iter().chain(&self.v6).copied().collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedState {
    pub adapters: Vec<SavedAdapter>,
}

impl SavedState {
    pub fn find(&self, guid: &str) -> Option<&SavedAdapter> {
        self.adapters.iter().find(|a| a.guid.eq_ignore_ascii_case(guid))
    }

    fn upsert(&mut self, entry: SavedAdapter) {
        match self.adapters.iter_mut().find(|a| a.guid.eq_ignore_ascii_case(&entry.guid)) {
            Some(slot) => *slot = entry,
            None => self.adapters.push(entry),
        }
    }
}

pub fn state_path() -> PathBuf {
    paths::state_dir().join("adapter-dns.json")
}

pub fn load_state() -> Option<SavedState> {
    let text = std::fs::read_to_string(state_path()).ok()?;
    serde_json::from_str(&text).ok()
}

fn save_state(state: &SavedState) -> anyhow::Result<()> {
    let path = state_path();
    if state.adapters.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => anyhow::bail!("cannot remove {}: {e}", path.display()),
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(state)?)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
    Ok(())
}

/// Adapters that must point at the listener: up, carrying an address, not loopback or a
/// Teredo-style pseudo-interface, and not listed in `skip` (globs on name or description).
pub fn targets<'a>(adapters: &'a [Adapter], skip: &[String]) -> Vec<&'a Adapter> {
    adapters
        .iter()
        .filter(|a| a.up && !a.is_loopback() && !a.is_tunnel_pseudo() && !a.addresses.is_empty())
        .filter(|a| !skip.iter().any(|g| glob_match(g, &a.name) || glob_match(g, &a.description)))
        .collect()
}

/// The listener addresses usable on `a`: an IPv6 server only where IPv6 is bound (setting one
/// on an IPv4-only adapter fails), likewise for IPv4.
pub fn servers_for(a: &Adapter, servers: &[IpAddr]) -> Vec<IpAddr> {
    let has_v4 = a.addresses.iter().any(|ip| ip.is_ipv4());
    let has_v6 = a.addresses.iter().any(|ip| ip.is_ipv6());
    servers.iter().copied().filter(|ip| if ip.is_ipv4() { has_v4 } else { has_v6 }).collect()
}

/// The adapter's DNS servers are exactly `servers` (IPv6 servers are only compared when
/// `servers` has one: without an IPv6 listener, IPv6 DNS is left alone).
pub fn points_at(a: &Adapter, servers: &[IpAddr]) -> bool {
    let family = |v6: bool, ips: &[IpAddr]| -> BTreeSet<IpAddr> {
        ips.iter().copied().filter(|ip| ip.is_ipv6() == v6).collect()
    };
    let have: Vec<IpAddr> = a.dns_servers.iter().map(|s| s.ip()).collect();
    let want_v6 = family(true, servers);
    family(false, &have) == family(false, servers) && (want_v6.is_empty() || family(true, &have) == want_v6)
}

fn parse_ips(items: &[String]) -> Vec<IpAddr> {
    items.iter().filter_map(|s| s.trim_matches(|c| c == '[' || c == ']').parse().ok()).collect()
}

fn tcpip_value(stack: &str, guid: &str, value: &str) -> Vec<IpAddr> {
    reg::read_list(&format!(r"SYSTEM\CurrentControlSet\Services\{stack}\Parameters\Interfaces\{guid}"), value)
        .map(|l| parse_ips(&l))
        .unwrap_or_default()
}

/// Statically configured servers (Tcpip / Tcpip6 `NameServer`) for an adapter GUID.
fn static_servers(guid: &str) -> (Vec<IpAddr>, Vec<IpAddr>) {
    (tcpip_value("Tcpip", guid, "NameServer"), tcpip_value("Tcpip6", guid, "NameServer"))
}

/// Windows keeps recording the DHCP-offered IPv4 servers while a static override is in place;
/// use them for DHCP adapters so a network change during adapter mode is followed.
pub fn refresh_dhcp(state: &mut SavedState) {
    for e in state.adapters.iter_mut().filter(|e| !e.static_v4) {
        let live = tcpip_value("Tcpip", &e.guid, "DhcpNameServer");
        if !live.is_empty() {
            e.v4 = live;
        }
    }
}

/// What to remember about an adapter that is not pointing at us yet.
pub fn snapshot_original(a: &Adapter, static_v4: Vec<IpAddr>, static_v6: Vec<IpAddr>) -> SavedAdapter {
    let current: Vec<IpAddr> = a.dns_servers.iter().map(|s| s.ip()).collect();
    let (v4_now, v6_now): (Vec<IpAddr>, Vec<IpAddr>) = current.into_iter().partition(|ip| ip.is_ipv4());
    SavedAdapter {
        guid: a.guid.clone(),
        name: a.name.clone(),
        static_v4: !static_v4.is_empty(),
        static_v6: !static_v6.is_empty(),
        v4: if static_v4.is_empty() { v4_now } else { static_v4 },
        v6: if static_v6.is_empty() { v6_now } else { static_v6 },
    }
}

fn ps_ip_list(ips: &[IpAddr]) -> String {
    format!("@({})", ips.iter().map(|ip| format!("'{ip}'")).collect::<Vec<_>>().join(","))
}

/// Script pointing each interface index at its servers; prints `OK n` / `FAIL n message`.
pub fn set_script(changes: &[(u32, Vec<IpAddr>)]) -> String {
    let mut s = String::new();
    for (idx, servers) in changes {
        s.push_str(&format!(
            "try {{ Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses {} ; Write-Output 'OK {idx}' }} catch {{ Write-Output ('FAIL {idx} ' + $_.Exception.Message) }}\n",
            ps_ip_list(servers)
        ));
    }
    s.push_str("Clear-DnsClientCache -ErrorAction SilentlyContinue\n");
    s
}

/// Script restoring saved settings: reset to automatic, then re-apply static servers.
pub fn restore_script(entries: &[(u32, &SavedAdapter)]) -> String {
    let mut s = String::new();
    for (idx, e) in entries {
        let mut statics: Vec<IpAddr> = Vec::new();
        if e.static_v4 {
            statics.extend(&e.v4);
        }
        if e.static_v6 {
            statics.extend(&e.v6);
        }
        let set = if statics.is_empty() {
            String::new()
        } else {
            format!(" ; Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses {}", ps_ip_list(&statics))
        };
        s.push_str(&format!(
            "try {{ Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses{set} ; Write-Output 'OK {idx}' }} catch {{ Write-Output ('FAIL {idx} ' + $_.Exception.Message) }}\n"
        ));
    }
    s.push_str("Clear-DnsClientCache -ErrorAction SilentlyContinue\n");
    s
}

/// Parses `OK n` / `FAIL n message` lines into (succeeded, failed with message).
pub fn parse_results(out: &str) -> (Vec<u32>, Vec<(u32, String)>) {
    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for line in out.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("OK ") {
            if let Ok(n) = rest.trim().parse() {
                ok.push(n);
            }
        } else if let Some(rest) = line.strip_prefix("FAIL ") {
            let (n, msg) = rest.split_once(' ').unwrap_or((rest, ""));
            if let Ok(n) = n.parse() {
                failed.push((n, msg.trim().to_string()));
            }
        }
    }
    (ok, failed)
}

fn run_script(script: &str, what: &str) -> anyhow::Result<(Vec<u32>, Vec<(u32, String)>)> {
    let out = ps(script);
    if out.timed_out {
        anyhow::bail!("{what}: PowerShell timed out");
    }
    let (ok, failed) = parse_results(&out.stdout);
    if ok.is_empty() && failed.is_empty() && !out.ok() {
        anyhow::bail!("{what}: {}", out.stderr.trim());
    }
    Ok((ok, failed))
}

/// Restores every saved adapter that still points at a loopback listener. Returns
/// human-readable actions; entries that could not be restored stay in the state file.
fn restore_saved(listener: Option<&[IpAddr]>) -> anyhow::Result<Vec<String>> {
    let Some(mut state) = load_state() else {
        return Ok(Vec::new());
    };
    let adapters = netstate::adapters().map_err(|e| anyhow::anyhow!("cannot list adapters: {e}"))?;
    let mut actions = Vec::new();
    let mut work: Vec<(u32, SavedAdapter)> = Vec::new();
    let mut keep = Vec::new();
    for entry in state.adapters.drain(..) {
        let Some(a) = adapters.iter().find(|a| a.guid.eq_ignore_ascii_case(&entry.guid)) else {
            actions.push(format!("adapter {} is gone; nothing to restore", entry.name));
            continue;
        };
        let ours = match listener {
            Some(l) => points_at(a, &servers_for(a, l)),
            None => a.dns_servers.iter().any(|d| d.ip().is_loopback()),
        };
        if !ours {
            actions.push(format!("adapter {} DNS was changed by something else; left as is", entry.name));
            continue;
        }
        work.push((a.index, entry));
    }
    if !work.is_empty() {
        let refs: Vec<(u32, &SavedAdapter)> = work.iter().map(|(i, e)| (*i, e)).collect();
        let (_, failed) = run_script(&restore_script(&refs), "restoring adapter DNS")?;
        for (idx, entry) in work {
            match failed.iter().find(|(i, _)| *i == idx) {
                Some((_, msg)) => {
                    actions.push(format!("FAILED to restore DNS on {}: {msg}", entry.name));
                    keep.push(entry);
                }
                None => actions.push(describe_restore(&entry)),
            }
        }
    }
    state.adapters = keep;
    save_state(&state)?;
    Ok(actions)
}

fn describe_restore(e: &SavedAdapter) -> String {
    let join = |l: &[IpAddr]| l.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ");
    let mut parts = Vec::new();
    parts.push(if e.static_v4 { format!("IPv4 {}", join(&e.v4)) } else { "IPv4 automatic".into() });
    parts.push(if e.static_v6 { format!("IPv6 {}", join(&e.v6)) } else { "IPv6 automatic".into() });
    format!("restored DNS on {} ({})", e.name, parts.join(", "))
}

/// Emergency cleanup: restore saved adapters; without a state file, only point out adapters
/// that still use a loopback resolver.
pub fn cleanup() -> Vec<String> {
    if load_state().is_some() {
        return match restore_saved(None) {
            Ok(a) => a,
            Err(e) => vec![format!("FAILED to restore adapter DNS: {e}")],
        };
    }
    let Ok(adapters) = netstate::adapters() else {
        return Vec::new();
    };
    adapters
        .iter()
        .filter(|a| a.up && !a.is_loopback() && a.dns_servers.iter().any(|d| d.ip().is_loopback()))
        .map(|a| {
            format!(
                "adapter {} uses a loopback DNS server but no saved settings exist; if that was ItsAlwaysDNS, run: Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses",
                a.name, a.index
            )
        })
        .collect()
}

#[derive(Default)]
struct Applied {
    adapters: Vec<String>,
    servers: Vec<IpAddr>,
}

pub struct AdapterDns {
    applied: Mutex<Option<Applied>>,
}

impl AdapterDns {
    pub fn new() -> AdapterDns {
        AdapterDns { applied: Mutex::new(None) }
    }
}

impl Interceptor for AdapterDns {
    fn name(&self) -> &'static str {
        "adapter"
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        let servers = listener_ips(plan, "adapter mode")?;
        let adapters = netstate::adapters().map_err(|e| anyhow::anyhow!("cannot list adapters: {e}"))?;
        let targets = targets(&adapters, &plan.skip_interfaces);
        if targets.is_empty() {
            anyhow::bail!("no active network adapter to point at ItsAlwaysDNS");
        }
        let mut state = load_state().unwrap_or_default();
        let mut change = Vec::new();
        for a in &targets {
            let mine = servers_for(a, &servers);
            if mine.is_empty() {
                continue;
            }
            if points_at(a, &mine) {
                if state.find(&a.guid).is_none() {
                    // Pointing at us with no record (state lost): restore to automatic later.
                    state.upsert(SavedAdapter { guid: a.guid.clone(), name: a.name.clone(), ..Default::default() });
                }
            } else {
                // Whatever is configured now (first run, DHCP change, VPN reconnect) is the
                // original, unless it is still partly ours from an earlier pass.
                let partly_ours = a.dns_servers.iter().any(|d| servers.contains(&d.ip()));
                if !partly_ours || state.find(&a.guid).is_none() {
                    let (s4, s6) = static_servers(&a.guid);
                    let mut entry = snapshot_original(a, s4, s6);
                    entry.v4.retain(|ip| !servers.contains(ip));
                    entry.v6.retain(|ip| !servers.contains(ip));
                    state.upsert(entry);
                }
                change.push((a.index, mine));
            }
        }
        save_state(&state)?;
        if !change.is_empty() {
            let (ok, failed) = run_script(&set_script(&change), "setting adapter DNS")?;
            for (idx, msg) in &failed {
                let name = adapters.iter().find(|a| a.index == *idx).map(|a| a.name.as_str()).unwrap_or("?");
                tracing::warn!("cannot set DNS on adapter {name}: {msg}");
            }
            if ok.is_empty() {
                let detail = failed.iter().map(|(_, m)| m.as_str()).collect::<Vec<_>>().join("; ");
                anyhow::bail!("could not change DNS on any adapter: {detail}");
            }
        }
        *self.applied.lock() = Some(Applied { adapters: targets.iter().map(|a| a.name.clone()).collect(), servers });
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        let servers = listener_ips(plan, "adapter mode")?;
        let adapters = netstate::adapters().map_err(|e| anyhow::anyhow!("cannot list adapters: {e}"))?;
        let state = load_state().unwrap_or_default();
        for a in targets(&adapters, &plan.skip_interfaces) {
            let mine = servers_for(a, &servers);
            if mine.is_empty() {
                continue;
            }
            if !points_at(a, &mine) {
                let now = a.dns_servers.iter().map(|d| d.ip().to_string()).collect::<Vec<_>>().join(", ");
                return Ok(Some(format!("adapter {} uses DNS [{now}]", a.name)));
            }
            if state.find(&a.guid).is_none() {
                return Ok(Some(format!("no saved settings for adapter {}", a.name)));
            }
        }
        Ok(None)
    }

    fn remove(&self) -> anyhow::Result<()> {
        let servers = self.applied.lock().take().map(|a| a.servers);
        for action in restore_saved(servers.as_deref())? {
            tracing::info!("{action}");
        }
        Ok(())
    }

    fn describe(&self) -> String {
        match &*self.applied.lock() {
            Some(a) => format!(
                "adapter DNS → {} on {}",
                a.servers.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", "),
                a.adapters.join(", ")
            ),
            None => "adapter DNS (not applied)".into(),
        }
    }

    fn per_domain(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn adapter(name: &str, index: u32, dns: &[&str]) -> Adapter {
        Adapter {
            guid: format!("{{{name}}}"),
            index,
            name: name.into(),
            description: format!("{name} adapter"),
            if_type: 6,
            up: true,
            addresses: vec!["10.0.0.2".parse().unwrap()],
            dns_servers: dns.iter().map(|d| SocketAddr::new(d.parse().unwrap(), 53)).collect(),
            dns_suffixes: vec![],
        }
    }

    #[test]
    fn target_selection() {
        let mut list =
            vec![adapter("Wi-Fi", 2, &["192.168.1.1"]), adapter("vEthernet (WSL)", 30, &[]), adapter("Down", 4, &[])];
        list[2].up = false;
        list.push(Adapter { if_type: 24, ..adapter("Loopback", 1, &[]) });
        list.push(Adapter { if_type: 131, ..adapter("Teredo", 9, &[]) });
        let t: Vec<_> = targets(&list, &["vEthernet*".into()]).iter().map(|a| a.index).collect();
        assert_eq!(t, vec![2]);
    }

    #[test]
    fn pointing_and_snapshot() {
        let ours: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        assert!(points_at(&adapter("A", 1, &["::1", "127.0.0.1"]), &ours));
        assert!(!points_at(&adapter("A", 1, &["127.0.0.1"]), &ours));
        let mut v4_adapter = adapter("A", 1, &[]);
        assert_eq!(servers_for(&v4_adapter, &ours), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
        v4_adapter.addresses.push("fe80::1".parse().unwrap());
        assert_eq!(servers_for(&v4_adapter, &ours), ours);
        let v4_only: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        assert!(points_at(&adapter("A", 1, &["127.0.0.1", "2001:db8::1"]), &v4_only));
        assert!(!points_at(&adapter("A", 1, &["127.0.0.1", "10.0.0.1"]), &v4_only));
        let a = adapter("PANGP", 7, &["10.0.0.53", "10.0.0.54", "2001:db8::53"]);
        let dhcp = snapshot_original(&a, vec![], vec![]);
        assert!(!dhcp.static_v4 && !dhcp.static_v6);
        assert_eq!(dhcp.v4.len(), 2);
        assert_eq!(dhcp.v6, vec!["2001:db8::53".parse::<IpAddr>().unwrap()]);
        let fixed = snapshot_original(&a, vec!["10.9.9.9".parse().unwrap()], vec![]);
        assert!(fixed.static_v4 && !fixed.static_v6);
        assert_eq!(fixed.v4, vec!["10.9.9.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(fixed.servers().len(), 2);
    }

    #[test]
    fn scripts() {
        let ours: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let s = set_script(&[(2, ours.clone()), (23, ours.clone())]);
        assert!(
            s.contains("Set-DnsClientServerAddress -InterfaceIndex 2 -ServerAddresses @('127.0.0.1','::1')"),
            "{s}"
        );
        assert!(s.contains("-InterfaceIndex 23 "));
        assert!(s.contains("Clear-DnsClientCache"));

        let dhcp = SavedAdapter {
            guid: "{a}".into(),
            name: "Wi-Fi".into(),
            v4: vec!["192.168.1.1".parse().unwrap()],
            ..Default::default()
        };
        let fixed = SavedAdapter {
            guid: "{b}".into(),
            name: "Ethernet".into(),
            v4: vec!["10.1.1.1".parse().unwrap()],
            static_v4: true,
            ..Default::default()
        };
        let r = restore_script(&[(2, &dhcp), (5, &fixed)]);
        let lines: Vec<&str> = r.lines().collect();
        assert!(lines[0].contains("-InterfaceIndex 2 -ResetServerAddresses ; Write-Output 'OK 2'"), "{r}");
        assert!(lines[1].contains("-InterfaceIndex 5 -ResetServerAddresses ; Set-DnsClientServerAddress -InterfaceIndex 5 -ServerAddresses @('10.1.1.1')"), "{r}");
        assert!(describe_restore(&fixed).contains("IPv4 10.1.1.1"));
        assert!(describe_restore(&dhcp).contains("IPv4 automatic"));
    }

    #[test]
    #[ignore = "reads this machine's adapter settings; run with --ignored --nocapture"]
    fn live_original_settings() {
        let adapters = netstate::adapters().unwrap();
        let mut state = SavedState::default();
        for a in targets(&adapters, &[]) {
            let (s4, s6) = static_servers(&a.guid);
            let entry = snapshot_original(a, s4, s6);
            eprintln!("{entry:?}");
            state.upsert(entry);
        }
        let before = state.clone();
        refresh_dhcp(&mut state);
        for (b, a) in before.adapters.iter().zip(&state.adapters) {
            if !b.static_v4 && !b.v4.is_empty() {
                assert_eq!(b.v4, a.v4, "DHCP servers from the registry match the live ones");
            }
        }
    }

    #[test]
    fn result_parsing() {
        let (ok, failed) = parse_results("OK 2\r\nFAIL 23 Access is denied.\r\nnoise\r\nOK 7\r\n");
        assert_eq!(ok, vec![2, 7]);
        assert_eq!(failed, vec![(23, "Access is denied.".to_string())]);
    }

    #[test]
    fn state_roundtrip() {
        let mut st = SavedState::default();
        st.upsert(SavedAdapter { guid: "{X}".into(), name: "a".into(), ..Default::default() });
        st.upsert(SavedAdapter { guid: "{x}".into(), name: "b".into(), ..Default::default() });
        assert_eq!(st.adapters.len(), 1);
        assert_eq!(st.find("{X}").unwrap().name, "b");
        let json = serde_json::to_string(&st).unwrap();
        assert_eq!(serde_json::from_str::<SavedState>(&json).unwrap(), st);
        // Older/partial files still load.
        let partial: SavedState = serde_json::from_str(r#"{"adapters":[{"guid":"{y}","name":"c"}]}"#).unwrap();
        assert!(partial.adapters[0].v4.is_empty());
    }
}
