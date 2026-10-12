//! `itsalwaysdns doctor` on Windows: elevation, service, port-53 owners, NRPT state (ours,
//! other software's, Group Policy), adapters, conflicting software and live resolution tests
//! through the Windows DNS client.

use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::netstate::{self, Adapter};
use super::nrpt::{self, NrptRule};
use super::{adapter, listener_ips, ps, ps_quote, service, valid_domain};
use crate::config::{Config, InterceptMode};
use crate::engine::{SELFTEST_ADDR, SELFTEST_SUFFIX};
use crate::platform::doctor::{DoctorSection, Level};
use crate::platform::{InterceptPlan, resolve_auto};
use crate::rules::{self, Pattern};

/// Domains the per-domain modes route for this config (same derivation as the engine).
pub fn routed_domains(cfg: &Config) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for r in cfg.rules.iter().filter(|r| r.enabled && r.action != crate::config::Action::System) {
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

fn plan_for(cfg: &Config) -> InterceptPlan {
    InterceptPlan {
        listen: cfg.listen.addresses.clone(),
        domains: routed_domains(cfg),
        full_capture: false,
        source_ports: cfg.interception.pf_source_ports,
        ipv6: cfg.interception.pf_ipv6,
        skip_interfaces: cfg.interception.skip_interfaces.clone(),
    }
}

fn record(sec: &mut DoctorSection, what: &str, out: &crate::platform::cmd::Output) {
    let mut text = out.stdout.clone();
    if !out.stderr.trim().is_empty() {
        text.push_str("\n[stderr]\n");
        text.push_str(&out.stderr);
    }
    if text.len() > 20_000 {
        let mut cut = 20_000;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n…(truncated)");
    }
    sec.raw.push((what.to_string(), text));
}

fn parse_json_list<T: for<'de> Deserialize<'de>>(text: &str) -> Vec<T> {
    let t = text.trim().trim_start_matches('\u{feff}');
    if t.starts_with('{') {
        return serde_json::from_str::<T>(t).map(|v| vec![v]).unwrap_or_default();
    }
    serde_json::from_str(t).unwrap_or_default()
}

pub fn run(cfg: &Config) -> Vec<DoctorSection> {
    let modes = resolve_auto(cfg.interception.mode);
    let status = service::status();
    let mut out = vec![elevation(), service_section(&status)];
    let endpoints = listener_endpoints(cfg);
    out.push(listener_section(cfg, &endpoints, &status));
    let rules = nrpt::read_rules_ps();
    out.push(nrpt_section(cfg, &modes, rules, &status));
    let adapters = netstate::adapters().unwrap_or_default();
    out.push(adapters_section(&adapters, &modes));
    out.push(conflicts_section(&endpoints));
    out.push(resolution_section(cfg, &modes, &status));
    out
}

fn elevation() -> DoctorSection {
    let mut sec = DoctorSection::new("Elevation");
    if super::is_elevated() {
        sec.ok("Running as Administrator", "");
    } else {
        sec.warn(
            "Not running as Administrator",
            "Process names of other listeners and some policy details may be missing.",
            "Re-run from an elevated terminal (Run as administrator) for a complete report.",
        );
    }
    sec
}

fn service_section(status: &str) -> DoctorSection {
    let mut sec = DoctorSection::new("Service");
    match status {
        "running" => sec.ok("Service ItsAlwaysDNS is running", service::command_line().unwrap_or_default()),
        "not installed" => sec.info(
            "Service is not installed",
            "Fine when running `itsalwaysdns run` in a console; otherwise install it with `itsalwaysdns install` (elevated).",
        ),
        other => sec.warn(
            format!("Service ItsAlwaysDNS is {other}"),
            service::command_line().unwrap_or_default(),
            "Start it with `Start-Service ItsAlwaysDNS` (elevated); if it stops again, check the daemon log in C:\\ProgramData\\ItsAlwaysDNS\\logs.",
        ),
    }
    sec.capture("sc.exe", &["queryex", service::SERVICE_NAME]);
    sec
}

/// A UDP endpoint or TCP listener on a DNS port.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Endpoint {
    #[serde(rename = "Proto")]
    pub proto: String,
    #[serde(rename = "Address")]
    pub address: String,
    #[serde(rename = "Port")]
    pub port: u16,
    #[serde(rename = "Pid")]
    pub pid: u32,
    #[serde(rename = "Process")]
    pub process: String,
    #[serde(rename = "Services")]
    pub services: String,
}

impl Endpoint {
    fn is_ours(&self) -> bool {
        self.process.eq_ignore_ascii_case("itsalwaysdns")
    }

    fn owner(&self) -> String {
        let mut s = if self.process.is_empty() { "unknown process".to_string() } else { self.process.clone() };
        s.push_str(&format!(" (pid {}", self.pid));
        if !self.services.is_empty() {
            s.push_str(&format!(", service {}", self.services));
        }
        s.push(')');
        s
    }

    /// Whether this endpoint would receive traffic for `addr`.
    fn covers(&self, addr: &SocketAddr) -> bool {
        if self.port != addr.port() {
            return false;
        }
        match self.address.parse::<IpAddr>() {
            Ok(ip) => ip == addr.ip() || (ip.is_unspecified() && ip.is_ipv4() == addr.is_ipv4()),
            Err(_) => false,
        }
    }
}

pub fn listener_script(ports: &[u16]) -> String {
    let list = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    format!(
        r#"$rows = @()
foreach ($p in @({list})) {{
  $rows += @(Get-NetUDPEndpoint -LocalPort $p -ErrorAction SilentlyContinue | ForEach-Object {{ [pscustomobject]@{{ Proto = 'udp'; Address = [string]$_.LocalAddress; Port = [int]$_.LocalPort; Pid = [int]$_.OwningProcess }} }})
  $rows += @(Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ [pscustomobject]@{{ Proto = 'tcp'; Address = [string]$_.LocalAddress; Port = [int]$_.LocalPort; Pid = [int]$_.OwningProcess }} }})
}}
$names = @{{}}
foreach ($r in $rows) {{
  if (-not $names.ContainsKey($r.Pid)) {{
    $proc = [string](Get-Process -Id $r.Pid -ErrorAction SilentlyContinue).ProcessName
    $svc = @(Get-CimInstance Win32_Service -Filter "ProcessId=$($r.Pid)" -ErrorAction SilentlyContinue | ForEach-Object {{ $_.Name }}) -join ','
    $names[$r.Pid] = @($proc, $svc)
  }}
  $r | Add-Member -NotePropertyName Process -NotePropertyValue ([string]$names[$r.Pid][0])
  $r | Add-Member -NotePropertyName Services -NotePropertyValue ([string]$names[$r.Pid][1])
}}
ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress"#
    )
}

fn listener_endpoints(cfg: &Config) -> (Vec<Endpoint>, crate::platform::cmd::Output) {
    let mut ports: Vec<u16> = vec![53];
    for a in &cfg.listen.addresses {
        if !ports.contains(&a.port()) {
            ports.push(a.port());
        }
    }
    let out = ps(&listener_script(&ports));
    (parse_json_list(&out.stdout), out)
}

/// Findings for the configured listen addresses and other port-53 owners.
pub fn listener_findings(sec: &mut DoctorSection, listen: &[SocketAddr], eps: &[Endpoint], service_running: bool) {
    let mut seen = Vec::new();
    for addr in listen {
        if seen.contains(addr) {
            continue;
        }
        seen.push(*addr);
        let owners: Vec<&Endpoint> = eps.iter().filter(|e| e.proto == "udp" && e.covers(addr)).collect();
        if let Some(me) = owners.iter().find(|e| e.is_ours()) {
            sec.ok(format!("{addr} is served by ItsAlwaysDNS"), me.owner());
        } else if let Some(other) = owners.first() {
            sec.fail(
                format!("{addr} is taken by {}", other.owner()),
                "ItsAlwaysDNS cannot listen there while another DNS server holds the port.",
                if other.services.is_empty() {
                    format!("Close {} or change [listen] addresses in the config.", other.process)
                } else {
                    format!(
                        "Stop it (Stop-Service {0}; Set-Service {0} -StartupType Disabled) or change [listen] addresses.",
                        other.services
                    )
                },
            );
        } else if service_running {
            sec.fail(
                format!("Nothing listens on {addr}"),
                "The service runs but has no socket there (see warnings in `itsalwaysdns status`).",
                "Check the daemon log in C:\\ProgramData\\ItsAlwaysDNS\\logs and restart the service.",
            );
        } else {
            let fix = "Start ItsAlwaysDNS (`Start-Service ItsAlwaysDNS` or `itsalwaysdns run`).";
            sec.warn(format!("Nothing listens on {addr}"), "", fix);
        }
    }
    let mut others: Vec<String> = eps
        .iter()
        .filter(|e| e.port == 53 && !e.is_ours() && !listen.iter().any(|a| e.covers(a)))
        .map(|e| format!("{}/{}:{} {}", e.proto, e.address, e.port, e.owner()))
        .collect();
    others.sort();
    others.dedup();
    if !others.is_empty() {
        sec.info("Other software listens on port 53", others.join("\n"));
    }
}

fn listener_section(
    cfg: &Config,
    endpoints: &(Vec<Endpoint>, crate::platform::cmd::Output),
    status: &str,
) -> DoctorSection {
    let mut sec = DoctorSection::new("Listener");
    record(&mut sec, "Get-NetUDPEndpoint / Get-NetTCPConnection (DNS ports)", &endpoints.1);
    if !endpoints.1.ok() {
        let detail = endpoints.1.stderr.trim().to_string();
        sec.warn("Could not list listening sockets", detail, "Run `Get-NetUDPEndpoint -LocalPort 53` manually.");
        return sec;
    }
    listener_findings(&mut sec, &cfg.listen.addresses, &endpoints.0, status == "running");
    sec
}

/// Findings about NRPT rules (ours versus the config, other software's, Group Policy).
pub fn nrpt_findings(
    sec: &mut DoctorSection,
    cfg: &Config,
    nrpt_mode: bool,
    rules: &[NrptRule],
    gpo_rules: usize,
    service_running: bool,
) {
    let plan = plan_for(cfg);
    let ours: Vec<&NrptRule> = rules.iter().filter(|r| r.is_ours()).collect();
    if nrpt_mode {
        match listener_ips(&plan, "NRPT") {
            Err(e) => {
                sec.fail("NRPT cannot be used with this config", e.to_string(), "Listen on 127.0.0.1:53 and [::1]:53.")
            }
            Ok(servers) => {
                let domains: Vec<String> = plan.domains.iter().filter(|d| valid_domain(d)).cloned().collect();
                let desired = nrpt::desired_rules(&domains, &servers);
                let d = nrpt::diff(rules, &desired);
                if d.is_empty() {
                    sec.ok(
                        format!("{} ItsAlwaysDNS NRPT rule(s) in place", desired.len()),
                        desired.iter().map(|x| x.domain.clone()).collect::<Vec<_>>().join(", "),
                    );
                } else if !service_running && ours.is_empty() {
                    sec.warn(
                        "No ItsAlwaysDNS NRPT rules (they exist only while ItsAlwaysDNS runs)",
                        format!("{} rule(s) expected", desired.len()),
                        "Start ItsAlwaysDNS; it adds the rules within a few seconds.",
                    );
                } else {
                    let missing: Vec<&str> = d.add.iter().map(|x| x.domain.as_str()).collect();
                    sec.fail(
                        "ItsAlwaysDNS NRPT rules do not match the config",
                        format!("missing: {}\nstale: {}", missing.join(", "), d.remove.len()),
                        "The watchdog re-applies rules every few seconds; if this persists, check the service log \n                         (adding NRPT rules needs LocalSystem or Administrator rights).",
                    );
                }
            }
        }
    } else if !ours.is_empty() {
        sec.warn(
            format!("{} leftover ItsAlwaysDNS NRPT rule(s) while not in NRPT mode", ours.len()),
            ours.iter().map(|r| r.namespaces.join(" ")).collect::<Vec<_>>().join("\n"),
            "Remove them with `itsalwaysdns panic` (elevated).",
        );
    } else {
        sec.info("NRPT mode is not in use", "");
    }

    let routed: Vec<String> = plan.domains.iter().map(|d| d.to_ascii_lowercase()).collect();
    for r in rules.iter().filter(|r| !r.is_ours()) {
        let label = if r.display_name.is_empty() { r.comment.clone() } else { r.display_name.clone() };
        let label = if label.is_empty() { String::new() } else { format!(" ({label})") };
        let detail = format!("{} → {}{label}", r.namespaces.join(" "), r.servers.join(", "));
        if r.namespaces.iter().any(|n| n.trim() == ".") {
            sec.info(
                "Catch-all NRPT rule ('.') from other software (e.g. GlobalProtect \"resolve all FQDNs using tunnel DNS\")",
                format!(
                    "{detail}\nItsAlwaysDNS's more specific rules still win for routed domains; \
                     every other name goes to these servers."
                ),
            );
            continue;
        }
        let shadowing: Vec<&String> = routed
            .iter()
            .filter(|d| {
                r.namespaces.iter().any(|n| {
                    let n = n.trim().trim_start_matches('.').to_ascii_lowercase();
                    n != **d && n.ends_with(&format!(".{d}"))
                })
            })
            .collect();
        if shadowing.is_empty() {
            sec.info("Other NRPT rule", detail);
        } else {
            sec.warn(
                "Other NRPT rule is more specific than a routed domain",
                format!(
                    "{detail}\nNames under it bypass ItsAlwaysDNS's rule for {}.",
                    shadowing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                ),
                "Remove that rule, or accept that those names use its servers.",
            );
        }
    }
    if gpo_rules > 0 {
        sec.warn(
            format!("{gpo_rules} Group Policy NRPT rule(s) present"),
            "When Group Policy defines NRPT rules, Windows ignores locally added rules such as ItsAlwaysDNS's.",
            "Ask IT to exclude this machine from the NRPT policy, or use mode = \"adapter\".",
        );
    }
}

fn nrpt_section(
    cfg: &Config,
    modes: &[InterceptMode],
    rules: anyhow::Result<Vec<NrptRule>>,
    status: &str,
) -> DoctorSection {
    let mut sec = DoctorSection::new("NRPT");
    let gpo = super::reg::subkeys(nrpt::GPO_KEY).map(|k| k.len()).unwrap_or(0);
    match rules {
        Ok(rules) => {
            sec.raw.push((
                "Get-DnsClientNrptRule".into(),
                rules
                    .iter()
                    .map(|r| {
                        let (ns, sv) = (r.namespaces.join(" "), r.servers.join(", "));
                        format!("{} {ns} → {sv} [{}] {}", r.name, r.comment, r.display_name)
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ));
            nrpt_findings(&mut sec, cfg, modes.contains(&InterceptMode::Nrpt), &rules, gpo, status == "running");
        }
        Err(e) => sec.fail(
            "Could not read NRPT rules",
            e.to_string(),
            "Run `Get-DnsClientNrptRule` in PowerShell to see the error.",
        ),
    }
    let probe = routed_domains(cfg)
        .into_iter()
        .find(|d| d != SELFTEST_SUFFIX && valid_domain(d))
        .unwrap_or_else(|| SELFTEST_SUFFIX.to_string());
    let out = ps(&format!(
        "try {{ Get-DnsClientNrptPolicy -Namespace {0} | Format-List | Out-String -Width 200 }} catch {{ 'No NRPT policy applies to ' + {0} }}",
        ps_quote(&probe)
    ));
    record(&mut sec, &format!("Get-DnsClientNrptPolicy -Namespace {probe}"), &out);
    sec
}

fn adapters_section(adapters: &[Adapter], modes: &[InterceptMode]) -> DoctorSection {
    let mut sec = DoctorSection::new("Adapters");
    let default = netstate::default_index();
    let saved = adapter::load_state();
    for a in adapters.iter().filter(|a| a.up && !a.is_loopback()) {
        let dns = a.dns_servers.iter().map(|d| d.ip().to_string()).collect::<Vec<_>>().join(", ");
        let mut detail = format!("{} — DNS: {}", a.description, if dns.is_empty() { "none".into() } else { dns });
        if !a.dns_suffixes.is_empty() {
            detail.push_str(&format!("; suffix: {}", a.dns_suffixes.join(", ")));
        }
        if default == Some(a.index) {
            detail.push_str("; default route");
        }
        let loopback_dns = a.dns_servers.iter().any(|d| d.ip().is_loopback());
        if a.is_globalprotect() {
            sec.info(format!("GlobalProtect adapter {} is up", a.name), detail);
        } else if loopback_dns
            && !modes.contains(&InterceptMode::Adapter)
            && saved.as_ref().and_then(|s| s.find(&a.guid)).is_none()
        {
            sec.warn(
                format!("{} uses a loopback DNS server", a.name),
                detail,
                format!(
                    "If ItsAlwaysDNS set this, restore it with `Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses`.",
                    a.index
                ),
            );
        } else {
            sec.info(a.name.clone(), detail);
        }
    }
    if let Some(s) = &saved {
        sec.info(
            "Adapter mode saved the original DNS settings",
            s.adapters
                .iter()
                .map(|e| {
                    format!(
                        "{}: {}",
                        e.name,
                        e.servers().iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    sec.capture("ipconfig", &["/all"]);
    sec
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Software {
    #[serde(rename = "Kind")]
    kind: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Display")]
    display: String,
    #[serde(rename = "Status")]
    status: String,
}

const CONFLICTS_SCRIPT: &str = r#"$rows = @()
$rows += @(Get-Service -Name 'YogaDNS*','DnsService','dnscrypt-proxy','AdGuardHome','AcrylicDNSProxySvc*','SimpleDnsPlus*','SharedAccess','Dnscache' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Kind = 'service'; Name = [string]$_.Name; Display = [string]$_.DisplayName; Status = [string]$_.Status } })
$rows += @(Get-Process -Name 'YogaDNS*','dnscrypt-proxy','AdGuardHome','DnsService','AcrylicDNSProxy*' -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Kind = 'process'; Name = [string]$_.ProcessName; Display = [string]$_.Path; Status = 'Running' } })
ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress"#;

fn conflicts_section(endpoints: &(Vec<Endpoint>, crate::platform::cmd::Output)) -> DoctorSection {
    let mut sec = DoctorSection::new("Conflicts");
    let out = ps(CONFLICTS_SCRIPT);
    record(&mut sec, "Get-Service / Get-Process (DNS software)", &out);
    let found: Vec<Software> = parse_json_list(&out.stdout);
    let running = |s: &Software| s.status.eq_ignore_ascii_case("running");
    let mut any = false;
    for s in &found {
        let lname = s.name.to_ascii_lowercase();
        if lname == "dnscache" {
            if !running(s) {
                sec.fail(
                    "The DNS Client service (Dnscache) is not running",
                    "",
                    "Start it: `Start-Service Dnscache` (NRPT and adapter modes rely on it).",
                );
            }
            continue;
        }
        if lname == "sharedaccess" {
            if running(s) {
                sec.info(
                    "Internet Connection Sharing is running",
                    "It runs a DNS proxy on port 53 of the shared adapter; harmless unless it takes 127.0.0.1:53.",
                );
            }
            continue;
        }
        if !running(s) {
            continue;
        }
        any = true;
        if lname.starts_with("yogadns") {
            sec.fail(
                format!("YogaDNS is running ({} {})", s.kind, s.name),
                "YogaDNS intercepts DNS below the Windows resolver and will take queries before ItsAlwaysDNS.",
                "Exit YogaDNS (and `Stop-Service YogaDNS; Set-Service YogaDNS -StartupType Disabled` for the \
                 service edition) or uninstall it.",
            );
        } else {
            sec.warn(
                format!(
                    "Another DNS server is running: {} ({} {})",
                    if s.display.is_empty() { &s.name } else { &s.display },
                    s.kind,
                    s.name
                ),
                "It may hold port 53 or rewrite the adapters' DNS settings.",
                if s.kind == "service" {
                    format!("Stop-Service {0}; Set-Service {0} -StartupType Disabled", s.name)
                } else {
                    format!("Exit {}", s.name)
                },
            );
        }
    }
    let local = |e: &&Endpoint| e.address.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
    let mut foreign: Vec<&Endpoint> =
        endpoints.0.iter().filter(|e| e.port == 53 && !e.is_ours()).filter(local).collect();
    foreign.sort_by(|a, b| (a.pid, &a.address).cmp(&(b.pid, &b.address)));
    foreign.dedup_by(|a, b| a.pid == b.pid && a.address == b.address);
    for e in &foreign {
        any = true;
        sec.warn(
            format!("{} holds {}:53", e.owner(), e.address),
            "Loopback port 53 is where NRPT and adapter modes send queries.",
            "Stop that software, or run ItsAlwaysDNS with mode = \"none\" and point that server at ItsAlwaysDNS.",
        );
    }
    if !any {
        sec.ok("No conflicting DNS software found", "");
    }
    sec
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Resolution {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Policy")]
    pub policy: String,
    #[serde(rename = "Answers", deserialize_with = "answers_list")]
    pub answers: Vec<String>,
    #[serde(rename = "Error")]
    pub error: String,
}

fn answers_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => vec![s],
        serde_json::Value::Array(a) => a.into_iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    })
}

pub fn resolution_script(names: &[String]) -> String {
    let list = names.iter().map(|n| ps_quote(n)).collect::<Vec<_>>().join(",");
    format!(
        r#"$out = @()
foreach ($n in @({list})) {{
  $pol = ''
  try {{ $pol = @(Get-DnsClientNrptPolicy -Namespace $n | ForEach-Object {{ @($_.NameServers) -join ',' }}) -join ';' }} catch {{ }}
  try {{
    $r = @(Resolve-DnsName -Name $n -DnsOnly -ErrorAction Stop)
    $ans = @($r | ForEach-Object {{ if ($_.IPAddress) {{ [string]$_.IPAddress }} elseif ($_.NameHost) {{ 'CNAME ' + $_.NameHost }} elseif ($_.PrimaryServer) {{ 'SOA ' + $_.PrimaryServer }} }} | Where-Object {{ $_ }})
    $out += [pscustomobject]@{{ Name = $n; Policy = $pol; Answers = @($ans); Error = '' }}
  }} catch {{
    $out += [pscustomobject]@{{ Name = $n; Policy = $pol; Answers = @(); Error = [string]$_.Exception.Message }}
  }}
}}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress"#
    )
}

fn nonce() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("doctor-{:x}", (t as u64) ^ ((std::process::id() as u64) << 32))
}

/// Findings for resolution results; `selftest` is the canary name.
pub fn resolution_findings(
    sec: &mut DoctorSection,
    results: &[Resolution],
    selftest: &str,
    listeners: &[IpAddr],
    nrpt_mode: bool,
    service_running: bool,
) {
    let canary = SELFTEST_ADDR.to_string();
    for r in results {
        let policy_ips: Vec<IpAddr> = r.policy.split([',', ';']).filter_map(|s| s.trim().parse().ok()).collect();
        let via_us = listeners.iter().any(|ip| policy_ips.contains(ip));
        let policy = if r.policy.is_empty() { "no NRPT policy".to_string() } else { format!("NRPT → {}", r.policy) };
        if r.name == selftest {
            if r.answers.contains(&canary) {
                sec.ok(
                    "Self-test name resolved through Windows to ItsAlwaysDNS",
                    format!("{} → {canary} ({policy})", r.name),
                );
            } else {
                let got = if r.error.is_empty() { r.answers.join(", ") } else { r.error.clone() };
                let fix = if !service_running {
                    "Start ItsAlwaysDNS, wait a few seconds, then run doctor again.".to_string()
                } else if nrpt_mode {
                    "Check the NRPT and Listener sections above, then run `Clear-DnsClientCache` and retry.".to_string()
                } else {
                    "Check that the adapters point at 127.0.0.1 (Adapters section) and run `Clear-DnsClientCache`."
                        .to_string()
                };
                sec.fail("Self-test name did not reach ItsAlwaysDNS", format!("{} → {got} ({policy})", r.name), fix);
            }
            continue;
        }
        if nrpt_mode && !via_us {
            sec.warn(
                format!("{} is not routed to ItsAlwaysDNS by NRPT", r.name),
                format!(
                    "{policy}; answer: {}",
                    if r.error.is_empty() { r.answers.join(", ") } else { r.error.clone() }
                ),
                "See the NRPT section; ItsAlwaysDNS must be running for its rules to exist.",
            );
        } else if r.error.is_empty() {
            sec.ok(format!("{} resolves", r.name), format!("{} ({policy})", r.answers.join(", ")));
        } else {
            sec.push(
                Level::Info,
                format!("{}: no answer", r.name),
                format!("{} ({policy})\nA bare domain often has no address record; resolve a real host under it to confirm.", r.error),
                "",
            );
        }
    }
}

fn resolution_section(cfg: &Config, modes: &[InterceptMode], status: &str) -> DoctorSection {
    let mut sec = DoctorSection::new("Resolution tests");
    if modes.contains(&InterceptMode::None) {
        sec.info("Interception is off (mode = none); queries reach ItsAlwaysDNS only if something points at it", "");
    }
    let selftest = format!("{}.{SELFTEST_SUFFIX}", nonce());
    let mut names: Vec<String> =
        routed_domains(cfg).into_iter().filter(|d| d != SELFTEST_SUFFIX && valid_domain(d)).take(10).collect();
    names.push(selftest.clone());
    let out = ps(&resolution_script(&names));
    record(&mut sec, "Resolve-DnsName (system resolver)", &out);
    let results: Vec<Resolution> = parse_json_list(&out.stdout);
    if results.is_empty() {
        let fix = "Run `Resolve-DnsName example.com` in PowerShell to see the error.";
        sec.warn("Could not run resolution tests", out.stderr.trim().to_string(), fix);
        return sec;
    }
    let listeners = listener_ips(&plan_for(cfg), "NRPT").unwrap_or_default();
    let nrpt_mode = modes.contains(&InterceptMode::Nrpt);
    resolution_findings(&mut sec, &results, &selftest, &listeners, nrpt_mode, status == "running");
    sec
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::parse(
            r#"
            [listen]
            addresses = ["127.0.0.1:53", "[::1]:53"]
            [[server]]
            name = "lab"
            address = "10.0.10.53"
            [[rule]]
            domains = ["corp.example; *.lab.example", "/regex/"]
            target = "lab"
            [[rule]]
            domains = ["bypass.example"]
            action = "system"
            "#,
        )
        .unwrap()
    }

    #[test]
    fn routed_domains_follow_rules() {
        assert_eq!(routed_domains(&cfg()), vec!["corp.example", "lab.example", SELFTEST_SUFFIX]);
    }

    #[test]
    fn listener_parsing_and_findings() {
        let json = r#"[{"Proto":"udp","Address":"127.0.0.1","Port":53,"Pid":4242,"Process":"itsalwaysdns","Services":"ItsAlwaysDNS"},{"Proto":"udp","Address":"0.0.0.0","Port":53,"Pid":900,"Process":"svchost","Services":"SharedAccess"},{"Proto":"udp","Address":"::1","Port":53,"Pid":77,"Process":"DnsService","Services":"DnsService"}]"#;
        let eps: Vec<Endpoint> = parse_json_list(json);
        assert_eq!(eps.len(), 3);
        let mut sec = DoctorSection::new("t");
        listener_findings(&mut sec, &cfg().listen.addresses, &eps, true);
        assert_eq!(sec.findings[0].level, Level::Ok);
        assert_eq!(sec.findings[1].level, Level::Fail);
        assert!(sec.findings[1].title.contains("DnsService"));
        assert!(sec.findings[1].fix.contains("Stop-Service DnsService"));
        // A single object (PowerShell 5.1 unrolls one-element arrays in some paths) parses too.
        let one: Vec<Endpoint> =
            parse_json_list(r#"{"Proto":"tcp","Address":"::","Port":53,"Pid":1,"Process":"x","Services":""}"#);
        assert_eq!(one.len(), 1);
        let mut sec = DoctorSection::new("t");
        listener_findings(&mut sec, &cfg().listen.addresses, &[], false);
        assert!(sec.findings.iter().all(|f| f.level == Level::Warn));
    }

    #[test]
    fn nrpt_findings_cover_cases() {
        let rules = nrpt::parse_rules(
            r#"[{"Name":"{A}","Namespace":[".corp.example","corp.example"],"NameServers":["127.0.0.1","::1"],"Comment":"ItsAlwaysDNS","DisplayName":"ItsAlwaysDNS: corp.example"},
               {"Name":"{GP}","Namespace":["."],"NameServers":["10.0.0.53"],"Comment":"","DisplayName":""},
               {"Name":"{S}","Namespace":[".x.corp.example"],"NameServers":["10.9.9.9"],"Comment":"","DisplayName":"Other VPN"}]"#,
        )
        .unwrap();
        let mut sec = DoctorSection::new("NRPT");
        nrpt_findings(&mut sec, &cfg(), true, &rules, 2, true);
        let titles: Vec<&str> = sec.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(sec.findings[0].level == Level::Fail, "{titles:?}");
        assert!(sec.findings[0].detail.contains("lab.example"));
        assert!(titles.iter().any(|t| t.contains("Catch-all")));
        assert!(
            sec.findings.iter().any(|f| f.level == Level::Warn
                && f.detail.contains("corp.example")
                && f.title.contains("more specific"))
        );
        assert!(titles.iter().any(|t| t.contains("Group Policy")));

        let mut sec = DoctorSection::new("NRPT");
        nrpt_findings(&mut sec, &cfg(), false, &rules, 0, true);
        assert!(sec.findings[0].title.contains("leftover"));
    }

    #[test]
    fn resolution_parsing_and_findings() {
        let json = r#"[{"Name":"corp.example","Policy":"127.0.0.1,::1","Answers":["10.1.2.3"],"Error":""},{"Name":"lab.example","Policy":"","Answers":[],"Error":"lab.example : DNS name does not exist"},{"Name":"n1.selftest.itsalwaysdns.internal","Policy":"127.0.0.1","Answers":"127.0.0.153","Error":""}]"#;
        let res: Vec<Resolution> = parse_json_list(json);
        assert_eq!(res[2].answers, vec!["127.0.0.153"]);
        let listeners: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let mut sec = DoctorSection::new("t");
        resolution_findings(&mut sec, &res, "n1.selftest.itsalwaysdns.internal", &listeners, true, true);
        assert_eq!(sec.findings[0].level, Level::Ok);
        assert_eq!(sec.findings[1].level, Level::Warn);
        assert_eq!(sec.findings[2].level, Level::Ok);
        let mut sec = DoctorSection::new("t");
        let failed = vec![Resolution {
            name: "n2.selftest.itsalwaysdns.internal".into(),
            error: "timeout".into(),
            ..Default::default()
        }];
        resolution_findings(&mut sec, &failed, "n2.selftest.itsalwaysdns.internal", &listeners, true, false);
        assert_eq!(sec.findings[0].level, Level::Fail);
        assert!(sec.findings[0].fix.contains("Start ItsAlwaysDNS"));
        let s = resolution_script(&["corp.example".into()]);
        assert!(s.contains("foreach ($n in @('corp.example'))"), "{s}");
    }

    #[test]
    #[ignore = "runs every diagnostic against this machine; run with --ignored --nocapture"]
    fn live_report() {
        let sections = run(&cfg());
        let text = crate::platform::doctor::render_text(&sections, false);
        eprintln!("{text}");
        assert_eq!(sections.len(), 7);
        assert!(sections.iter().all(|s| !s.findings.is_empty()), "{text}");
    }

    #[test]
    fn live_scripts_produce_json() {
        let out = ps(&listener_script(&[53]));
        assert!(out.ok(), "{out:?}");
        let _: Vec<Endpoint> = parse_json_list(&out.stdout);
        assert!(out.stdout.trim().starts_with('['), "{}", out.stdout);
        let out = ps(CONFLICTS_SCRIPT);
        assert!(out.ok(), "{out:?}");
        let sw: Vec<Software> = parse_json_list(&out.stdout);
        assert!(sw.iter().any(|s| s.name.eq_ignore_ascii_case("dnscache")), "{}", out.stdout);
    }
}
