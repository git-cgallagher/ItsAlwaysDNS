//! NRPT interception: one Name Resolution Policy Table rule per routed domain (namespaces
//! `.domain` for subdomains and `domain` for the apex) whose name servers are the local
//! listener. Every other name keeps using the adapters' (or the VPN's) DNS.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Deserializer};

use super::{TAG, listener_ips, ps, ps_quote, reg, valid_domain};
use crate::platform::{InterceptPlan, Interceptor};

/// Local NRPT store written by `Add-DnsClientNrptRule`.
const LOCAL_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
/// Group Policy NRPT store; when it has rules, Windows ignores the local ones.
pub const GPO_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

fn lenient_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => vec![s],
        serde_json::Value::Array(a) => a.into_iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    })
}

fn lenient_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => s,
        _ => String::new(),
    })
}

/// An NRPT rule as reported by `Get-DnsClientNrptRule` (or read from the registry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct NrptRule {
    #[serde(rename = "Name", default, deserialize_with = "lenient_string")]
    pub name: String,
    #[serde(rename = "Namespace", default, deserialize_with = "lenient_list")]
    pub namespaces: Vec<String>,
    #[serde(rename = "NameServers", default, deserialize_with = "lenient_list")]
    pub servers: Vec<String>,
    #[serde(rename = "Comment", default, deserialize_with = "lenient_string")]
    pub comment: String,
    #[serde(rename = "DisplayName", default, deserialize_with = "lenient_string")]
    pub display_name: String,
}

impl NrptRule {
    pub fn is_ours(&self) -> bool {
        self.comment == TAG || self.display_name.starts_with(&format!("{TAG}:"))
    }

    fn key(&self) -> RuleKey {
        rule_key(&self.namespaces, &self.servers)
    }
}

type RuleKey = (Vec<String>, Vec<String>);

fn rule_key(namespaces: &[String], servers: &[String]) -> RuleKey {
    let mut ns: Vec<String> = namespaces.iter().map(|n| n.trim().to_ascii_lowercase()).collect();
    let mut sv: Vec<String> = servers
        .iter()
        .map(|s| s.trim().parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_else(|_| s.trim().to_ascii_lowercase()))
        .collect();
    ns.sort();
    ns.dedup();
    sv.sort();
    sv.dedup();
    (ns, sv)
}

/// The rule wanted for one routed domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    pub domain: String,
    pub namespaces: Vec<String>,
    pub servers: Vec<String>,
}

impl Desired {
    fn key(&self) -> RuleKey {
        rule_key(&self.namespaces, &self.servers)
    }
}

pub fn desired_rules(domains: &[String], servers: &[IpAddr]) -> Vec<Desired> {
    let servers: Vec<String> = servers.iter().map(|s| s.to_string()).collect();
    let mut seen = std::collections::BTreeSet::new();
    domains
        .iter()
        .map(|d| d.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|d| seen.insert(d.clone()))
        .map(|d| Desired { namespaces: vec![format!(".{d}"), d.clone()], domain: d, servers: servers.clone() })
        .collect()
}

#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    /// Names (`{GUID}`) of our rules that are stale or duplicated.
    pub remove: Vec<String>,
    pub add: Vec<Desired>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.add.is_empty()
    }
}

/// What must change to go from `current` to `desired`; rules that are not ours are ignored.
pub fn diff(current: &[NrptRule], desired: &[Desired]) -> Diff {
    let keys: Vec<RuleKey> = desired.iter().map(Desired::key).collect();
    let mut matched = vec![false; desired.len()];
    let mut out = Diff::default();
    for r in current.iter().filter(|r| r.is_ours()) {
        let k = r.key();
        match keys.iter().enumerate().find(|(i, dk)| !matched[*i] && **dk == k) {
            Some((i, _)) => matched[i] = true,
            None => out.remove.push(r.name.clone()),
        }
    }
    out.add = desired.iter().zip(&matched).filter(|(_, m)| !**m).map(|(d, _)| d.clone()).collect();
    out
}

fn quoted_list(items: &[String]) -> String {
    items.iter().map(|s| ps_quote(s)).collect::<Vec<_>>().join(",")
}

/// Script applying `diff`; each step prints `OK <what>` or `FAIL <what>: <message>`.
pub fn reconcile_script(diff: &Diff) -> String {
    let mut s = String::new();
    for name in &diff.remove {
        s.push_str(&format!(
            "try {{ Remove-DnsClientNrptRule -Name {q} -Force ; Write-Output ('OK remove ' + {q}) }} catch {{ Write-Output ('FAIL remove ' + {q} + ': ' + $_.Exception.Message) }}\n",
            q = ps_quote(name)
        ));
    }
    for d in &diff.add {
        s.push_str(&format!(
            "try {{ Add-DnsClientNrptRule -Namespace {ns} -NameServers {sv} -Comment {c} -DisplayName {dn} | Out-Null ; Write-Output ('OK add ' + {q}) }} catch {{ Write-Output ('FAIL add ' + {q} + ': ' + $_.Exception.Message) }}\n",
            ns = quoted_list(&d.namespaces),
            sv = quoted_list(&d.servers),
            c = ps_quote(TAG),
            dn = ps_quote(&format!("{TAG}: {}", d.domain)),
            q = ps_quote(&d.domain),
        ));
    }
    s.push_str("Clear-DnsClientCache -ErrorAction SilentlyContinue\n");
    s
}

/// Failure lines of a reconcile/remove run.
pub fn failures(stdout: &str) -> Vec<String> {
    stdout.lines().filter_map(|l| l.trim().strip_prefix("FAIL ").map(str::to_string)).collect()
}

pub const LIST_SCRIPT: &str = "$rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Namespace = @($_.Namespace); NameServers = @($_.NameServers); Comment = [string]$_.Comment; DisplayName = [string]$_.DisplayName } })\nConvertTo-Json -InputObject $rules -Depth 4 -Compress";

pub fn parse_rules(json: &str) -> anyhow::Result<Vec<NrptRule>> {
    let json = json.trim().trim_start_matches('\u{feff}');
    if json.is_empty() {
        return Ok(Vec::new());
    }
    if json.starts_with('{') {
        return Ok(vec![serde_json::from_str(json)?]);
    }
    Ok(serde_json::from_str(json)?)
}

/// All local NRPT rules via PowerShell (authoritative, ~0.5 s).
pub fn read_rules_ps() -> anyhow::Result<Vec<NrptRule>> {
    let out = ps(LIST_SCRIPT);
    let text = out.into_result("Get-DnsClientNrptRule")?;
    parse_rules(&text).map_err(|e| anyhow::anyhow!("cannot parse Get-DnsClientNrptRule output: {e}"))
}

/// Rules stored under an NRPT registry key (fast path for the watchdog).
pub fn read_rules_registry(key: &str) -> Option<Vec<NrptRule>> {
    let Some(names) = reg::subkeys(key) else {
        return Some(Vec::new());
    };
    Some(
        names
            .into_iter()
            .map(|n| {
                let path = format!(r"{key}\{n}");
                NrptRule {
                    namespaces: reg::read_list(&path, "Name").unwrap_or_default(),
                    servers: reg::read_string(&path, "GenericDNSServers")
                        .map(|s| reg::split_list(&s))
                        .unwrap_or_default(),
                    comment: reg::read_string(&path, "Comment").unwrap_or_default(),
                    display_name: reg::read_string(&path, "DisplayName").unwrap_or_default(),
                    name: n,
                }
            })
            .collect(),
    )
}

/// Group Policy NRPT rules exist (they make Windows ignore locally added rules).
pub fn gpo_rules_present() -> bool {
    reg::subkeys(GPO_KEY).is_some_and(|k| !k.is_empty())
}

fn remove_rules(names: &[String]) -> anyhow::Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    let out = ps(&reconcile_script(&Diff { remove: names.to_vec(), add: vec![] }));
    let fails = failures(&out.stdout);
    if !fails.is_empty() {
        anyhow::bail!("removing NRPT rules: {}", fails.join("; "));
    }
    out.into_result("removing NRPT rules").map(|_| ())
}

/// Emergency cleanup: removes every NRPT rule tagged as ours.
pub fn cleanup() -> Vec<String> {
    let rules = match read_rules_ps() {
        Ok(r) => r,
        Err(e) => match read_rules_registry(LOCAL_KEY) {
            Some(r) if r.iter().any(NrptRule::is_ours) => r,
            _ => return vec![format!("could not list NRPT rules: {e}")],
        },
    };
    let ours: Vec<&NrptRule> = rules.iter().filter(|r| r.is_ours()).collect();
    if ours.is_empty() {
        return Vec::new();
    }
    let names: Vec<String> = ours.iter().map(|r| r.name.clone()).collect();
    match remove_rules(&names) {
        Ok(()) => ours
            .iter()
            .map(|r| format!("removed NRPT rule {} → {}", r.namespaces.join(" "), r.servers.join(", ")))
            .collect(),
        Err(e) => vec![format!("FAILED to remove NRPT rules: {e}")],
    }
}

struct Applied {
    domains: usize,
    servers: Vec<IpAddr>,
    full_capture: bool,
    skipped: Vec<String>,
    gpo: bool,
}

pub struct Nrpt {
    applied: Mutex<Option<Applied>>,
    /// The registry mirrors what the cmdlets wrote; cleared if it ever disagrees, after which
    /// checks go through PowerShell.
    registry_ok: AtomicBool,
}

impl Nrpt {
    pub fn new() -> Nrpt {
        Nrpt { applied: Mutex::new(None), registry_ok: AtomicBool::new(true) }
    }

    fn wanted(plan: &InterceptPlan) -> anyhow::Result<(Vec<Desired>, Vec<IpAddr>, Vec<String>)> {
        let servers = listener_ips(plan, "NRPT")?;
        let (domains, skipped): (Vec<String>, Vec<String>) =
            plan.domains.iter().cloned().partition(|d| valid_domain(d));
        Ok((desired_rules(&domains, &servers), servers, skipped))
    }
}

impl Interceptor for Nrpt {
    fn name(&self) -> &'static str {
        "nrpt"
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        let (desired, servers, skipped) = Self::wanted(plan)?;
        for d in &skipped {
            tracing::warn!("NRPT: skipping '{d}' (not a plain DNS name)");
        }
        let current = read_rules_ps()?;
        let d = diff(&current, &desired);
        if !d.is_empty() {
            let out = ps(&reconcile_script(&d));
            let fails = failures(&out.stdout);
            if !fails.is_empty() {
                anyhow::bail!("NRPT update incomplete: {}", fails.join("; "));
            }
            out.into_result("updating NRPT rules")?;
        }
        // The cmdlets now report exactly the desired rules; if the registry view disagrees, the
        // fast path cannot be trusted on this Windows build.
        if self.registry_ok.load(Ordering::Relaxed) {
            let consistent = read_rules_registry(LOCAL_KEY).is_some_and(|r| diff(&r, &desired).is_empty());
            if !consistent {
                tracing::debug!("NRPT registry view differs from Get-DnsClientNrptRule; checking via PowerShell");
                self.registry_ok.store(false, Ordering::Relaxed);
            }
        }
        *self.applied.lock() = Some(Applied {
            domains: desired.len(),
            servers,
            full_capture: plan.full_capture,
            skipped,
            gpo: gpo_rules_present(),
        });
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        let (desired, _, _) = Self::wanted(plan)?;
        let fast = self.registry_ok.load(Ordering::Relaxed).then(|| read_rules_registry(LOCAL_KEY)).flatten();
        let current = match fast {
            Some(r) => r,
            None => read_rules_ps()?,
        };
        let d = diff(&current, &desired);
        if !d.is_empty() {
            return Ok(Some(format!("{} NRPT rule(s) missing, {} stale", d.add.len(), d.remove.len())));
        }
        if self.applied.lock().as_ref().is_some_and(|a| a.full_capture != plan.full_capture) {
            return Ok(Some("routing needs changed".into()));
        }
        Ok(None)
    }

    fn remove(&self) -> anyhow::Result<()> {
        let names: Vec<String> = read_rules_ps()?.into_iter().filter(NrptRule::is_ours).map(|r| r.name).collect();
        remove_rules(&names)?;
        *self.applied.lock() = None;
        Ok(())
    }

    fn describe(&self) -> String {
        let guard = self.applied.lock();
        let Some(a) = guard.as_ref() else {
            return "NRPT (not applied)".into();
        };
        let mut s = format!(
            "NRPT: {} domain(s) → {}",
            a.domains,
            a.servers.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", ")
        );
        if a.full_capture {
            s.push_str(
                "; some rules need every query (regex, wildcard, `*` or a non-bypass default), but NRPT only \
                 routes the listed domains, so other names never reach ItsAlwaysDNS (mode = \"adapter\" captures everything)",
            );
        }
        if !a.skipped.is_empty() {
            s.push_str(&format!("; skipped: {}", a.skipped.join(", ")));
        }
        if a.gpo {
            s.push_str("; Group Policy NRPT rules exist, so Windows may ignore these local rules");
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PS_JSON: &str = r#"[{"Name":"{6C2A3D7B-1111-4C55-9C2E-0D1F2E3A4B5C}","Namespace":[".corp.example","corp.example"],"NameServers":["127.0.0.1","::1"],"Comment":"ItsAlwaysDNS","DisplayName":"ItsAlwaysDNS: corp.example"},{"Name":"{0B5C6D7E-2222-4C55-9C2E-0D1F2E3A4B5C}","Namespace":["."],"NameServers":["10.0.0.53"],"Comment":"","DisplayName":""},{"Name":"{AAAAAAAA-3333-4C55-9C2E-0D1F2E3A4B5C}","Namespace":[".old.example","old.example"],"NameServers":["127.0.0.1"],"Comment":"ItsAlwaysDNS","DisplayName":"ItsAlwaysDNS: old.example"}]"#;

    #[test]
    fn parses_powershell_json() {
        let rules = parse_rules(PS_JSON).unwrap();
        assert_eq!(rules.len(), 3);
        assert!(rules[0].is_ours() && !rules[1].is_ours() && rules[2].is_ours());
        assert_eq!(rules[1].namespaces, vec!["."]);
        // PowerShell 5.1 quirks: single objects, scalars instead of arrays, nulls.
        let one = parse_rules(
            r#"{"Name":"{X}","Namespace":".a.example","NameServers":null,"Comment":null,"DisplayName":"x"}"#,
        )
        .unwrap();
        assert_eq!(one[0].namespaces, vec![".a.example"]);
        assert!(one[0].servers.is_empty() && one[0].comment.is_empty());
        let nulls = parse_rules(r#"[{"Name":"{Y}","Namespace":[null],"NameServers":["10.0.0.1",null]}]"#).unwrap();
        assert_eq!(nulls[0].servers, vec!["10.0.0.1"]);
        assert!(parse_rules("").unwrap().is_empty());
        assert!(parse_rules("[]").unwrap().is_empty());
        assert!(parse_rules("\u{feff}[]\r\n").unwrap().is_empty());
    }

    #[test]
    fn reconciles() {
        let rules = parse_rules(PS_JSON).unwrap();
        let servers: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let desired = desired_rules(
            &[
                "corp.example".into(),
                "Lab.Example.".into(),
                "selftest.itsalwaysdns.internal".into(),
                "lab.example".into(),
            ],
            &servers,
        );
        assert_eq!(desired.len(), 3);
        assert_eq!(desired[1].namespaces, vec![".lab.example", "lab.example"]);
        let d = diff(&rules, &desired);
        assert_eq!(d.remove, vec!["{AAAAAAAA-3333-4C55-9C2E-0D1F2E3A4B5C}"]);
        assert_eq!(
            d.add.iter().map(|x| x.domain.as_str()).collect::<Vec<_>>(),
            vec!["lab.example", "selftest.itsalwaysdns.internal"]
        );

        // Same rules in a different order / spelling are in place.
        let mut equivalent = rules[0].clone();
        equivalent.namespaces.reverse();
        equivalent.servers = vec!["0:0:0:0:0:0:0:1".into(), "127.0.0.1".into()];
        assert!(diff(&[equivalent.clone()], &desired[..1]).is_empty());
        // A duplicate of ours is removed; other software's rules are never touched.
        let dup = NrptRule { name: "{DUP}".into(), ..equivalent.clone() };
        let d = diff(&[equivalent, dup, rules[1].clone()], &desired[..1]);
        assert_eq!(d.remove, vec!["{DUP}"]);
        assert!(d.add.is_empty());
        // Listener change: every rule is replaced.
        let d = diff(&rules, &desired_rules(&["corp.example".into()], &["127.0.0.1".parse().unwrap()]));
        assert_eq!(d.remove.len(), 2);
        assert_eq!(d.add.len(), 1);
    }

    #[test]
    fn script_generation() {
        let servers: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let d = Diff { remove: vec!["{AAAA}".into()], add: desired_rules(&["corp.example".into()], &servers) };
        let s = reconcile_script(&d);
        assert!(s.contains("Remove-DnsClientNrptRule -Name '{AAAA}' -Force"), "{s}");
        assert!(
            s.contains("Add-DnsClientNrptRule -Namespace '.corp.example','corp.example' -NameServers '127.0.0.1','::1' -Comment 'ItsAlwaysDNS' -DisplayName 'ItsAlwaysDNS: corp.example'"),
            "{s}"
        );
        assert!(s.trim_end().ends_with("Clear-DnsClientCache -ErrorAction SilentlyContinue"));
        assert_eq!(failures("OK add 'a'\nFAIL add x: Access is denied\n"), vec!["add x: Access is denied"]);
    }

    #[test]
    fn registry_view_is_readable() {
        // Works unelevated; on machines without NRPT rules the list is simply empty.
        let rules = read_rules_registry(LOCAL_KEY).unwrap();
        assert!(rules.iter().all(|r| !r.name.is_empty()));
    }

    #[test]
    fn live_list_script_parses() {
        let rules = read_rules_ps().unwrap();
        let reg = read_rules_registry(LOCAL_KEY).unwrap();
        assert_eq!(rules.len(), reg.len(), "PowerShell {rules:?} vs registry {reg:?}");
    }
}
