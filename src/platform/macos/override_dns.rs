//! Experimental last resort: point the *primary* service's DNS (often the VPN's) at the daemon.
//! VPN clients rewrite their DNS periodically, so the watchdog re-asserts it; the originals are
//! saved (memory + state file) so bypassed queries and `remove` / `panic` can restore them.

use std::net::SocketAddr;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::platform::cmd::run_with;
use crate::platform::macos_parse::{parse_scutil_show_array, parse_scutil_show_value};
use crate::platform::{InterceptPlan, Interceptor, paths};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Saved {
    key: String,
    servers: Vec<String>,
    port: Option<String>,
}

static SAVED: Mutex<Option<Saved>> = Mutex::new(None);

fn state_file() -> std::path::PathBuf {
    paths::state_dir().join("override-dns.json")
}

fn scutil(script: &str) -> String {
    run_with("/usr/sbin/scutil", &[], Some(script), std::time::Duration::from_secs(10)).stdout
}

fn primary_dns_key() -> anyhow::Result<String> {
    let out = scutil("show State:/Network/Global/IPv4\nquit\n");
    let svc =
        parse_scutil_show_value(&out, "PrimaryService").ok_or_else(|| anyhow::anyhow!("no primary network service"))?;
    if !svc.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') {
        anyhow::bail!("unexpected service id '{svc}'");
    }
    Ok(format!("State:/Network/Service/{svc}/DNS"))
}

/// The resolvers the primary service had before we took it over (for bypass).
pub fn saved_originals() -> Vec<SocketAddr> {
    let saved =
        SAVED.lock().clone().or_else(|| std::fs::read(state_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()));
    saved
        .map(|s| {
            let port = s.port.as_deref().and_then(|p| p.parse().ok()).unwrap_or(53);
            s.servers.iter().filter_map(|ip| ip.parse().ok().map(|ip| SocketAddr::new(ip, port))).collect()
        })
        .unwrap_or_default()
}

fn restore(saved: &Saved) {
    let mut script = format!("d.init\nget {}\nd.add ServerAddresses * {}\n", saved.key, saved.servers.join(" "));
    match &saved.port {
        Some(p) => script.push_str(&format!("d.add ServerPort # {p}\n")),
        None => script.push_str("d.remove ServerPort\n"),
    }
    script.push_str(&format!("set {}\nquit\n", saved.key));
    scutil(&script);
}

#[derive(Default)]
pub struct OverrideInterceptor;

impl Interceptor for OverrideInterceptor {
    fn name(&self) -> &'static str {
        "override"
    }

    fn per_domain(&self) -> bool {
        false
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        let listen = plan.listen_v4().ok_or_else(|| anyhow::anyhow!("override mode needs a 127.0.0.1 listener"))?;
        let key = primary_dns_key()?;
        let current = scutil(&format!("show {key}\nquit\n"));
        let servers = parse_scutil_show_array(&current, "ServerAddresses");
        if servers != [listen.ip().to_string()] {
            let saved = Saved { key: key.clone(), servers, port: parse_scutil_show_value(&current, "ServerPort") };
            if let Some(dir) = state_file().parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            std::fs::write(state_file(), serde_json::to_vec(&saved)?)?;
            *SAVED.lock() = Some(saved);
        }
        scutil(&format!(
            "d.init\nget {key}\nd.add ServerAddresses * {}\nd.add ServerPort # {}\nset {key}\nquit\n",
            listen.ip(),
            listen.port()
        ));
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        let listen = plan.listen_v4().ok_or_else(|| anyhow::anyhow!("override mode needs a 127.0.0.1 listener"))?;
        let key = primary_dns_key()?;
        if SAVED.lock().as_ref().is_some_and(|s| s.key != key) {
            return Ok(Some("primary service changed".into()));
        }
        let current = scutil(&format!("show {key}\nquit\n"));
        if parse_scutil_show_array(&current, "ServerAddresses") != [listen.ip().to_string()]
            || parse_scutil_show_value(&current, "ServerPort") != Some(listen.port().to_string())
        {
            return Ok(Some("primary DNS was rewritten (VPN reconnect?)".into()));
        }
        Ok(None)
    }

    fn remove(&self) -> anyhow::Result<()> {
        cleanup();
        Ok(())
    }

    fn describe(&self) -> String {
        "primary DNS servers replaced by ItsAlwaysDNS (experimental)".into()
    }
}

pub fn cleanup() -> Vec<String> {
    let saved =
        SAVED.lock().take().or_else(|| std::fs::read(state_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()));
    let _ = std::fs::remove_file(state_file());
    match saved {
        Some(s) => {
            restore(&s);
            vec![format!("restored DNS servers of {}", s.key)]
        }
        None => vec![],
    }
}
