//! systemd-resolved interception: a drop-in that adds the listener as a global DNS server with
//! the routed domains as routing-only domains (`~corp.example`), so resolved sends those names
//! to ItsAlwaysDNS. `~.` is added only when the rules need every query.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

use super::cmd;
use super::parse;
use crate::platform::{InterceptPlan, Interceptor};

pub const DROPIN_DIR: &str = "/etc/systemd/resolved.conf.d";
pub const DROPIN: &str = "/etc/systemd/resolved.conf.d/itsalwaysdns.conf";
/// resolved accepts `IP:port` in DNS= since v246.
const PORT_SUPPORT_VERSION: u32 = 246;

fn systemctl(args: &[&str]) -> cmd::Output {
    cmd::run_with("systemctl", args, None, Duration::from_secs(20))
}

pub fn active() -> bool {
    systemctl(&["is-active", "--quiet", "systemd-resolved"]).ok()
}

pub fn systemd_version() -> Option<u32> {
    parse::systemd_version(&systemctl(&["--version"]).stdout)
}

pub fn status() -> Option<parse::ResolvedStatus> {
    let out = cmd::run_with("resolvectl", &["status", "--no-pager"], None, Duration::from_secs(5));
    out.ok().then(|| parse::parse_resolvectl_status(&out.stdout))
}

/// Whether resolved's global scope currently lists every listener.
fn loaded(listen: &[SocketAddr]) -> bool {
    let Some(st) = status() else {
        return false;
    };
    listen.iter().all(|a| {
        let want = parse::parse_dns_server(&parse::resolved_server(a), 0);
        want.is_some_and(|w| st.global.servers.iter().any(|s| s.ip() == w.ip() && s.port() == w.port()))
    })
}

/// Makes resolved re-read its configuration. A reload (systemd 253+) keeps the per-link DNS
/// that VPN clients pushed at runtime; older versions need a restart.
fn reload(force_restart: bool) -> anyhow::Result<&'static str> {
    if !force_restart {
        let can = systemctl(&["show", "-p", "CanReload", "--value", "systemd-resolved"]);
        if can.stdout.trim() == "yes" && systemctl(&["reload", "systemd-resolved"]).ok() {
            return Ok("reloaded");
        }
    }
    systemctl(&["restart", "systemd-resolved"]).into_result("systemctl restart systemd-resolved")?;
    Ok("restarted")
}

fn flush() {
    let _ = cmd::run_with("resolvectl", &["flush-caches"], None, Duration::from_secs(5));
}

fn write_atomic(path: &str, text: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(DROPIN_DIR).map_err(|e| anyhow::anyhow!("cannot create {DROPIN_DIR}: {e}"))?;
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, text).map_err(|e| anyhow::anyhow!("cannot write {tmp}: {e}"))?;
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
    std::fs::rename(&tmp, path).map_err(|e| anyhow::anyhow!("cannot write {path}: {e}"))
}

/// Removes the drop-in and makes resolved forget it.
fn remove_dropin() -> anyhow::Result<Option<&'static str>> {
    if !Path::new(DROPIN).exists() {
        return Ok(None);
    }
    std::fs::remove_file(DROPIN).map_err(|e| anyhow::anyhow!("cannot remove {DROPIN}: {e}"))?;
    let how = if active() { Some(reload(false)?) } else { None };
    flush();
    Ok(how)
}

/// Emergency cleanup.
pub fn cleanup() -> Vec<String> {
    let mut actions = Vec::new();
    let _ = std::fs::remove_file(format!("{DROPIN}.tmp"));
    match remove_dropin() {
        Ok(None) => {}
        Ok(Some(how)) => {
            actions.push(format!("removed {DROPIN}"));
            actions.push(format!("{how} systemd-resolved"));
        }
        Err(e) => actions.push(format!("FAILED to remove {DROPIN}: {e}")),
    }
    actions
}

struct Applied {
    domains: usize,
    servers: Vec<String>,
    skipped: Vec<String>,
}

pub struct Resolved {
    applied: Mutex<Option<Applied>>,
    full_capture: AtomicBool,
}

impl Resolved {
    pub fn new() -> Resolved {
        Resolved { applied: Mutex::new(None), full_capture: AtomicBool::new(false) }
    }

    fn check_ports(plan: &InterceptPlan) -> anyhow::Result<()> {
        if plan.listen.iter().any(|a| a.port() != 53) {
            if let Some(v) = systemd_version().filter(|v| *v < PORT_SUPPORT_VERSION) {
                anyhow::bail!(
                    "systemd {v} cannot send DNS to a port other than 53 (needs {PORT_SUPPORT_VERSION}+); \
                     set [listen] addresses = [\"127.0.0.1:53\"] or upgrade systemd"
                );
            }
        }
        Ok(())
    }
}

impl Interceptor for Resolved {
    fn name(&self) -> &'static str {
        "resolved"
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        if plan.listen.is_empty() {
            anyhow::bail!("no listen address to point systemd-resolved at");
        }
        if !active() {
            anyhow::bail!("systemd-resolved is not running (`systemctl start systemd-resolved`)");
        }
        Self::check_ports(plan)?;
        let (text, skipped) = parse::resolved_dropin(&plan.listen, &plan.domains, plan.full_capture);
        for d in &skipped {
            tracing::warn!("resolved: skipping '{d}' (not a plain DNS name)");
        }
        let changed = std::fs::read_to_string(DROPIN).ok().as_deref() != Some(text.as_str());
        if changed {
            write_atomic(DROPIN, &text)?;
        }
        if changed || !loaded(&plan.listen) {
            let how = reload(false)?;
            if !loaded(&plan.listen) && how == "reloaded" {
                reload(true)?;
            }
            if !loaded(&plan.listen) {
                anyhow::bail!("systemd-resolved did not pick up {DROPIN} (see `resolvectl status`)");
            }
            flush();
        }
        self.full_capture.store(plan.full_capture, Ordering::Relaxed);
        *self.applied.lock() = Some(Applied {
            domains: plan.domains.len().saturating_sub(skipped.len()),
            servers: plan.listen.iter().map(parse::resolved_server).collect(),
            skipped,
        });
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        if !active() {
            return Ok(Some("systemd-resolved is not running".into()));
        }
        let (text, _) = parse::resolved_dropin(&plan.listen, &plan.domains, plan.full_capture);
        match std::fs::read_to_string(DROPIN) {
            Ok(t) if t == text => Ok(None),
            Ok(_) => Ok(Some(format!("{DROPIN} is out of date"))),
            Err(_) => Ok(Some(format!("{DROPIN} is missing"))),
        }
    }

    fn remove(&self) -> anyhow::Result<()> {
        remove_dropin()?;
        *self.applied.lock() = None;
        Ok(())
    }

    fn describe(&self) -> String {
        let guard = self.applied.lock();
        let Some(a) = guard.as_ref() else {
            return "systemd-resolved (not applied)".into();
        };
        let mut s = format!("systemd-resolved: {} domain(s) → {}", a.domains, a.servers.join(" "));
        if self.full_capture.load(Ordering::Relaxed) {
            s.push_str(" (plus ~. : every name not claimed by a more specific link domain)");
        }
        if !a.skipped.is_empty() {
            s.push_str(&format!("; skipped: {}", a.skipped.join(", ")));
        }
        s
    }

    fn per_domain(&self) -> bool {
        !self.full_capture.load(Ordering::Relaxed)
    }
}
