//! pf redirection: every outbound port-53 packet (whatever server or interface mDNSResponder or
//! the VPN chose) is routed to lo0 and rdr'd to the daemon, which routes by name and forwards
//! everything else to the original destination (recovered with DIOCNATLOOK).
//!
//! Rules live in the `com.apple/itsalwaysdns` anchor, which the stock /etc/pf.conf already
//! evaluates (`rdr-anchor`/`anchor "com.apple/*"`), so /etc/pf.conf is never edited. All filter
//! rules are `quick` so later anchors (WARP, Internet Sharing) cannot override them. pf is
//! enabled with a reference-counted token (DIOCSTARTREF) so we never disable it for others.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;

use super::{guardian, natlook};
use crate::config::InterceptionConfig;
use crate::engine::OriginalDst;
use crate::platform::cmd::{self, run, run_with};
pub use crate::platform::pfrules::{ANCHOR, render_rules};
use crate::platform::{InterceptPlan, Interceptor, paths};

const DIOCSTARTREF: libc::c_ulong = 0x4008_4408; // _IOR('D', 8, u_int64_t)
const DIOCSTOPREF: libc::c_ulong = 0xC010_4409; // _IOWR('D', 9, struct pfioc_remove_token)

#[repr(C)]
struct PfiocRemoveToken {
    token_value: u64,
    refcount: u64,
}

fn token_path() -> std::path::PathBuf {
    paths::state_dir().join("pf-token")
}

fn pf_fd(write: bool) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new().read(true).write(write).open("/dev/pf")
}

/// Takes a pf enable reference (enables pf if needed). Returns the token.
fn start_ref() -> anyhow::Result<u64> {
    use std::os::fd::AsRawFd;
    let f = pf_fd(true).map_err(|e| anyhow::anyhow!("cannot open /dev/pf: {e} (run as root)"))?;
    let mut token: u64 = 0;
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), DIOCSTARTREF, &mut token as *mut u64) };
    if rc != 0 {
        anyhow::bail!("enabling pf failed: {}", std::io::Error::last_os_error());
    }
    Ok(token)
}

fn stop_ref(token: u64) {
    use std::os::fd::AsRawFd;
    if let Ok(f) = pf_fd(true) {
        let mut req = PfiocRemoveToken { token_value: token, refcount: 0 };
        unsafe {
            libc::ioctl(f.as_raw_fd(), DIOCSTOPREF, &mut req as *mut PfiocRemoveToken);
        }
    }
}

fn saved_token() -> Option<u64> {
    std::fs::read_to_string(token_path()).ok()?.trim().parse().ok()
}

fn release_saved_token() {
    if let Some(t) = saved_token() {
        stop_ref(t);
    }
    let _ = std::fs::remove_file(token_path());
}

fn pf_enabled() -> Option<bool> {
    let out = run("/sbin/pfctl", &["-s", "info"]);
    let text = format!("{}{}", out.stdout, out.stderr);
    if text.contains("Status: Enabled") {
        Some(true)
    } else if text.contains("Status: Disabled") {
        Some(false)
    } else {
        None
    }
}

/// True when the main ruleset evaluates the com.apple/* anchors (stock /etc/pf.conf).
fn main_ruleset_has_anchors() -> bool {
    let nat = run("/sbin/pfctl", &["-s", "nat"]).stdout;
    let rules = run("/sbin/pfctl", &["-s", "rules"]).stdout;
    nat.contains("rdr-anchor \"com.apple/*\"") && rules.contains("anchor \"com.apple/*\"")
}

fn lo0_skipped() -> bool {
    run("/sbin/pfctl", &["-s", "Interfaces", "-i", "lo0", "-v"]).stdout.contains("(skip)")
}

fn anchor_loaded() -> bool {
    let rules = run("/sbin/pfctl", &["-a", ANCHOR, "-s", "rules"]).stdout;
    let nat = run("/sbin/pfctl", &["-a", ANCHOR, "-s", "nat"]).stdout;
    rules.contains("route-to") && nat.contains("rdr")
}

/// Removes our anchor rules and our enable reference (used by remove, panic and the guardian).
pub fn flush() -> Vec<String> {
    let mut actions = Vec::new();
    if run("/sbin/pfctl", &["-a", ANCHOR, "-F", "all"]).ok() {
        actions.push(format!("flushed pf anchor {ANCHOR}"));
    }
    if saved_token().is_some() {
        release_saved_token();
        actions.push("released the pf enable reference".into());
    }
    actions
}

pub struct PfInterceptor {
    natlook: Arc<natlook::NatLook>,
    applied: Mutex<Option<String>>,
}

impl PfInterceptor {
    pub fn new(_cfg: &InterceptionConfig) -> anyhow::Result<PfInterceptor> {
        Ok(PfInterceptor { natlook: Arc::new(natlook::NatLook::open()?), applied: Mutex::new(None) })
    }
}

impl Interceptor for PfInterceptor {
    fn name(&self) -> &'static str {
        "pf"
    }

    fn per_domain(&self) -> bool {
        false
    }

    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()> {
        let rules = render_rules(plan)?;
        if !main_ruleset_has_anchors() {
            // The main ruleset is empty (never loaded, or flushed): load Apple's stock file.
            tracing::warn!("pf main ruleset lacks the com.apple anchors; reloading /etc/pf.conf");
            run("/sbin/pfctl", &["-f", "/etc/pf.conf"]);
            if !main_ruleset_has_anchors() {
                anyhow::bail!(
                    "the active pf ruleset does not evaluate anchor \"com.apple/*\" (customized /etc/pf.conf?)"
                );
            }
        }
        if lo0_skipped() {
            anyhow::bail!(
                "the active pf ruleset has `set skip on lo0`, so redirection cannot work; remove it or use mode = \"supplemental\""
            );
        }
        run_with("/sbin/pfctl", &["-a", ANCHOR, "-f", "-"], Some(&rules), Duration::from_secs(15))
            .into_result("loading pf rules")?;
        if pf_enabled() != Some(true) || saved_token().is_none() {
            release_saved_token();
            let token = start_ref()?;
            if let Some(dir) = token_path().parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            std::fs::write(token_path(), token.to_string())?;
        }
        guardian::ensure_running();
        *self.applied.lock() = Some(rules);
        Ok(())
    }

    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>> {
        let rules = render_rules(plan)?;
        if self.applied.lock().as_deref() != Some(rules.as_str()) {
            return Ok(Some("rules changed".into()));
        }
        match pf_enabled() {
            Some(false) => return Ok(Some("pf was disabled (pfctl -d)".into())),
            None => return Ok(Some("cannot read pf status".into())),
            Some(true) => {}
        }
        if !anchor_loaded() {
            return Ok(Some("pf anchor was flushed".into()));
        }
        if !guardian::is_running() {
            return Ok(Some("guardian exited".into()));
        }
        Ok(None)
    }

    fn remove(&self) -> anyhow::Result<()> {
        flush();
        *self.applied.lock() = None;
        Ok(())
    }

    fn original_dst(&self) -> Option<Arc<dyn OriginalDst>> {
        Some(self.natlook.clone())
    }

    fn describe(&self) -> String {
        format!("pf anchor {ANCHOR}: all outbound port-53 traffic → ItsAlwaysDNS")
    }
}

/// Raw pf facts for `doctor`.
pub fn diagnostics() -> Vec<(String, cmd::Output)> {
    let cmds: [&[&str]; 6] = [
        &["-s", "info"],
        &["-s", "References"],
        &["-s", "nat"],
        &["-s", "Anchors", "-v"],
        &["-a", ANCHOR, "-s", "rules"],
        &["-s", "Interfaces", "-i", "lo0", "-v"],
    ];
    cmds.iter().map(|a| (format!("pfctl {}", a.join(" ")), run("/sbin/pfctl", a))).collect()
}
