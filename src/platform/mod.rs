//! OS integration: steering the system resolver to ItsAlwaysDNS ("interception"), network
//! state discovery, OS cache flushing, service installation and diagnostics.
//!
//! Each OS module provides the same free functions (see the `os` re-export below):
//! - `interceptors(mode, cfg) -> Result<Vec<Box<dyn Interceptor>>>` for a concrete mode
//!   (`auto` is resolved by [`resolve_auto`] first; it may yield several layered interceptors),
//! - `collect_netstate(own_listeners) -> NetSnapshot`,
//! - `flush_os_cache() -> Result<()>`,
//! - `cleanup_all() -> Vec<String>` (emergency removal of every remnant, used by `panic`),
//! - `is_elevated() -> bool`,
//! - `doctor(cfg) -> Vec<DoctorSection>`,
//! - `service_install(opts) / service_uninstall() / service_status()`.

pub mod cmd;
pub mod doctor;
pub mod macos_parse;
pub mod pfrules;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux as os;
#[cfg(target_os = "macos")]
pub use macos as os;
#[cfg(windows)]
pub use windows as os;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub mod os {
    //! Fallback for unsupported platforms: serve only, no interception.
    use super::*;
    use crate::netstate::NetSnapshot;
    pub fn interceptors(mode: InterceptMode, _cfg: &InterceptionConfig) -> anyhow::Result<Vec<Box<dyn Interceptor>>> {
        match mode {
            InterceptMode::None => Ok(vec![]),
            other => anyhow::bail!("interception mode '{}' is not supported on this OS", other.as_str()),
        }
    }
    pub fn collect_netstate(_own: &[SocketAddr]) -> NetSnapshot {
        NetSnapshot::default()
    }
    pub fn flush_os_cache() -> anyhow::Result<()> {
        Ok(())
    }
    pub fn cleanup_all() -> Vec<String> {
        vec![]
    }
    pub fn is_elevated() -> bool {
        false
    }
    pub fn doctor(_cfg: &crate::config::Config) -> Vec<doctor::DoctorSection> {
        vec![]
    }
    pub fn service_install(_opts: &ServiceOptions) -> anyhow::Result<Vec<String>> {
        anyhow::bail!("service installation is not supported on this OS")
    }
    pub fn service_uninstall() -> anyhow::Result<Vec<String>> {
        anyhow::bail!("service installation is not supported on this OS")
    }
    pub fn service_status() -> String {
        "unsupported".into()
    }
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::config::{InterceptMode, InterceptionConfig, PortRange};
use crate::engine::OriginalDst;

/// Everything an interceptor needs to steer DNS to the daemon.
#[derive(Debug, Clone, PartialEq)]
pub struct InterceptPlan {
    /// Addresses the daemon is actually listening on.
    pub listen: Vec<SocketAddr>,
    /// Domains that must reach the daemon (per-domain modes). Always includes the self-test domain.
    pub domains: Vec<String>,
    /// The rules need every query (regex / `*` / non-bypass default), not only `domains`.
    pub full_capture: bool,
    /// Source ports reserved for the daemon's own plain-DNS upstream sockets.
    pub source_ports: PortRange,
    pub ipv6: bool,
    pub skip_interfaces: Vec<String>,
}

impl InterceptPlan {
    pub fn listen_v4(&self) -> Option<SocketAddr> {
        self.listen.iter().copied().find(|a| a.is_ipv4())
    }

    pub fn listen_v6(&self) -> Option<SocketAddr> {
        self.listen.iter().copied().find(|a| a.is_ipv6())
    }
}

/// One mechanism that steers system DNS to the daemon. Implementations must be idempotent:
/// `apply` may be called repeatedly by the watchdog.
pub trait Interceptor: Send + Sync {
    fn name(&self) -> &'static str;
    fn apply(&self, plan: &InterceptPlan) -> anyhow::Result<()>;
    /// `Ok(None)` when everything is still in place, `Ok(Some(reason))` when it must be re-applied.
    fn check(&self, plan: &InterceptPlan) -> anyhow::Result<Option<String>>;
    fn remove(&self) -> anyhow::Result<()>;
    /// For capture-everything modes: recovers where a redirected query was headed.
    fn original_dst(&self) -> Option<Arc<dyn OriginalDst>> {
        None
    }
    /// One line for the status view, e.g. "pf anchor com.apple/itsalwaysdns loaded".
    fn describe(&self) -> String {
        self.name().to_string()
    }
    /// Whether this layer can only route `plan.domains` (true) or captures all DNS (false).
    fn per_domain(&self) -> bool {
        true
    }
}

/// Written by `itsalwaysdns panic`; while it exists the daemon stays paused (removed by
/// `resume` and `install`).
pub fn panic_marker() -> std::path::PathBuf {
    paths::state_dir().join("disabled-by-panic")
}

/// Resolves `auto` to this OS's preferred mode list (layered, primary first).
pub fn resolve_auto(mode: InterceptMode) -> Vec<InterceptMode> {
    if mode != InterceptMode::Auto {
        return vec![mode];
    }
    if cfg!(target_os = "macos") {
        // pf catches whatever finally leaves for port 53 (works even when GlobalProtect scopes
        // the question to its own resolver); supplemental resolvers catch unscoped lookups
        // directly over loopback.
        vec![InterceptMode::Pf, InterceptMode::Supplemental]
    } else if cfg!(windows) {
        vec![InterceptMode::Nrpt]
    } else if cfg!(target_os = "linux") {
        vec![InterceptMode::Resolved]
    } else {
        vec![InterceptMode::None]
    }
}

/// Builds the interceptor stack for `mode` (resolving `auto`).
pub fn build_interceptors(mode: InterceptMode, cfg: &InterceptionConfig) -> anyhow::Result<Vec<Box<dyn Interceptor>>> {
    let mut out = Vec::new();
    for m in resolve_auto(mode) {
        out.extend(os::interceptors(m, cfg)?);
    }
    Ok(out)
}

/// Options for `itsalwaysdns install`.
#[derive(Debug, Clone)]
pub struct ServiceOptions {
    /// Path of the daemon binary to register (copied into the install location first).
    pub binary: PathBuf,
    /// Tray binary, if it should start at login.
    pub tray_binary: Option<PathBuf>,
    pub config_path: PathBuf,
}

/// Well-known locations.
pub mod paths {
    use std::path::PathBuf;

    pub fn config_dir() -> PathBuf {
        if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Application Support/ItsAlwaysDNS")
        } else if cfg!(windows) {
            let base =
                std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
            base.join("ItsAlwaysDNS")
        } else {
            PathBuf::from("/etc/itsalwaysdns")
        }
    }

    pub fn default_config() -> PathBuf {
        config_dir().join("config.toml")
    }

    /// Runtime state (pf token, saved adapter DNS, API token).
    pub fn state_dir() -> PathBuf {
        if cfg!(target_os = "macos") || cfg!(windows) {
            config_dir().join("state")
        } else {
            PathBuf::from("/var/lib/itsalwaysdns")
        }
    }

    pub fn log_dir() -> PathBuf {
        if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Logs/ItsAlwaysDNS")
        } else if cfg!(windows) {
            config_dir().join("logs")
        } else {
            PathBuf::from("/var/log/itsalwaysdns")
        }
    }

    /// File holding the control-API bearer token.
    pub fn api_token() -> PathBuf {
        state_dir().join("api-token")
    }

    /// File holding the token for config and policy changes; readable by root/administrators only.
    pub fn admin_token() -> PathBuf {
        state_dir().join("admin-token")
    }
}
