//! Linux backend: systemd-resolved routing domains, network state from `ip -j` and
//! `resolvectl`, the resolved cache, systemd service management, and diagnostics.

mod doctor;
mod netstate;
pub(crate) mod parse;
mod resolved;
mod service;

use std::net::SocketAddr;
use std::time::Duration;

use super::cmd;
use super::doctor::DoctorSection;
use super::{Interceptor, ServiceOptions};
use crate::config::{Config, InterceptMode, InterceptionConfig};
use crate::netstate::NetSnapshot;

pub fn interceptors(mode: InterceptMode, _cfg: &InterceptionConfig) -> anyhow::Result<Vec<Box<dyn Interceptor>>> {
    match mode {
        InterceptMode::None => Ok(vec![]),
        InterceptMode::Resolved | InterceptMode::Auto => {
            if !resolved::active() {
                anyhow::bail!(
                    "systemd-resolved is not running, so the system resolver cannot be pointed at ItsAlwaysDNS. \
                     Enable it (`systemctl enable --now systemd-resolved` and link /etc/resolv.conf to \
                     /run/systemd/resolve/stub-resolv.conf), or set [interception] mode = \"none\" and point your \
                     resolver (dnsmasq, NetworkManager, /etc/resolv.conf) at the [listen] address yourself"
                );
            }
            Ok(vec![Box::new(resolved::Resolved::new())])
        }
        other => anyhow::bail!(
            "interception mode '{}' is not available on Linux (use \"resolved\" or \"none\")",
            other.as_str()
        ),
    }
}

pub fn collect_netstate(own: &[SocketAddr]) -> NetSnapshot {
    netstate::collect(own)
}

pub fn flush_os_cache() -> anyhow::Result<()> {
    let out = cmd::run_with("resolvectl", &["flush-caches"], None, Duration::from_secs(5));
    if out.ok() {
        return Ok(());
    }
    if cmd::run_with("systemd-resolve", &["--flush-caches"], None, Duration::from_secs(5)).ok() || !resolved::active() {
        return Ok(());
    }
    out.into_result("resolvectl flush-caches").map(|_| ())
}

pub fn cleanup_all() -> Vec<String> {
    resolved::cleanup()
}

pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn doctor(cfg: &Config) -> Vec<DoctorSection> {
    doctor::run(cfg)
}

pub fn service_install(opts: &ServiceOptions) -> anyhow::Result<Vec<String>> {
    service::install(opts)
}

pub fn service_uninstall() -> anyhow::Result<Vec<String>> {
    service::uninstall()
}

pub fn service_status() -> String {
    service::status()
}
