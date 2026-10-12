//! macOS backend: pf redirection (primary), SCDynamicStore supplemental resolvers, /etc/resolver
//! files, primary-DNS override, launchd service, guardian and diagnostics.

mod doctor;
mod guardian;
mod natlook;
mod netstate;
mod override_dns;
mod pf;
mod resolver_files;
mod scdyn;
mod service;

use std::net::SocketAddr;

pub use guardian::guardian_main;

use super::doctor::DoctorSection;
use super::{Interceptor, ServiceOptions};
use crate::config::{Config, InterceptMode, InterceptionConfig};
use crate::netstate::NetSnapshot;
use crate::platform::cmd::run;

pub fn interceptors(mode: InterceptMode, cfg: &InterceptionConfig) -> anyhow::Result<Vec<Box<dyn Interceptor>>> {
    Ok(match mode {
        InterceptMode::Pf => vec![Box::new(pf::PfInterceptor::new(cfg)?)],
        InterceptMode::Supplemental => vec![Box::new(scdyn::SupplementalInterceptor::new()?)],
        InterceptMode::ResolverFiles => vec![Box::new(resolver_files::ResolverFiles::default())],
        InterceptMode::Override => vec![Box::new(override_dns::OverrideInterceptor)],
        InterceptMode::None => vec![],
        InterceptMode::Auto => {
            let mut v = interceptors(InterceptMode::Pf, cfg)?;
            v.extend(interceptors(InterceptMode::Supplemental, cfg)?);
            v
        }
        other => anyhow::bail!(
            "interception mode '{}' is not available on macOS (use auto, pf, supplemental, resolver-files, override or none)",
            other.as_str()
        ),
    })
}

pub fn collect_netstate(own: &[SocketAddr]) -> NetSnapshot {
    netstate::collect(own)
}

pub fn flush_os_cache() -> anyhow::Result<()> {
    run("/usr/bin/dscacheutil", &["-flushcache"]);
    run("/usr/bin/killall", &["-HUP", "mDNSResponder"]);
    Ok(())
}

pub fn cleanup_all() -> Vec<String> {
    let mut actions = pf::flush();
    actions.extend(scdyn::cleanup());
    actions.extend(resolver_files::cleanup());
    actions.extend(override_dns::cleanup());
    actions
}

pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn doctor(cfg: &Config) -> Vec<DoctorSection> {
    let mut sections = doctor::run_doctor(cfg);
    let mut svc = DoctorSection::new("Service");
    svc.info("LaunchDaemon", service::status());
    sections.insert(1, svc);
    sections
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

/// pf diagnostics for the dashboard (kept for parity with other backends).
pub fn pf_diagnostics() -> Vec<(String, crate::platform::cmd::Output)> {
    pf::diagnostics()
}
