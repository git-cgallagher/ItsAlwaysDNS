//! Windows backend: NRPT (default) and adapter-DNS interception, network state through the IP
//! Helper API, the DNS client cache, service management through the Service Control Manager,
//! and diagnostics.

mod adapter;
mod doctor;
mod netstate;
mod nrpt;
mod reg;
mod service;

/// The Linux backend's parsers and generators are plain string functions; compiling them here
/// too lets their unit tests run on Windows development machines.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../linux/parse.rs"]
mod linux_parse;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::cmd;
use super::doctor::DoctorSection;
use super::{InterceptPlan, Interceptor, ServiceOptions};
use crate::config::{Config, InterceptMode, InterceptionConfig};
use crate::netstate::NetSnapshot;

pub use service::{SERVICE_NAME, restrict_to_admins, run_service};

/// Marker on everything we create (NRPT rule comments and display names).
const TAG: &str = "ItsAlwaysDNS";

pub fn interceptors(mode: InterceptMode, _cfg: &InterceptionConfig) -> anyhow::Result<Vec<Box<dyn Interceptor>>> {
    match mode {
        InterceptMode::None => Ok(vec![]),
        InterceptMode::Nrpt | InterceptMode::Auto => Ok(vec![Box::new(nrpt::Nrpt::new())]),
        InterceptMode::Adapter => Ok(vec![Box::new(adapter::AdapterDns::new())]),
        other => anyhow::bail!(
            "interception mode '{}' is not available on Windows (use \"nrpt\", \"adapter\" or \"none\")",
            other.as_str()
        ),
    }
}

pub fn collect_netstate(own: &[SocketAddr]) -> NetSnapshot {
    netstate::collect(own)
}

pub fn flush_os_cache() -> anyhow::Result<()> {
    if ps("Clear-DnsClientCache").ok() {
        return Ok(());
    }
    cmd::run("ipconfig", &["/flushdns"]).into_result("ipconfig /flushdns").map(|_| ())
}

pub fn cleanup_all() -> Vec<String> {
    let mut actions = nrpt::cleanup();
    actions.extend(adapter::cleanup());
    if !actions.is_empty() {
        let _ = flush_os_cache();
    }
    actions
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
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

/// Runs a PowerShell script body with stop-on-error, no progress output and UTF-8 output.
/// The body is wrapped in a script block: with `-Command -`, PowerShell reads stdin like an
/// interactive prompt and silently drops everything after a multi-line statement otherwise.
pub(crate) fn ps(body: &str) -> cmd::Output {
    cmd::powershell(&wrap_ps(body))
}

fn wrap_ps(body: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n& {{\n{body}\n}}\n\n"
    )
}

/// A PowerShell single-quoted string literal (PowerShell also treats typographic single
/// quotes as quote characters, so those are doubled too).
pub(crate) fn ps_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// A plain DNS name usable as an NRPT namespace.
pub(crate) fn valid_domain(d: &str) -> bool {
    let d = d.trim_end_matches('.');
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63)
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// The listener IPs the OS resolver can be pointed at. NRPT rules and adapter DNS settings
/// carry no port, so only port-53 listeners qualify; wildcard listeners map to loopback.
pub(crate) fn listener_ips(plan: &InterceptPlan, what: &str) -> anyhow::Result<Vec<IpAddr>> {
    let mut out: Vec<IpAddr> = Vec::new();
    for a in plan.listen.iter().filter(|a| a.port() == 53) {
        let ip = match a.ip() {
            IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        let now = plan.listen.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
        anyhow::bail!(
            "{what} needs [listen] on port 53 (Windows cannot point the resolver at another port); listening on {}. \
             Set addresses = [\"127.0.0.1:53\", \"[::1]:53\"]",
            if now.is_empty() { "nothing".to_string() } else { now }
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortRange;

    fn plan(listen: &[&str]) -> InterceptPlan {
        InterceptPlan {
            listen: listen.iter().map(|a| a.parse().unwrap()).collect(),
            domains: vec!["corp.example".into()],
            full_capture: false,
            source_ports: PortRange { start: 30000, end: 30999 },
            ipv6: true,
            skip_interfaces: vec![],
        }
    }

    #[test]
    fn listener_ips_need_port_53() {
        assert_eq!(
            listener_ips(&plan(&["127.0.0.1:53", "[::1]:53"]), "NRPT").unwrap(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]
        );
        assert_eq!(
            listener_ips(&plan(&["0.0.0.0:53", "127.0.0.1:53"]), "NRPT").unwrap(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(listener_ips(&plan(&["127.0.0.1:53", "[::1]:5353"]), "NRPT").unwrap().len(), 1);
        let err = listener_ips(&plan(&["127.0.0.1:53535"]), "NRPT").unwrap_err().to_string();
        assert!(err.contains("NRPT needs [listen] on port 53"), "{err}");
    }

    #[test]
    fn quoting_and_domains() {
        assert_eq!(ps_quote("corp.example"), "'corp.example'");
        assert_eq!(ps_quote("a'b"), "'a''b'");
        assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
        assert!(valid_domain("corp.example"));
        assert!(valid_domain("_msdcs.corp.example."));
        assert!(valid_domain("selftest.itsalwaysdns.internal"));
        assert!(!valid_domain("a'b.example"));
        assert!(!valid_domain("a..b"));
        assert!(!valid_domain(""));
        assert!(!valid_domain("$(evil).example"));
    }

    #[test]
    fn powershell_wrapper_runs_multiline_scripts() {
        let out = ps(
            "$x = 1\nif ($x -eq 2) {\n  Write-Output 'two'\n}\nelse {\n  Write-Output 'other'\n}\nWrite-Output ('caf' + [char]0xE9)",
        );
        assert!(out.ok(), "{out:?}");
        assert_eq!(out.stdout.lines().collect::<Vec<_>>(), vec!["other", "café"]);
        let fail = ps("Get-Item -LiteralPath 'C:\\definitely\\missing\\path'\nWrite-Output 'after'");
        assert!(!fail.ok());
        assert!(!fail.stdout.contains("after"));
    }

    #[test]
    fn modes() {
        let cfg = InterceptionConfig::default();
        assert_eq!(interceptors(InterceptMode::Nrpt, &cfg).unwrap()[0].name(), "nrpt");
        assert_eq!(interceptors(InterceptMode::Adapter, &cfg).unwrap()[0].name(), "adapter");
        assert!(!interceptors(InterceptMode::Adapter, &cfg).unwrap()[0].per_domain());
        assert!(interceptors(InterceptMode::None, &cfg).unwrap().is_empty());
        assert!(interceptors(InterceptMode::Pf, &cfg).is_err());
    }

    #[test]
    fn elevation_check_runs() {
        // The test session may or may not be elevated; the call itself must not fail.
        let _ = is_elevated();
    }
}
