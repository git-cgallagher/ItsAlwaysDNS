//! Windows service: installation through the Service Control Manager (LocalSystem, automatic
//! start, restart on failure), the tray's per-machine Run entry, and the SCM entry point.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::{cmd, reg};
use crate::platform::ServiceOptions;

pub const SERVICE_NAME: &str = "ItsAlwaysDNS";
const DISPLAY_NAME: &str = "ItsAlwaysDNS";
const DESCRIPTION: &str =
    "Per-domain DNS router: sends selected domains to chosen DNS servers and everything else to the system/VPN DNS.";
const RUN_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "ItsAlwaysDNS Tray";
const EXE_NAME: &str = "itsalwaysdns.exe";
const TRAY_EXE_NAME: &str = "itsalwaysdns-tray.exe";
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;

/// `windows_service::Error` displays only "IO error in winapi call"; include the OS message.
fn svc_err(context: &str, e: windows_service::Error) -> anyhow::Error {
    match &e {
        windows_service::Error::Winapi(io) => anyhow::anyhow!("{context}: {io}"),
        other => anyhow::anyhow!("{context}: {other}"),
    }
}

fn os_code(e: &windows_service::Error) -> Option<i32> {
    match e {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    }
}

pub fn install_dir() -> PathBuf {
    let base =
        std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    base.join("ItsAlwaysDNS")
}

/// Arguments the SCM passes to the installed binary.
pub fn launch_arguments(config: &Path) -> Vec<OsString> {
    vec!["run".into(), "--service".into(), "--config".into(), config.as_os_str().to_owned()]
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Copies `src` to `dst`; a locked destination (running tray) is renamed aside first, which
/// Windows allows for running executables.
fn replace_file(src: &Path, dst: &Path) -> anyhow::Result<bool> {
    if same_file(src, dst) {
        return Ok(false);
    }
    if std::fs::copy(src, dst).is_ok() {
        return Ok(true);
    }
    let old = dst.with_extension("exe.old");
    let _ = std::fs::remove_file(&old);
    std::fs::rename(dst, &old)
        .map_err(|e| anyhow::anyhow!("{} is in use and cannot be replaced: {e}", dst.display()))?;
    std::fs::copy(src, dst).map_err(|e| anyhow::anyhow!("cannot copy {} to {}: {e}", src.display(), dst.display()))?;
    Ok(true)
}

fn wait_for(
    service: &windows_service::service::Service,
    want: ServiceState,
    timeout: Duration,
) -> Option<ServiceState> {
    let deadline = Instant::now() + timeout;
    loop {
        let state = service.query_status().ok().map(|s| s.current_state);
        if state == Some(want) || Instant::now() >= deadline {
            return state;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn stop_and_wait(service: &windows_service::service::Service) -> anyhow::Result<bool> {
    let status = service.query_status().map_err(|e| svc_err("querying service", e))?;
    if status.current_state == ServiceState::Stopped {
        return Ok(false);
    }
    match service.stop() {
        Ok(_) => {}
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_NOT_ACTIVE) => return Ok(false),
        Err(e) => return Err(svc_err("stopping service", e)),
    }
    if wait_for(service, ServiceState::Stopped, Duration::from_secs(30)) != Some(ServiceState::Stopped) {
        anyhow::bail!("service did not stop within 30 s");
    }
    Ok(true)
}

/// Owner-only ACL for the config directory: SYSTEM and Administrators full, Users read
/// (the tray reads the API token). SIDs keep it independent of the display language.
pub fn icacls_args(dir: &Path) -> Vec<String> {
    vec![
        dir.display().to_string(),
        "/inheritance:r".into(),
        "/grant:r".into(),
        "*S-1-5-18:(OI)(CI)F".into(),
        "*S-1-5-32-544:(OI)(CI)F".into(),
        "*S-1-5-32-545:(OI)(CI)RX".into(),
        "/T".into(),
        "/C".into(),
        "/Q".into(),
    ]
}

/// Lets only SYSTEM and Administrators read or change a file.
pub fn restrict_to_admins(file: &Path) -> std::io::Result<()> {
    let target = file.display().to_string();
    let args = [&target, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F", "/Q"];
    let out = cmd::run("icacls", &args);
    if out.ok() { Ok(()) } else { Err(std::io::Error::other(format!("icacls failed: {}", out.stderr.trim()))) }
}

pub fn install(opts: &ServiceOptions) -> anyhow::Result<Vec<String>> {
    let mut actions = Vec::new();
    let dir = install_dir();
    std::fs::create_dir_all(&dir).map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;

    let scm_access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let manager = ServiceManager::local_computer(None::<&str>, scm_access)
        .map_err(|e| svc_err("opening the Service Control Manager (run as Administrator)", e))?;
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::QUERY_CONFIG;
    let existing = match manager.open_service(SERVICE_NAME, access) {
        Ok(s) => Some(s),
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => None,
        Err(e) => return Err(svc_err("opening service", e)),
    };
    if let Some(s) = &existing
        && stop_and_wait(s)?
    {
        actions.push("stopped the running service".to_string());
    }

    let exe = dir.join(EXE_NAME);
    if replace_file(&opts.binary, &exe)? {
        actions.push(format!("copied {} to {}", opts.binary.display(), exe.display()));
    }
    let tray = match &opts.tray_binary {
        Some(src) => {
            let dst = dir.join(TRAY_EXE_NAME);
            if replace_file(src, &dst)? {
                actions.push(format!("copied {} to {}", src.display(), dst.display()));
            }
            Some(dst)
        }
        None => None,
    };

    if !opts.config_path.exists() {
        if let Some(parent) = opts.config_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
        }
        std::fs::write(&opts.config_path, crate::config::EXAMPLE_CONFIG)
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", opts.config_path.display()))?;
        actions.push(format!("wrote example config to {}", opts.config_path.display()));
    } else {
        actions.push(format!("kept existing config {}", opts.config_path.display()));
    }
    // Only our own directory: a custom --config next to other files keeps its permissions.
    let own_dir = crate::platform::paths::config_dir();
    if let Some(cfg_dir) = opts.config_path.parent().filter(|d| same_file(d, &own_dir)) {
        let args = icacls_args(cfg_dir);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = cmd::run("icacls", &refs);
        if out.ok() {
            actions.push(format!("restricted {} to Administrators/SYSTEM (users: read)", cfg_dir.display()));
        } else {
            actions.push(format!(
                "WARNING: could not restrict permissions on {}: {}",
                cfg_dir.display(),
                out.stderr.trim()
            ));
        }
    }

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: launch_arguments(&std::path::absolute(&opts.config_path).unwrap_or(opts.config_path.clone())),
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = match existing {
        Some(s) => {
            s.change_config(&info).map_err(|e| svc_err("updating service", e))?;
            actions.push(format!("updated service {SERVICE_NAME}"));
            s
        }
        None => {
            let s = manager.create_service(&info, access).map_err(|e| svc_err("creating service", e))?;
            actions.push(format!("created service {SERVICE_NAME} (automatic start, LocalSystem)"));
            s
        }
    };
    if let Err(e) = service.set_description(DESCRIPTION) {
        tracing::warn!("{}", svc_err("setting service description", e));
    }
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(2) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) },
        ]),
    };
    match service.update_failure_actions(failure_actions) {
        Ok(()) => {
            let _ = service.set_failure_actions_on_non_crash_failures(true);
            actions.push("configured restart on failure".into());
        }
        Err(e) => actions.push(format!("WARNING: {}", svc_err("setting failure actions", e))),
    }

    service.start(&[] as &[&OsStr]).map_err(|e| svc_err("starting service", e))?;
    match wait_for(&service, ServiceState::Running, Duration::from_secs(20)) {
        Some(ServiceState::Running) => actions.push(format!("started service {SERVICE_NAME}")),
        other => actions.push(format!(
            "WARNING: service is {} after start; see {}",
            other.map(state_name).unwrap_or("unknown"),
            crate::platform::paths::log_dir().join("daemon.log").display()
        )),
    }

    match &tray {
        Some(t) => {
            reg::set_string(RUN_KEY, RUN_VALUE, &format!("\"{}\"", t.display()))
                .map_err(|e| anyhow::anyhow!("cannot register the tray at login: {e}"))?;
            actions.push(format!("registered the tray to start at login for all users ({RUN_VALUE})"));
        }
        None => {
            if reg::delete_value(RUN_KEY, RUN_VALUE).unwrap_or(false) {
                actions.push("removed the tray login entry".into());
            }
        }
    }
    Ok(actions)
}

pub fn uninstall() -> anyhow::Result<Vec<String>> {
    let mut actions = Vec::new();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| svc_err("opening the Service Control Manager (run as Administrator)", e))?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)
    {
        Ok(s) => {
            if stop_and_wait(&s)? {
                actions.push(format!("stopped service {SERVICE_NAME}"));
            }
            s.delete().map_err(|e| svc_err("deleting service", e))?;
            actions.push(format!("deleted service {SERVICE_NAME}"));
        }
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => actions.push("service was not installed".into()),
        Err(e) => return Err(svc_err("opening service", e)),
    }
    actions.extend(super::cleanup_all());
    match reg::delete_value(RUN_KEY, RUN_VALUE) {
        Ok(true) => actions.push("removed the tray login entry".into()),
        Ok(false) => {}
        Err(e) => actions.push(format!("WARNING: cannot remove the tray login entry: {e}")),
    }
    if cmd::run("taskkill", &["/F", "/IM", TRAY_EXE_NAME]).ok() {
        actions.push("closed running tray apps".into());
    }
    let dir = install_dir();
    if dir.exists() {
        let me = std::env::current_exe().ok();
        let mut leftover = Vec::new();
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = entry.path();
            if me.as_deref().is_some_and(|m| same_file(m, &p)) || std::fs::remove_file(&p).is_err() {
                leftover.push(p);
            }
        }
        if leftover.is_empty() && std::fs::remove_dir(&dir).is_ok() {
            actions.push(format!("removed {}", dir.display()));
        } else {
            actions.push(format!("{} is in use; delete it after this command exits", dir.display()));
        }
    }
    actions.push(format!("kept configuration in {}", crate::platform::paths::config_dir().display()));
    Ok(actions)
}

fn state_name(s: ServiceState) -> &'static str {
    match s {
        ServiceState::Running => "running",
        ServiceState::Stopped => "stopped",
        ServiceState::StartPending => "starting",
        ServiceState::StopPending => "stopping",
        ServiceState::Paused => "paused",
        ServiceState::PausePending => "pausing",
        ServiceState::ContinuePending => "resuming",
    }
}

pub fn status() -> String {
    let manager = match ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        Ok(m) => m,
        Err(e) => return format!("unknown ({})", svc_err("SCM", e)),
    };
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
        Ok(s) => match s.query_status() {
            Ok(st) => state_name(st.current_state).into(),
            Err(e) => format!("unknown ({})", svc_err("query", e)),
        },
        Err(e) if os_code(&e) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => "not installed".into(),
        Err(e) => format!("unknown ({})", svc_err("open", e)),
    }
}

/// The registered command line, when installed.
pub fn command_line() -> Option<String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG).ok()?;
    s.query_config().ok().map(|c| c.executable_path.display().to_string())
}

type DaemonMain = fn(watch::Receiver<bool>) -> anyhow::Result<()>;

static DAEMON_MAIN: OnceLock<DaemonMain> = OnceLock::new();

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Runs `daemon_main` under the Windows Service Control Manager. `daemon_main` receives a
/// watch channel that flips to true when the SCM asks the service to stop, and returns when done.
pub fn run_service(daemon_main: DaemonMain) -> anyhow::Result<()> {
    let _ = DAEMON_MAIN.set(daemon_main);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| {
        if os_code(&e) == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            anyhow::anyhow!(
                "`run --service` is for the Service Control Manager; use `itsalwaysdns run` in a console or `Start-Service {SERVICE_NAME}`"
            )
        } else {
            svc_err("service dispatcher", e)
        }
    })
}

fn status_of(state: ServiceState, exit_code: ServiceExitCode, wait_hint: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code,
        checkpoint: 0,
        wait_hint,
        process_id: None,
    }
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = service_body() {
        tracing::error!("service: {e:#}");
    }
}

fn service_body() -> anyhow::Result<()> {
    let (tx, rx) = watch::channel(false);
    let handle_slot: Arc<OnceLock<ServiceStatusHandle>> = Arc::new(OnceLock::new());
    let slot = handle_slot.clone();
    let handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(h) = slot.get() {
                    let _ = h.set_service_status(status_of(
                        ServiceState::StopPending,
                        ServiceExitCode::NO_ERROR,
                        Duration::from_secs(20),
                    ));
                }
                let _ = tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let handle = service_control_handler::register(SERVICE_NAME, handler)
        .map_err(|e| svc_err("registering control handler", e))?;
    let _ = handle_slot.set(handle);
    handle
        .set_service_status(status_of(ServiceState::Running, ServiceExitCode::NO_ERROR, Duration::ZERO))
        .map_err(|e| svc_err("reporting Running", e))?;

    let result = match DAEMON_MAIN.get() {
        Some(main) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| main(rx))) {
            Ok(r) => r,
            Err(_) => Err(anyhow::anyhow!("daemon panicked")),
        },
        None => Err(anyhow::anyhow!("no daemon entry point registered")),
    };
    let exit = match &result {
        Ok(()) => ServiceExitCode::NO_ERROR,
        Err(e) => {
            tracing::error!("daemon stopped with error: {e:#}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    let _ = handle.set_service_status(status_of(ServiceState::Stopped, exit, Duration::ZERO));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_command_parts() {
        let args = launch_arguments(Path::new(r"C:\ProgramData\ItsAlwaysDNS\config.toml"));
        assert_eq!(
            args,
            vec![
                OsString::from("run"),
                "--service".into(),
                "--config".into(),
                r"C:\ProgramData\ItsAlwaysDNS\config.toml".into()
            ]
        );
        assert!(install_dir().ends_with("ItsAlwaysDNS"));
        let acl = icacls_args(Path::new(r"C:\ProgramData\ItsAlwaysDNS"));
        assert_eq!(acl[0], r"C:\ProgramData\ItsAlwaysDNS");
        assert!(acl.contains(&"*S-1-5-32-545:(OI)(CI)RX".to_string()));
    }

    #[test]
    fn status_is_reported() {
        let s = status();
        assert!(
            ["running", "stopped", "not installed", "starting", "stopping"].contains(&s.as_str())
                || s.starts_with("unknown"),
            "{s}"
        );
    }

    #[test]
    fn dispatcher_outside_scm_fails_cleanly() {
        fn never(_: watch::Receiver<bool>) -> anyhow::Result<()> {
            Ok(())
        }
        let err = run_service(never).unwrap_err().to_string();
        assert!(err.contains("Service Control Manager"), "{err}");
    }
}
