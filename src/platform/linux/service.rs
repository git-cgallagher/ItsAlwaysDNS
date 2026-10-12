//! systemd service installation: binaries in /usr/local/bin, a root unit with automatic
//! restart, and an XDG autostart entry for the tray.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{cmd, parse};
use crate::platform::ServiceOptions;

const UNIT_NAME: &str = "itsalwaysdns.service";
const UNIT_PATH: &str = "/etc/systemd/system/itsalwaysdns.service";
const BIN: &str = "/usr/local/bin/itsalwaysdns";
const TRAY_BIN: &str = "/usr/local/bin/itsalwaysdns-tray";
const AUTOSTART: &str = "/etc/xdg/autostart/itsalwaysdns-tray.desktop";

fn systemctl(args: &[&str]) -> cmd::Output {
    cmd::run_with("systemctl", args, None, Duration::from_secs(60))
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Copies through a temporary file and renames over `dst`, which also works while the old
/// binary is running.
fn install_binary(src: &Path, dst: &str) -> anyhow::Result<bool> {
    if same_file(src, Path::new(dst)) {
        return Ok(false);
    }
    let tmp = format!("{dst}.new");
    std::fs::copy(src, &tmp).map_err(|e| anyhow::anyhow!("cannot copy {} to {tmp}: {e}", src.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, dst).map_err(|e| anyhow::anyhow!("cannot install {dst}: {e}"))?;
    Ok(true)
}

/// Writes `text` to `path` (mode 0644) when it differs; returns whether it changed.
fn write_if_changed(path: &str, text: &str) -> anyhow::Result<bool> {
    if std::fs::read_to_string(path).ok().as_deref() == Some(text) {
        return Ok(false);
    }
    if let Some(dir) = Path::new(path).parent() {
        std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
    }
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, text).map_err(|e| anyhow::anyhow!("cannot write {tmp}: {e}"))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, path).map_err(|e| anyhow::anyhow!("cannot write {path}: {e}"))?;
    Ok(true)
}

pub fn install(opts: &ServiceOptions) -> anyhow::Result<Vec<String>> {
    let mut actions = Vec::new();
    if install_binary(&opts.binary, BIN)? {
        actions.push(format!("installed {BIN}"));
    }
    match &opts.tray_binary {
        Some(tray) => {
            if install_binary(tray, TRAY_BIN)? {
                actions.push(format!("installed {TRAY_BIN}"));
            }
            if write_if_changed(AUTOSTART, &parse::tray_desktop(TRAY_BIN))? {
                actions.push(format!("registered the tray to start at login ({AUTOSTART})"));
            }
        }
        None => {
            if std::fs::remove_file(AUTOSTART).is_ok() {
                actions.push(format!("removed {AUTOSTART}"));
            }
        }
    }
    if !opts.config_path.exists() {
        if let Some(dir) = opts.config_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
        }
        std::fs::write(&opts.config_path, crate::config::EXAMPLE_CONFIG)
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", opts.config_path.display()))?;
        actions.push(format!("wrote example config to {}", opts.config_path.display()));
    } else {
        actions.push(format!("kept existing config {}", opts.config_path.display()));
    }
    let config = opts.config_path.canonicalize().unwrap_or_else(|_| opts.config_path.clone());
    if write_if_changed(UNIT_PATH, &parse::unit_file(BIN, &config.display().to_string()))? {
        actions.push(format!("wrote {UNIT_PATH}"));
    }
    systemctl(&["daemon-reload"]).into_result("systemctl daemon-reload")?;
    systemctl(&["enable", UNIT_NAME]).into_result("systemctl enable itsalwaysdns")?;
    systemctl(&["restart", UNIT_NAME]).into_result("systemctl restart itsalwaysdns")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut state = status();
    while state != "running" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(250));
        state = status();
    }
    if state == "running" {
        actions.push("enabled and started itsalwaysdns.service".into());
    } else {
        actions.push(format!("WARNING: itsalwaysdns.service is {state}; see `journalctl -u itsalwaysdns`"));
    }
    Ok(actions)
}

pub fn uninstall() -> anyhow::Result<Vec<String>> {
    let mut actions = Vec::new();
    if status() != "not installed" {
        let out = systemctl(&["disable", "--now", UNIT_NAME]);
        if out.ok() {
            actions.push("stopped and disabled itsalwaysdns.service".into());
        } else {
            actions.push(format!("WARNING: systemctl disable --now itsalwaysdns: {}", out.stderr.trim()));
        }
    } else {
        actions.push("service was not installed".into());
    }
    if std::fs::remove_file(UNIT_PATH).is_ok() {
        actions.push(format!("removed {UNIT_PATH}"));
        let _ = systemctl(&["daemon-reload"]);
    }
    actions.extend(super::cleanup_all());
    if std::fs::remove_file(AUTOSTART).is_ok() {
        actions.push(format!("removed {AUTOSTART}"));
    }
    if cmd::run("pkill", &["-x", "itsalwaysdns-tray"]).ok() {
        actions.push("closed running tray apps".into());
    }
    for bin in [TRAY_BIN, BIN] {
        if std::fs::remove_file(bin).is_ok() {
            actions.push(format!("removed {bin}"));
        }
    }
    actions.push(format!("kept configuration in {}", crate::platform::paths::config_dir().display()));
    Ok(actions)
}

pub fn status() -> String {
    let load = systemctl(&["show", "-p", "LoadState", "--value", UNIT_NAME]);
    if load.stdout.trim() == "not-found" || (!load.ok() && !Path::new(UNIT_PATH).exists()) {
        return "not installed".into();
    }
    let active = systemctl(&["is-active", UNIT_NAME]);
    match active.stdout.trim() {
        "active" => "running".into(),
        "inactive" => "stopped".into(),
        "activating" | "reloading" => "starting".into(),
        "deactivating" => "stopping".into(),
        "failed" => "failed".into(),
        "" => format!("unknown ({})", active.stderr.trim()),
        other => other.into(),
    }
}
