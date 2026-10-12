//! launchd integration: a system LaunchDaemon for the daemon, a LaunchAgent for the menu bar app.

use std::path::{Path, PathBuf};

use crate::platform::cmd::run;
use crate::platform::macos_parse::parse_launchctl_state;
use crate::platform::{ServiceOptions, paths};

pub const DAEMON_LABEL: &str = "com.itsalwaysdns.daemon";
pub const TRAY_LABEL: &str = "com.itsalwaysdns.tray";

fn daemon_plist() -> PathBuf {
    PathBuf::from(format!("/Library/LaunchDaemons/{DAEMON_LABEL}.plist"))
}

fn tray_plist() -> PathBuf {
    PathBuf::from(format!("/Library/LaunchAgents/{TRAY_LABEL}.plist"))
}

fn bin_dir() -> PathBuf {
    paths::config_dir().join("bin")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn plist(label: &str, args: &[&str], extra: &str) -> String {
    let args: String = args.iter().map(|a| format!("    <string>{}</string>\n", xml_escape(a))).collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>RunAtLoad</key>
  <true/>
{extra}</dict>
</plist>
"#
    )
}

/// The console user's uid (for bootstrapping the menu bar agent), if someone is logged in.
fn console_uid() -> Option<u32> {
    let out = run("/usr/bin/stat", &["-f", "%u", "/dev/console"]);
    out.stdout.trim().parse().ok().filter(|uid| *uid != 0)
}

fn install_binary(src: &Path, name: &str) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(bin_dir())?;
    let dst = bin_dir().join(name);
    if src != dst {
        // Copy to a temp name then rename, so a running copy is never half-written.
        let tmp = dst.with_extension("new");
        std::fs::copy(src, &tmp)?;
        std::fs::rename(&tmp, &dst)?;
    }
    run("/usr/bin/xattr", &["-d", "com.apple.quarantine", &dst.to_string_lossy()]);
    Ok(dst)
}

pub fn install(opts: &ServiceOptions) -> anyhow::Result<Vec<String>> {
    let mut actions = Vec::new();
    let daemon_bin = install_binary(&opts.binary, "itsalwaysdns")?;
    actions.push(format!("installed {}", daemon_bin.display()));
    let _ = std::fs::create_dir_all("/usr/local/bin");
    let link = Path::new("/usr/local/bin/itsalwaysdns");
    let _ = std::fs::remove_file(link);
    if std::os::unix::fs::symlink(&daemon_bin, link).is_ok() {
        actions.push("linked /usr/local/bin/itsalwaysdns".into());
    }
    if !opts.config_path.exists() {
        if let Some(d) = opts.config_path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&opts.config_path, crate::config::EXAMPLE_CONFIG)?;
        actions.push(format!("wrote starter config {}", opts.config_path.display()));
    }
    std::fs::create_dir_all(paths::log_dir())?;
    let log = paths::log_dir().join("daemon.log");
    let log = log.to_string_lossy();
    let extra = format!(
        "  <key>KeepAlive</key>\n  <true/>\n  <key>AbandonProcessGroup</key>\n  <true/>\n  <key>ProcessType</key>\n  <string>Interactive</string>\n  <key>StandardOutPath</key>\n  <string>{log}</string>\n  <key>StandardErrorPath</key>\n  <string>{log}</string>\n"
    );
    let cfg = opts.config_path.to_string_lossy();
    std::fs::write(
        daemon_plist(),
        plist(DAEMON_LABEL, &[&daemon_bin.to_string_lossy(), "run", "--config", &cfg], &extra),
    )?;
    run("/bin/launchctl", &["bootout", &format!("system/{DAEMON_LABEL}")]);
    let out = run("/bin/launchctl", &["bootstrap", "system", &daemon_plist().to_string_lossy()]);
    if !out.ok() {
        anyhow::bail!("launchctl bootstrap failed: {}{}", out.stdout, out.stderr);
    }
    actions.push(format!("started LaunchDaemon {DAEMON_LABEL}"));

    if let Some(tray_src) = &opts.tray_binary {
        let tray_bin = install_binary(tray_src, "itsalwaysdns-tray")?;
        let extra = "  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n  <key>LimitLoadToSessionType</key>\n  <string>Aqua</string>\n  <key>ProcessType</key>\n  <string>Interactive</string>\n";
        std::fs::write(tray_plist(), plist(TRAY_LABEL, &[&tray_bin.to_string_lossy()], extra))?;
        actions.push(format!("installed menu bar app (starts at login): {}", tray_bin.display()));
        if let Some(uid) = console_uid() {
            run("/bin/launchctl", &["bootout", &format!("gui/{uid}/{TRAY_LABEL}")]);
            if run("/bin/launchctl", &["bootstrap", &format!("gui/{uid}"), &tray_plist().to_string_lossy()]).ok() {
                actions.push("started the menu bar app".into());
            }
        }
    }
    Ok(actions)
}

pub fn uninstall() -> anyhow::Result<Vec<String>> {
    let mut actions = Vec::new();
    if let Some(uid) = console_uid() {
        run("/bin/launchctl", &["bootout", &format!("gui/{uid}/{TRAY_LABEL}")]);
    }
    if std::fs::remove_file(tray_plist()).is_ok() {
        actions.push("removed the menu bar app LaunchAgent".into());
    }
    if run("/bin/launchctl", &["bootout", &format!("system/{DAEMON_LABEL}")]).ok() {
        actions.push(format!("stopped {DAEMON_LABEL}"));
    }
    if std::fs::remove_file(daemon_plist()).is_ok() {
        actions.push("removed the LaunchDaemon".into());
    }
    actions.extend(super::cleanup_all());
    let _ = std::fs::remove_file("/usr/local/bin/itsalwaysdns");
    if std::fs::remove_dir_all(bin_dir()).is_ok() {
        actions.push(format!("removed {}", bin_dir().display()));
    }
    actions.push(format!("kept configuration in {}", paths::config_dir().display()));
    Ok(actions)
}

pub fn status() -> String {
    let out = run("/bin/launchctl", &["print", &format!("system/{DAEMON_LABEL}")]);
    if !out.ok() {
        return if daemon_plist().exists() { "installed, not loaded".into() } else { "not installed".into() };
    }
    parse_launchctl_state(&out.stdout).unwrap_or_else(|| "loaded".into())
}
