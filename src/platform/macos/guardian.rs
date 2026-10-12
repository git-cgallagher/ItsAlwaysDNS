//! Fail-safe: a tiny child process that removes all DNS redirection if the daemon dies.
//!
//! With pf rules loaded, a dead daemon would black-hole every DNS query on the Mac. The guardian
//! holds the read end of a pipe from the daemon; when the daemon exits for any reason (crash,
//! SIGKILL, normal stop) the pipe hits EOF and the guardian runs `cleanup_all`. It runs in its
//! own session so launchd's process-group cleanup does not take it down with the daemon.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use parking_lot::Mutex;

static GUARDIAN: Mutex<Option<Child>> = Mutex::new(None);

pub fn ensure_running() {
    let mut g = GUARDIAN.lock();
    if let Some(child) = g.as_mut()
        && matches!(child.try_wait(), Ok(None))
    {
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let mut cmd = Command::new(exe);
    cmd.arg("guardian").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    match cmd.spawn() {
        Ok(child) => *g = Some(child),
        Err(e) => tracing::warn!("cannot start the guardian process: {e}"),
    }
}

pub fn is_running() -> bool {
    GUARDIAN.lock().as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
}

/// Entry point of `itsalwaysdns guardian` (hidden subcommand).
pub fn guardian_main() -> anyhow::Result<()> {
    unsafe {
        // Only the daemon's death (EOF on stdin) ends us; launchd's SIGTERM goes to the daemon,
        // which tears down itself, and we then clean up whatever is left.
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 256];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let actions = super::cleanup_all();
    let _ = super::flush_os_cache();
    let log = crate::platform::paths::log_dir().join("guardian.log");
    if !actions.is_empty() {
        let line = format!("{} daemon exited; {}\n", crate::querylog::now_ms(), actions.join("; "));
        let _ = std::fs::OpenOptions::new().create(true).append(true).open(log).and_then(|mut f| {
            use std::io::Write;
            f.write_all(line.as_bytes())
        });
    }
    Ok(())
}
