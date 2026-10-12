//! Running OS tools (pfctl, scutil, PowerShell, resolvectl...) with a timeout.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0) && !self.timed_out
    }

    /// stdout, or a readable error including stderr.
    pub fn into_result(self, what: &str) -> anyhow::Result<String> {
        if self.ok() {
            Ok(self.stdout)
        } else if self.timed_out {
            anyhow::bail!("{what}: timed out")
        } else {
            let msg = if self.stderr.trim().is_empty() { self.stdout.trim() } else { self.stderr.trim() };
            anyhow::bail!(
                "{what} failed ({}): {msg}",
                self.code.map(|c| c.to_string()).unwrap_or_else(|| "signal".into())
            )
        }
    }
}

/// Runs `program args...`, optionally feeding `stdin`, killing it after `timeout`.
pub fn run_with(program: &str, args: &[&str], stdin: Option<&str>, timeout: Duration) -> Output {
    let mut cmd = Command::new(program);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Output {
                code: None,
                stdout: String::new(),
                stderr: format!("cannot run {program}: {e}"),
                timed_out: false,
            };
        }
    };
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let input = input.to_string();
        std::thread::spawn(move || {
            let _ = pipe.write_all(input.as_bytes());
        });
    }
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut s);
        }
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut s);
        }
        s
    });
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                timed_out = true;
                break child.wait().ok();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => break None,
        }
    };
    Output {
        code: status.and_then(|s| s.code()),
        stdout: String::from_utf8_lossy(&out_t.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&err_t.join().unwrap_or_default()).into_owned(),
        timed_out,
    }
}

pub fn run(program: &str, args: &[&str]) -> Output {
    run_with(program, args, None, Duration::from_secs(15))
}

/// Runs a PowerShell script (Windows) without profile, returning its output.
#[cfg(windows)]
pub fn powershell(script: &str) -> Output {
    run_with(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"],
        Some(script),
        Duration::from_secs(30),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_program_reports_error() {
        let out = run("definitely-not-a-real-program-xyz", &[]);
        assert!(!out.ok());
        assert!(out.stderr.contains("cannot run"));
    }

    #[cfg(windows)]
    #[test]
    fn powershell_runs() {
        let out = powershell("Write-Output 'hi'");
        assert!(out.ok(), "{out:?}");
        assert_eq!(out.stdout.trim(), "hi");
    }

    #[test]
    fn timeout_kills() {
        let (p, a): (&str, Vec<&str>) = if cfg!(windows) {
            ("powershell.exe", vec!["-NoProfile", "-Command", "Start-Sleep 5"])
        } else {
            ("sleep", vec!["5"])
        };
        let out = run_with(p, &a, None, Duration::from_millis(300));
        assert!(out.timed_out);
    }
}
