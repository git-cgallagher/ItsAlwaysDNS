//! Diagnostics report shared by all platforms (`itsalwaysdns doctor`, dashboard "Doctor" tab).

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// What to do about it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSection {
    pub title: String,
    pub findings: Vec<Finding>,
    /// Raw command output collected for support (command line, output).
    pub raw: Vec<(String, String)>,
}

impl DoctorSection {
    pub fn new(title: impl Into<String>) -> DoctorSection {
        DoctorSection { title: title.into(), findings: Vec::new(), raw: Vec::new() }
    }

    pub fn push(&mut self, level: Level, title: impl Into<String>, detail: impl Into<String>, fix: impl Into<String>) {
        self.findings.push(Finding { level, title: title.into(), detail: detail.into(), fix: fix.into() });
    }

    pub fn ok(&mut self, title: impl Into<String>, detail: impl Into<String>) {
        self.push(Level::Ok, title, detail, "");
    }

    pub fn info(&mut self, title: impl Into<String>, detail: impl Into<String>) {
        self.push(Level::Info, title, detail, "");
    }

    pub fn warn(&mut self, title: impl Into<String>, detail: impl Into<String>, fix: impl Into<String>) {
        self.push(Level::Warn, title, detail, fix);
    }

    pub fn fail(&mut self, title: impl Into<String>, detail: impl Into<String>, fix: impl Into<String>) {
        self.push(Level::Fail, title, detail, fix);
    }

    /// Runs a command and records its output in `raw`; returns the output.
    pub fn capture(&mut self, program: &str, args: &[&str]) -> super::cmd::Output {
        let out = super::cmd::run(program, args);
        let mut text = out.stdout.clone();
        if !out.stderr.trim().is_empty() {
            text.push_str("\n[stderr]\n");
            text.push_str(&out.stderr);
        }
        if text.len() > 20_000 {
            text.truncate(20_000);
            text.push_str("\n…(truncated)");
        }
        self.raw.push((format!("{program} {}", args.join(" ")), text));
        out
    }
}

/// Renders sections as plain text for the CLI.
pub fn render_text(sections: &[DoctorSection], verbose: bool) -> String {
    let mut s = String::new();
    for sec in sections {
        s.push_str(&format!("\n== {} ==\n", sec.title));
        for f in &sec.findings {
            let tag = match f.level {
                Level::Ok => "  ok ",
                Level::Info => " info",
                Level::Warn => " WARN",
                Level::Fail => " FAIL",
            };
            s.push_str(&format!("[{tag}] {}\n", f.title));
            if !f.detail.is_empty() {
                for line in f.detail.lines() {
                    s.push_str(&format!("        {line}\n"));
                }
            }
            if !f.fix.is_empty() {
                s.push_str(&format!("        → {}\n", f.fix));
            }
        }
        if verbose {
            for (cmd, out) in &sec.raw {
                s.push_str(&format!("\n$ {cmd}\n{out}\n"));
            }
        }
    }
    s
}
