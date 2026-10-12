//! In-memory ring of recent queries (for the dashboard, tray and `log` command) plus an
//! optional rotating JSON-lines file.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::config::LogConfig;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub client: String,
    pub transport: String,
    pub name: String,
    pub qtype: String,
    /// Server the OS originally sent the query to (pf mode), if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_server: Option<String>,
    pub rule: String,
    /// forward, bypass, block, answer, selftest, error
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub rcode: String,
    pub answers: Vec<String>,
    pub latency_ms: f64,
    pub cached: bool,
    /// The answer did not fit the client's UDP size and was sent truncated (TC set).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct LogQuery {
    /// Only entries with id greater than this.
    #[serde(default)]
    pub after: u64,
    #[serde(default)]
    pub limit: Option<usize>,
    /// Case-insensitive substring over name / rule / upstream / action / rcode / answers.
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub rule: Option<String>,
    /// Hide the ItsAlwaysDNS self-test probes.
    #[serde(default)]
    pub hide_selftest: bool,
}

struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
    max: u64,
}

pub struct QueryLog {
    ring: Mutex<VecDeque<LogEntry>>,
    cap: Mutex<usize>,
    next: AtomicU64,
    file: Mutex<Option<LogFile>>,
}

impl QueryLog {
    pub fn new(cfg: &LogConfig) -> QueryLog {
        let log = QueryLog {
            ring: Mutex::new(VecDeque::with_capacity(cfg.query_log_size.min(100_000))),
            cap: Mutex::new(cfg.query_log_size),
            next: AtomicU64::new(1),
            file: Mutex::new(None),
        };
        log.configure(cfg);
        log
    }

    pub fn configure(&self, cfg: &LogConfig) {
        *self.cap.lock() = cfg.query_log_size.max(10);
        let mut file = self.file.lock();
        let same = file.as_ref().map(|f| Some(&f.path) == cfg.query_log_file.as_ref()).unwrap_or(false);
        if same {
            if let Some(f) = file.as_mut() {
                f.max = cfg.query_log_max_mb.max(1) * 1024 * 1024;
            }
            return;
        }
        *file = cfg.query_log_file.as_ref().and_then(|path| {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            match OpenOptions::new().create(true).append(true).open(path) {
                Ok(f) => {
                    let size = f.metadata().map(|m| m.len()).unwrap_or(0);
                    Some(LogFile { path: path.clone(), file: f, size, max: cfg.query_log_max_mb.max(1) * 1024 * 1024 })
                }
                Err(e) => {
                    tracing::warn!("cannot open query log {}: {e}", path.display());
                    None
                }
            }
        });
    }

    pub fn push(&self, mut entry: LogEntry) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        entry.id = id;
        if let Some(f) = self.file.lock().as_mut()
            && let Ok(mut line) = serde_json::to_vec(&entry)
        {
            line.push(b'\n');
            if f.file.write_all(&line).is_ok() {
                f.size += line.len() as u64;
            }
            if f.size > f.max {
                let rotated = f.path.with_extension("1.jsonl");
                let _ = std::fs::rename(&f.path, &rotated);
                if let Ok(nf) = OpenOptions::new().create(true).append(true).open(&f.path) {
                    f.file = nf;
                    f.size = 0;
                }
            }
        }
        let cap = *self.cap.lock();
        let mut ring = self.ring.lock();
        while ring.len() >= cap {
            ring.pop_front();
        }
        ring.push_back(entry);
        id
    }

    /// Matching entries with id > `after`, oldest first, at most `limit` (the newest ones).
    pub fn query(&self, q: &LogQuery) -> Vec<LogEntry> {
        let needle = q.q.as_ref().map(|s| s.to_ascii_lowercase()).filter(|s| !s.is_empty());
        let limit = q.limit.unwrap_or(500).min(10_000);
        let ring = self.ring.lock();
        let mut out: Vec<LogEntry> = ring
            .iter()
            .rev()
            .filter(|e| e.id > q.after)
            .filter(|e| !(q.hide_selftest && e.action == "selftest"))
            .filter(|e| q.action.as_ref().is_none_or(|a| a.is_empty() || e.action.eq_ignore_ascii_case(a)))
            .filter(|e| q.rule.as_ref().is_none_or(|r| r.is_empty() || e.rule.eq_ignore_ascii_case(r)))
            .filter(|e| needle.as_ref().is_none_or(|n| matches(e, n)))
            .take(limit)
            .cloned()
            .collect();
        out.reverse();
        out
    }

    pub fn clear(&self) {
        self.ring.lock().clear();
    }

    pub fn last_id(&self) -> u64 {
        self.next.load(Ordering::Relaxed).saturating_sub(1)
    }
}

fn matches(e: &LogEntry, needle: &str) -> bool {
    let has = |s: &str| s.to_ascii_lowercase().contains(needle);
    has(&e.name)
        || has(&e.rule)
        || has(&e.action)
        || has(&e.rcode)
        || has(&e.qtype)
        || e.upstream.as_deref().is_some_and(has)
        || e.original_server.as_deref().is_some_and(has)
        || e.answers.iter().any(|a| has(a))
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, action: &str) -> LogEntry {
        LogEntry {
            id: 0,
            ts_ms: now_ms(),
            client: "127.0.0.1:5000".into(),
            transport: "udp".into(),
            name: name.into(),
            qtype: "A".into(),
            original_server: None,
            rule: "Lab".into(),
            action: action.into(),
            upstream: Some("lab".into()),
            upstream_addr: None,
            interface: None,
            rcode: "NOERROR".into(),
            answers: vec!["A 10.1.1.20".into()],
            latency_ms: 1.5,
            cached: false,
            truncated: false,
            error: None,
        }
    }

    #[test]
    fn ring_and_filters() {
        let log = QueryLog::new(&LogConfig { query_log_size: 10, ..Default::default() });
        for i in 0..15 {
            log.push(entry(&format!("h{i}.lab.example"), if i % 2 == 0 { "forward" } else { "selftest" }));
        }
        let all = log.query(&LogQuery::default());
        assert_eq!(all.len(), 10);
        assert_eq!(all.first().unwrap().id, 6);
        assert_eq!(all.last().unwrap().id, 15);
        let after = log.query(&LogQuery { after: 13, ..Default::default() });
        assert_eq!(after.len(), 2);
        let no_self = log.query(&LogQuery { hide_selftest: true, ..Default::default() });
        assert!(no_self.iter().all(|e| e.action == "forward"));
        let found = log.query(&LogQuery { q: Some("H14.LAB".into()), ..Default::default() });
        assert_eq!(found.len(), 1);
        let ans = log.query(&LogQuery { q: Some("10.1.1.20".into()), limit: Some(3), ..Default::default() });
        assert_eq!(ans.len(), 3);
    }

    #[test]
    fn file_log_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q.jsonl");
        let log =
            QueryLog::new(&LogConfig { query_log_file: Some(path.clone()), query_log_max_mb: 1, ..Default::default() });
        log.push(entry("a.example", "forward"));
        let text = std::fs::read_to_string(&path).unwrap();
        let parsed: LogEntry = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(parsed.name, "a.example");
    }
}
