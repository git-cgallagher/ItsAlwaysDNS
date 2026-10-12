//! Per-server health: active probes ("can we reach it, and does it resolve?") plus passive
//! tracking of real queries. Drives pool selection and the tray's per-server status menu.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use serde::Serialize;

use crate::config::HealthConfig;
use crate::dns;
use crate::querylog::now_ms;
use crate::upstream::address::ServerAddress;
use crate::upstream::{Upstream, UpstreamError, net};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum HealthState {
    #[default]
    Unknown,
    /// Reachable and resolving the probe name.
    Ok,
    /// Reachable, but the probe failed (refused, NXDOMAIN, SERVFAIL, TLS error...).
    Degraded,
    /// Not reachable.
    Down,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbePoint {
    pub ts_ms: u64,
    pub state: HealthState,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ServerHealth {
    pub state: HealthState,
    pub reachable: Option<bool>,
    pub resolves: Option<bool>,
    pub latency_ms: Option<f64>,
    /// Smoothed latency of successful exchanges (probes and real queries).
    pub avg_ms: Option<f64>,
    pub last_check_ms: Option<u64>,
    pub last_ok_ms: Option<u64>,
    pub detail: String,
    /// What the probe asks, e.g. "lab.example SOA".
    pub probe: String,
    pub probe_answers: Vec<String>,
    pub queries: u64,
    pub failures: u64,
    pub consecutive_failures: u32,
    pub history: VecDeque<ProbePoint>,
}

/// Result of one active probe.
#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub state: HealthState,
    pub reachable: bool,
    pub resolves: bool,
    pub latency_ms: Option<f64>,
    pub detail: String,
    pub answers: Vec<String>,
}

pub struct HealthStore {
    map: RwLock<HashMap<String, ServerHealth>>,
    cfg: RwLock<HealthConfig>,
}

impl HealthStore {
    pub fn new(cfg: HealthConfig) -> HealthStore {
        HealthStore { map: RwLock::new(HashMap::new()), cfg: RwLock::new(cfg) }
    }

    pub fn configure(&self, cfg: HealthConfig, servers: &[(String, String)]) {
        *self.cfg.write() = cfg;
        let mut map = self.map.write();
        map.retain(|name, _| servers.iter().any(|(n, _)| n == name));
        for (name, probe) in servers {
            let h = map.entry(name.clone()).or_default();
            if &h.probe != probe {
                h.probe = probe.clone();
                h.probe_answers.clear();
            }
        }
    }

    pub fn get(&self, name: &str) -> Option<ServerHealth> {
        self.map.read().get(name).cloned()
    }

    pub fn snapshot(&self) -> HashMap<String, ServerHealth> {
        self.map.read().clone()
    }

    /// Usable for routing: not known to be down.
    pub fn usable(&self, name: &str) -> bool {
        self.map.read().get(name).is_none_or(|h| h.state != HealthState::Down)
    }

    pub fn avg_ms(&self, name: &str) -> Option<f64> {
        self.map.read().get(name).and_then(|h| h.avg_ms)
    }

    pub fn record_probe(&self, name: &str, o: &ProbeOutcome) {
        let history_len = self.cfg.read().history.max(1);
        let mut map = self.map.write();
        let h = map.entry(name.to_string()).or_default();
        let now = now_ms();
        h.state = o.state;
        h.reachable = Some(o.reachable);
        h.resolves = Some(o.resolves);
        h.latency_ms = o.latency_ms;
        h.detail = o.detail.clone();
        h.probe_answers = o.answers.clone();
        h.last_check_ms = Some(now);
        if o.state == HealthState::Ok {
            h.last_ok_ms = Some(now);
            h.consecutive_failures = 0;
        }
        if let (Some(l), true) = (o.latency_ms, o.reachable) {
            h.avg_ms = Some(h.avg_ms.map_or(l, |a| a * 0.7 + l * 0.3));
        }
        h.history.push_back(ProbePoint { ts_ms: now, state: o.state, latency_ms: o.latency_ms });
        while h.history.len() > history_len {
            h.history.pop_front();
        }
    }

    /// Passive tracking from real traffic.
    pub fn record_query(&self, name: &str, result: Result<f64, &UpstreamError>) {
        let threshold = self.cfg.read().failure_threshold.max(1);
        let mut map = self.map.write();
        let h = map.entry(name.to_string()).or_default();
        h.queries += 1;
        match result {
            Ok(ms) => {
                h.consecutive_failures = 0;
                h.avg_ms = Some(h.avg_ms.map_or(ms, |a| a * 0.8 + ms * 0.2));
                if h.state == HealthState::Down || h.state == HealthState::Unknown {
                    h.state = HealthState::Ok;
                    h.reachable = Some(true);
                    h.detail = "answering queries".into();
                }
                h.last_ok_ms = Some(now_ms());
            }
            Err(e) => {
                h.failures += 1;
                h.consecutive_failures += 1;
                if e.is_unreachable() && h.consecutive_failures >= threshold {
                    h.state = HealthState::Down;
                    h.reachable = Some(false);
                    h.detail = format!("{} consecutive queries failed: {e}", h.consecutive_failures);
                }
            }
        }
    }
}

/// Default probe for a server: SOA of the first domain routed to it, else the root NS set.
pub fn default_probe(routed_domain: Option<&str>) -> (String, u16) {
    match routed_domain {
        Some(d) => (d.to_string(), dns::TYPE_SOA),
        None => (String::new(), dns::TYPE_NS),
    }
}

pub fn probe_label(name: &str, qtype: u16) -> String {
    let n = if name.is_empty() { "." } else { name };
    format!("{n} {}", dns::type_name(qtype))
}

/// Runs one probe against `upstream`.
pub async fn probe(upstream: &Upstream, name: &str, qtype: u16) -> ProbeOutcome {
    let raw = match dns::build_query(rand::random(), name, qtype, true, Some(1232)) {
        Ok(r) => r,
        Err(e) => {
            return ProbeOutcome {
                state: HealthState::Down,
                reachable: false,
                resolves: false,
                latency_ms: None,
                detail: format!("bad probe name: {e}"),
                answers: vec![],
            };
        }
    };
    let q = dns::Question { name: name.trim_end_matches('.').to_ascii_lowercase(), qtype, qclass: dns::CLASS_IN };
    let started = Instant::now();
    let result = upstream.exchange(&raw, &q, None).await;
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    let label = probe_label(name, qtype);
    match result {
        Ok(resp) => {
            let info = dns::analyze_response(&resp).unwrap_or_default();
            let (state, resolves, detail) = match info.rcode {
                dns::RCODE_NOERROR if info.answer_count > 0 => (HealthState::Ok, true, format!("resolved {label}")),
                dns::RCODE_NOERROR => (HealthState::Ok, true, format!("answered {label} (no records of that type)")),
                dns::RCODE_NXDOMAIN => {
                    (HealthState::Degraded, false, format!("reachable, but says {label} does not exist (NXDOMAIN)"))
                }
                dns::RCODE_REFUSED => {
                    (HealthState::Degraded, false, format!("reachable, but REFUSED {label} (recursion or ACL?)"))
                }
                dns::RCODE_SERVFAIL => {
                    (HealthState::Degraded, false, format!("reachable, but failed {label} (SERVFAIL)"))
                }
                other => (HealthState::Degraded, false, format!("reachable, answered {}", dns::rcode_name(other))),
            };
            ProbeOutcome { state, reachable: true, resolves, latency_ms: Some(ms), detail, answers: info.answers }
        }
        Err(e) => {
            // A UDP timeout can mean "filtered UDP" rather than "host down": try TCP 53.
            if let (UpstreamError::Timeout(_), ServerAddress::Udp(addr)) = (&e, &upstream.address) {
                let iface = upstream.iface.as_deref().and_then(|s| net::resolve_iface(s).ok());
                if net::tcp_connect(*addr, iface.as_ref(), upstream.timeout.min(Duration::from_millis(1500)))
                    .await
                    .is_ok()
                {
                    return ProbeOutcome {
                        state: HealthState::Degraded,
                        reachable: true,
                        resolves: false,
                        latency_ms: None,
                        detail: format!("UDP query timed out, but TCP port {} is open", addr.port()),
                        answers: vec![],
                    };
                }
            }
            let reachable = !e.is_unreachable() && !matches!(e, UpstreamError::Config(_));
            ProbeOutcome {
                state: if reachable { HealthState::Degraded } else { HealthState::Down },
                reachable,
                resolves: false,
                latency_ms: None,
                detail: e.to_string(),
                answers: vec![],
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(state: HealthState) -> ProbeOutcome {
        ProbeOutcome {
            state,
            reachable: state != HealthState::Down,
            resolves: state == HealthState::Ok,
            latency_ms: Some(5.0),
            detail: String::new(),
            answers: vec![],
        }
    }

    #[test]
    fn passive_failures_mark_down_and_success_recovers() {
        let store = HealthStore::new(HealthConfig { failure_threshold: 2, ..Default::default() });
        store.record_probe("lab", &outcome(HealthState::Ok));
        assert!(store.usable("lab"));
        let err = UpstreamError::Timeout(2000);
        store.record_query("lab", Err(&err));
        assert!(store.usable("lab"));
        store.record_query("lab", Err(&err));
        assert!(!store.usable("lab"));
        store.record_query("lab", Ok(3.0));
        assert!(store.usable("lab"));
        assert_eq!(store.get("lab").unwrap().queries, 3);
    }

    #[test]
    fn history_is_bounded() {
        let store = HealthStore::new(HealthConfig { history: 3, ..Default::default() });
        for _ in 0..10 {
            store.record_probe("x", &outcome(HealthState::Degraded));
        }
        assert_eq!(store.get("x").unwrap().history.len(), 3);
    }

    #[test]
    fn labels() {
        assert_eq!(probe_label("", dns::TYPE_NS), ". NS");
        assert_eq!(probe_label("lab.example", dns::TYPE_SOA), "lab.example SOA");
    }
}
