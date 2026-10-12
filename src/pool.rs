//! Server pools: an ordered set of upstreams plus a selection strategy.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::config::Strategy;
use crate::health::HealthStore;
use crate::upstream::Upstream;

pub struct Pool {
    pub name: String,
    pub members: Vec<Arc<Upstream>>,
    pub strategy: Strategy,
    rr: AtomicUsize,
}

impl Pool {
    pub fn new(name: String, members: Vec<Arc<Upstream>>, strategy: Strategy) -> Pool {
        Pool { name, members, strategy, rr: AtomicUsize::new(0) }
    }

    /// The order to try members in: healthy ones by strategy, then the rest as a last resort.
    pub fn order(&self, health: &HealthStore) -> Vec<Arc<Upstream>> {
        let (mut healthy, down): (Vec<_>, Vec<_>) = self.members.iter().cloned().partition(|u| health.usable(&u.name));
        match self.strategy {
            Strategy::Failover | Strategy::Race => {}
            Strategy::RoundRobin => {
                if !healthy.is_empty() {
                    let start = self.rr.fetch_add(1, Ordering::Relaxed) % healthy.len();
                    healthy.rotate_left(start);
                }
            }
            Strategy::Random => {
                // Fisher-Yates with the thread RNG.
                for i in (1..healthy.len()).rev() {
                    let j = rand::random_range(0..=i);
                    healthy.swap(i, j);
                }
            }
            Strategy::Fastest => {
                healthy.sort_by(|a, b| {
                    let la = health.avg_ms(&a.name).unwrap_or(f64::MAX);
                    let lb = health.avg_ms(&b.name).unwrap_or(f64::MAX);
                    la.total_cmp(&lb)
                });
            }
        }
        healthy.extend(down);
        healthy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HealthConfig;
    use crate::health::{HealthState, ProbeOutcome};
    use std::time::Duration;

    fn up(name: &str) -> Arc<Upstream> {
        Arc::new(Upstream::plain(name, "192.0.2.1:53".parse().unwrap(), Duration::from_secs(1)))
    }

    fn probe(store: &HealthStore, name: &str, state: HealthState, ms: f64) {
        store.record_probe(
            name,
            &ProbeOutcome {
                state,
                reachable: state != HealthState::Down,
                resolves: true,
                latency_ms: Some(ms),
                detail: String::new(),
                answers: vec![],
            },
        );
    }

    fn names(v: &[Arc<Upstream>]) -> Vec<&str> {
        v.iter().map(|u| u.name.as_str()).collect()
    }

    #[test]
    fn failover_skips_down_members() {
        let store = HealthStore::new(HealthConfig::default());
        probe(&store, "a", HealthState::Down, 0.0);
        let p = Pool::new("p".into(), vec![up("a"), up("b"), up("c")], Strategy::Failover);
        assert_eq!(names(&p.order(&store)), vec!["b", "c", "a"]);
    }

    #[test]
    fn round_robin_rotates() {
        let store = HealthStore::new(HealthConfig::default());
        let p = Pool::new("p".into(), vec![up("a"), up("b")], Strategy::RoundRobin);
        assert_eq!(names(&p.order(&store)), vec!["a", "b"]);
        assert_eq!(names(&p.order(&store)), vec!["b", "a"]);
    }

    #[test]
    fn fastest_sorts_by_latency() {
        let store = HealthStore::new(HealthConfig::default());
        probe(&store, "slow", HealthState::Ok, 80.0);
        probe(&store, "fast", HealthState::Ok, 5.0);
        let p = Pool::new("p".into(), vec![up("slow"), up("fast"), up("new")], Strategy::Fastest);
        assert_eq!(names(&p.order(&store)), vec!["fast", "slow", "new"]);
    }
}
