//! TTL-respecting response cache. Entries hold the upstream bytes; TTLs are aged on the way out.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;
use serde::Serialize;

use crate::config::CacheConfig;
use crate::dns::{self, ResponseInfo};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub do_bit: bool,
    /// Routing decision (rule index, or u32::MAX for the default rule) so a rule change never
    /// serves an answer obtained through a different route.
    pub route: u32,
    /// For bypassed queries: the server the OS originally asked.
    pub via: Option<IpAddr>,
}

struct Entry {
    resp: Vec<u8>,
    ttl_offsets: Vec<usize>,
    stored: Instant,
    ttl: u32,
}

#[derive(Debug, Clone, Copy, Serialize, Default)]
pub struct CacheStats {
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

pub struct Cache {
    map: Mutex<HashMap<CacheKey, Entry>>,
    cfg: Mutex<CacheConfig>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache {
    pub fn new(cfg: CacheConfig) -> Cache {
        Cache {
            map: Mutex::new(HashMap::new()),
            cfg: Mutex::new(cfg),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn configure(&self, cfg: CacheConfig) {
        *self.cfg.lock() = cfg;
    }

    pub fn enabled(&self) -> bool {
        self.cfg.lock().enabled
    }

    /// Returns a copy of the cached response with `client_id` and aged TTLs.
    pub fn get(&self, key: &CacheKey, client_id: u16) -> Option<Vec<u8>> {
        let mut map = self.map.lock();
        let Some(e) = map.get(key) else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let age = e.stored.elapsed().as_secs() as u32;
        if age >= e.ttl {
            map.remove(key);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut resp = e.resp.clone();
        dns::set_id(&mut resp, client_id);
        dns::rewrite_ttls(&mut resp, &e.ttl_offsets, |t| t.saturating_sub(age));
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(resp)
    }

    /// Caches `resp` if it is cacheable. `info` must describe `resp`.
    pub fn put(&self, key: CacheKey, resp: &[u8], info: &ResponseInfo) {
        let cfg = self.cfg.lock().clone();
        if !cfg.enabled || info.truncated {
            return;
        }
        let ttl = match info.rcode {
            dns::RCODE_NOERROR if info.answer_count > 0 => {
                let t = info.min_ttl.unwrap_or(0).max(cfg.min_ttl);
                if cfg.max_ttl > 0 { t.min(cfg.max_ttl) } else { t }
            }
            dns::RCODE_NOERROR | dns::RCODE_NXDOMAIN => info.negative_ttl.unwrap_or(30).min(cfg.negative_ttl),
            _ => 0,
        };
        if ttl == 0 {
            return;
        }
        let mut map = self.map.lock();
        if map.len() >= cfg.max_entries.max(1) {
            map.retain(|_, e| e.stored.elapsed().as_secs() < e.ttl as u64);
            if map.len() >= cfg.max_entries.max(1) {
                // Drop the oldest tenth.
                let mut ages: Vec<(Instant, CacheKey)> = map.iter().map(|(k, e)| (e.stored, k.clone())).collect();
                ages.sort_by_key(|(t, _)| *t);
                for (_, k) in ages.into_iter().take(cfg.max_entries / 10 + 1) {
                    map.remove(&k);
                }
            }
        }
        map.insert(
            key,
            Entry { resp: resp.to_vec(), ttl_offsets: info.ttl_offsets.clone(), stored: Instant::now(), ttl },
        );
    }

    pub fn flush(&self) {
        self.map.lock().clear();
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.map.lock().len(),
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{RData, build_query, build_response, parse_query};

    fn key(name: &str) -> CacheKey {
        CacheKey { name: name.into(), qtype: 1, qclass: 1, do_bit: false, route: 0, via: None }
    }

    #[test]
    fn hit_rewrites_id_and_respects_disable() {
        let cache = Cache::new(CacheConfig::default());
        let raw = build_query(1, "a.example", dns::TYPE_A, true, None).unwrap();
        let q = parse_query(&raw).unwrap();
        let resp = build_response(&raw, &q, 0, &[RData::A("10.0.0.1".parse().unwrap())], 300, false);
        let info = dns::analyze_response(&resp).unwrap();
        cache.put(key("a.example"), &resp, &info);
        let hit = cache.get(&key("a.example"), 0xbeef).unwrap();
        assert_eq!(dns::id(&hit), Some(0xbeef));
        assert_eq!(dns::analyze_response(&hit).unwrap().min_ttl, Some(300));
        assert!(cache.get(&key("b.example"), 1).is_none());
        assert_eq!(cache.stats().hits, 1);

        cache.configure(CacheConfig { enabled: false, ..Default::default() });
        cache.flush();
        cache.put(key("a.example"), &resp, &info);
        assert!(cache.get(&key("a.example"), 1).is_none());
    }

    #[test]
    fn ttl_clamps_and_uncacheable() {
        let cache = Cache::new(CacheConfig { max_ttl: 10, ..Default::default() });
        let raw = build_query(1, "a.example", dns::TYPE_A, true, None).unwrap();
        let q = parse_query(&raw).unwrap();
        let servfail = build_response(&raw, &q, dns::RCODE_SERVFAIL, &[], 0, false);
        cache.put(key("s"), &servfail, &dns::analyze_response(&servfail).unwrap());
        assert!(cache.get(&key("s"), 1).is_none());
        let zero = build_response(&raw, &q, 0, &[RData::A("10.0.0.1".parse().unwrap())], 0, false);
        cache.put(key("z"), &zero, &dns::analyze_response(&zero).unwrap());
        assert!(cache.get(&key("z"), 1).is_none());
        let long = build_response(&raw, &q, 0, &[RData::A("10.0.0.1".parse().unwrap())], 9999, false);
        cache.put(key("l"), &long, &dns::analyze_response(&long).unwrap());
        assert!(cache.get(&key("l"), 1).is_some());
    }

    #[test]
    fn eviction_bounds_size() {
        let cache = Cache::new(CacheConfig { max_entries: 20, ..Default::default() });
        let raw = build_query(1, "a.example", dns::TYPE_A, true, None).unwrap();
        let q = parse_query(&raw).unwrap();
        let resp = build_response(&raw, &q, 0, &[RData::A("10.0.0.1".parse().unwrap())], 300, false);
        let info = dns::analyze_response(&resp).unwrap();
        for i in 0..100 {
            cache.put(key(&format!("n{i}")), &resp, &info);
        }
        assert!(cache.stats().entries <= 20);
    }
}
