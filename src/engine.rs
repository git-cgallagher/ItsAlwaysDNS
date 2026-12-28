//! The routing engine: compiles a [`Config`] into rules and targets, and answers queries.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use serde::Serialize;

use crate::cache::{Cache, CacheKey};
use crate::config::{Action, BlockMode, Config, RuleCondition, Strategy};
use crate::dns::{self, Query, RData};
use crate::guard::{self, InFlight, Suspension};
use crate::health::{self, HealthStore};
use crate::netstate::NetSnapshot;
use crate::pool::Pool;
use crate::proxyproto::ProxyHeader;
use crate::querylog::{LogEntry, QueryLog, now_ms};
use crate::rules::{self, Pattern, RuleSet};
use crate::upstream::{Upstream, UpstreamError};

/// Canary domain answered locally; the self-test resolves `<nonce>.SELFTEST_SUFFIX` through the
/// OS resolver to prove interception works end to end.
pub const SELFTEST_SUFFIX: &str = "selftest.itsalwaysdns.internal";
pub const SELFTEST_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 153);
const DDR_NAME: &str = "_dns.resolver.arpa";

/// Where a forward rule sends queries.
pub enum Target {
    Server(Arc<Upstream>),
    Pool(Arc<Pool>),
    /// The DNS servers configured on the rule's interface (or the default interface).
    InterfaceDefault,
    /// Bypass: whatever server the OS chose, else the system resolvers.
    System,
}

impl Target {
    pub fn describe(&self) -> String {
        match self {
            Target::Server(u) => format!("{} ({})", u.name, u.display()),
            Target::Pool(p) => format!("pool {} ({:?})", p.name, p.strategy).to_lowercase(),
            Target::InterfaceDefault => "interface default DNS".into(),
            Target::System => "system (bypass)".into(),
        }
    }
}

pub struct CompiledRule {
    pub name: String,
    pub action: Action,
    pub target: Option<Target>,
    pub interface: Option<String>,
    pub when: RuleCondition,
    pub answers: Vec<RData>,
    pub block_mode: BlockMode,
    pub ttl: u32,
    pub cache: bool,
    pub reject_unsigned: bool,
}

pub struct Engine {
    pub config: Arc<Config>,
    pub rules: RuleSet,
    pub compiled: Vec<CompiledRule>,
    pub default_rule: CompiledRule,
    pub servers: Vec<Arc<Upstream>>,
    pub by_name: HashMap<String, Arc<Upstream>>,
    pub pools: Vec<Arc<Pool>>,
    pub pool_by_name: HashMap<String, Arc<Pool>>,
    /// Health probe per server name: (qname, qtype).
    pub probes: HashMap<String, (String, u16)>,
    /// Domains that must reach the daemon in per-domain interception modes.
    pub routed_domains: Vec<String>,
    /// Some rule (or the default rule) needs every query, not just routed domains.
    pub needs_full_capture: bool,
    pub warnings: Vec<String>,
}

impl Engine {
    pub fn build(config: Config) -> anyhow::Result<Engine> {
        let errors = config.validate();
        if !errors.is_empty() {
            anyhow::bail!("invalid configuration:\n  - {}", errors.join("\n  - "));
        }
        let mut warnings = Vec::new();
        let timeout = Duration::from_millis(config.defaults.timeout_ms.max(100));
        let mut servers = Vec::new();
        let mut by_name = HashMap::new();
        for s in config.servers.iter().filter(|s| s.enabled) {
            let up =
                Arc::new(Upstream::from_config(s, timeout).map_err(|e| anyhow::anyhow!("server '{}': {e}", s.name))?);
            by_name.insert(s.name.to_ascii_lowercase(), up.clone());
            servers.push(up);
        }
        let mut pools = Vec::new();
        let mut pool_by_name = HashMap::new();
        for p in &config.pools {
            let members: Vec<_> =
                p.servers.iter().filter_map(|m| by_name.get(&m.to_ascii_lowercase()).cloned()).collect();
            if members.is_empty() {
                warnings.push(format!("pool '{}' has no enabled servers", p.name));
                continue;
            }
            let pool = Arc::new(Pool::new(p.name.clone(), members, p.strategy));
            pool_by_name.insert(p.name.to_ascii_lowercase(), pool.clone());
            pools.push(pool);
        }
        let resolve_target = |t: &str| -> Option<Target> {
            match t.to_ascii_lowercase().as_str() {
                "system" => Some(Target::System),
                "default" => Some(Target::InterfaceDefault),
                other => by_name
                    .get(other)
                    .cloned()
                    .map(Target::Server)
                    .or_else(|| pool_by_name.get(other).cloned().map(Target::Pool)),
            }
        };

        let mut extra = HashMap::new();
        for (i, r) in config.rules.iter().enumerate() {
            for f in &r.domain_files {
                match rules::read_pattern_file(f) {
                    Ok(list) => extra.entry(i).or_insert_with(Vec::new).extend(list),
                    Err(e) => warnings.push(format!("rule {}: cannot read {}: {e}", r.display_name(i), f.display())),
                }
            }
        }
        let ruleset = RuleSet::build(&config.rules, &extra).map_err(|e| anyhow::anyhow!(e))?;

        let mut compiled = Vec::new();
        let mut routed = std::collections::BTreeSet::new();
        let mut needs_full_capture = false;
        let mut probes_from_rules: HashMap<String, String> = HashMap::new();
        for (i, r) in config.rules.iter().enumerate() {
            let name = r.display_name(i);
            let target = match r.action {
                Action::Forward => {
                    let t = r.target.as_deref().and_then(resolve_target);
                    if t.is_none() {
                        warnings.push(format!(
                            "rule {name}: target '{}' is disabled or missing; rule skipped",
                            r.target.as_deref().unwrap_or("")
                        ));
                    }
                    t
                }
                Action::System => Some(Target::System),
                _ => None,
            };
            if r.action != Action::System && r.enabled {
                let patterns = r.domains.iter().chain(extra.get(&i).into_iter().flatten());
                for p in patterns.flat_map(|p| rules::split_patterns(p)) {
                    if let Ok(pat) = Pattern::parse(p) {
                        match pat.routing_domain() {
                            Some(d) => {
                                routed.insert(d.to_string());
                            }
                            None => needs_full_capture = true,
                        }
                    }
                }
            }
            // Derive health probes: the first domain routed to each server.
            if let (Some(t), Some(first)) = (
                &target,
                r.domains
                    .iter()
                    .flat_map(|d| rules::split_patterns(d))
                    .find_map(|d| Pattern::parse(d).ok().and_then(|p| p.routing_domain().map(str::to_string))),
            ) {
                let members: Vec<String> = match t {
                    Target::Server(u) => vec![u.name.clone()],
                    Target::Pool(p) => p.members.iter().map(|m| m.name.clone()).collect(),
                    _ => vec![],
                };
                for m in members {
                    probes_from_rules.entry(m).or_insert_with(|| first.clone());
                }
            }
            compiled.push(CompiledRule {
                name,
                action: r.action,
                target,
                interface: r.interface.clone(),
                when: r.when.clone(),
                answers: r.answers.iter().filter_map(|a| RData::parse(a).ok()).collect(),
                block_mode: r.block_mode.unwrap_or(config.defaults.block_mode),
                ttl: r.ttl.unwrap_or(config.defaults.answer_ttl),
                cache: r.cache,
                reject_unsigned: r.reject_unsigned,
            });
        }

        let fallback = config.defaults.fallback.to_ascii_lowercase();
        let default_rule = CompiledRule {
            name: "Default".into(),
            action: match fallback.as_str() {
                "block" => Action::Block,
                "system" => Action::System,
                _ => Action::Forward,
            },
            target: if fallback == "block" { None } else { resolve_target(&fallback) },
            interface: None,
            when: RuleCondition::default(),
            answers: vec![],
            block_mode: config.defaults.block_mode,
            ttl: config.defaults.answer_ttl,
            cache: true,
            reject_unsigned: false,
        };
        if default_rule.action != Action::System {
            needs_full_capture = true;
        }

        let mut probes = HashMap::new();
        for s in config.servers.iter().filter(|s| s.enabled) {
            let probe = match &s.probe {
                Some(p) => crate::config::parse_probe(p).unwrap_or_else(|_| health::default_probe(None)),
                None => health::default_probe(probes_from_rules.get(&s.name).map(String::as_str)),
            };
            probes.insert(s.name.clone(), probe);
        }

        routed.insert(SELFTEST_SUFFIX.to_string());
        Ok(Engine {
            config: Arc::new(config),
            rules: ruleset,
            compiled,
            default_rule,
            servers,
            by_name,
            pools,
            pool_by_name,
            probes,
            routed_domains: routed.into_iter().collect(),
            needs_full_capture,
            warnings,
        })
    }

    /// Whether rule `i` is active given the network state (conditions, bound interface).
    pub fn rule_active(&self, i: usize, snap: &NetSnapshot) -> bool {
        self.rule_inactive_reason(i, snap).is_none()
    }

    /// Why rule `i` is currently skipped, or None when it is active.
    pub fn rule_inactive_reason(&self, i: usize, snap: &NetSnapshot) -> Option<String> {
        let r = &self.compiled[i];
        if !self.config.rules[i].enabled {
            return Some("disabled".into());
        }
        if r.action == Action::Forward && r.target.is_none() {
            return Some("target server or pool is disabled or missing".into());
        }
        if let Some(glob) = &r.when.interface
            && !snap.interface_up(glob)
        {
            return Some(format!("no interface matching '{glob}' is up"));
        }
        if let Some(suffix) = &r.when.dns_suffix
            && !snap.has_dns_suffix(suffix)
        {
            return Some(format!("no network has DNS suffix '{suffix}'"));
        }
        if let Some(ssid) = &r.when.ssid
            && snap.ssid().is_none_or(|s| s != ssid)
        {
            return Some(format!("not connected to Wi-Fi '{ssid}'"));
        }
        if let Some(iface) = &r.interface
            && self.config.defaults.skip_rules_when_interface_down
            && !snap.is_up_or_unknown(iface)
        {
            return Some(format!("interface '{iface}' is down"));
        }
        None
    }

    /// Picks the rule for `q`: (index, rule); index None means the default rule.
    pub fn select(&self, q: &Query, snap: &NetSnapshot) -> (Option<usize>, &CompiledRule) {
        match self.rules.find_with(&q.question.name, q.question.qtype, |i| self.rule_active(i, snap)) {
            Some(i) => (Some(i), &self.compiled[i]),
            None => (None, &self.default_rule),
        }
    }

    /// Human-readable effective behavior of a rule (dashboard / tray hints).
    pub fn describe_rule(&self, r: &CompiledRule) -> String {
        let via = r.interface.as_ref().map(|i| format!(" via {i}")).unwrap_or_default();
        match r.action {
            Action::Forward => match &r.target {
                Some(t) => format!("resolve with {}{via}", t.describe()),
                None => "inactive (target missing or disabled)".into(),
            },
            Action::System => "bypass: let the query continue to the server the OS chose".into(),
            Action::Block => format!("block ({:?})", r.block_mode).to_lowercase(),
            Action::Answer => {
                format!("answer locally: {}", r.answers.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "))
            }
        }
    }
}

/// Looks up where a redirected query was originally headed (pf DIOCNATLOOK).
pub trait OriginalDst: Send + Sync {
    fn lookup(&self, client: SocketAddr, local: SocketAddr, tcp: bool) -> Option<SocketAddr>;
}

#[derive(Debug, Clone)]
pub struct QueryContext {
    pub client: SocketAddr,
    pub local: SocketAddr,
    pub tcp: bool,
    /// Set when the query came from the DNS-proxy extension, which says where it was headed.
    pub proxy: Option<ProxyHeader>,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub total: AtomicU64,
    pub forwarded: AtomicU64,
    pub bypassed: AtomicU64,
    pub blocked: AtomicU64,
    pub answered: AtomicU64,
    pub cached: AtomicU64,
    pub failed: AtomicU64,
    pub selftest: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StatsSnapshot {
    pub total: u64,
    pub forwarded: u64,
    pub bypassed: u64,
    pub blocked: u64,
    pub answered: u64,
    pub cached: u64,
    pub failed: u64,
    pub selftest: u64,
}

impl Stats {
    pub fn snapshot(&self) -> StatsSnapshot {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        StatsSnapshot {
            total: g(&self.total),
            forwarded: g(&self.forwarded),
            bypassed: g(&self.bypassed),
            blocked: g(&self.blocked),
            answered: g(&self.answered),
            cached: g(&self.cached),
            failed: g(&self.failed),
            selftest: g(&self.selftest),
        }
    }
}

/// Status of one interception layer (e.g. "pf", "supplemental").
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct LayerStatus {
    pub name: String,
    pub active: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct InterceptionStatus {
    pub mode: String,
    pub layers: Vec<LayerStatus>,
    /// End-to-end check: did a canary name resolved through the OS resolver reach us?
    pub selftest_ok: Option<bool>,
    pub selftest_ms: Option<u64>,
    pub selftest_detail: String,
    pub paused: bool,
    /// Epoch ms when a timed pause ends.
    pub paused_until_ms: Option<u64>,
    pub warnings: Vec<String>,
}

/// Shared daemon state: the current engine plus everything that survives config reloads.
pub struct Runtime {
    engine: RwLock<Arc<Engine>>,
    pub cache: Cache,
    pub log: QueryLog,
    pub health: HealthStore,
    pub stats: Stats,
    net: RwLock<Arc<NetSnapshot>>,
    pub status: RwLock<InterceptionStatus>,
    original_dst: RwLock<Option<Arc<dyn OriginalDst>>>,
    /// Pause end (epoch ms); u64::MAX = until resumed.
    paused_until: Mutex<Option<u64>>,
    pub listen: RwLock<Vec<SocketAddr>>,
    pub started: Instant,
    selftest_hits: Mutex<Vec<(String, u64)>>,
    /// Outstanding upstream queries (loop/amplification guard).
    pub inflight: InFlight,
    /// While set, the daemon keeps its capture layer (pf) removed.
    pub capture_suspension: Suspension,
    /// Hijack probes that came back to our own listener.
    pub probe_echoes: AtomicU64,
}

impl Runtime {
    pub fn new(engine: Engine) -> Arc<Runtime> {
        let cfg = engine.config.clone();
        let rt = Arc::new(Runtime {
            cache: Cache::new(cfg.cache.clone()),
            log: QueryLog::new(&cfg.log),
            health: HealthStore::new(cfg.health.clone()),
            stats: Stats::default(),
            net: RwLock::new(Arc::new(NetSnapshot::default())),
            status: RwLock::new(InterceptionStatus::default()),
            original_dst: RwLock::new(None),
            paused_until: Mutex::new(None),
            listen: RwLock::new(cfg.listen.addresses.clone()),
            started: Instant::now(),
            selftest_hits: Mutex::new(Vec::new()),
            inflight: InFlight::default(),
            capture_suspension: Suspension::default(),
            probe_echoes: AtomicU64::new(0),
            engine: RwLock::new(Arc::new(engine)),
        });
        rt.sync_health();
        rt
    }

    pub fn engine(&self) -> Arc<Engine> {
        self.engine.read().clone()
    }

    pub fn config(&self) -> Arc<Config> {
        self.engine().config.clone()
    }

    /// Swaps in a new engine (config reload).
    pub fn install(&self, engine: Engine) {
        let cfg = engine.config.clone();
        *self.engine.write() = Arc::new(engine);
        self.cache.configure(cfg.cache.clone());
        self.cache.flush();
        self.log.configure(&cfg.log);
        self.sync_health();
    }

    fn sync_health(&self) {
        let engine = self.engine();
        let servers: Vec<(String, String)> = engine
            .servers
            .iter()
            .map(|u| {
                let (n, t) = engine.probes.get(&u.name).cloned().unwrap_or_else(|| health::default_probe(None));
                (u.name.clone(), health::probe_label(&n, t))
            })
            .collect();
        self.health.configure(engine.config.health.clone(), &servers);
    }

    pub fn net(&self) -> Arc<NetSnapshot> {
        self.net.read().clone()
    }

    pub fn set_net(&self, snap: NetSnapshot) {
        *self.net.write() = Arc::new(snap);
    }

    pub fn set_original_dst(&self, o: Option<Arc<dyn OriginalDst>>) {
        *self.original_dst.write() = o;
    }

    pub fn pause(&self, until_ms: Option<u64>) {
        *self.paused_until.lock() = Some(until_ms.unwrap_or(u64::MAX));
    }

    pub fn resume(&self) {
        *self.paused_until.lock() = None;
    }

    /// Returns (paused, until) and clears an expired timed pause.
    pub fn pause_state(&self) -> (bool, Option<u64>) {
        let mut p = self.paused_until.lock();
        match *p {
            Some(t) if t != u64::MAX && now_ms() >= t => {
                *p = None;
                (false, None)
            }
            Some(u64::MAX) => (true, None),
            Some(t) => (true, Some(t)),
            None => (false, None),
        }
    }

    pub fn selftest_seen(&self, nonce: &str) -> bool {
        self.selftest_hits.lock().iter().any(|(n, _)| n == nonce)
    }

    fn is_own_listener(&self, addr: &SocketAddr) -> bool {
        self.listen.read().iter().any(|l| l == addr || (l.port() == addr.port() && addr.ip().is_loopback()))
    }

    /// Answers one DNS message. Returns None when nothing should be sent (drop).
    pub async fn handle(&self, raw: &[u8], ctx: &QueryContext) -> Option<Vec<u8>> {
        let started = Instant::now();
        self.stats.total.fetch_add(1, Ordering::Relaxed);
        let q = match dns::parse_query(raw) {
            Ok(q) => q,
            Err(_) => return dns::formerr(raw),
        };
        let engine = self.engine();
        let original = match &ctx.proxy {
            Some(p) => p.original,
            None => self.original_dst.read().clone().and_then(|o| o.lookup(ctx.client, ctx.local, ctx.tcp)),
        }
        .filter(|a| !self.is_own_listener(a));
        let mut entry = LogEntry {
            id: 0,
            ts_ms: now_ms(),
            client: match &ctx.proxy {
                Some(p) if p.pid != 0 => format!("pid {} (dns-proxy)", p.pid),
                Some(_) => "dns-proxy".into(),
                None => ctx.client.to_string(),
            },
            transport: if ctx.tcp { "tcp" } else { "udp" }.into(),
            name: if q.question.name.is_empty() { ".".into() } else { q.question.name.clone() },
            qtype: dns::type_name(q.question.qtype),
            original_server: original.map(|a| a.to_string()),
            rule: String::new(),
            action: String::new(),
            upstream: None,
            upstream_addr: None,
            interface: None,
            rcode: String::new(),
            answers: vec![],
            latency_ms: 0.0,
            cached: false,
            truncated: false,
            error: None,
        };
        let name = q.question.name.as_str();

        // The extension relays every port-53 socket, ours included. If it fails to recognise the
        // daemon's own upstream query and hands it back, refuse it rather than loop forever.
        if ctx.proxy.is_some_and(|p| p.pid == std::process::id()) {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(
                "dns-proxy loop: the extension sent our own upstream query for {name} back; \
                 add the daemon's code-signing identifier to its bypass list"
            );
            let resp = dns::build_response(raw, &q, dns::RCODE_REFUSED, &[], 0, false);
            entry.rule = "Loop guard".into();
            entry.action = "block".into();
            entry.error = Some("the DNS proxy extension relayed the daemon's own upstream query".into());
            return Some(self.finish(entry, &q, ctx, resp, started));
        }

        // Our own hijack probe, handed back to us by something that intercepts port 53.
        if guard::is_probe_name(name) {
            self.probe_echoes.fetch_add(1, Ordering::Relaxed);
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            let resp = dns::build_response(raw, &q, dns::RCODE_REFUSED, &[], 0, false);
            entry.rule = "Hijack probe".into();
            entry.action = "block".into();
            entry.error = Some("the daemon's own probe came back: port 53 is intercepted".into());
            return Some(self.finish(entry, &q, ctx, resp, started));
        }

        if name == SELFTEST_SUFFIX || name.ends_with(&format!(".{SELFTEST_SUFFIX}")) {
            self.stats.selftest.fetch_add(1, Ordering::Relaxed);
            let nonce = name.split('.').next().unwrap_or("").to_string();
            {
                let mut hits = self.selftest_hits.lock();
                hits.push((nonce, now_ms()));
                let excess = hits.len().saturating_sub(32);
                hits.drain(..excess);
            }
            let answers: &[RData] = if q.question.qtype == dns::TYPE_A { &[RData::A(SELFTEST_ADDR)] } else { &[] };
            let resp = dns::build_response(raw, &q, dns::RCODE_NOERROR, answers, 0, true);
            entry.rule = "Self-test".into();
            entry.action = "selftest".into();
            return Some(self.finish(entry, &q, ctx, resp, started));
        }

        if engine.config.defaults.block_ddr && (name == DDR_NAME || name.ends_with(&format!(".{DDR_NAME}"))) {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            let resp = dns::build_response(raw, &q, dns::RCODE_NOERROR, &[], 300, true);
            entry.rule = "Encrypted DNS discovery (DDR)".into();
            entry.action = "block".into();
            return Some(self.finish(entry, &q, ctx, resp, started));
        }

        let snap = self.net();
        let (paused, _) = self.pause_state();
        let bypass_all;
        let (idx, rule) = if paused {
            bypass_all = CompiledRule {
                name: "Paused".into(),
                action: Action::System,
                target: Some(Target::System),
                interface: None,
                when: RuleCondition::default(),
                answers: vec![],
                block_mode: BlockMode::Nxdomain,
                ttl: 0,
                cache: false,
                reject_unsigned: false,
            };
            (None, &bypass_all)
        } else {
            engine.select(&q, &snap)
        };
        entry.rule = rule.name.clone();

        match rule.action {
            Action::Block => {
                self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                entry.action = "block".into();
                let resp = block_response(raw, &q, rule.block_mode, rule.ttl);
                match resp {
                    Some(resp) => Some(self.finish(entry, &q, ctx, resp, started)),
                    None => {
                        entry.rcode = "(dropped)".into();
                        entry.latency_ms = ms_since(started);
                        self.log.push(entry);
                        None
                    }
                }
            }
            Action::Answer => {
                self.stats.answered.fetch_add(1, Ordering::Relaxed);
                entry.action = "answer".into();
                let answers: Vec<RData> = rule
                    .answers
                    .iter()
                    .filter(|a| match (q.question.qtype, a) {
                        (dns::TYPE_ANY, _) => true,
                        (dns::TYPE_A, RData::A(_) | RData::Cname(_)) => true,
                        (dns::TYPE_AAAA, RData::Aaaa(_) | RData::Cname(_)) => true,
                        (t, other) => other.rtype() == t,
                    })
                    .cloned()
                    .collect();
                let resp = dns::build_response(raw, &q, dns::RCODE_NOERROR, &answers, rule.ttl, true);
                Some(self.finish(entry, &q, ctx, resp, started))
            }
            Action::Forward | Action::System => {
                let bypass = rule.action == Action::System || matches!(rule.target, Some(Target::System));
                entry.action = if bypass { "bypass" } else { "forward" }.into();
                entry.interface = rule.interface.clone();
                // A rule bound to an interface that is down (and not skipped): fail closed with a
                // null answer so the name never leaks to another network (YogaDNS behaviour).
                if let Some(iface) = rule.interface.as_deref().filter(|i| !snap.is_up_or_unknown(i)) {
                    self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                    entry.action = "block".into();
                    entry.error = Some(format!("interface {iface} is down; failing closed"));
                    let resp = block_response(raw, &q, BlockMode::Zero, 5).unwrap_or_default();
                    return Some(self.finish(entry, &q, ctx, resp, started));
                }
                let key = CacheKey {
                    name: q.question.name.clone(),
                    qtype: q.question.qtype,
                    qclass: q.question.qclass,
                    do_bit: q.do_bit(),
                    route: idx.map(|i| i as u32).unwrap_or(u32::MAX),
                    via: if bypass { original.map(|a| a.ip()) } else { None },
                };
                let use_cache = rule.cache && !rule.reject_unsigned && !paused;
                if use_cache && let Some(hit) = self.cache.get(&key, q.id) {
                    self.stats.cached.fetch_add(1, Ordering::Relaxed);
                    entry.cached = true;
                    return Some(self.finish(entry, &q, ctx, hit, started));
                }
                let candidates = self.candidates(&engine, rule, original, &snap);
                if candidates.is_empty() {
                    self.stats.failed.fetch_add(1, Ordering::Relaxed);
                    entry.error = Some(if bypass {
                        "no system DNS server known for bypass".into()
                    } else {
                        format!("no DNS servers for {}", rule.target.as_ref().map(|t| t.describe()).unwrap_or_default())
                    });
                    let resp = dns::build_response(raw, &q, dns::RCODE_SERVFAIL, &[], 0, false);
                    return Some(self.finish(entry, &q, ctx, resp, started));
                }
                let _inflight = match self.inflight.enter(&q.question.name, q.question.qtype) {
                    Ok(g) => g,
                    Err(why) => {
                        self.stats.failed.fetch_add(1, Ordering::Relaxed);
                        entry.error = Some(why);
                        let resp = dns::build_response(raw, &q, dns::RCODE_SERVFAIL, &[], 0, false);
                        return Some(self.finish(entry, &q, ctx, resp, started));
                    }
                };
                let mut query = raw.to_vec();
                if rule.reject_unsigned {
                    dns::set_ad(&mut query);
                }
                let race = matches!(&rule.target, Some(Target::Pool(p)) if p.strategy == Strategy::Race);
                let result = if race {
                    self.race(&engine, candidates, &query, &q, rule.interface.clone()).await
                } else {
                    self.sequential(&engine, &candidates, &query, &q, rule.interface.as_deref()).await
                };
                match result {
                    Ok((mut resp, upstream)) => {
                        if bypass {
                            self.stats.bypassed.fetch_add(1, Ordering::Relaxed);
                        } else {
                            self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
                        }
                        entry.upstream = Some(upstream.name.clone());
                        entry.upstream_addr = Some(upstream.display());
                        let rcode = dns::rcode(&resp).unwrap_or(0);
                        if rule.reject_unsigned && rcode == dns::RCODE_NOERROR && !dns::has_ad(&resp) {
                            entry.error =
                                Some("answer was not DNSSEC-validated by the upstream (AD bit missing)".into());
                            let fail = dns::build_response(raw, &q, dns::RCODE_SERVFAIL, &[], 0, false);
                            return Some(self.finish(entry, &q, ctx, fail, started));
                        }
                        if let Ok(info) = dns::analyze_response(&resp) {
                            let d = &engine.config.defaults;
                            if !bypass && (d.ttl_min > 0 || d.ttl_max > 0) {
                                let (lo, hi) = (d.ttl_min, if d.ttl_max == 0 { u32::MAX } else { d.ttl_max });
                                dns::rewrite_ttls(&mut resp, &info.ttl_offsets, |t| t.clamp(lo, hi));
                            }
                            if use_cache {
                                let info = dns::analyze_response(&resp).unwrap_or(info);
                                self.cache.put(key, &resp, &info);
                            }
                        }
                        Some(self.finish(entry, &q, ctx, resp, started))
                    }
                    Err((e, upstream)) => {
                        self.stats.failed.fetch_add(1, Ordering::Relaxed);
                        entry.upstream = upstream.as_ref().map(|u| u.name.clone());
                        entry.upstream_addr = upstream.as_ref().map(|u| u.display());
                        entry.error = Some(e.to_string());
                        let resp = dns::build_response(raw, &q, dns::RCODE_SERVFAIL, &[], 0, false);
                        Some(self.finish(entry, &q, ctx, resp, started))
                    }
                }
            }
        }
    }

    fn candidates(
        &self,
        engine: &Engine,
        rule: &CompiledRule,
        original: Option<SocketAddr>,
        snap: &NetSnapshot,
    ) -> Vec<Arc<Upstream>> {
        let timeout = Duration::from_millis(engine.config.defaults.timeout_ms.max(100));
        let ad_hoc = |label: &str, addrs: Vec<SocketAddr>| -> Vec<Arc<Upstream>> {
            addrs
                .into_iter()
                .filter(|a| !self.is_own_listener(a))
                .map(|a| Arc::new(Upstream::plain(format!("{label} {}", a.ip()), a, timeout)))
                .collect()
        };
        match &rule.target {
            Some(Target::Server(u)) => vec![u.clone()],
            Some(Target::Pool(p)) => p.order(&self.health),
            Some(Target::InterfaceDefault) => {
                let label = rule.interface.as_deref().unwrap_or("default");
                ad_hoc(&format!("{label} DNS"), snap.dns_for(rule.interface.as_deref()))
            }
            Some(Target::System) | None => {
                if let Some(o) = original {
                    return ad_hoc("bypass", vec![o]);
                }
                let mut addrs: Vec<SocketAddr> = engine
                    .config
                    .defaults
                    .system_servers
                    .iter()
                    .filter_map(|s| crate::config::parse_socket_addr(s, 53))
                    .collect();
                if addrs.is_empty() {
                    addrs = snap.system_dns.clone();
                }
                ad_hoc("system", addrs)
            }
        }
    }

    async fn sequential(
        &self,
        engine: &Engine,
        candidates: &[Arc<Upstream>],
        query: &[u8],
        q: &Query,
        iface: Option<&str>,
    ) -> Result<(Vec<u8>, Arc<Upstream>), (UpstreamError, Option<Arc<Upstream>>)> {
        let mut last_err = None;
        let mut last_servfail = None;
        for (i, up) in candidates.iter().enumerate() {
            let t = Instant::now();
            let tracked = engine.by_name.contains_key(&up.name.to_ascii_lowercase());
            match up.exchange(query, &q.question, iface).await {
                Ok(resp) => {
                    if tracked {
                        self.health.record_query(&up.name, Ok(ms_since(t)));
                    }
                    if dns::rcode(&resp) == Some(dns::RCODE_SERVFAIL) && i + 1 < candidates.len() {
                        last_servfail = Some((resp, up.clone()));
                        continue;
                    }
                    return Ok((resp, up.clone()));
                }
                Err(e) => {
                    if tracked {
                        self.health.record_query(&up.name, Err(&e));
                    }
                    last_err = Some((e, Some(up.clone())));
                }
            }
        }
        if let Some(sf) = last_servfail {
            return Ok(sf);
        }
        Err(last_err.unwrap_or((UpstreamError::Config("no servers".into()), None)))
    }

    async fn race(
        &self,
        engine: &Engine,
        candidates: Vec<Arc<Upstream>>,
        query: &[u8],
        q: &Query,
        iface: Option<String>,
    ) -> Result<(Vec<u8>, Arc<Upstream>), (UpstreamError, Option<Arc<Upstream>>)> {
        let mut set = tokio::task::JoinSet::new();
        for up in candidates {
            let query = query.to_vec();
            let question = q.question.clone();
            let iface = iface.clone();
            set.spawn(async move {
                let t = Instant::now();
                let r = up.exchange(&query, &question, iface.as_deref()).await;
                (up, r, ms_since(t))
            });
        }
        let mut last_err = None;
        while let Some(joined) = set.join_next().await {
            let Ok((up, r, ms)) = joined else { continue };
            let tracked = engine.by_name.contains_key(&up.name.to_ascii_lowercase());
            match r {
                Ok(resp) => {
                    if tracked {
                        self.health.record_query(&up.name, Ok(ms));
                    }
                    return Ok((resp, up));
                }
                Err(e) => {
                    if tracked {
                        self.health.record_query(&up.name, Err(&e));
                    }
                    last_err = Some((e, Some(up)));
                }
            }
        }
        Err(last_err.unwrap_or((UpstreamError::Config("no servers".into()), None)))
    }

    /// Fits the response to the client's transport, logs it and returns it.
    fn finish(&self, mut entry: LogEntry, q: &Query, ctx: &QueryContext, resp: Vec<u8>, started: Instant) -> Vec<u8> {
        let resp = if !ctx.tcp && resp.len() > q.max_udp_size() {
            dns::truncate_response(&resp).unwrap_or(resp)
        } else {
            resp
        };
        if let Ok(info) = dns::analyze_response(&resp) {
            entry.rcode = dns::rcode_name(info.rcode).to_string();
            entry.answers = info.answers;
            if info.truncated {
                entry.truncated = true;
            }
        }
        entry.latency_ms = ms_since(started);
        self.log.push(entry);
        resp
    }
}

fn ms_since(t: Instant) -> f64 {
    (t.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn block_response(raw: &[u8], q: &Query, mode: BlockMode, ttl: u32) -> Option<Vec<u8>> {
    Some(match mode {
        BlockMode::Drop => return None,
        BlockMode::Nxdomain => dns::build_response(raw, q, dns::RCODE_NXDOMAIN, &[], ttl, true),
        BlockMode::Refused => dns::build_response(raw, q, dns::RCODE_REFUSED, &[], ttl, false),
        BlockMode::Nodata => dns::build_response(raw, q, dns::RCODE_NOERROR, &[], ttl, true),
        BlockMode::Zero => {
            let answers = match q.question.qtype {
                dns::TYPE_A => vec![RData::A(Ipv4Addr::UNSPECIFIED)],
                dns::TYPE_AAAA => vec![RData::Aaaa(Ipv6Addr::UNSPECIFIED)],
                _ => vec![],
            };
            dns::build_response(raw, q, dns::RCODE_NOERROR, &answers, ttl, true)
        }
    })
}

/// True when `ip` is one of the self-test answers.
pub fn is_selftest_answer(ip: &IpAddr) -> bool {
    *ip == IpAddr::V4(SELFTEST_ADDR)
}
