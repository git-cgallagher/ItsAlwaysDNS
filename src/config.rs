//! Configuration model (TOML) and validation.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dns::{self, RData};
use crate::rules::Pattern;
use crate::upstream::address::ServerAddress;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Omitted from saved files when it is the per-OS default, so configs stay portable.
    #[serde(skip_serializing_if = "ListenConfig::is_default")]
    pub listen: ListenConfig,
    pub interception: InterceptionConfig,
    pub defaults: DefaultsConfig,
    pub cache: CacheConfig,
    pub log: LogConfig,
    pub api: ApiConfig,
    pub health: HealthConfig,
    pub browsers: BrowserConfig,
    #[serde(rename = "server", skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<ServerConfig>,
    #[serde(rename = "pool", skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<PoolConfig>,
    #[serde(rename = "rule", skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleConfig>,
}

pub const DEFAULT_LISTEN_PORT: u16 = 53535;
/// macOS: where the DNS-proxy system extension hands over flows (`macos/DNSProxyExtension`).
pub const DEFAULT_PROXY_PORT: u16 = 53536;

impl ListenConfig {
    pub fn is_default(&self) -> bool {
        *self == ListenConfig::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ListenConfig {
    /// UDP+TCP listener addresses for the local DNS service.
    pub addresses: Vec<SocketAddr>,
    /// Loopback UDP+TCP addresses for the DNS-proxy extension, which prefixes each flow with a
    /// small header naming the server the app was asking (see `proxyproto.rs`). Default
    /// 127.0.0.1:53536 on macOS, none elsewhere.
    pub proxy: Vec<SocketAddr>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        // Windows NRPT can only point at port 53. Elsewhere use a high port: on macOS,
        // mDNSResponder binds *:53 whenever Internet Sharing is on, and pf / SCDynamicStore /
        // systemd-resolved can all target any port.
        let port = if cfg!(windows) { 53 } else { DEFAULT_LISTEN_PORT };
        ListenConfig {
            addresses: vec![
                SocketAddr::new("127.0.0.1".parse().unwrap(), port),
                SocketAddr::new("::1".parse().unwrap(), port),
            ],
            proxy: if cfg!(target_os = "macos") {
                vec![SocketAddr::new("127.0.0.1".parse().unwrap(), DEFAULT_PROXY_PORT)]
            } else {
                vec![]
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum InterceptMode {
    /// Pick the best mechanism for this OS (macOS: pf, Windows: nrpt, Linux: resolved).
    #[default]
    Auto,
    /// macOS: redirect all outbound port-53 traffic to ItsAlwaysDNS with pf (YogaDNS-style capture).
    Pf,
    /// macOS: publish supplemental per-domain resolvers in the dynamic store.
    Supplemental,
    /// macOS: write /etc/resolver/<domain> files.
    ResolverFiles,
    /// macOS: replace the primary resolver's servers with ItsAlwaysDNS (experimental).
    Override,
    /// Windows: Name Resolution Policy Table rules for routed domains.
    Nrpt,
    /// Windows: point every active adapter's DNS at ItsAlwaysDNS.
    Adapter,
    /// Linux: systemd-resolved routing domains.
    Resolved,
    /// Do not touch system DNS; only serve on the listen addresses.
    None,
}

impl InterceptMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            InterceptMode::Auto => "auto",
            InterceptMode::Pf => "pf",
            InterceptMode::Supplemental => "supplemental",
            InterceptMode::ResolverFiles => "resolver-files",
            InterceptMode::Override => "override",
            InterceptMode::Nrpt => "nrpt",
            InterceptMode::Adapter => "adapter",
            InterceptMode::Resolved => "resolved",
            InterceptMode::None => "none",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct InterceptionConfig {
    pub mode: InterceptMode,
    /// How often the watchdog verifies (and re-applies) the interception.
    pub watchdog_interval_secs: u64,
    /// How often the end-to-end self-test resolves a canary name through the OS resolver.
    pub selftest_interval_secs: u64,
    /// pf mode: source-port range reserved for ItsAlwaysDNS's own plain-DNS upstream sockets,
    /// so they are not redirected back into the daemon.
    pub pf_source_ports: PortRange,
    /// pf mode: also redirect IPv6 DNS traffic.
    pub pf_ipv6: bool,
    /// Interfaces never redirected in pf mode (e.g. a VM bridge).
    #[serde(alias = "pf_skip_interfaces")]
    pub skip_interfaces: Vec<String>,
    /// Flush the OS resolver cache whenever routing is applied or the config changes,
    /// so names cached before the change follow the new rules.
    pub flush_os_cache: bool,
}

impl Default for InterceptionConfig {
    fn default() -> Self {
        InterceptionConfig {
            mode: InterceptMode::Auto,
            watchdog_interval_secs: 5,
            selftest_interval_secs: 30,
            // Below the macOS ephemeral range (49152+) so it never collides with other sockets.
            pf_source_ports: PortRange { start: 30000, end: 30999 },
            pf_ipv6: true,
            skip_interfaces: Vec::new(),
            flush_os_cache: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl Serialize for PortRange {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{}-{}", self.start, self.end))
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let (a, b) = s.split_once('-').ok_or_else(|| serde::de::Error::custom("expected 'start-end'"))?;
        let start: u16 = a.trim().parse().map_err(serde::de::Error::custom)?;
        let end: u16 = b.trim().parse().map_err(serde::de::Error::custom)?;
        if start == 0 || end < start {
            return Err(serde::de::Error::custom("port range must be 'start-end' with 0 < start <= end"));
        }
        Ok(PortRange { start, end })
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum BlockMode {
    /// Answer NXDOMAIN ("no such domain").
    Nxdomain,
    /// Answer REFUSED.
    Refused,
    /// Answer 0.0.0.0 / :: for address queries, NODATA for others (YogaDNS's default
    /// "Resolve as 0.0.0.0").
    #[default]
    Zero,
    /// Answer NOERROR with no records.
    Nodata,
    /// Send nothing back; the client times out (YogaDNS's classic block behavior).
    Drop,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct DefaultsConfig {
    /// Where queries that match no rule go (the "Default rule"): "system" (bypass: the DNS the
    /// OS/VPN would have used), "default" (the default interface's own DNS servers), "block",
    /// or the name of a server or pool.
    pub fallback: String,
    /// Response used by block rules unless the rule overrides it.
    pub block_mode: BlockMode,
    /// TTL for synthesized answers (block / static answers).
    pub answer_ttl: u32,
    /// Clamp TTLs in every answer handed to clients (0 = no clamp).
    pub ttl_min: u32,
    pub ttl_max: u32,
    /// Default per-query upstream timeout.
    pub timeout_ms: u64,
    /// Explicit "system" resolvers; when empty they are discovered from the OS.
    pub system_servers: Vec<String>,
    /// Rules bound to an interface (`interface = ...`) are skipped while that interface is down.
    /// When false they fail closed (SERVFAIL) instead, so names never leak to another network.
    pub skip_rules_when_interface_down: bool,
    /// Answer Discovery of Designated Resolvers (`_dns.resolver.arpa`) with NODATA so the OS
    /// does not silently upgrade to encrypted DNS that bypasses ItsAlwaysDNS.
    pub block_ddr: bool,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        DefaultsConfig {
            fallback: "system".into(),
            block_mode: BlockMode::Zero,
            answer_ttl: 60,
            ttl_min: 0,
            ttl_max: 0,
            timeout_ms: 2500,
            system_servers: Vec::new(),
            skip_rules_when_interface_down: true,
            block_ddr: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    /// Upper bound for caching negative answers (NXDOMAIN / NODATA).
    pub negative_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig { enabled: true, max_entries: 20_000, min_ttl: 0, max_ttl: 86_400, negative_ttl: 60 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// Number of recent queries kept in memory for the dashboard / tray / `log` command.
    pub query_log_size: usize,
    /// Optional JSON-lines query log file.
    pub query_log_file: Option<PathBuf>,
    /// Rotate the query log file when it exceeds this many megabytes.
    pub query_log_max_mb: u64,
    /// Daemon log level filter (error, warn, info, debug, trace).
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig { query_log_size: 5000, query_log_file: None, query_log_max_mb: 20, level: "info".into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    pub enabled: bool,
    /// Loopback address for the control API and dashboard.
    pub listen: SocketAddr,
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig { enabled: true, listen: "127.0.0.1:5380".parse().unwrap() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HealthConfig {
    pub interval_secs: u64,
    pub timeout_ms: u64,
    /// Number of probe results kept per server.
    pub history: usize,
    /// Consecutive real-query failures before a server is treated as down until the next good probe.
    pub failure_threshold: u32,
}

impl Default for HealthConfig {
    fn default() -> Self {
        HealthConfig { interval_secs: 30, timeout_ms: 2000, history: 40, failure_threshold: 3 }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SecureDnsPolicy {
    /// Leave browser settings alone.
    #[default]
    Unmanaged,
    /// Write browser policies that turn Secure DNS / DNS-over-HTTPS off.
    Disable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BrowserConfig {
    /// Applied by the daemon at startup (needs admin rights to write machine policy).
    pub secure_dns: SecureDnsPolicy,
    /// Browsers the policy applies to: chrome, edge, brave, chromium, firefox.
    pub browsers: Vec<String>,
    /// Chromium family: also set BuiltInDnsClientEnabled=false so the browser uses the OS resolver.
    pub disable_builtin_dns_client: bool,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        BrowserConfig {
            secure_dns: SecureDnsPolicy::Unmanaged,
            browsers: vec!["chrome".into(), "edge".into(), "brave".into(), "chromium".into(), "firefox".into()],
            disable_builtin_dns_client: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub name: String,
    /// `10.0.10.53`, `10.0.10.53:5353`, `udp://`, `tcp://`, `tls://host[:853]`, `https://host/dns-query`,
    /// `sdns://` stamp (DNSCrypt, DoH, DoT, plain).
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// IPs used to reach a hostname-based server (tls:// or https://) without asking DNS.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<String>,
    /// Override the TLS server name (SNI + certificate check).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// Skip TLS certificate verification (lab servers with self-signed certs).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls_insecure: bool,
    /// DoT/DoH certificate pins: hex SHA-256 of the TBS part of a certificate in the chain
    /// (the same hashes DNS stamps carry). When set, one of them must match.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pins: Vec<String>,
    /// DNSCrypt / plain DNS: always use TCP.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub force_tcp: bool,
    /// DNSCrypt only: anonymize through these relays (`ip:port` or `sdns://` relay stamps);
    /// one is picked at random per query.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    /// Send queries out a specific network interface (name like `en0`, or a local IP).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Health probe: `name` or `name TYPE`. Defaults to the SOA of the first routed domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    #[serde(skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            name: String::new(),
            address: String::new(),
            description: None,
            bootstrap: Vec::new(),
            tls_name: None,
            tls_insecure: false,
            pins: Vec::new(),
            force_tcp: false,
            relays: Vec::new(),
            interface: None,
            timeout_ms: None,
            probe: None,
            enabled: true,
        }
    }
}

fn is_true(b: &bool) -> bool {
    *b
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    /// Use the first healthy server in list order.
    #[default]
    Failover,
    /// Rotate through healthy servers.
    RoundRobin,
    /// Pick a random healthy server (YogaDNS "load balancing" pools).
    #[serde(alias = "balancing")]
    Random,
    /// Prefer the healthy server with the lowest recent latency (YogaDNS "redundancy" pools).
    #[serde(alias = "redundancy")]
    Fastest,
    /// Ask all healthy servers at once and take the first answer.
    Race,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PoolConfig {
    pub name: String,
    pub servers: Vec<String>,
    pub strategy: Strategy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Resolve through `target` (a server, a pool, or "default" = the interface's own DNS).
    #[default]
    #[serde(alias = "process")]
    Forward,
    /// Answer with the block response.
    Block,
    /// Let the query continue to the server the OS chose (YogaDNS "Bypass").
    #[serde(alias = "bypass")]
    System,
    /// Answer with the static records in `answers`.
    Answer,
}

/// Network-presence conditions: the rule is only active while all given conditions hold.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RuleCondition {
    /// An interface whose name matches this glob is up (e.g. "utun*", "PANGP*", "Ethernet 2").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Some active interface or the system search list has this DNS suffix (e.g. "corp.example").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_suffix: Option<String>,
    /// Connected to this Wi-Fi network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
}

impl RuleCondition {
    pub fn is_empty(&self) -> bool {
        self.interface.is_none() && self.dns_suffix.is_none() && self.ssid.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Patterns: `example.com` or `*.example.com` (domain + subdomains), `=host.example.com`
    /// (exact), `/regex/`, globs like `api-*.example.com`, `??SimpleHostnames??` (single-label
    /// names), or `*` (everything). Entries may also be `;`-separated lists.
    pub domains: Vec<String>,
    /// Extra pattern files (one pattern per line; hosts-file lines are accepted).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domain_files: Vec<PathBuf>,
    pub action: Action,
    /// For `forward`: a server name, a pool name, or "default" (the DNS servers configured on
    /// `interface`, or on the default interface when `interface` is unset).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Send this rule's upstream queries out a specific interface (YogaDNS "Process via").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Only apply the rule while these network conditions hold.
    #[serde(skip_serializing_if = "RuleCondition::is_empty")]
    pub when: RuleCondition,
    /// Only match these query types (e.g. ["A", "AAAA"]). Empty = all.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    /// Static answers for `action = "answer"`: "A 10.0.0.5", "AAAA ::1", "CNAME host", "TXT text".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_mode: Option<BlockMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Reject answers the upstream did not mark as DNSSEC-validated (AD bit).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reject_unsigned: bool,
    #[serde(skip_serializing_if = "is_true")]
    pub cache: bool,
    #[serde(skip_serializing_if = "is_true")]
    pub enabled: bool,
}

impl Default for RuleConfig {
    fn default() -> Self {
        RuleConfig {
            name: None,
            domains: Vec::new(),
            domain_files: Vec::new(),
            action: Action::Forward,
            target: None,
            interface: None,
            when: RuleCondition::default(),
            types: Vec::new(),
            answers: Vec::new(),
            block_mode: None,
            ttl: None,
            reject_unsigned: false,
            cache: true,
            enabled: true,
        }
    }
}

impl RuleConfig {
    pub fn display_name(&self, index: usize) -> String {
        match &self.name {
            Some(n) if !n.is_empty() => n.clone(),
            _ => match self.domains.first() {
                Some(d) => format!("#{} {}", index + 1, d),
                None => format!("#{}", index + 1),
            },
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let text =
            std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("cannot read config {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Config> {
        let cfg: Config = toml::from_str(text)?;
        let errors = cfg.validate();
        if !errors.is_empty() {
            anyhow::bail!("invalid configuration:\n  - {}", errors.join("\n  - "));
        }
        Ok(cfg)
    }

    /// Returns human-readable problems; empty means valid.
    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        let mut names = HashSet::new();
        for s in &self.servers {
            if s.name.trim().is_empty() {
                errs.push(format!("server with address '{}' has no name", s.address));
            } else if is_reserved(&s.name) {
                errs.push(format!("server name '{}' is reserved", s.name));
            } else if !names.insert(s.name.to_ascii_lowercase()) {
                errs.push(format!("duplicate server/pool name '{}'", s.name));
            }
            let parsed = ServerAddress::parse(&s.address);
            if let Err(e) = &parsed {
                errs.push(format!("server '{}': {e}", s.name));
            }
            for p in &s.pins {
                if hex::decode(p.trim()).map(|b| b.len() != 32).unwrap_or(true) {
                    errs.push(format!("server '{}': pin '{p}' must be 64 hex characters (SHA-256)", s.name));
                }
            }
            if !s.relays.is_empty() {
                if !matches!(parsed, Ok(ServerAddress::DnsCrypt { .. })) {
                    errs.push(format!("server '{}': relays only apply to DNSCrypt servers", s.name));
                }
                for r in &s.relays {
                    if let Err(e) = crate::upstream::address::parse_relay(r) {
                        errs.push(format!("server '{}': relay '{r}': {e}", s.name));
                    }
                }
            }
            for b in &s.bootstrap {
                if b.parse::<std::net::IpAddr>().is_err() && b.parse::<SocketAddr>().is_err() {
                    errs.push(format!("server '{}': bootstrap '{b}' must be an IP address", s.name));
                }
            }
            if let Some(p) = &s.probe
                && let Err(e) = parse_probe(p)
            {
                errs.push(format!("server '{}': {e}", s.name));
            }
        }
        let server_names: HashSet<String> = self.servers.iter().map(|s| s.name.to_ascii_lowercase()).collect();
        for p in &self.pools {
            if p.name.trim().is_empty() {
                errs.push("pool with no name".into());
            } else if is_reserved(&p.name) {
                errs.push(format!("pool name '{}' is reserved", p.name));
            } else if !names.insert(p.name.to_ascii_lowercase()) {
                errs.push(format!("duplicate server/pool name '{}'", p.name));
            }
            if p.servers.is_empty() {
                errs.push(format!("pool '{}' has no servers", p.name));
            }
            for m in &p.servers {
                if !server_names.contains(&m.to_ascii_lowercase()) {
                    errs.push(format!("pool '{}' references unknown server '{m}'", p.name));
                }
            }
        }
        let target_ok = |t: &str| {
            let t = t.to_ascii_lowercase();
            names.contains(&t) || t == "system" || t == "default"
        };
        let fb = self.defaults.fallback.to_ascii_lowercase();
        if fb != "block" && !target_ok(&fb) {
            errs.push(format!(
                "defaults.fallback '{}' is not 'system', 'default', 'block' or a server/pool name",
                self.defaults.fallback
            ));
        }
        if self.defaults.ttl_max != 0 && self.defaults.ttl_min > self.defaults.ttl_max {
            errs.push("defaults.ttl_min is larger than defaults.ttl_max".into());
        }
        for (i, r) in self.rules.iter().enumerate() {
            let label = r.display_name(i);
            if r.domains.is_empty() && r.domain_files.is_empty() {
                errs.push(format!("rule {label}: no domains"));
            }
            for d in r.domains.iter().flat_map(|d| crate::rules::split_patterns(d)) {
                if let Err(e) = Pattern::parse(d) {
                    errs.push(format!("rule {label}: {e}"));
                }
            }
            if let Some(glob) = &r.when.interface
                && glob.trim().is_empty()
            {
                errs.push(format!("rule {label}: when.interface is empty"));
            }
            for t in &r.types {
                if dns::type_from_name(t).is_none() {
                    errs.push(format!("rule {label}: unknown query type '{t}'"));
                }
            }
            match r.action {
                Action::Forward => match &r.target {
                    None => errs.push(format!("rule {label}: action 'forward' needs a target")),
                    Some(t) if !target_ok(t) => errs.push(format!("rule {label}: unknown target '{t}'")),
                    _ => {}
                },
                Action::Answer => {
                    if r.answers.is_empty() {
                        errs.push(format!("rule {label}: action 'answer' needs answers"));
                    }
                    for a in &r.answers {
                        if let Err(e) = RData::parse(a) {
                            errs.push(format!("rule {label}: {e}"));
                        }
                    }
                }
                Action::Block | Action::System => {}
            }
        }
        for s in &self.defaults.system_servers {
            if parse_socket_addr(s, 53).is_none() {
                errs.push(format!("defaults.system_servers: '{s}' is not an IP address"));
            }
        }
        if self.listen.addresses.is_empty() {
            errs.push("listen.addresses is empty".into());
        }
        for a in &self.listen.proxy {
            if !a.ip().is_loopback() {
                errs.push(format!("listen.proxy: {a} must be a loopback address"));
            } else if a.port() != 0 && self.listen.addresses.iter().any(|l| l.port() == a.port()) {
                errs.push(format!("listen.proxy: {a} uses the same port as listen.addresses"));
            }
        }
        if !self.api.listen.ip().is_loopback() {
            errs.push("api.listen must be a loopback address".into());
        }
        errs
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}

fn is_reserved(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "system" | "block" | "default")
}

/// Parses `name` or `name TYPE` into (name, qtype).
pub fn parse_probe(s: &str) -> Result<(String, u16), String> {
    let mut parts = s.split_whitespace();
    let name = parts.next().ok_or("empty probe")?.trim_end_matches('.').to_ascii_lowercase();
    let qtype = match parts.next() {
        Some(t) => dns::type_from_name(t).ok_or_else(|| format!("unknown probe type '{t}'"))?,
        None => dns::TYPE_A,
    };
    if parts.next().is_some() {
        return Err(format!("probe '{s}' should be 'name' or 'name TYPE'"));
    }
    Ok((name, qtype))
}

/// Accepts `1.2.3.4`, `1.2.3.4:53`, `::1`, `[::1]:53`.
pub fn parse_socket_addr(s: &str, default_port: u16) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    s.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, default_port))
}

/// The starter config written by `itsalwaysdns config init` / `install`.
pub const EXAMPLE_CONFIG: &str = include_str!("../config.example.toml");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_is_valid() {
        let cfg = Config::parse(EXAMPLE_CONFIG).unwrap();
        assert!(!cfg.servers.is_empty());
        assert!(cfg.servers.iter().all(|s| s.enabled));
    }

    #[test]
    fn minimal_config() {
        let cfg = Config::parse(
            r#"
            [[server]]
            name = "lab"
            address = "10.0.10.53"

            [[rule]]
            domains = ["lab.example"]
            target = "lab"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.rules[0].action, Action::Forward);
        assert!(cfg.rules[0].enabled && cfg.rules[0].cache);
        assert_eq!(cfg.defaults.fallback, "system");
    }

    #[test]
    fn validation_errors() {
        let err = Config::parse(
            r#"
            [[server]]
            name = "lab"
            address = "ftp://nope"

            [[rule]]
            domains = ["/[/"]
            target = "missing"
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("server 'lab'"), "{err}");
        assert!(err.contains("unknown target 'missing'"), "{err}");
        assert!(err.contains("regex"), "{err}");
    }

    #[test]
    fn proxy_listener_must_be_loopback_and_distinct() {
        let err = Config::parse(
            r#"
            [listen]
            addresses = ["127.0.0.1:53535"]
            proxy = ["10.0.0.1:53536", "127.0.0.1:53535"]
            "#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("10.0.0.1:53536 must be a loopback address"), "{err}");
        assert!(err.contains("127.0.0.1:53535 uses the same port"), "{err}");
        let ok = Config::parse("[listen]\naddresses = [\"127.0.0.1:53535\"]\nproxy = [\"127.0.0.1:53536\"]").unwrap();
        assert_eq!(ok.listen.proxy, vec!["127.0.0.1:53536".parse::<SocketAddr>().unwrap()]);
    }

    #[test]
    fn disabled_server_respected() {
        let cfg = Config::parse(
            r#"
            [[server]]
            name = "a"
            address = "10.0.0.1"
            enabled = false
            "#,
        )
        .unwrap();
        assert!(!cfg.servers[0].enabled);
    }

    #[test]
    fn roundtrip_serialization() {
        let cfg = Config::parse(EXAMPLE_CONFIG).unwrap();
        let again = Config::parse(&cfg.to_toml()).unwrap();
        assert_eq!(cfg, again);
    }
}
