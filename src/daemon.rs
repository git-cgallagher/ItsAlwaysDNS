//! The daemon: listeners, control API, interception watchdog, health checks, config reload.

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use crate::config::{Config, InterceptMode};
use crate::engine::{self, Engine, LayerStatus, Runtime};
use crate::health;
use crate::platform::{self, InterceptPlan, Interceptor};
use crate::querylog::now_ms;
use crate::upstream::net;

pub struct RunOptions {
    pub config_path: PathBuf,
    /// Create the config from the example when it does not exist.
    pub create_config: bool,
}

/// Shared control surface used by the API (and the Windows service stop handler).
pub struct Daemon {
    pub config_path: PathBuf,
    pub rt: Arc<Runtime>,
    pub api_token: String,
    /// Also needed to change the config or browser policies (see `paths::admin_token`).
    pub admin_token: String,
    interceptors: Mutex<Vec<Box<dyn Interceptor>>>,
    applied: Mutex<bool>,
    /// True while a suspension has the capture layer (pf) removed.
    capture_removed: Mutex<bool>,
    wake: Notify,
    config_mtime: Mutex<Option<SystemTime>>,
}

impl Daemon {
    /// A daemon around an existing runtime without listeners or interception (API tests).
    pub fn detached(config_path: PathBuf, rt: Arc<Runtime>, api_token: String, admin_token: String) -> Arc<Daemon> {
        Arc::new(Daemon {
            config_mtime: Mutex::new(mtime(&config_path)),
            config_path,
            rt,
            api_token,
            admin_token,
            interceptors: Mutex::new(Vec::new()),
            applied: Mutex::new(false),
            capture_removed: Mutex::new(false),
            wake: Notify::new(),
        })
    }

    /// Re-reads the config file and swaps in a new engine. Keeps the old one on error.
    pub fn reload(&self) -> Result<Vec<String>, String> {
        let cfg = Config::load(&self.config_path).map_err(|e| e.to_string())?;
        let mode_changed = cfg.interception != self.rt.config().interception;
        let engine = Engine::build(cfg).map_err(|e| e.to_string())?;
        let warnings = engine.warnings.clone();
        self.rt.install(engine);
        *self.config_mtime.lock() = mtime(&self.config_path);
        if mode_changed {
            self.rebuild_interceptors();
        }
        self.wake.notify_one();
        tracing::info!("configuration reloaded from {}", self.config_path.display());
        Ok(warnings)
    }

    /// Checks a config submitted over the API: it must build, and a new query log path must stay
    /// in our log folder, because the daemon creates and renames that file as root/LocalSystem.
    pub fn check_submitted(&self, cfg: Config) -> Result<Engine, String> {
        let current = self.rt.config().log.query_log_file.clone();
        check_log_path(cfg.log.query_log_file.as_deref(), current.as_deref(), &platform::paths::log_dir())?;
        Engine::build(cfg).map_err(|e| e.to_string())
    }

    /// Validates and writes new config text (keeping a .bak), then reloads.
    pub fn save_config(&self, text: &str) -> Result<Vec<String>, String> {
        let cfg = Config::parse(text).map_err(|e| e.to_string())?;
        self.check_submitted(cfg)?;
        // Keep the file's existing line-ending style (editors send LF).
        let crlf = std::fs::read_to_string(&self.config_path).map(|t| t.contains("\r\n")).unwrap_or(cfg!(windows));
        let normalized = text.replace("\r\n", "\n");
        let text = if crlf { normalized.replace('\n', "\r\n") } else { normalized };
        if self.config_path.exists() {
            let _ = std::fs::copy(&self.config_path, self.config_path.with_extension("toml.bak"));
        }
        let tmp = self.config_path.with_extension("toml.tmp");
        std::fs::write(&tmp, &text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.config_path)
            .map_err(|e| format!("cannot replace {}: {e}", self.config_path.display()))?;
        self.reload()
    }

    pub fn pause(&self, minutes: Option<u64>) {
        self.rt.pause(minutes.map(|m| now_ms() + m * 60_000));
        self.wake.notify_one();
    }

    pub fn resume(&self) {
        let _ = std::fs::remove_file(platform::panic_marker());
        self.rt.resume();
        self.wake.notify_one();
    }

    /// Wakes the watchdog to re-check interception now.
    pub fn poke(&self) {
        self.wake.notify_one();
    }

    pub async fn check_server(&self, name: &str) -> Option<health::ServerHealth> {
        let engine = self.rt.engine();
        let up = engine.by_name.get(&name.to_ascii_lowercase())?.clone();
        let (qname, qtype) = engine.probes.get(&up.name).cloned().unwrap_or_else(|| health::default_probe(None));
        let outcome = health::probe(&up, &qname, qtype).await;
        self.rt.health.record_probe(&up.name, &outcome);
        self.rt.health.get(&up.name)
    }

    pub async fn check_all(&self) {
        let engine = self.rt.engine();
        let mut set = tokio::task::JoinSet::new();
        for up in engine.servers.clone() {
            let (qname, qtype) = engine.probes.get(&up.name).cloned().unwrap_or_else(|| health::default_probe(None));
            set.spawn(async move {
                let o = health::probe(&up, &qname, qtype).await;
                (up.name.clone(), o)
            });
        }
        while let Some(Ok((name, o))) = set.join_next().await {
            self.rt.health.record_probe(&name, &o);
        }
    }

    fn plan(&self) -> InterceptPlan {
        let engine = self.rt.engine();
        let cfg = &engine.config.interception;
        InterceptPlan {
            listen: self.rt.listen.read().clone(),
            domains: engine.routed_domains.clone(),
            full_capture: engine.needs_full_capture,
            source_ports: cfg.pf_source_ports,
            ipv6: cfg.pf_ipv6,
            skip_interfaces: cfg.skip_interfaces.clone(),
        }
    }

    fn rebuild_interceptors(&self) {
        let cfg = self.rt.config();
        let old: Vec<Box<dyn Interceptor>> = std::mem::take(&mut *self.interceptors.lock());
        for i in &old {
            if let Err(e) = i.remove() {
                tracing::warn!("removing {}: {e}", i.name());
            }
        }
        *self.applied.lock() = false;
        self.rt.set_original_dst(None);
        net::set_reserved_ports(None);
        match platform::build_interceptors(cfg.interception.mode, &cfg.interception) {
            Ok(list) => {
                if list.iter().any(|i| !i.per_domain()) {
                    net::set_reserved_ports(Some(cfg.interception.pf_source_ports));
                }
                *self.interceptors.lock() = list;
                self.rt.status.write().warnings.retain(|w| !w.starts_with("interception:"));
            }
            Err(e) => {
                tracing::error!("interception unavailable: {e}");
                self.rt.status.write().warnings.push(format!("interception: {e}"));
            }
        }
        let mut st = self.rt.status.write();
        st.mode =
            platform::resolve_auto(cfg.interception.mode).iter().map(|m| m.as_str()).collect::<Vec<_>>().join("+");
    }

    /// True when a configured layer captures all DNS traffic (pf), rather than routing per domain.
    fn captures(&self) -> bool {
        self.interceptors.lock().iter().any(|i| !i.per_domain())
    }

    /// One watchdog pass: honor pause, (re)apply interception layers, record their status.
    fn watchdog_pass(&self) -> bool {
        let (paused, until) = self.rt.pause_state();
        let plan = self.plan();
        let list = self.interceptors.lock();
        let mut changed = false;
        let mut layers = Vec::new();
        if paused {
            if *self.applied.lock() {
                for i in list.iter() {
                    if let Err(e) = i.remove() {
                        tracing::warn!("pause: removing {}: {e}", i.name());
                    }
                }
                *self.applied.lock() = false;
                self.rt.set_original_dst(None);
                changed = true;
                tracing::info!("interception paused");
            }
            for i in list.iter() {
                layers.push(LayerStatus { name: i.name().into(), active: false, detail: "paused".into() });
            }
        } else {
            let mut all_ok = true;
            let suspended = self.rt.capture_suspension.active();
            for i in list.iter() {
                if let Some(reason) = suspended.as_deref().filter(|_| !i.per_domain()) {
                    if !*self.capture_removed.lock() {
                        if let Err(e) = i.remove() {
                            tracing::warn!("suspending {}: {e}", i.name());
                        }
                        *self.capture_removed.lock() = true;
                        changed = true;
                        tracing::error!("{} suspended: {reason}", i.name());
                    }
                    layers.push(LayerStatus {
                        name: i.name().into(),
                        active: false,
                        detail: format!("suspended: {reason}"),
                    });
                    continue;
                }
                if !i.per_domain() && std::mem::take(&mut *self.capture_removed.lock()) {
                    tracing::info!("{} suspension ended; re-applying", i.name());
                }
                let needs = if *self.applied.lock() {
                    match i.check(&plan) {
                        Ok(None) => None,
                        Ok(Some(reason)) => Some(reason),
                        Err(e) => Some(format!("check failed: {e}")),
                    }
                } else {
                    Some("starting".into())
                };
                let (active, detail) = match needs {
                    None => (true, i.describe()),
                    Some(reason) => match i.apply(&plan) {
                        Ok(()) => {
                            changed = true;
                            if reason != "starting" {
                                tracing::info!("re-applied {} ({reason})", i.name());
                            }
                            (true, i.describe())
                        }
                        Err(e) => {
                            all_ok = false;
                            tracing::warn!("{} could not be applied: {e}", i.name());
                            (false, format!("{e}"))
                        }
                    },
                };
                layers.push(LayerStatus { name: i.name().into(), active, detail });
            }
            if !*self.applied.lock() {
                let od = list.iter().find_map(|i| i.original_dst());
                self.rt.set_original_dst(od);
            }
            *self.applied.lock() = all_ok || layers.iter().any(|l| l.active);
        }
        drop(list);
        let mut st = self.rt.status.write();
        st.layers = layers;
        st.paused = paused;
        st.paused_until_ms = until;
        changed
    }

    /// Removes all interception (shutdown).
    pub fn teardown(&self) {
        let list = std::mem::take(&mut *self.interceptors.lock());
        for i in &list {
            match i.remove() {
                Ok(()) => tracing::info!("removed {}", i.name()),
                Err(e) => tracing::warn!("removing {}: {e}", i.name()),
            }
        }
        net::set_reserved_ports(None);
        if self.rt.config().interception.flush_os_cache {
            let _ = platform::os::flush_os_cache();
        }
    }
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Loads (or creates) the config, falling back to defaults with an error banner if it is broken.
fn load_config(opts: &RunOptions) -> anyhow::Result<Config> {
    if !opts.config_path.exists() {
        if !opts.create_config {
            anyhow::bail!("config file {} does not exist (run `itsalwaysdns config init`)", opts.config_path.display());
        }
        if let Some(dir) = opts.config_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&opts.config_path, crate::config::EXAMPLE_CONFIG)?;
        tracing::info!("wrote starter config to {}", opts.config_path.display());
    }
    Config::load(&opts.config_path)
}

/// Rejects a query log path outside `dir`, unless the running config already uses it (set by an
/// administrator in the config file itself).
fn check_log_path(new: Option<&Path>, current: Option<&Path>, dir: &Path) -> Result<(), String> {
    let Some(path) = new.filter(|p| Some(*p) != current) else { return Ok(()) };
    let inside = path.strip_prefix(dir).is_ok_and(|rest| {
        rest.components().next().is_some() && rest.components().all(|c| matches!(c, Component::Normal(_)))
    });
    if inside {
        return Ok(());
    }
    Err(format!(
        "invalid configuration:\n  - log.query_log_file must be inside {} (to log elsewhere, edit the config file directly)",
        dir.display()
    ))
}

fn random_token() -> String {
    let mut bytes = [0u8; 24];
    rand::fill(&mut bytes);
    hex::encode(bytes)
}

/// Creates a new admin token on every start, so a copy that leaked earlier stops working. If the
/// file cannot be protected it is not written, and the API then accepts no config changes.
fn admin_token() -> String {
    let path = platform::paths::admin_token();
    let token = random_token();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = write_private(&path, &token) {
        tracing::warn!("cannot save the admin token to {}: {e}; the API will refuse config changes", path.display());
    }
    token
}

/// Replaces `path` with a file only root/administrators (or the user running the daemon) can read.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    // The folder lets Users read (the tray needs the API token), so tighten the empty file first,
    // and reopen it so the secret is only written once the new ACL is in place.
    #[cfg(windows)]
    platform::os::restrict_to_admins(path)?;
    drop(file);
    std::fs::OpenOptions::new().write(true).open(path)?.write_all(text.as_bytes())
}

/// Reads or creates the API token.
fn api_token() -> String {
    let path = platform::paths::api_token();
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            return t;
        }
    }
    let token = random_token();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, &token) {
        tracing::warn!("cannot save API token to {}: {e}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // This token guards against web pages (CSRF / DNS rebinding), not local processes:
        // the menu bar app runs as the logged-in user and must be able to read it. Changes to
        // the config or browser policies also need the admin token.
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
    }
    token
}

/// Resolves a fresh canary name through the OS resolver; Some(true) if it reached us.
fn selftest_once() -> (bool, String) {
    let mut nonce = [0u8; 6];
    rand::fill(&mut nonce);
    let name = format!("{}.{}", hex::encode(nonce), engine::SELFTEST_SUFFIX);
    let (tx, rx) = std::sync::mpsc::channel();
    let n2 = name.clone();
    std::thread::spawn(move || {
        let _ = tx.send((n2.as_str(), 0u16).to_socket_addrs().map(|it| it.collect::<Vec<SocketAddr>>()));
    });
    match rx.recv_timeout(Duration::from_secs(4)) {
        Ok(Ok(addrs)) if addrs.iter().any(|a| engine::is_selftest_answer(&a.ip())) => {
            (true, "the OS resolver reaches ItsAlwaysDNS".into())
        }
        Ok(Ok(addrs)) => (false, format!("the OS resolver answered without us ({addrs:?})")),
        Ok(Err(e)) => (false, format!("the OS resolver did not route the test name to ItsAlwaysDNS ({e})")),
        Err(_) => (false, "the OS resolver timed out on the test name".into()),
    }
}

/// Runs the daemon until `shutdown` flips to true.
pub async fn run(opts: RunOptions, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    let cfg = load_config(&opts)?;
    let engine = Engine::build(cfg.clone())?;
    for w in &engine.warnings {
        tracing::warn!("{w}");
    }
    let rt = Runtime::new(engine);
    let (bound, _servers) = crate::server::start(&cfg.listen.addresses, rt.clone())?;
    *rt.listen.write() = bound.clone();
    let _proxy_servers = crate::server::start_proxy(&cfg.listen.proxy, rt.clone());

    let daemon = Arc::new(Daemon {
        config_path: opts.config_path.clone(),
        rt: rt.clone(),
        api_token: api_token(),
        admin_token: admin_token(),
        interceptors: Mutex::new(Vec::new()),
        applied: Mutex::new(false),
        capture_removed: Mutex::new(false),
        wake: Notify::new(),
        config_mtime: Mutex::new(mtime(&opts.config_path)),
    });

    if cfg.api.enabled {
        let d = daemon.clone();
        let addr = cfg.api.listen;
        match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => {
                tracing::info!("control API and dashboard on http://{addr}/");
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener, crate::api::router(d)).await {
                        tracing::error!("API server stopped: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::error!("cannot start control API on {addr}: {e}");
                rt.status.write().warnings.push(format!("control API unavailable on {addr}: {e}"));
            }
        }
    }

    // Network state first, so rule conditions and bypass targets are known before interception.
    let own = bound.clone();
    let mut snap = tokio::task::spawn_blocking(move || platform::os::collect_netstate(&own)).await.unwrap_or_default();
    snap.collected_ms = now_ms();
    rt.set_net(snap);

    if !platform::os::is_elevated() && cfg.interception.mode != InterceptMode::None {
        rt.status
            .write()
            .warnings
            .push("not running as administrator/root: interception and browser policies need elevated rights".into());
    }
    {
        let d = daemon.clone();
        tokio::task::spawn_blocking(move || d.rebuild_interceptors()).await.ok();
    }

    if cfg.browsers.secure_dns == crate::config::SecureDnsPolicy::Disable {
        let browsers: Vec<_> = cfg.browsers.browsers.iter().filter_map(|b| crate::browser::Browser::parse(b)).collect();
        let opts = crate::browser::PolicyOptions {
            disable_builtin_dns_client: cfg.browsers.disable_builtin_dns_client,
            firefox_excluded_domains: None,
        };
        match tokio::task::spawn_blocking(move || crate::browser::disable_secure_dns(&browsers, &opts)).await {
            Ok(Ok(actions)) => actions.iter().for_each(|a| tracing::info!("browsers: {a}")),
            Ok(Err(e)) => rt.status.write().warnings.push(format!("browser policies: {e}")),
            Err(_) => {}
        }
    }

    // Watchdog: network state, interception layers, self-test, config file changes.
    {
        let d = daemon.clone();
        tokio::spawn(async move {
            let mut last_net = Instant::now() - Duration::from_secs(3600);
            let mut last_selftest = Instant::now() - Duration::from_secs(3600);
            let mut last_probe = Instant::now() - Duration::from_secs(3600);
            let mut selftest_failures = 0u32;
            let mut fail_open_trips = 0u32;
            let mut was_suspended = false;
            loop {
                let cfg = d.rt.config();
                // `itsalwaysdns panic` leaves a marker: stay out of the way until resume/install.
                if platform::panic_marker().exists() && !d.rt.pause_state().0 {
                    tracing::warn!("disabled by `itsalwaysdns panic`; run `itsalwaysdns resume` to route again");
                    d.rt.pause(None);
                }
                // Something intercepting every port-53 flow (ours included) turns pf into a loop.
                // Probe before (re)applying the capture layer and on every self-test interval.
                // A suspension that just ended must be followed by a fresh probe before this
                // iteration's watchdog pass re-applies pf, or a hijack would get one interval of pf.
                let suspended_now = d.rt.capture_suspension.active().is_some();
                if was_suspended && !suspended_now {
                    last_probe = Instant::now() - Duration::from_secs(3600);
                }
                was_suspended = suspended_now;
                let captures = d.captures();
                if captures
                    && !d.rt.pause_state().0
                    && last_probe.elapsed()
                        >= Duration::from_secs(cfg.interception.selftest_interval_secs.clamp(5, 3600))
                {
                    let echoes = d.rt.probe_echoes.load(std::sync::atomic::Ordering::Relaxed);
                    let found =
                        crate::guard::hijack_probe(crate::guard::HIJACK_PROBE_TARGET, Duration::from_millis(1500))
                            .await;
                    let echoed = d.rt.probe_echoes.load(std::sync::atomic::Ordering::Relaxed) > echoes;
                    if let Some(detail) =
                        found.or_else(|| echoed.then(|| "the daemon's own probe query came back to it".to_string()))
                    {
                        let hold = Duration::from_secs(cfg.interception.selftest_interval_secs.clamp(5, 3600))
                            .as_millis() as u64
                            * 3;
                        d.rt.capture_suspension.suspend(hold.max(60_000), format!("DNS hijack detected: {detail}"));
                        let mut st = d.rt.status.write();
                        st.warnings.retain(|w| !w.starts_with("hijack:"));
                        st.warnings.push(format!("hijack: {detail}. pf capture is off; see `itsalwaysdns doctor`."));
                    } else {
                        d.rt.status.write().warnings.retain(|w| !w.starts_with("hijack:"));
                    }
                    last_probe = Instant::now();
                }
                let interval = Duration::from_secs(cfg.interception.watchdog_interval_secs.clamp(1, 300));
                if last_net.elapsed() >= Duration::from_secs(15) {
                    let own = d.rt.listen.read().clone();
                    if let Ok(mut snap) =
                        tokio::task::spawn_blocking(move || platform::os::collect_netstate(&own)).await
                    {
                        snap.collected_ms = now_ms();
                        let prev = d.rt.net();
                        let changed = prev.interfaces != snap.interfaces || prev.system_dns != snap.system_dns;
                        d.rt.set_net(snap);
                        if changed && prev.collected_ms != 0 {
                            // Answers can differ per network (VPN up/down): start clean.
                            tracing::info!("network change detected");
                            d.rt.cache.flush();
                        }
                    }
                    last_net = Instant::now();
                }
                let d2 = d.clone();
                let changed = tokio::task::spawn_blocking(move || d2.watchdog_pass()).await.unwrap_or(false);
                if changed && cfg.interception.flush_os_cache {
                    let _ = tokio::task::spawn_blocking(platform::os::flush_os_cache).await;
                    last_selftest = Instant::now() - Duration::from_secs(3600);
                }
                let (paused, _) = d.rt.pause_state();
                let st_interval = Duration::from_secs(cfg.interception.selftest_interval_secs.clamp(5, 3600));
                if cfg.interception.mode == InterceptMode::None || paused {
                    let mut st = d.rt.status.write();
                    st.selftest_ok = None;
                    st.selftest_detail =
                        if paused { "paused".into() } else { "interception disabled (mode = none)".into() };
                } else if last_selftest.elapsed() >= st_interval
                    || (selftest_failures > 0 && last_selftest.elapsed() >= interval)
                {
                    // Give freshly applied layers a moment before testing them.
                    if changed {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    if let Ok((ok, detail)) = tokio::task::spawn_blocking(selftest_once).await {
                        let mut st = d.rt.status.write();
                        if st.selftest_ok != Some(ok) {
                            if ok {
                                tracing::info!("self-test passed: {detail}");
                            } else {
                                tracing::warn!("self-test failed: {detail}");
                            }
                        }
                        st.selftest_ok = Some(ok);
                        st.selftest_ms = Some(now_ms());
                        st.selftest_detail = detail;
                        drop(st);
                        // Never hold a capture layer while the canary cannot reach us: fail open
                        // to the system's DNS, then retry with exponential back-off.
                        let capturing = captures && d.rt.capture_suspension.active().is_none();
                        if ok {
                            selftest_failures = 0;
                            fail_open_trips = 0;
                        } else if capturing {
                            selftest_failures += 1;
                            if selftest_failures >= 3 {
                                fail_open_trips += 1;
                                let mins = 1u64 << (fail_open_trips - 1).min(5);
                                d.rt.capture_suspension.suspend(
                                    mins * 60_000,
                                    format!("self-test failed {selftest_failures} times in a row with pf on; retrying in {mins} min"),
                                );
                                selftest_failures = 0;
                                d.poke();
                            }
                        }
                    }
                    last_selftest = Instant::now();
                }
                // Config file edited by hand?
                let current = mtime(&d.config_path);
                let known = *d.config_mtime.lock();
                if current.is_some() && current != known {
                    *d.config_mtime.lock() = current;
                    let d3 = d.clone();
                    match tokio::task::spawn_blocking(move || d3.reload()).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => tracing::error!("config change ignored: {e}"),
                        Err(_) => {}
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = d.wake.notified() => {}
                }
            }
        });
    }

    // Health probes.
    {
        let d = daemon.clone();
        tokio::spawn(async move {
            loop {
                d.check_all().await;
                let secs = d.rt.config().health.interval_secs.clamp(5, 3600);
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        });
    }

    tracing::info!("ItsAlwaysDNS {} running (config {})", env!("CARGO_PKG_VERSION"), opts.config_path.display());
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
    tracing::info!("shutting down");
    let d = daemon.clone();
    tokio::task::spawn_blocking(move || d.teardown()).await.ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_path_stays_in_the_log_folder() {
        let dir = std::env::temp_dir().join("iad-logs");
        let ok = |new: Option<PathBuf>, current: Option<PathBuf>| {
            check_log_path(new.as_deref(), current.as_deref(), &dir).is_ok()
        };
        let outside = std::env::temp_dir().join("elsewhere.jsonl");
        assert!(ok(None, None));
        assert!(ok(Some(dir.join("queries.jsonl")), None));
        assert!(ok(Some(dir.join("sub").join("queries.jsonl")), None));
        assert!(!ok(Some(outside.clone()), None));
        assert!(!ok(Some(dir.clone()), None));
        assert!(!ok(Some(dir.join("..").join("elsewhere.jsonl")), None));
        assert!(!ok(Some("queries.jsonl".into()), None));
        // Already set in the config file by an administrator: other edits must still save.
        assert!(ok(Some(outside.clone()), Some(outside.clone())));
        assert!(!ok(Some(outside), Some(dir.join("queries.jsonl"))));
    }

    #[test]
    fn private_file_replaces_a_readable_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin-token");
        std::fs::write(&path, "old token that was longer").unwrap();
        write_private(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
