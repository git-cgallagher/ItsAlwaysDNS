//! Loopback control API + dashboard (used by the menu bar app, the CLI and the browser UI).
//!
//! Security model: the API only listens on loopback. Every `/api` call needs the bearer token
//! (`Authorization: Bearer …` or `X-ItsAlwaysDNS-Token`), which the dashboard page embeds and
//! the tray/CLI read from the token file. Together with the Host-header check this stops web
//! pages from driving the API (CSRF, DNS rebinding); it is not meant to stop local processes.
//! Those can read status, pause, flush and so on, but anything that makes the daemon write or
//! open files of the caller's choosing also needs the admin token (`X-ItsAlwaysDNS-Admin`),
//! which only root/administrators can read.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{Json, Router};

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon::Daemon;
use crate::dns;
use crate::engine::QueryContext;
use crate::querylog::LogQuery;

type AppState = Arc<Daemon>;

/// Header carrying the admin token.
pub const ADMIN_HEADER: &str = "x-itsalwaysdns-admin";

pub fn router(d: Arc<Daemon>) -> Router {
    // Validating also opens the files a config names (`domain_files`) as the daemon.
    let admin = Router::new()
        .route("/config", put(put_config))
        .route("/config/validate", post(validate_config))
        .route("/config/json", put(put_config_json))
        .route("/config/json/validate", post(validate_config_json))
        .route("/browsers/secure-dns", post(browsers_secure_dns))
        .route_layer(middleware::from_fn_with_state(d.clone(), require_admin_token));
    let api = Router::new()
        .route("/status", get(status))
        .route("/servers", get(servers))
        .route("/servers/{name}/check", post(check_server))
        .route("/check", post(check_all))
        .route("/pools", get(pools))
        .route("/rules", get(rules))
        .route("/log", get(log).delete(clear_log))
        .route("/config", get(get_config))
        .route("/config/json", get(get_config_json))
        .route("/import/yogadns", post(import_yogadns))
        .route("/reload", post(reload))
        .route("/cache/flush", post(flush_cache))
        .route("/pause", post(pause))
        .route("/resume", post(resume))
        .route("/query", post(query))
        .route("/network", get(network))
        .route("/doctor", get(doctor))
        .route("/browsers", get(browsers))
        .merge(admin)
        .layer(middleware::from_fn_with_state(d.clone(), require_token));
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(|| async { asset("application/javascript", APP_JS) }))
        .route("/style.css", get(|| async { asset("text/css", STYLE_CSS) }))
        .route("/favicon.svg", get(|| async { asset("image/svg+xml", FAVICON) }))
        .nest("/api", api)
        .layer(middleware::from_fn(check_host))
        .with_state(d)
}

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");
const FAVICON: &str = include_str!("../web/favicon.svg");

fn asset(ct: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ct), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

async fn index(State(d): State<AppState>) -> Response {
    let html = INDEX_HTML.replace("{{API_TOKEN}}", &d.api_token);
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::HeaderName::from_static("x-frame-options"), "DENY"),
        ],
        html,
    )
        .into_response()
}

/// Rejects requests whose Host header is not loopback (DNS-rebinding protection).
async fn check_host(req: Request, next: Next) -> Response {
    let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    // Strip the port; a rebinding attack would present the attacker's hostname here.
    let name = match host.rfind(':') {
        Some(i) if !host.ends_with(']') => &host[..i],
        _ => host,
    };
    let ok = matches!(name.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if !ok {
        return (StatusCode::FORBIDDEN, "bad Host header").into_response();
    }
    next.run(req).await
}

async fn require_token(State(d): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim);
    let custom = headers.get("x-itsalwaysdns-token").and_then(|h| h.to_str().ok()).map(str::trim);
    let presented = bearer.or(custom).unwrap_or("");
    if !constant_eq(presented.as_bytes(), d.api_token.as_bytes()) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong API token");
    }
    next.run(req).await
}

/// Runs after `require_token`, on the routes that change the config or browser policies.
async fn require_admin_token(State(d): State<AppState>, req: Request, next: Next) -> Response {
    let presented = req.headers().get(ADMIN_HEADER).and_then(|h| h.to_str().ok()).map(str::trim).unwrap_or("");
    if !constant_eq(presented.as_bytes(), d.admin_token.as_bytes()) {
        let how = if cfg!(windows) { "in an elevated terminal" } else { "with sudo" };
        let error = format!(
            "this change needs administrator rights: run the command {how}, or in the dashboard enter the token \
             printed by `itsalwaysdns admin-token` (run {how})"
        );
        let body = json!({"ok": false, "error": error, "admin_required": true});
        return (StatusCode::FORBIDDEN, Json(body)).into_response();
    }
    next.run(req).await
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({"ok": false, "error": msg.into()}))).into_response()
}

async fn status(State(d): State<AppState>) -> Json<Value> {
    let rt = &d.rt;
    let engine = rt.engine();
    let st = rt.status.read().clone();
    let mut warnings = st.warnings.clone();
    warnings.extend(engine.warnings.iter().cloned());
    for l in &st.layers {
        if l.active && l.detail.contains("only routes the listed domains") {
            warnings.push(format!("{}: {}", l.name, l.detail));
        }
    }
    let (paused, until) = rt.pause_state();
    // One overall verdict so clients don't have to guess which layers are optional.
    let health = rt.health.snapshot();
    let mode_none = st.mode == "none" || st.mode.is_empty();
    let any_layer_active = st.layers.iter().any(|l| l.active);
    let server_states: Vec<_> = engine.servers.iter().filter_map(|u| health.get(&u.name).map(|h| h.state)).collect();
    let (state, reasons): (&str, Vec<String>) = if paused {
        ("paused", vec![])
    } else {
        let mut problems = Vec::new();
        if st.selftest_ok == Some(false) {
            problems.push(format!("self-test failed: {}", st.selftest_detail));
        }
        if !mode_none && !st.layers.is_empty() && !any_layer_active {
            problems.push("no interception layer is active".to_string());
        }
        if !problems.is_empty() {
            ("problem", problems)
        } else {
            let mut minor = Vec::new();
            for l in st.layers.iter().filter(|l| !l.active) {
                minor.push(format!("{} layer inactive: {}", l.name, l.detail));
            }
            let down = server_states.iter().filter(|s| **s == crate::health::HealthState::Down).count();
            let degraded = server_states.iter().filter(|s| **s == crate::health::HealthState::Degraded).count();
            if down > 0 {
                minor.push(format!("{down} server(s) down"));
            }
            if degraded > 0 {
                minor.push(format!("{degraded} server(s) degraded"));
            }
            if minor.is_empty() { ("ok", vec![]) } else { ("degraded", minor) }
        }
    };
    Json(json!({
        "state": state,
        "state_reasons": reasons,
        "version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "uptime_secs": rt.started.elapsed().as_secs(),
        "config_path": d.config_path,
        "listen": *rt.listen.read(),
        "api": engine.config.api.listen,
        "elevated": crate::platform::os::is_elevated(),
        "interception": {
            "mode": st.mode,
            "layers": st.layers,
            "selftest_ok": st.selftest_ok,
            "selftest_ms": st.selftest_ms,
            "selftest_detail": st.selftest_detail,
            "paused": paused,
            "paused_until_ms": until,
        },
        "stats": rt.stats.snapshot(),
        "cache": rt.cache.stats(),
        "servers": engine.servers.len(),
        "rules": engine.compiled.len(),
        "routed_domains": engine.routed_domains,
        "warnings": warnings,
        "last_log_id": rt.log.last_id(),
    }))
}

#[derive(Serialize)]
struct ServerView {
    name: String,
    address: String,
    protocol: Option<String>,
    description: Option<String>,
    interface: Option<String>,
    enabled: bool,
    used_by: Vec<String>,
    pools: Vec<String>,
    health: Option<crate::health::ServerHealth>,
}

fn server_views(d: &Daemon) -> Vec<ServerView> {
    let engine = d.rt.engine();
    let health = d.rt.health.snapshot();
    engine
        .config
        .servers
        .iter()
        .map(|s| {
            let up = engine.by_name.get(&s.name.to_ascii_lowercase());
            let pools: Vec<String> = engine
                .config
                .pools
                .iter()
                .filter(|p| p.servers.iter().any(|m| m.eq_ignore_ascii_case(&s.name)))
                .map(|p| p.name.clone())
                .collect();
            let used_by = engine
                .config
                .rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r.enabled)
                .filter(|(_, r)| {
                    r.target.as_ref().is_some_and(|t| {
                        t.eq_ignore_ascii_case(&s.name) || pools.iter().any(|p| p.eq_ignore_ascii_case(t))
                    })
                })
                .map(|(i, r)| r.display_name(i))
                .chain(
                    (engine.config.defaults.fallback.eq_ignore_ascii_case(&s.name)
                        || pools.iter().any(|p| p.eq_ignore_ascii_case(&engine.config.defaults.fallback)))
                    .then(|| "Default".to_string()),
                )
                .collect();
            ServerView {
                name: s.name.clone(),
                address: up.map(|u| u.display()).unwrap_or_else(|| s.address.clone()),
                protocol: up.map(|u| u.protocol().to_string()),
                description: s.description.clone(),
                interface: s.interface.clone(),
                enabled: s.enabled,
                used_by,
                pools,
                health: health.get(&s.name).cloned(),
            }
        })
        .collect()
}

async fn servers(State(d): State<AppState>) -> Json<Value> {
    Json(json!(server_views(&d)))
}

async fn check_server(State(d): State<AppState>, Path(name): Path<String>) -> Response {
    match d.check_server(&name).await {
        Some(h) => Json(json!(h)).into_response(),
        None => err(StatusCode::NOT_FOUND, format!("no enabled server named '{name}'")),
    }
}

async fn check_all(State(d): State<AppState>) -> Json<Value> {
    d.check_all().await;
    Json(json!(server_views(&d)))
}

async fn pools(State(d): State<AppState>) -> Json<Value> {
    let engine = d.rt.engine();
    let views: Vec<Value> = engine
        .pools
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "strategy": p.strategy,
                "members": p.members.iter().map(|m| json!({
                    "name": m.name,
                    "address": m.display(),
                    "state": d.rt.health.get(&m.name).map(|h| h.state).unwrap_or_default(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Json(json!(views))
}

async fn rules(State(d): State<AppState>) -> Json<Value> {
    let engine = d.rt.engine();
    let snap = d.rt.net();
    let mut out: Vec<Value> = engine
        .config
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let c = &engine.compiled[i];
            json!({
                "index": i,
                "name": c.name,
                "enabled": r.enabled,
                "active": engine.rule_active(i, &snap),
                "inactive_reason": engine.rule_inactive_reason(i, &snap),
                "domains": r.domains,
                "domain_files": r.domain_files,
                "action": r.action,
                "target": r.target,
                "interface": r.interface,
                "when": r.when,
                "types": r.types,
                "effective": engine.describe_rule(c),
            })
        })
        .collect();
    out.push(json!({
        "index": null,
        "name": "Default",
        "enabled": true,
        "active": true,
        "domains": ["*"],
        "action": engine.default_rule.action,
        "target": engine.config.defaults.fallback,
        "effective": engine.describe_rule(&engine.default_rule),
    }));
    Json(json!(out))
}

async fn log(State(d): State<AppState>, Query(q): Query<LogQuery>) -> Json<Value> {
    let entries = d.rt.log.query(&q);
    let limit = q.limit.unwrap_or(500).min(10_000);
    // More new entries arrived than fit in `limit`: the client missed some. Only meaningful
    // without content filters (hiding the rare self-test entries is fine).
    let unfiltered = q.q.as_deref().is_none_or(str::is_empty) && q.action.is_none() && q.rule.is_none();
    let gap =
        unfiltered && q.after > 0 && entries.len() >= limit && entries.first().is_some_and(|e| e.id > q.after + 1);
    Json(json!({ "last_id": d.rt.log.last_id(), "gap": gap, "entries": entries }))
}

async fn clear_log(State(d): State<AppState>) -> Json<Value> {
    d.rt.log.clear();
    Json(json!({"ok": true}))
}

/// Modification time of the config file (ms), used as an optimistic-concurrency version.
fn config_version(path: &std::path::Path) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Deserialize, Default)]
struct VersionQuery {
    /// The `version` the editor loaded; a mismatch means the file changed meanwhile (409).
    version: Option<u64>,
}

async fn get_config(State(d): State<AppState>) -> Response {
    match std::fs::read_to_string(&d.config_path) {
        Ok(text) => Json(json!({ "path": d.config_path, "text": text, "version": config_version(&d.config_path) }))
            .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("cannot read {}: {e}", d.config_path.display())),
    }
}

async fn put_config(State(d): State<AppState>, Query(v): Query<VersionQuery>, body: String) -> Response {
    if let Some(expected) = v.version
        && expected != config_version(&d.config_path)
    {
        return err(
            StatusCode::CONFLICT,
            "the config file changed since you loaded it; reload and re-apply your edits",
        );
    }
    let d2 = d.clone();
    match tokio::task::spawn_blocking(move || d2.save_config(&body)).await {
        Ok(Ok(warnings)) => {
            Json(json!({"ok": true, "warnings": warnings, "version": config_version(&d.config_path)})).into_response()
        }
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn validate_config(State(d): State<AppState>, body: String) -> Json<Value> {
    let parsed = crate::config::Config::parse(&body).map_err(|e| e.to_string());
    match parsed.and_then(|cfg| d.check_submitted(cfg)) {
        Ok(engine) => Json(json!({"ok": true, "warnings": engine.warnings})),
        Err(e) => Json(json!({"ok": false, "error": e})),
    }
}

async fn reload(State(d): State<AppState>) -> Response {
    let d2 = d.clone();
    match tokio::task::spawn_blocking(move || d2.reload()).await {
        Ok(Ok(warnings)) => Json(json!({"ok": true, "warnings": warnings})).into_response(),
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn flush_cache(State(d): State<AppState>) -> Json<Value> {
    d.rt.cache.flush();
    let os = tokio::task::spawn_blocking(crate::platform::os::flush_os_cache).await;
    let os_flushed = matches!(os, Ok(Ok(())));
    Json(json!({"ok": true, "os_cache_flushed": os_flushed}))
}

#[derive(Deserialize, Default)]
struct PauseBody {
    minutes: Option<u64>,
}

async fn pause(State(d): State<AppState>, body: Option<Json<PauseBody>>) -> Json<Value> {
    let minutes = body.and_then(|b| b.0.minutes);
    d.pause(minutes);
    Json(json!({"ok": true, "minutes": minutes}))
}

async fn resume(State(d): State<AppState>) -> Json<Value> {
    d.resume();
    Json(json!({"ok": true}))
}

#[derive(Deserialize)]
struct QueryBody {
    name: String,
    #[serde(default, rename = "type")]
    qtype: Option<String>,
}

/// Resolves a name through the rules exactly like a real client would, returning the log entry.
async fn query(State(d): State<AppState>, Json(b): Json<QueryBody>) -> Response {
    let qtype = match b.qtype.as_deref().map(dns::type_from_name) {
        Some(Some(t)) => t,
        Some(None) => return err(StatusCode::BAD_REQUEST, "unknown query type"),
        None => dns::TYPE_A,
    };
    let raw = match dns::build_query(rand::random(), b.name.trim(), qtype, true, Some(4096)) {
        Ok(r) => r,
        Err(e) => return err(StatusCode::BAD_REQUEST, format!("bad name: {e}")),
    };
    // A unique pseudo client address lets us find exactly this query's log entry.
    let marker = SocketAddr::new("0.0.0.0".parse().unwrap(), rand::random_range(1..=u16::MAX));
    let ctx = QueryContext { client: marker, local: marker, tcp: true, proxy: None };
    let before = d.rt.log.last_id();
    let resp = d.rt.handle(&raw, &ctx).await;
    let entry =
        d.rt.log
            .query(&LogQuery { after: before, limit: Some(50), ..Default::default() })
            .into_iter()
            .rev()
            .find(|e| e.client == marker.to_string());
    Json(json!({ "ok": resp.is_some(), "entry": entry })).into_response()
}

async fn network(State(d): State<AppState>) -> Json<Value> {
    Json(json!(*d.rt.net()))
}

async fn doctor(State(d): State<AppState>) -> Response {
    let cfg = d.rt.config();
    match tokio::task::spawn_blocking(move || crate::platform::os::doctor(&cfg)).await {
        Ok(sections) => Json(json!(sections)).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn browsers(State(d): State<AppState>) -> Json<Value> {
    let cfg = d.rt.config();
    let list = configured_browsers(&cfg.browsers.browsers);
    let status = tokio::task::spawn_blocking(move || crate::browser::status(&list)).await.unwrap_or_default();
    Json(json!({ "policy": cfg.browsers.secure_dns, "browsers": status }))
}

fn configured_browsers(names: &[String]) -> Vec<crate::browser::Browser> {
    let list: Vec<_> = names.iter().filter_map(|b| crate::browser::Browser::parse(b)).collect();
    if list.is_empty() { crate::browser::Browser::all().to_vec() } else { list }
}

#[derive(Deserialize)]
struct SecureDnsBody {
    /// true = write policies turning Secure DNS off; false = remove ours.
    disable: bool,
    #[serde(default)]
    browsers: Option<Vec<String>>,
}

async fn browsers_secure_dns(State(d): State<AppState>, Json(b): Json<SecureDnsBody>) -> Response {
    let cfg = d.rt.config();
    let list = configured_browsers(b.browsers.as_deref().unwrap_or(&cfg.browsers.browsers));
    let opts = crate::browser::PolicyOptions {
        disable_builtin_dns_client: cfg.browsers.disable_builtin_dns_client,
        firefox_excluded_domains: None,
    };
    let result = tokio::task::spawn_blocking(move || {
        if b.disable { crate::browser::disable_secure_dns(&list, &opts) } else { crate::browser::restore(&list) }
    })
    .await;
    match result {
        Ok(Ok(actions)) => Json(json!({"ok": true, "actions": actions})).into_response(),
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// The parsed configuration as JSON (for form-based editors).
async fn get_config_json(State(d): State<AppState>) -> Response {
    match crate::config::Config::load(&d.config_path) {
        Ok(cfg) => Json(json!({ "path": d.config_path, "config": cfg, "version": config_version(&d.config_path) }))
            .into_response(),
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
    }
}

/// Saves a JSON configuration (rewritten as TOML; comments in the file are not preserved).
/// `?version=` works as for `PUT /api/config`.
async fn put_config_json(
    State(d): State<AppState>,
    Query(v): Query<VersionQuery>,
    Json(cfg): Json<crate::config::Config>,
) -> Response {
    if let Some(expected) = v.version
        && expected != config_version(&d.config_path)
    {
        return err(
            StatusCode::CONFLICT,
            "the config file changed since you loaded it; reload and re-apply your edits",
        );
    }
    let text = format!("# Saved from the ItsAlwaysDNS dashboard.\n\n{}", cfg.to_toml());
    let d2 = d.clone();
    match tokio::task::spawn_blocking(move || d2.save_config(&text)).await {
        Ok(Ok(warnings)) => {
            Json(json!({"ok": true, "warnings": warnings, "version": config_version(&d.config_path)})).into_response()
        }
        Ok(Err(e)) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// Validates a JSON configuration without saving it.
async fn validate_config_json(State(d): State<AppState>, Json(cfg): Json<crate::config::Config>) -> Json<Value> {
    let errors = cfg.validate();
    if !errors.is_empty() {
        return Json(json!({"ok": false, "error": format!("invalid configuration:\n  - {}", errors.join("\n  - "))}));
    }
    match d.check_submitted(cfg) {
        Ok(engine) => Json(json!({"ok": true, "warnings": engine.warnings})),
        Err(e) => Json(json!({"ok": false, "error": e})),
    }
}

/// Converts a YogaDNS Configuration.xml (request body) to TOML, merged into the current config
/// (listen/API/log/browser settings are kept); nothing is saved.
async fn import_yogadns(State(d): State<AppState>, body: String) -> Response {
    let base = crate::config::Config::load(&d.config_path).unwrap_or_else(|_| (*d.rt.config()).clone());
    match crate::yogadns::import_into(&body, None, base) {
        Ok(imported) => Json(json!({
            "ok": true,
            "toml": crate::yogadns::render(&imported),
            "notes": imported.notes,
        }))
        .into_response(),
        Err(e) => err(StatusCode::UNPROCESSABLE_ENTITY, e),
    }
}
