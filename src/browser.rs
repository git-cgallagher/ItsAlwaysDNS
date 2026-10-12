//! Browser Secure DNS (DNS-over-HTTPS) policy.
//!
//! Browsers with Secure DNS on send lookups straight to a public resolver over HTTPS, which bypasses
//! the system resolver and therefore ItsAlwaysDNS. This module reads and writes the machine-wide
//! policies that turn it off. The mechanics are researched in
//! `docs/research/browser-securedns-and-local-network.md`; `docs/browser-secure-dns.md` explains
//! them for users.
//!
//! - Windows: values under `HKLM\SOFTWARE\Policies\...`, written with `reg.exe`. Every value we write
//!   is recorded under `HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies` (`<browser>.<setting>` = value).
//! - macOS: Chromium family: a configuration profile (mandatory, but the user has to approve it in
//!   System Settings) plus `defaults write /Library/Preferences/<domain>`, which only reaches the
//!   *recommended* level (a best-effort default until the profile is approved). Firefox:
//!   `defaults write /Library/Preferences/org.mozilla.firefox`, an officially supported policy source.
//! - Linux: `itsalwaysdns.json` in each Chromium-family `policies/managed` directory, and a merge into
//!   `/etc/firefox/policies/policies.json`.
//!
//! On macOS and Linux what we wrote is recorded in `<state_dir>/browser-policies.json`. A policy set
//! by someone else (IT, Group Policy, MDM) is never overwritten or removed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{BrowserConfig, SecureDnsPolicy};
use crate::platform::{cmd, paths};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
    Chromium,
    Firefox,
}

impl Browser {
    /// Accepts the config names (`chrome`, `edge`, `brave`, `chromium`, `firefox`) and a few aliases.
    pub fn parse(s: &str) -> Option<Browser> {
        match s.trim().to_ascii_lowercase().as_str() {
            "chrome" | "google-chrome" | "google chrome" | "googlechrome" => Some(Browser::Chrome),
            "edge" | "msedge" | "microsoft-edge" | "microsoft edge" => Some(Browser::Edge),
            "brave" | "brave-browser" | "brave browser" => Some(Browser::Brave),
            "chromium" | "chromium-browser" => Some(Browser::Chromium),
            "firefox" | "mozilla-firefox" | "mozilla firefox" => Some(Browser::Firefox),
            _ => None,
        }
    }

    pub fn all() -> [Browser; 5] {
        [Browser::Chrome, Browser::Edge, Browser::Brave, Browser::Chromium, Browser::Firefox]
    }

    pub fn label(&self) -> &'static str {
        match self {
            Browser::Chrome => "Google Chrome",
            Browser::Edge => "Microsoft Edge",
            Browser::Brave => "Brave",
            Browser::Chromium => "Chromium",
            Browser::Firefox => "Firefox",
        }
    }

    /// The config / API name.
    pub fn id(&self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Brave => "brave",
            Browser::Chromium => "chromium",
            Browser::Firefox => "firefox",
        }
    }

    /// Chrome, Edge, Brave and Chromium share Chromium's policy engine.
    pub fn is_chromium(&self) -> bool {
        !matches!(self, Browser::Firefox)
    }

    /// The in-browser page that shows the effective policies.
    pub fn policy_page(&self) -> &'static str {
        match self {
            Browser::Chrome | Browser::Chromium => "chrome://policy",
            Browser::Edge => "edge://policy",
            Browser::Brave => "brave://policy",
            Browser::Firefox => "about:policies",
        }
    }

    /// macOS preference domain the browser reads policy from.
    pub fn macos_domain(&self) -> &'static str {
        match self {
            Browser::Chrome => "com.google.Chrome",
            Browser::Edge => "com.microsoft.Edge",
            Browser::Brave => "com.brave.Browser",
            Browser::Chromium => "org.chromium.Chromium",
            Browser::Firefox => "org.mozilla.firefox",
        }
    }
}

/// Parses config names, rejecting unknown ones. Duplicates are dropped, order is kept.
pub fn parse_list(names: &[String]) -> anyhow::Result<Vec<Browser>> {
    let mut out = Vec::new();
    for n in names {
        let b = Browser::parse(n)
            .ok_or_else(|| anyhow!("unknown browser '{n}' (expected chrome, edge, brave, chromium or firefox)"))?;
        if !out.contains(&b) {
            out.push(b);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserStatus {
    pub browser: Browser,
    /// Best effort; `None` = unknown.
    pub installed: Option<bool>,
    /// "off (policy)", "not managed", "automatic (policy)", "secure (policy)", "off (recommended)",
    /// "not managed (user setting: secure)", ...
    pub secure_dns: String,
    /// A policy value ItsAlwaysDNS wrote is present and unchanged.
    pub managed_by_itsalwaysdns: bool,
    /// Where it was read from, plus anything the user should know.
    pub detail: String,
    /// The browser must be restarted to pick up a change (Firefox reads policy only at startup).
    pub needs_restart: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyOptions {
    /// Chromium family: `BuiltInDnsClientEnabled=false`.
    pub disable_builtin_dns_client: bool,
    /// Firefox: instead of turning DoH off entirely, exclude these domains (keeps DoH for everything else).
    /// `*.` prefixes are stripped; invalid entries are dropped. `Some(empty)` behaves like `None`.
    pub firefox_excluded_domains: Option<Vec<String>>,
}

impl PolicyOptions {
    pub fn from_config(cfg: &BrowserConfig) -> PolicyOptions {
        PolicyOptions { disable_builtin_dns_client: cfg.disable_builtin_dns_client, firefox_excluded_domains: None }
    }
}

/// Applies `[browsers]` from the config: `disable` writes the policies, `unmanaged` touches nothing
/// (it does not undo an earlier `disable`; that is [`restore`]).
pub fn apply_config(cfg: &BrowserConfig) -> anyhow::Result<Vec<String>> {
    match cfg.secure_dns {
        SecureDnsPolicy::Unmanaged => Ok(vec![]),
        SecureDnsPolicy::Disable => disable_secure_dns(&parse_list(&cfg.browsers)?, &PolicyOptions::from_config(cfg)),
    }
}

pub fn status(browsers: &[Browser]) -> Vec<BrowserStatus> {
    let browsers = dedup(browsers);
    let mut out = os_status(&browsers);
    for s in &mut out {
        if s.browser == Browser::Firefox && !s.needs_restart {
            s.needs_restart = firefox_needs_restart();
        }
    }
    out
}

/// Writes machine policies turning Secure DNS off. Returns human-readable actions, including any
/// step the user must finish themselves (macOS profile approval). Needs admin/root.
pub fn disable_secure_dns(browsers: &[Browser], opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
    os_disable(&dedup(browsers), opts)
}

/// Removes only the policies ItsAlwaysDNS wrote (never clobber an admin's/MDM's own policy).
pub fn restore(browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
    os_restore(&dedup(browsers))
}

// ---------------------------------------------------------------------------------------------
// The settings we manage, independent of where they are stored.

const DOH_MODE: &str = "DnsOverHttpsMode";
const BUILTIN_DNS: &str = "BuiltInDnsClientEnabled";
/// Firefox settings are named `<Policy>.<Key>`; each backend maps the dot to its own nesting.
const FF_ENABLED: &str = "DNSOverHTTPS.Enabled";
const FF_LOCKED: &str = "DNSOverHTTPS.Locked";
const FF_EXCLUDED: &str = "DNSOverHTTPS.ExcludedDomains";
/// macOS only: Firefox ignores `org.mozilla.firefox` policies unless this is true.
const FF_POLICIES_ENABLED: &str = "EnterprisePoliciesEnabled";

const CMD_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Val {
    Str(String),
    Bool(bool),
    List(Vec<String>),
}

impl Val {
    /// Stable text form, used for ownership records.
    fn canonical(&self) -> String {
        match self {
            Val::Str(s) => s.clone(),
            Val::Bool(b) => b.to_string(),
            Val::List(l) => l.join(","),
        }
    }

    fn display(&self) -> String {
        match self {
            Val::List(l) => l.join(", "),
            other => other.canonical(),
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Val::Str(s) => Value::String(s.clone()),
            Val::Bool(b) => Value::Bool(*b),
            Val::List(l) => Value::Array(l.iter().cloned().map(Value::String).collect()),
        }
    }

    fn from_json(v: &Value) -> Option<Val> {
        match v {
            Value::String(s) => Some(Val::Str(s.clone())),
            Value::Bool(b) => Some(Val::Bool(*b)),
            Value::Number(n) => Some(Val::Str(n.to_string())),
            Value::Array(items) => Some(Val::List(
                items.iter().map(|i| i.as_str().map(str::to_string).unwrap_or_else(|| i.to_string())).collect(),
            )),
            _ => None,
        }
    }
}

fn is_bool_setting(name: &str) -> bool {
    matches!(name, BUILTIN_DNS | FF_ENABLED | FF_LOCKED | FF_POLICIES_ENABLED)
}

fn is_list_setting(name: &str) -> bool {
    name == FF_EXCLUDED
}

fn parse_bool_text(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Setting {
    name: &'static str,
    val: Val,
}

/// What `disable_secure_dns` writes for `b`. The first entry is the primary setting: if someone else
/// already set it to a different value, the browser is left alone entirely.
fn desired_settings(b: Browser, opts: &PolicyOptions) -> Vec<Setting> {
    if b.is_chromium() {
        let mut v = vec![Setting { name: DOH_MODE, val: Val::Str("off".into()) }];
        if opts.disable_builtin_dns_client {
            v.push(Setting { name: BUILTIN_DNS, val: Val::Bool(false) });
        }
        return v;
    }
    let excluded = opts.firefox_excluded_domains.as_deref().map(normalize_domains).unwrap_or_default();
    let primary = if excluded.is_empty() {
        Setting { name: FF_ENABLED, val: Val::Bool(false) }
    } else {
        Setting { name: FF_EXCLUDED, val: Val::List(excluded) }
    };
    // Without Locked the policy only changes default pref values and a user's own DoH choice wins.
    vec![primary, Setting { name: FF_LOCKED, val: Val::Bool(true) }]
}

/// `*.lab.example`, `.Lab.Example.` -> `lab.example` (Firefox excludes a domain and its subdomains).
fn normalize_domains(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = list
        .iter()
        .map(|d| d.trim().trim_start_matches("*.").trim_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn dedup(browsers: &[Browser]) -> Vec<Browser> {
    let mut out = Vec::new();
    for b in browsers {
        if !out.contains(b) {
            out.push(*b);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Ownership-aware apply/remove, shared by every backend.

/// One place policies for one browser are stored (a registry key, a preference domain, a file).
trait PolicyStore {
    /// For messages, e.g. `HKLM\SOFTWARE\Policies\Google\Chrome`.
    fn location(&self) -> String;
    fn current(&self, name: &str) -> Option<Val>;
    /// Settings ItsAlwaysDNS wrote here: name -> canonical value written.
    fn owned(&self) -> BTreeMap<String, String>;
    /// Writes `s` and records that ItsAlwaysDNS owns it.
    fn write(&mut self, s: &Setting) -> anyhow::Result<()>;
    /// Deletes `name` and its ownership record. `Ok(false)`: kept because other policies need it.
    fn remove(&mut self, name: &str) -> anyhow::Result<bool>;
    /// Drops the ownership record only.
    fn forget(&mut self, name: &str) -> anyhow::Result<()>;
}

#[derive(Debug, Default)]
struct Outcome {
    actions: Vec<String>,
    changed: bool,
}

fn apply_settings(store: &mut dyn PolicyStore, label: &str, desired: &[Setting]) -> anyhow::Result<Outcome> {
    let mut out = Outcome::default();
    let Some(primary) = desired.first() else { return Ok(out) };
    let owned = store.owned();
    if let Some(cur) = store.current(primary.name)
        && cur != primary.val
        && owned.get(primary.name) != Some(&cur.canonical())
    {
        out.actions.push(format!(
            "{label}: not changed. {} is already set to \"{}\" in {} by someone else (IT, Group Policy or MDM?); \
             ItsAlwaysDNS does not override it",
            primary.name,
            cur.display(),
            store.location()
        ));
        return Ok(out);
    }
    // Settings we wrote earlier that are no longer wanted (options changed).
    for (name, ours) in &owned {
        if !desired.iter().any(|s| s.name == name) {
            out.changed |= remove_owned(store, label, name, ours, &mut out.actions)?;
        }
    }
    let (mut set, mut foreign) = (Vec::new(), Vec::new());
    for s in desired {
        let ours = owned.get(s.name);
        match store.current(s.name) {
            Some(c) if c == s.val => {
                if ours.is_none() {
                    foreign.push(format!("{}={}", s.name, c.display()));
                }
            }
            Some(c) if ours != Some(&c.canonical()) => out.actions.push(format!(
                "{label}: left {} = \"{}\" in {} alone (set by someone else)",
                s.name,
                c.display(),
                store.location()
            )),
            _ => {
                store.write(s)?;
                set.push(format!("{}={}", s.name, s.val.display()));
                out.changed = true;
            }
        }
    }
    if !set.is_empty() {
        out.actions.push(format!("{label}: set {} in {}", set.join(", "), store.location()));
    }
    if !foreign.is_empty() {
        out.actions.push(format!(
            "{label}: {} already set in {} by another policy source; left as is",
            foreign.join(", "),
            store.location()
        ));
    }
    if set.is_empty() && foreign.is_empty() && out.actions.is_empty() {
        out.actions.push(format!("{label}: already in place ({})", store.location()));
    }
    Ok(out)
}

/// Removes a setting we own if it still holds what we wrote; returns whether anything changed.
fn remove_owned(
    store: &mut dyn PolicyStore,
    label: &str,
    name: &str,
    ours: &str,
    actions: &mut Vec<String>,
) -> anyhow::Result<bool> {
    match store.current(name) {
        Some(c) if c.canonical() == ours => {
            if store.remove(name)? {
                actions.push(format!("{label}: removed {name} from {}", store.location()));
                Ok(true)
            } else {
                actions.push(format!("{label}: kept {name} in {} (other policies there need it)", store.location()));
                Ok(false)
            }
        }
        None => {
            store.forget(name)?;
            Ok(false)
        }
        Some(c) => {
            store.forget(name)?;
            actions.push(format!(
                "{label}: left {name} = \"{}\" in {}: it was changed after ItsAlwaysDNS set it",
                c.display(),
                store.location()
            ));
            Ok(false)
        }
    }
}

fn restore_settings(store: &mut dyn PolicyStore, label: &str) -> anyhow::Result<Outcome> {
    let mut out = Outcome::default();
    for (name, ours) in store.owned() {
        out.changed |= remove_owned(store, label, &name, &ours, &mut out.actions)?;
    }
    Ok(out)
}

/// The effective policy as shown in status.
#[derive(Debug, Clone, PartialEq)]
struct Summary {
    text: String,
    ours: bool,
    note: String,
}

/// Summarizes what `current` reports for `b`; `None` when no Secure DNS policy is set there.
/// `level` is "policy" or "recommended".
fn summarize(
    b: Browser,
    current: &dyn Fn(&str) -> Option<Val>,
    owned: &BTreeMap<String, String>,
    level: &str,
) -> Option<Summary> {
    let ours = |name: &str, v: &Val| owned.get(name) == Some(&v.canonical());
    if b.is_chromium() {
        let mode = current(DOH_MODE)?;
        let mut note = String::new();
        if let Some(Val::Bool(false)) = current(BUILTIN_DNS) {
            note = "BuiltInDnsClientEnabled=false (uses the OS resolver)".into();
        }
        return Some(Summary { text: format!("{} ({level})", mode.display()), ours: ours(DOH_MODE, &mode), note });
    }
    let enabled = current(FF_ENABLED);
    let excluded = current(FF_EXCLUDED);
    let locked = matches!(current(FF_LOCKED), Some(Val::Bool(true)));
    let note = match &excluded {
        Some(l) => format!("excluded from DoH: {}", l.display()),
        None => String::new(),
    };
    let text = match (&enabled, &excluded) {
        (Some(Val::Bool(false)), _) if locked => format!("off ({level})"),
        (Some(Val::Bool(false)), _) => format!("off ({level}, not locked: a user's own choice wins)"),
        (Some(Val::Bool(true)), _) => format!("on ({level})"),
        (Some(v), _) => format!("{} ({level})", v.display()),
        (None, Some(_)) => format!("domains excluded ({level})"),
        (None, None) => return None,
    };
    let ours = enabled.as_ref().is_some_and(|v| ours(FF_ENABLED, v))
        || excluded.as_ref().is_some_and(|v| ours(FF_EXCLUDED, v));
    Some(Summary { text, ours, note })
}

fn join_nonempty(parts: &[String]) -> String {
    parts.iter().filter(|p| !p.is_empty()).cloned().collect::<Vec<_>>().join("; ")
}

/// Collects actions across browsers and adds the follow-up hints.
#[derive(Default)]
struct Report {
    actions: Vec<String>,
    chromium_changed: bool,
    firefox_changed: bool,
}

impl Report {
    fn add(&mut self, b: Browser, o: Outcome) {
        self.actions.extend(o.actions);
        if o.changed {
            if b.is_chromium() {
                self.chromium_changed = true;
            } else {
                self.firefox_changed = true;
                FIREFOX_CHANGED_AT.store(now_secs(), Ordering::Relaxed);
            }
        }
    }

    fn finish(mut self, disabling: bool, result: anyhow::Result<()>) -> anyhow::Result<Vec<String>> {
        if let Err(e) = result {
            if self.actions.is_empty() {
                return Err(e);
            }
            return Err(anyhow!("{e:#} (done before the error: {})", self.actions.join("; ")));
        }
        if self.chromium_changed {
            if disabling {
                self.actions.push(
                    "Chrome, Edge and Brave now show \"Managed by your organization\": that is this policy, nothing else is monitored"
                        .into(),
                );
            }
            self.actions.push(
                "To apply now: open chrome://policy (edge://policy, brave://policy) and click Reload policies, or restart the browser; \
                 then clear stale lookups with Clear host cache at chrome://net-internals/#dns"
                    .into(),
            );
        }
        if self.firefox_changed {
            self.actions
                .push("Restart Firefox to apply (it reads policies only at startup); check about:policies".into());
        }
        if self.actions.is_empty() {
            self.actions.push(if disabling {
                "Nothing to do".into()
            } else {
                "Nothing to restore: ItsAlwaysDNS has not set any browser policy".into()
            });
        }
        Ok(self.actions)
    }
}

// ---------------------------------------------------------------------------------------------
// Firefox restart tracking (in memory: "changed since this process started").

static FIREFOX_CHANGED_AT: AtomicU64 = AtomicU64::new(0);

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Firefox reads policy at startup: a change needs a restart if Firefox was already running.
fn firefox_needs_restart() -> bool {
    let changed = FIREFOX_CHANGED_AT.load(Ordering::Relaxed);
    if changed == 0 {
        return false;
    }
    match firefox_oldest_start() {
        Some(Some(start)) => start <= changed,
        Some(None) => false,
        None => true,
    }
}

/// Start time (unix secs) of the oldest Firefox process: `Some(None)` = not running, `None` = unknown.
#[cfg(windows)]
fn firefox_oldest_start() -> Option<Option<u64>> {
    let out = cmd::powershell(
        "Get-Process -Name firefox -ErrorAction SilentlyContinue | ForEach-Object { try { ([DateTimeOffset]$_.StartTime).ToUnixTimeSeconds() } catch {} }",
    );
    if !out.ok() {
        return None;
    }
    Some(out.stdout.lines().filter_map(|l| l.trim().parse::<u64>().ok()).min())
}

#[cfg(unix)]
fn firefox_oldest_start() -> Option<Option<u64>> {
    let out = cmd::run_with("ps", &["-A", "-o", "etime=,comm="], None, CMD_TIMEOUT);
    if !out.ok() {
        return None;
    }
    let now = now_secs();
    Some(parse_ps_firefox_ages(&out.stdout).into_iter().map(|age| now.saturating_sub(age)).min())
}

#[cfg(not(any(windows, unix)))]
fn firefox_oldest_start() -> Option<Option<u64>> {
    None
}

/// Ages (seconds) of Firefox main processes in `ps -A -o etime=,comm=` output.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_ps_firefox_ages(text: &str) -> Vec<u64> {
    text.lines()
        .filter_map(|line| {
            let (etime, comm) = line.trim().split_once(char::is_whitespace)?;
            let base = comm.trim().rsplit('/').next()?;
            matches!(base, "firefox" | "firefox-bin" | "firefox-esr").then(|| parse_etime(etime)).flatten()
        })
        .collect()
}

/// `[[dd-]hh:]mm:ss` -> seconds.
#[cfg_attr(not(unix), allow(dead_code))]
fn parse_etime(s: &str) -> Option<u64> {
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0, s),
    };
    let parts = rest.split(':').map(|p| p.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?;
    let secs = match parts[..] {
        [m, s] => m * 60 + s,
        [h, m, s] => h * 3600 + m * 60 + s,
        _ => return None,
    };
    Some(days * 86400 + secs)
}

// ---------------------------------------------------------------------------------------------
// Users' own (non-policy) settings and installation detection, for status.

fn user_homes() -> Vec<PathBuf> {
    let (base, skip): (PathBuf, &[&str]) = if cfg!(windows) {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        (PathBuf::from(format!(r"{drive}\Users")), &["Public", "Default", "Default User", "All Users"])
    } else if cfg!(target_os = "macos") {
        (PathBuf::from("/Users"), &["Shared", "Guest"])
    } else {
        (PathBuf::from("/home"), &[])
    };
    let mut out: Vec<PathBuf> = fs::read_dir(&base)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    !name.starts_with('.') && !skip.contains(&name.as_str()) && e.file_type().is_ok_and(|t| t.is_dir())
                })
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default();
    if cfg!(target_os = "linux") {
        out.push(PathBuf::from("/root"));
    }
    out.sort();
    out
}

/// Chromium user-data directories relative to a home directory.
fn chromium_user_data(b: Browser) -> &'static [&'static str] {
    if cfg!(windows) {
        match b {
            Browser::Chrome => &[r"AppData\Local\Google\Chrome\User Data"],
            Browser::Edge => &[r"AppData\Local\Microsoft\Edge\User Data"],
            Browser::Brave => &[r"AppData\Local\BraveSoftware\Brave-Browser\User Data"],
            Browser::Chromium => &[r"AppData\Local\Chromium\User Data"],
            Browser::Firefox => &[],
        }
    } else if cfg!(target_os = "macos") {
        match b {
            Browser::Chrome => &["Library/Application Support/Google/Chrome"],
            Browser::Edge => &["Library/Application Support/Microsoft Edge"],
            Browser::Brave => &["Library/Application Support/BraveSoftware/Brave-Browser"],
            Browser::Chromium => &["Library/Application Support/Chromium"],
            Browser::Firefox => &[],
        }
    } else {
        match b {
            Browser::Chrome => &[".config/google-chrome"],
            Browser::Edge => &[".config/microsoft-edge"],
            Browser::Brave => &[".config/BraveSoftware/Brave-Browser"],
            Browser::Chromium => &[".config/chromium", "snap/chromium/common/chromium"],
            Browser::Firefox => &[],
        }
    }
}

fn firefox_profile_roots() -> &'static [&'static str] {
    if cfg!(windows) {
        &[r"AppData\Roaming\Mozilla\Firefox\Profiles"]
    } else if cfg!(target_os = "macos") {
        &["Library/Application Support/Firefox/Profiles"]
    } else {
        &[".mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox"]
    }
}

/// `dns_over_https.mode` from a Chromium `Local State` file; "automatic (default)" when unset.
fn local_state_doh_mode(text: &str) -> Option<String> {
    let v: Value = serde_json::from_str(text).ok()?;
    match v.get("dns_over_https").and_then(|d| d.get("mode")).and_then(Value::as_str) {
        Some(m) if !m.is_empty() => Some(m.to_string()),
        _ => Some("automatic (default)".into()),
    }
}

/// `network.trr.mode` from a Firefox `prefs.js`, described.
fn prefs_js_trr_mode(text: &str) -> String {
    let mode = text.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("user_pref(\"network.trr.mode\",")?;
        rest.trim().trim_end_matches(';').trim_end_matches(')').trim().parse::<i64>().ok()
    });
    match mode {
        None | Some(0) => "default".into(),
        Some(2) => "on".into(),
        Some(3) => "on (DoH only)".into(),
        Some(1 | 4 | 5) => "off".into(),
        Some(n) => format!("network.trr.mode={n}"),
    }
}

/// Each user's own Secure DNS setting: (who, mode).
fn user_doh_settings(b: Browser) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for home in user_homes() {
        let user = home.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if b.is_chromium() {
            for rel in chromium_user_data(b) {
                if let Ok(text) = fs::read_to_string(home.join(rel).join("Local State"))
                    && let Some(mode) = local_state_doh_mode(&text)
                {
                    out.push((user.clone(), mode));
                }
            }
        } else {
            for rel in firefox_profile_roots() {
                let Ok(rd) = fs::read_dir(home.join(rel)) else { continue };
                for e in rd.flatten() {
                    if let Ok(text) = fs::read_to_string(e.path().join("prefs.js")) {
                        let profile = e.file_name().to_string_lossy().into_owned();
                        out.push((format!("{user} ({profile})"), prefs_js_trr_mode(&text)));
                    }
                }
            }
        }
    }
    out
}

fn doh_rank(mode: &str) -> u8 {
    match mode {
        "secure" | "on (DoH only)" => 4,
        "on" | "automatic" => 3,
        "automatic (default)" | "default" => 2,
        "off" => 0,
        _ => 1,
    }
}

/// Status text and detail when no policy is set: shows the riskiest user setting found.
fn not_managed(b: Browser) -> (String, String) {
    let users = user_doh_settings(b);
    let Some(worst) = users.iter().map(|(_, m)| m.as_str()).max_by_key(|m| doh_rank(m)) else {
        return ("not managed".into(), String::new());
    };
    let detail = users.iter().map(|(u, m)| format!("{u}: {m}")).collect::<Vec<_>>().join(", ");
    (format!("not managed (user setting: {worst})"), format!("users' own Secure DNS settings: {detail}"))
}

/// Some(true) exists, Some(false) does not, None cannot tell (permission denied).
fn probe(p: &Path) -> Option<bool> {
    match fs::metadata(p) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn any_exists(paths: impl IntoIterator<Item = PathBuf>) -> Option<bool> {
    let mut unknown = false;
    for p in paths {
        match probe(&p) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(false) }
}

// ---------------------------------------------------------------------------------------------
// Ownership ledger (macOS, Linux).

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Ledger {
    /// macOS: preference keys written with `defaults write`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    defaults: Vec<LedgerEntry>,
    /// Linux: what was merged into Firefox's policies.json.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    firefox_json: Option<FirefoxJsonRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct LedgerEntry {
    /// Plist path without `.plist`, e.g. `/Library/Preferences/com.google.Chrome`.
    domain: String,
    /// Setting name (see the constants above).
    name: String,
    /// Canonical value written.
    value: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct FirefoxJsonRecord {
    path: String,
    /// The file did not exist before ItsAlwaysDNS created it.
    created_file: bool,
    /// `policies` copied from the distribution policies.json when the file was created.
    #[serde(default)]
    seed: Option<Value>,
    /// Setting name -> canonical value written.
    values: BTreeMap<String, String>,
}

impl Ledger {
    fn path() -> PathBuf {
        paths::state_dir().join("browser-policies.json")
    }

    fn load(path: &Path) -> anyhow::Result<Ledger> {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| {
                anyhow!(
                    "{} is corrupt ({e}); it records which browser policies ItsAlwaysDNS wrote. Fix or delete it",
                    path.display()
                )
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Ledger::default()),
            Err(e) => Err(io_err("read", path, e)),
        }
    }

    fn save(&self, path: &Path) -> anyhow::Result<()> {
        if *self == Ledger::default() {
            return match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_err("remove", path, e)),
                _ => Ok(()),
            };
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| io_err("create", dir, e))?;
        }
        write_file_atomic(path, serde_json::to_string_pretty(self)?.as_bytes())
    }

    fn owned_defaults(&self, domain: &str) -> BTreeMap<String, String> {
        self.defaults.iter().filter(|e| e.domain == domain).map(|e| (e.name.clone(), e.value.clone())).collect()
    }

    fn set_default(&mut self, domain: &str, name: &str, value: String) {
        self.remove_default(domain, name);
        self.defaults.push(LedgerEntry { domain: domain.into(), name: name.into(), value });
    }

    fn remove_default(&mut self, domain: &str, name: &str) {
        self.defaults.retain(|e| !(e.domain == domain && e.name == name));
    }
}

fn io_err(action: &str, path: &Path, e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        anyhow!("cannot {action} {}: permission denied (needs root / administrator rights)", path.display())
    } else {
        anyhow!("cannot {action} {}: {e}", path.display())
    }
}

/// Writes via a temporary file + rename, mode 0644 on Unix.
fn write_file_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".itsalwaysdns-tmp");
    let tmp = PathBuf::from(tmp);
    fs::write(&tmp, data).map_err(|e| io_err("write", &tmp, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err("replace", path, e));
    }
    Ok(())
}

/// Creates `dir` (and parents); a directory we create gets mode 0755 on Unix.
fn create_dir_0755(dir: &Path) -> anyhow::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| io_err("create", dir, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

fn require_root() -> anyhow::Result<()> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("writing browser policy needs root: run it with sudo, or let the ItsAlwaysDNS service do it");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// macOS configuration profile (pure; generated on every OS for tests).

pub const MACOS_PROFILE_IDENTIFIER: &str = "com.itsalwaysdns.browser-securedns";
pub const MACOS_PROFILE_NAME: &str = "ItsAlwaysDNS: browser Secure DNS off";

/// Where the generated profile is written on macOS.
pub fn macos_profile_path() -> PathBuf {
    paths::config_dir().join("ItsAlwaysDNS-SecureDNS.mobileconfig")
}

/// What the logged-in user runs (not root) to hand the profile to System Settings.
pub fn macos_open_command() -> String {
    format!("open \"{}\"", macos_profile_path().display())
}

/// Plist value for the XML writer.
enum POut {
    Str(String),
    Int(i64),
    Bool(bool),
    Array(Vec<POut>),
    Dict(Vec<(String, POut)>),
}

fn pdict(entries: Vec<(&str, POut)>) -> POut {
    POut::Dict(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn pstr(s: impl Into<String>) -> POut {
    POut::Str(s.into())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn write_plist(v: &POut, depth: usize, out: &mut String) {
    let ind = "\t".repeat(depth);
    match v {
        POut::Str(s) => out.push_str(&format!("{ind}<string>{}</string>\n", xml_escape(s))),
        POut::Int(n) => out.push_str(&format!("{ind}<integer>{n}</integer>\n")),
        POut::Bool(b) => out.push_str(&format!("{ind}<{b}/>\n")),
        POut::Array(items) if items.is_empty() => out.push_str(&format!("{ind}<array/>\n")),
        POut::Array(items) => {
            out.push_str(&format!("{ind}<array>\n"));
            for i in items {
                write_plist(i, depth + 1, out);
            }
            out.push_str(&format!("{ind}</array>\n"));
        }
        POut::Dict(entries) if entries.is_empty() => out.push_str(&format!("{ind}<dict/>\n")),
        POut::Dict(entries) => {
            out.push_str(&format!("{ind}<dict>\n"));
            for (k, v) in entries {
                out.push_str(&format!("{ind}\t<key>{}</key>\n", xml_escape(k)));
                write_plist(v, depth + 1, out);
            }
            out.push_str(&format!("{ind}</dict>\n"));
        }
    }
}

fn val_to_pout(v: &Val) -> POut {
    match v {
        Val::Str(s) => pstr(s.clone()),
        Val::Bool(b) => POut::Bool(*b),
        Val::List(l) => POut::Array(l.iter().map(|s| pstr(s.clone())).collect()),
    }
}

/// A UUID derived from `seed` (SHA-256, RFC 9562 version 8), so regenerating gives the same profile.
fn stable_uuid(seed: &str) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(format!("itsalwaysdns/browser-securedns/{seed}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x80;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex::encode_upper(b);
    format!("{}-{}-{}-{}-{}", &x[0..8], &x[8..12], &x[12..16], &x[16..20], &x[20..32])
}

/// The .mobileconfig XML for the Chromium-family browsers (payload type com.apple.ManagedClient.preferences, Forced) — pure function, used on macOS and testable everywhere.
///
/// Firefox is not part of the profile (it is configured with `defaults write`, which needs no approval).
/// The identifiers are fixed, so installing a newer profile replaces the old one; the UUIDs are
/// derived from the content, so the same input always yields byte-identical output.
pub fn macos_mobileconfig(browsers: &[Browser], opts: &PolicyOptions) -> String {
    let chromium: Vec<Browser> = dedup(browsers).into_iter().filter(Browser::is_chromium).collect();
    let domains = chromium
        .iter()
        .map(|b| {
            let settings =
                desired_settings(*b, opts).iter().map(|s| (s.name.to_string(), val_to_pout(&s.val))).collect();
            let forced = POut::Array(vec![pdict(vec![("mcx_preference_settings", POut::Dict(settings))])]);
            (b.macos_domain().to_string(), pdict(vec![("Forced", forced)]))
        })
        .collect();
    let key = format!(
        "{};builtin={}",
        chromium.iter().map(|b| b.id()).collect::<Vec<_>>().join(","),
        opts.disable_builtin_dns_client
    );
    let names = if chromium.is_empty() {
        "no browser".to_string()
    } else {
        chromium.iter().map(|b| b.label()).collect::<Vec<_>>().join(", ")
    };
    let prefs = pdict(vec![
        ("PayloadContent", POut::Dict(domains)),
        ("PayloadDisplayName", pstr("Browser Secure DNS")),
        ("PayloadEnabled", POut::Bool(true)),
        ("PayloadIdentifier", pstr(format!("{MACOS_PROFILE_IDENTIFIER}.prefs"))),
        ("PayloadType", pstr("com.apple.ManagedClient.preferences")),
        ("PayloadUUID", pstr(stable_uuid(&format!("prefs:{key}")))),
        ("PayloadVersion", POut::Int(1)),
    ]);
    let profile = pdict(vec![
        ("PayloadContent", POut::Array(vec![prefs])),
        (
            "PayloadDescription",
            pstr(format!(
                "Turns off Secure DNS (DNS-over-HTTPS) in {names} so ItsAlwaysDNS per-domain DNS routing applies. \
                 Remove it here, or with Restore browser Secure DNS in ItsAlwaysDNS."
            )),
        ),
        ("PayloadDisplayName", pstr(MACOS_PROFILE_NAME)),
        ("PayloadIdentifier", pstr(MACOS_PROFILE_IDENTIFIER)),
        ("PayloadOrganization", pstr("ItsAlwaysDNS")),
        ("PayloadRemovalDisallowed", POut::Bool(false)),
        ("PayloadScope", pstr("System")),
        ("PayloadType", pstr("Configuration")),
        ("PayloadUUID", pstr(stable_uuid(&format!("profile:{key}")))),
        ("PayloadVersion", POut::Int(1)),
    ]);
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n",
    );
    write_plist(&profile, 0, &mut out);
    out.push_str("</plist>\n");
    out
}

/// Browsers covered by a profile this module generated (from its XML).
fn browsers_in_profile(xml: &str) -> Vec<Browser> {
    Browser::all()
        .into_iter()
        .filter(|b| b.is_chromium() && xml.contains(&format!("<key>{}</key>", b.macos_domain())))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// OS dispatch.

#[cfg(windows)]
fn os_status(browsers: &[Browser]) -> Vec<BrowserStatus> {
    win::status(browsers)
}
#[cfg(windows)]
fn os_disable(browsers: &[Browser], opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
    win::disable(browsers, opts)
}
#[cfg(windows)]
fn os_restore(browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
    win::restore(browsers)
}

#[cfg(target_os = "macos")]
fn os_status(browsers: &[Browser]) -> Vec<BrowserStatus> {
    mac::status(browsers)
}
#[cfg(target_os = "macos")]
fn os_disable(browsers: &[Browser], opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
    mac::disable(browsers, opts)
}
#[cfg(target_os = "macos")]
fn os_restore(browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
    mac::restore(browsers)
}

#[cfg(target_os = "linux")]
fn os_status(browsers: &[Browser]) -> Vec<BrowserStatus> {
    linux::status(browsers, &linux::Roots::system())
}
#[cfg(target_os = "linux")]
fn os_disable(browsers: &[Browser], opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
    require_root()?;
    linux::with_ledger(
        &Ledger::path(),
        |ledger, report| linux::disable(browsers, opts, &linux::Roots::system(), ledger, report),
        true,
    )
}
#[cfg(target_os = "linux")]
fn os_restore(browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
    require_root()?;
    linux::with_ledger(
        &Ledger::path(),
        |ledger, report| linux::restore(browsers, &linux::Roots::system(), ledger, report),
        false,
    )
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn os_status(browsers: &[Browser]) -> Vec<BrowserStatus> {
    browsers
        .iter()
        .map(|&browser| BrowserStatus {
            browser,
            installed: None,
            secure_dns: "unknown".into(),
            managed_by_itsalwaysdns: false,
            detail: "browser policy is not supported on this OS".into(),
            needs_restart: false,
        })
        .collect()
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn os_disable(_browsers: &[Browser], _opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
    anyhow::bail!("browser policy is not supported on this OS")
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn os_restore(_browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
    anyhow::bail!("browser policy is not supported on this OS")
}

// ---------------------------------------------------------------------------------------------
// Windows: HKLM policy values via reg.exe.

#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use super::*;

    pub const MARKER_KEY: &str = r"HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies";
    const FIREFOX_KEY: &str = r"HKLM\SOFTWARE\Policies\Mozilla\Firefox";
    const APP_PATHS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

    pub fn policy_key(b: Browser) -> &'static str {
        match b {
            Browser::Chrome => r"HKLM\SOFTWARE\Policies\Google\Chrome",
            Browser::Edge => r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
            Browser::Brave => r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
            Browser::Chromium => r"HKLM\SOFTWARE\Policies\Chromium",
            Browser::Firefox => r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        }
    }

    /// Keys deleted when empty after removing our values, deepest first (never shared vendor roots
    /// such as `Policies\Microsoft`).
    fn cleanup_keys(b: Browser) -> &'static [&'static str] {
        match b {
            Browser::Chrome => &[r"HKLM\SOFTWARE\Policies\Google\Chrome", r"HKLM\SOFTWARE\Policies\Google"],
            Browser::Edge => &[r"HKLM\SOFTWARE\Policies\Microsoft\Edge"],
            Browser::Brave => &[r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave", r"HKLM\SOFTWARE\Policies\BraveSoftware"],
            Browser::Chromium => &[r"HKLM\SOFTWARE\Policies\Chromium"],
            Browser::Firefox => &[
                r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\ExcludedDomains",
                r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
                r"HKLM\SOFTWARE\Policies\Mozilla\Firefox",
                r"HKLM\SOFTWARE\Policies\Mozilla",
            ],
        }
    }

    /// (registry key, value name) of setting `name`. Firefox `DNSOverHTTPS.Enabled` lives in
    /// `...\Mozilla\Firefox\DNSOverHTTPS` as `Enabled`; a list setting is a subkey `<key>\<value>`
    /// holding values `1`, `2`, ... (Mozilla's ADMX convention).
    pub fn location_of(b: Browser, name: &str) -> (String, String) {
        if b.is_chromium() {
            return (policy_key(b).to_string(), name.to_string());
        }
        match name.rsplit_once('.') {
            Some((path, value)) => (format!(r"{FIREFOX_KEY}\{}", path.replace('.', "\\")), value.to_string()),
            None => (FIREFOX_KEY.to_string(), name.to_string()),
        }
    }

    pub fn marker_name(b: Browser, name: &str) -> String {
        format!("{}.{name}", b.id())
    }

    // reg.exe command lines (`/reg:64`: same view whatever our bitness).

    pub fn reg_add_sz(key: &str, name: &str, data: &str) -> Vec<String> {
        ["add", key, "/v", name, "/t", "REG_SZ", "/d", data, "/f", "/reg:64"].map(String::from).to_vec()
    }

    pub fn reg_add_dword(key: &str, name: &str, n: u32) -> Vec<String> {
        ["add", key, "/v", name, "/t", "REG_DWORD", "/d", &n.to_string(), "/f", "/reg:64"].map(String::from).to_vec()
    }

    pub fn reg_delete_value(key: &str, name: &str) -> Vec<String> {
        ["delete", key, "/v", name, "/f", "/reg:64"].map(String::from).to_vec()
    }

    /// Deletes a key with all its subkeys: only used on keys we own or verified empty.
    pub fn reg_delete_key(key: &str) -> Vec<String> {
        ["delete", key, "/f", "/reg:64"].map(String::from).to_vec()
    }

    pub fn reg_query(key: &str, recursive: bool) -> Vec<String> {
        let mut a = vec!["query".to_string(), key.to_string()];
        if recursive {
            a.push("/s".into());
        }
        a.push("/reg:64".into());
        a
    }

    /// One value from `reg query` output.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RegValue {
        pub key: String,
        pub name: String,
        pub kind: String,
        pub data: String,
    }

    #[derive(Debug, Clone, Default)]
    pub struct RegDump {
        pub keys: Vec<String>,
        pub values: Vec<RegValue>,
    }

    /// Lower-case `HKEY_LOCAL_MACHINE\...` form for comparisons (the registry is case-insensitive).
    pub fn norm_key(k: &str) -> String {
        let k = k.trim().trim_end_matches('\\');
        let lower = k.to_ascii_lowercase();
        match lower.strip_prefix(r"hklm\") {
            Some(rest) => format!(r"hkey_local_machine\{rest}"),
            None => lower,
        }
    }

    fn parse_reg_number(s: &str) -> Option<u64> {
        let s = s.trim();
        match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => s.parse().ok(),
        }
    }

    impl RegDump {
        /// Parses `reg query` output: key lines (`HKEY_...`) followed by indented
        /// `name    REG_TYPE    data` lines.
        pub fn parse(out: &str) -> RegDump {
            let mut dump = RegDump::default();
            let mut current = String::new();
            for line in out.lines() {
                let line = line.trim_end_matches('\r');
                if line.trim().is_empty() {
                    continue;
                }
                if line.starts_with("HKEY_") {
                    current = line.trim().to_string();
                    dump.keys.push(current.clone());
                    continue;
                }
                let Some(rest) = line.strip_prefix("    ") else { continue };
                let Some(idx) = rest.find("    REG_") else { continue };
                let after = &rest[idx + 4..];
                let (kind, data) = match after.find("    ") {
                    Some(i) => (&after[..i], &after[i + 4..]),
                    None => (after.trim(), ""),
                };
                dump.values.push(RegValue {
                    key: current.clone(),
                    name: rest[..idx].to_string(),
                    kind: kind.trim().to_string(),
                    data: data.to_string(),
                });
            }
            dump
        }

        pub fn merge(&mut self, other: RegDump) {
            self.keys.extend(other.keys);
            self.values.extend(other.values);
        }

        pub fn has_key(&self, key: &str) -> bool {
            let k = norm_key(key);
            self.keys.iter().any(|x| norm_key(x) == k)
        }

        pub fn values_in(&self, key: &str) -> Vec<&RegValue> {
            let k = norm_key(key);
            self.values.iter().filter(|v| norm_key(&v.key) == k).collect()
        }

        pub fn value(&self, key: &str, name: &str) -> Option<&RegValue> {
            self.values_in(key).into_iter().find(|v| v.name.eq_ignore_ascii_case(name))
        }

        /// For the output of a non-recursive `reg query <key>` that succeeded: the key has no values and
        /// no subkeys. (reg.exe prints the key's own header only when it has values, and lists each
        /// subkey as a full path line.)
        pub fn is_empty_listing(&self, key: &str) -> bool {
            let k = norm_key(key);
            self.values.is_empty() && self.keys.iter().all(|x| norm_key(x) == k)
        }

        /// Typed value of setting `name` for `b`.
        pub fn setting(&self, b: Browser, name: &str) -> Option<Val> {
            let (key, value) = location_of(b, name);
            if is_list_setting(name) {
                let mut items: Vec<(u64, String, String)> = self
                    .values_in(&format!(r"{key}\{value}"))
                    .into_iter()
                    .map(|v| (v.name.parse().unwrap_or(u64::MAX), v.name.clone(), v.data.clone()))
                    .collect();
                if items.is_empty() {
                    return None;
                }
                items.sort();
                return Some(Val::List(items.into_iter().map(|i| i.2).collect()));
            }
            let v = self.value(&key, &value)?;
            let number =
                matches!(v.kind.as_str(), "REG_DWORD" | "REG_QWORD").then(|| parse_reg_number(&v.data)).flatten();
            if is_bool_setting(name) {
                if let Some(n) = number {
                    return Some(Val::Bool(n != 0));
                }
                if let Some(b) = parse_bool_text(&v.data) {
                    return Some(Val::Bool(b));
                }
            }
            Some(Val::Str(number.map(|n| n.to_string()).unwrap_or_else(|| v.data.clone())))
        }
    }

    fn reg_error(args: &[String], out: &cmd::Output) -> anyhow::Error {
        let msg = if out.timed_out {
            "timed out".to_string()
        } else if out.stderr.trim().is_empty() {
            out.stdout.trim().to_string()
        } else {
            out.stderr.trim().to_string()
        };
        let what = format!(
            "reg {} {}",
            args.first().map(String::as_str).unwrap_or(""),
            args.get(1).map(String::as_str).unwrap_or("")
        );
        if msg.to_ascii_lowercase().contains("denied") {
            anyhow!(
                "{what} failed: {msg} Writing machine policy needs administrator rights: run from an elevated prompt, \
                 or let the ItsAlwaysDNS service apply it"
            )
        } else {
            anyhow!("{what} failed: {msg}")
        }
    }

    /// `reg query`; `None` when the key does not exist (or cannot be read).
    pub fn query_opt(key: &str, recursive: bool) -> Option<RegDump> {
        let args = reg_query(key, recursive);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = cmd::run_with("reg.exe", &refs, None, CMD_TIMEOUT);
        out.ok().then(|| RegDump::parse(&out.stdout))
    }

    /// `reg query`; a missing key gives an empty dump.
    pub fn query(key: &str, recursive: bool) -> RegDump {
        query_opt(key, recursive).unwrap_or_default()
    }

    /// Registry state for the requested browsers plus our markers. With `exec == false` (tests),
    /// commands are only recorded in `log`.
    pub struct WinReg {
        pub dump: RegDump,
        /// Marker value name (`<browser>.<setting>`) -> canonical value we wrote.
        pub markers: BTreeMap<String, String>,
        pub exec: bool,
        pub log: Vec<Vec<String>>,
        touched: Vec<Browser>,
    }

    impl WinReg {
        pub fn new(dump: RegDump, markers: RegDump, exec: bool) -> WinReg {
            let markers = markers
                .values_in(MARKER_KEY)
                .into_iter()
                .filter(|v| v.kind == "REG_SZ")
                .map(|v| (v.name.clone(), v.data.clone()))
                .collect();
            WinReg { dump, markers, exec, log: Vec::new(), touched: Vec::new() }
        }

        pub fn load(browsers: &[Browser]) -> WinReg {
            let mut dump = RegDump::default();
            for b in browsers {
                dump.merge(query(policy_key(*b), !b.is_chromium()));
            }
            WinReg::new(dump, query(MARKER_KEY, false), true)
        }

        fn run(&mut self, args: Vec<String>) -> anyhow::Result<()> {
            if self.exec {
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = cmd::run_with("reg.exe", &refs, None, CMD_TIMEOUT);
                if !out.ok() {
                    return Err(reg_error(&args, &out));
                }
            }
            self.log.push(args);
            Ok(())
        }

        pub fn owned(&self, b: Browser) -> BTreeMap<String, String> {
            let prefix = format!("{}.", b.id());
            self.markers.iter().filter_map(|(k, v)| Some((k.strip_prefix(&prefix)?.to_string(), v.clone()))).collect()
        }

        /// Deletes keys left empty by our removals, and the marker key once it is empty.
        pub fn cleanup(&mut self) {
            if !self.exec {
                return;
            }
            let touched = dedup(&self.touched);
            for b in touched {
                for key in cleanup_keys(b) {
                    match query_opt(key, false) {
                        None => {}
                        Some(d) if d.is_empty_listing(key) => {
                            if self.run(reg_delete_key(key)).is_err() {
                                break;
                            }
                        }
                        Some(_) => break,
                    }
                }
            }
            if self.markers.is_empty() && query_opt(MARKER_KEY, false).is_some_and(|d| d.is_empty_listing(MARKER_KEY)) {
                let _ = self.run(reg_delete_key(MARKER_KEY));
            }
        }
    }

    pub struct WinView<'a> {
        pub reg: &'a mut WinReg,
        pub b: Browser,
    }

    impl PolicyStore for WinView<'_> {
        fn location(&self) -> String {
            policy_key(self.b).to_string()
        }

        fn current(&self, name: &str) -> Option<Val> {
            self.reg.dump.setting(self.b, name)
        }

        fn owned(&self) -> BTreeMap<String, String> {
            self.reg.owned(self.b)
        }

        fn write(&mut self, s: &Setting) -> anyhow::Result<()> {
            // Marker first: if the value write fails, restore still knows to check it.
            let marker = marker_name(self.b, s.name);
            let canonical = s.val.canonical();
            self.reg.run(reg_add_sz(MARKER_KEY, &marker, &canonical))?;
            self.reg.markers.insert(marker, canonical);
            self.reg.touched.push(self.b);
            let (key, value) = location_of(self.b, s.name);
            match &s.val {
                Val::Str(d) => self.reg.run(reg_add_sz(&key, &value, d)),
                Val::Bool(on) => self.reg.run(reg_add_dword(&key, &value, u32::from(*on))),
                Val::List(items) => {
                    let sub = format!(r"{key}\{value}");
                    if self.reg.dump.has_key(&sub) {
                        self.reg.run(reg_delete_key(&sub))?;
                    }
                    for (i, item) in items.iter().enumerate() {
                        self.reg.run(reg_add_sz(&sub, &(i + 1).to_string(), item))?;
                    }
                    Ok(())
                }
            }
        }

        fn remove(&mut self, name: &str) -> anyhow::Result<bool> {
            let (key, value) = location_of(self.b, name);
            if is_list_setting(name) {
                self.reg.run(reg_delete_key(&format!(r"{key}\{value}")))?;
            } else {
                self.reg.run(reg_delete_value(&key, &value))?;
            }
            self.forget(name)?;
            Ok(true)
        }

        fn forget(&mut self, name: &str) -> anyhow::Result<()> {
            let marker = marker_name(self.b, name);
            if self.reg.markers.remove(&marker).is_some() {
                self.reg.run(reg_delete_value(MARKER_KEY, &marker))?;
            }
            self.reg.touched.push(self.b);
            Ok(())
        }
    }

    pub fn disable_with(
        reg: &mut WinReg,
        browsers: &[Browser],
        opts: &PolicyOptions,
        report: &mut Report,
    ) -> anyhow::Result<()> {
        for &b in browsers {
            let o = apply_settings(&mut WinView { reg: &mut *reg, b }, b.label(), &desired_settings(b, opts))?;
            report.add(b, o);
        }
        Ok(())
    }

    pub fn restore_with(reg: &mut WinReg, browsers: &[Browser], report: &mut Report) -> anyhow::Result<()> {
        for &b in browsers {
            let o = restore_settings(&mut WinView { reg: &mut *reg, b }, b.label())?;
            report.add(b, o);
        }
        Ok(())
    }

    pub fn disable(browsers: &[Browser], opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
        let mut reg = WinReg::load(browsers);
        let mut report = Report::default();
        let r = disable_with(&mut reg, browsers, opts, &mut report);
        reg.cleanup();
        if r.is_ok() && report.chromium_changed {
            report.actions.push(
                "Chrome, Edge and Brave re-read policy every 15 minutes; a direct registry change does not notify them"
                    .into(),
            );
        }
        report.finish(true, r)
    }

    pub fn restore(browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
        let mut reg = WinReg::load(browsers);
        let mut report = Report::default();
        let r = restore_with(&mut reg, browsers, &mut report);
        reg.cleanup();
        report.finish(false, r)
    }

    /// Status from registry state (pure, for tests): (secure_dns, ours, detail).
    pub fn describe(reg: &WinReg, b: Browser) -> (String, bool, String) {
        let owned = reg.owned(b);
        match summarize(b, &|n| reg.dump.setting(b, n), &owned, "policy") {
            Some(s) => {
                let source = if s.ours {
                    "written by ItsAlwaysDNS"
                } else {
                    "set by another policy source: Group Policy, Intune or another tool"
                };
                (s.text, s.ours, join_nonempty(&[format!("{} ({source})", policy_key(b)), s.note]))
            }
            None => {
                let (text, users) = not_managed(b);
                (text, false, join_nonempty(&[format!("no Secure DNS policy in {}", policy_key(b)), users]))
            }
        }
    }

    fn installed(b: Browser, app_paths: &RegDump) -> Option<bool> {
        let (exe, rel, vendor): (&str, &str, &str) = match b {
            Browser::Chrome => ("chrome.exe", r"Google\Chrome\Application\chrome.exe", r"\google\chrome\"),
            Browser::Edge => ("msedge.exe", r"Microsoft\Edge\Application\msedge.exe", "msedge.exe"),
            Browser::Brave => ("brave.exe", r"BraveSoftware\Brave-Browser\Application\brave.exe", "brave.exe"),
            Browser::Chromium => ("chrome.exe", r"Chromium\Application\chrome.exe", r"\chromium\"),
            Browser::Firefox => ("firefox.exe", r"Mozilla Firefox\firefox.exe", "firefox.exe"),
        };
        // Registered App Paths (any install location).
        for v in &app_paths.values {
            if norm_key(&v.key).ends_with(&format!(r"\{exe}")) && v.name == "(Default)" {
                let path = v.data.trim().trim_matches('"');
                if path.to_ascii_lowercase().contains(vendor) && Path::new(path).exists() {
                    return Some(true);
                }
            }
        }
        let mut candidates: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
            .iter()
            .filter_map(std::env::var_os)
            .map(|pf| PathBuf::from(pf).join(rel))
            .collect();
        for home in user_homes() {
            candidates.push(home.join(r"AppData\Local").join(rel));
        }
        any_exists(candidates)
    }

    pub fn status(browsers: &[Browser]) -> Vec<BrowserStatus> {
        let reg = WinReg::load(browsers);
        let app_paths = query(APP_PATHS, true);
        browsers
            .iter()
            .map(|&b| {
                let (secure_dns, managed, mut detail) = describe(&reg, b);
                if b.is_chromium() && secure_dns.ends_with("(policy)") {
                    detail = join_nonempty(&[
                        detail,
                        format!(
                            "check {}; a new value is picked up within 15 minutes or after Reload policies",
                            b.policy_page()
                        ),
                    ]);
                }
                BrowserStatus {
                    browser: b,
                    installed: installed(b, &app_paths),
                    secure_dns,
                    managed_by_itsalwaysdns: managed,
                    detail,
                    needs_restart: false,
                }
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// macOS: configuration profile + `defaults`.

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod mac {
    use super::*;

    pub const MANAGED_DIR: &str = "/Library/Managed Preferences";
    pub const PREFS_DIR: &str = "/Library/Preferences";

    /// Profile-installed (mandatory) preferences; a `defaults` domain path (no `.plist`).
    pub fn managed_domain(b: Browser) -> String {
        format!("{MANAGED_DIR}/{}", b.macos_domain())
    }

    /// Machine-wide preferences written with `defaults write`.
    pub fn prefs_domain(b: Browser) -> String {
        format!("{PREFS_DIR}/{}", b.macos_domain())
    }

    /// Old-style (NeXTSTEP) property list, as printed by `defaults read`.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Plist {
        Str(String),
        Array(Vec<Plist>),
        Dict(BTreeMap<String, Plist>),
        Data,
    }

    struct Parser {
        c: Vec<char>,
        i: usize,
    }

    impl Parser {
        fn ws(&mut self) {
            while self.i < self.c.len() && self.c[self.i].is_whitespace() {
                self.i += 1;
            }
        }

        fn eat(&mut self, ch: char) -> Option<()> {
            self.ws();
            (self.c.get(self.i) == Some(&ch)).then(|| self.i += 1)
        }

        fn string(&mut self) -> Option<String> {
            self.ws();
            if self.c.get(self.i) == Some(&'"') {
                self.i += 1;
                let mut s = String::new();
                loop {
                    let ch = *self.c.get(self.i)?;
                    self.i += 1;
                    match ch {
                        '"' => return Some(s),
                        '\\' => {
                            let e = *self.c.get(self.i)?;
                            self.i += 1;
                            match e {
                                'n' => s.push('\n'),
                                't' => s.push('\t'),
                                'r' => s.push('\r'),
                                'U' | 'u' => {
                                    let hex: String = self.c.get(self.i..self.i + 4)?.iter().collect();
                                    self.i += 4;
                                    s.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                                }
                                '0'..='7' => {
                                    let mut n = e.to_digit(8)?;
                                    for _ in 0..2 {
                                        match self.c.get(self.i).and_then(|d| d.to_digit(8)) {
                                            Some(d) => {
                                                n = n * 8 + d;
                                                self.i += 1;
                                            }
                                            None => break,
                                        }
                                    }
                                    s.push(char::from_u32(n)?);
                                }
                                other => s.push(other),
                            }
                        }
                        other => s.push(other),
                    }
                }
            }
            let start = self.i;
            while self.i < self.c.len() && (self.c[self.i].is_alphanumeric() || "_$+/:.-".contains(self.c[self.i])) {
                self.i += 1;
            }
            (self.i > start).then(|| self.c[start..self.i].iter().collect())
        }

        fn value(&mut self) -> Option<Plist> {
            self.ws();
            match *self.c.get(self.i)? {
                '{' => {
                    self.i += 1;
                    let mut d = BTreeMap::new();
                    loop {
                        if self.eat('}').is_some() {
                            return Some(Plist::Dict(d));
                        }
                        let k = self.string()?;
                        self.eat('=')?;
                        let v = self.value()?;
                        self.eat(';')?;
                        d.insert(k, v);
                    }
                }
                '(' => {
                    self.i += 1;
                    let mut a = Vec::new();
                    loop {
                        if self.eat(')').is_some() {
                            return Some(Plist::Array(a));
                        }
                        a.push(self.value()?);
                        let _ = self.eat(',');
                    }
                }
                '<' => {
                    while *self.c.get(self.i)? != '>' {
                        self.i += 1;
                    }
                    self.i += 1;
                    Some(Plist::Data)
                }
                _ => self.string().map(Plist::Str),
            }
        }
    }

    pub fn parse_defaults(text: &str) -> Option<Plist> {
        let mut p = Parser { c: text.chars().collect(), i: 0 };
        let v = p.value()?;
        p.ws();
        (p.i == p.c.len()).then_some(v)
    }

    /// Interprets `defaults read <domain>`: `Ok(None)` when the domain does not exist.
    pub fn interpret_defaults_read(out: &cmd::Output) -> anyhow::Result<Option<BTreeMap<String, Plist>>> {
        if out.ok() {
            return match parse_defaults(&out.stdout) {
                Some(Plist::Dict(d)) => Ok(Some(d)),
                _ => Err(anyhow!("cannot parse `defaults read` output")),
            };
        }
        if out.stderr.contains("does not exist") || out.stdout.contains("does not exist") {
            return Ok(None);
        }
        Err(out.clone().into_result("defaults read").unwrap_err())
    }

    pub fn defaults_read(domain: &str) -> anyhow::Result<Option<BTreeMap<String, Plist>>> {
        interpret_defaults_read(&cmd::run_with("defaults", &["read", domain], None, CMD_TIMEOUT))
    }

    fn read_or_empty(domain: &str) -> BTreeMap<String, Plist> {
        defaults_read(domain).ok().flatten().unwrap_or_default()
    }

    /// Firefox's macOS keys flatten nesting with `__`: `DNSOverHTTPS.Enabled` -> `DNSOverHTTPS__Enabled`.
    pub fn pref_key(name: &str) -> String {
        name.replace('.', "__")
    }

    pub fn defaults_write_args(domain: &str, name: &str, val: &Val) -> Vec<String> {
        let mut a = vec!["write".to_string(), domain.to_string(), pref_key(name)];
        match val {
            Val::Str(s) => a.extend(["-string".to_string(), s.clone()]),
            Val::Bool(b) => a.extend(["-bool".to_string(), b.to_string()]),
            Val::List(items) => {
                a.push("-array".into());
                a.extend(items.iter().cloned());
            }
        }
        a
    }

    pub fn defaults_delete_args(domain: &str, name: &str) -> Vec<String> {
        vec!["delete".into(), domain.into(), pref_key(name)]
    }

    fn plist_to_val(name: &str, p: &Plist) -> Option<Val> {
        match p {
            Plist::Str(s) if is_bool_setting(name) => {
                Some(parse_bool_text(s).map(Val::Bool).unwrap_or_else(|| Val::Str(s.clone())))
            }
            Plist::Str(s) => Some(Val::Str(s.clone())),
            Plist::Array(items) => Some(Val::List(
                items.iter().filter_map(|i| if let Plist::Str(s) = i { Some(s.clone()) } else { None }).collect(),
            )),
            _ => None,
        }
    }

    /// Setting `name` in a domain's contents: flattened (`A__B`) or nested (`A = { B = ...; }`).
    pub fn lookup(prefs: &BTreeMap<String, Plist>, name: &str) -> Option<Val> {
        if let Some(p) = prefs.get(&pref_key(name)) {
            return plist_to_val(name, p);
        }
        let (head, rest) = name.split_once('.')?;
        let Plist::Dict(inner) = prefs.get(head)? else { return None };
        let v = lookup(inner, rest)?;
        if is_bool_setting(name)
            && let Val::Str(s) = &v
            && let Some(b) = parse_bool_text(s)
        {
            return Some(Val::Bool(b));
        }
        Some(v)
    }

    fn val_to_plist(v: &Val) -> Plist {
        match v {
            Val::Str(s) => Plist::Str(s.clone()),
            Val::Bool(b) => Plist::Str(if *b { "1" } else { "0" }.into()),
            Val::List(l) => Plist::Array(l.iter().map(|s| Plist::Str(s.clone())).collect()),
        }
    }

    /// One `/Library/Preferences/<domain>` written with `defaults`, ownership in the ledger.
    pub struct DefaultsStore<'a> {
        pub domain: String,
        pub prefs: BTreeMap<String, Plist>,
        pub ledger: &'a mut Ledger,
        pub exec: bool,
        pub log: Vec<Vec<String>>,
    }

    impl DefaultsStore<'_> {
        fn run(&mut self, args: Vec<String>) -> anyhow::Result<()> {
            if self.exec {
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let verb = args.first().map(String::as_str).unwrap_or("");
                cmd::run_with("defaults", &refs, None, CMD_TIMEOUT)
                    .into_result(&format!("defaults {verb} {}", self.domain))?;
            }
            self.log.push(args);
            Ok(())
        }
    }

    impl PolicyStore for DefaultsStore<'_> {
        fn location(&self) -> String {
            format!("{}.plist", self.domain)
        }

        fn current(&self, name: &str) -> Option<Val> {
            lookup(&self.prefs, name)
        }

        fn owned(&self) -> BTreeMap<String, String> {
            self.ledger.owned_defaults(&self.domain)
        }

        fn write(&mut self, s: &Setting) -> anyhow::Result<()> {
            let domain = self.domain.clone();
            self.ledger.set_default(&domain, s.name, s.val.canonical());
            self.run(defaults_write_args(&domain, s.name, &s.val))?;
            self.prefs.insert(pref_key(s.name), val_to_plist(&s.val));
            Ok(())
        }

        fn remove(&mut self, name: &str) -> anyhow::Result<bool> {
            let domain = self.domain.clone();
            if name == FF_POLICIES_ENABLED {
                // Other Firefox policies in this domain (not ours) still need the switch.
                let owned = self.ledger.owned_defaults(&domain);
                let others =
                    self.prefs.keys().any(|k| k != FF_POLICIES_ENABLED && !owned.keys().any(|o| pref_key(o) == *k));
                if others {
                    self.ledger.remove_default(&domain, name);
                    return Ok(false);
                }
            }
            self.run(defaults_delete_args(&domain, name))?;
            self.prefs.remove(&pref_key(name));
            self.ledger.remove_default(&domain, name);
            Ok(true)
        }

        fn forget(&mut self, name: &str) -> anyhow::Result<()> {
            let domain = self.domain.clone();
            self.ledger.remove_default(&domain, name);
            Ok(())
        }
    }

    fn defaults_store(ledger: &mut Ledger, domain: String) -> DefaultsStore<'_> {
        let prefs = read_or_empty(&domain);
        DefaultsStore { domain, prefs, ledger, exec: true, log: Vec::new() }
    }

    /// Whether our profile is installed (`profiles list`, legacy `profiles -P` as fallback).
    pub fn profile_installed() -> bool {
        for args in [&["list"][..], &["-P"][..]] {
            let out = cmd::run_with("profiles", args, None, CMD_TIMEOUT);
            if out.ok() {
                return out.stdout.contains(MACOS_PROFILE_IDENTIFIER);
            }
        }
        false
    }

    fn remove_profile() -> anyhow::Result<()> {
        let mut last = String::new();
        for args in
            [&["remove", "-identifier", MACOS_PROFILE_IDENTIFIER][..], &["-R", "-p", MACOS_PROFILE_IDENTIFIER][..]]
        {
            match cmd::run_with("profiles", args, None, CMD_TIMEOUT).into_result("profiles remove") {
                Ok(_) => return Ok(()),
                Err(e) => last = format!("{e:#}"),
            }
        }
        Err(anyhow!(last))
    }

    fn approval_steps() -> String {
        format!(
            "ACTION NEEDED: as your normal user (not root) run: {} ; then open System Settings > General > Device Management, \
             double-click \"{MACOS_PROFILE_NAME}\" under Downloaded, click Install and enter your password",
            macos_open_command()
        )
    }

    /// The profile's settings are in effect for `b` (mandatory level).
    fn profile_in_effect(b: Browser, opts: &PolicyOptions) -> bool {
        let managed = read_or_empty(&managed_domain(b));
        desired_settings(b, opts).iter().all(|s| lookup(&managed, s.name).as_ref() == Some(&s.val))
    }

    fn write_profile(xml: &str) -> anyhow::Result<bool> {
        let path = macos_profile_path();
        if fs::read_to_string(&path).is_ok_and(|old| old == xml) {
            return Ok(false);
        }
        if let Some(dir) = path.parent() {
            create_dir_0755(dir)?;
        }
        write_file_atomic(&path, xml.as_bytes())?;
        Ok(true)
    }

    fn disable_with(
        browsers: &[Browser],
        opts: &PolicyOptions,
        ledger: &mut Ledger,
        report: &mut Report,
    ) -> anyhow::Result<()> {
        let chromium: Vec<Browser> = browsers.iter().copied().filter(Browser::is_chromium).collect();
        if !chromium.is_empty() {
            let installed = profile_installed();
            let mut include = Vec::new();
            for &b in &chromium {
                match lookup(&read_or_empty(&managed_domain(b)), DOH_MODE) {
                    None => include.push(b),
                    Some(Val::Str(m)) if m == "off" && installed => include.push(b),
                    Some(Val::Str(m)) if m == "off" => report.actions.push(format!(
                        "{}: Secure DNS is already off through another configuration profile (MDM?); not adding it to ours",
                        b.label()
                    )),
                    Some(v) => report.actions.push(format!(
                        "{}: not changed. DnsOverHttpsMode is set to \"{}\" by another configuration profile (your organization's MDM?); \
                         ItsAlwaysDNS does not compete with it. Ask IT to set it to off",
                        b.label(),
                        v.display()
                    )),
                }
            }
            if !include.is_empty() {
                let names = include.iter().map(|b| b.label()).collect::<Vec<_>>().join(", ");
                let path = macos_profile_path();
                if write_profile(&macos_mobileconfig(&include, opts))? {
                    report.actions.push(format!(
                        "Wrote configuration profile {} ({names}: DnsOverHttpsMode=off)",
                        path.display()
                    ));
                }
                let pending: Vec<Browser> =
                    include.iter().copied().filter(|b| !(installed && profile_in_effect(*b, opts))).collect();
                if pending.is_empty() {
                    report
                        .actions
                        .push(format!("The ItsAlwaysDNS configuration profile is installed and in effect for {names}"));
                } else {
                    report.chromium_changed = true;
                    report.actions.push(approval_steps());
                    for b in pending {
                        let label = format!("{} (recommended-level fallback until the profile is approved)", b.label());
                        let o = apply_settings(
                            &mut defaults_store(ledger, prefs_domain(b)),
                            &label,
                            &desired_settings(b, opts),
                        )?;
                        report.add(b, o);
                    }
                }
            }
        }
        if browsers.contains(&Browser::Firefox) {
            let b = Browser::Firefox;
            let managed = read_or_empty(&managed_domain(b));
            if summarize(b, &|n| lookup(&managed, n), &BTreeMap::new(), "policy").is_some() {
                report.actions.push(
                    "Firefox: not changed. DNSOverHTTPS is set by a configuration profile (your organization's MDM?); \
                     ItsAlwaysDNS does not compete with it"
                        .into(),
                );
            } else {
                let mut desired = desired_settings(b, opts);
                desired.push(Setting { name: FF_POLICIES_ENABLED, val: Val::Bool(true) });
                let o = apply_settings(&mut defaults_store(ledger, prefs_domain(b)), b.label(), &desired)?;
                report.add(b, o);
            }
        }
        Ok(())
    }

    fn restore_with(browsers: &[Browser], ledger: &mut Ledger, report: &mut Report) -> anyhow::Result<()> {
        let requested: Vec<Browser> = browsers.iter().copied().filter(Browser::is_chromium).collect();
        if !requested.is_empty() {
            let path = macos_profile_path();
            let file = fs::read_to_string(&path).ok();
            let installed = profile_installed();
            let in_profile = match &file {
                Some(xml) => browsers_in_profile(xml),
                None if installed => Browser::all().into_iter().filter(Browser::is_chromium).collect(),
                None => Vec::new(),
            };
            if in_profile.iter().any(|b| requested.contains(b)) {
                let remaining: Vec<Browser> = in_profile.iter().copied().filter(|b| !requested.contains(b)).collect();
                if remaining.is_empty() {
                    if installed {
                        match remove_profile() {
                            Ok(()) => {
                                report.chromium_changed = true;
                                report.actions.push(format!("Removed the configuration profile \"{MACOS_PROFILE_NAME}\""));
                            }
                            Err(e) => report.actions.push(format!(
                                "ACTION NEEDED: could not remove the configuration profile ({e:#}). Remove it yourself: \
                                 System Settings > General > Device Management, select \"{MACOS_PROFILE_NAME}\", click the minus button"
                            )),
                        }
                    }
                    if file.is_some() {
                        fs::remove_file(&path).map_err(|e| io_err("remove", &path, e))?;
                        report.actions.push(format!("Deleted {}", path.display()));
                    }
                } else {
                    let opts = PolicyOptions {
                        disable_builtin_dns_client: file
                            .as_deref()
                            .is_some_and(|x| x.contains(&format!("<key>{BUILTIN_DNS}</key>"))),
                        firefox_excluded_domains: None,
                    };
                    write_profile(&macos_mobileconfig(&remaining, &opts))?;
                    let names = remaining.iter().map(|b| b.label()).collect::<Vec<_>>().join(", ");
                    report.actions.push(format!("Updated {} to cover only {names}", path.display()));
                    if installed {
                        report.actions.push(format!(
                            "ACTION NEEDED: the installed profile still covers the other browsers. Install the updated one to replace it: {}",
                            approval_steps().trim_start_matches("ACTION NEEDED: ")
                        ));
                    }
                }
            }
        }
        for &b in browsers {
            let o = restore_settings(&mut defaults_store(ledger, prefs_domain(b)), b.label())?;
            report.add(b, o);
        }
        Ok(())
    }

    fn with_ledger(
        f: impl FnOnce(&mut Ledger, &mut Report) -> anyhow::Result<()>,
        disabling: bool,
    ) -> anyhow::Result<Vec<String>> {
        require_root()?;
        let path = Ledger::path();
        let mut ledger = Ledger::load(&path)?;
        let mut report = Report::default();
        let r = f(&mut ledger, &mut report);
        let saved = ledger.save(&path);
        report.finish(disabling, r.and(saved))
    }

    pub fn disable(browsers: &[Browser], opts: &PolicyOptions) -> anyhow::Result<Vec<String>> {
        with_ledger(|l, r| disable_with(browsers, opts, l, r), true)
    }

    pub fn restore(browsers: &[Browser]) -> anyhow::Result<Vec<String>> {
        with_ledger(|l, r| restore_with(browsers, l, r), false)
    }

    fn installed(b: Browser) -> Option<bool> {
        let apps: &[&str] = match b {
            Browser::Chrome => {
                &["Google Chrome.app", "Google Chrome Beta.app", "Google Chrome Dev.app", "Google Chrome Canary.app"]
            }
            Browser::Edge => &[
                "Microsoft Edge.app",
                "Microsoft Edge Beta.app",
                "Microsoft Edge Dev.app",
                "Microsoft Edge Canary.app",
            ],
            Browser::Brave => &["Brave Browser.app"],
            Browser::Chromium => &["Chromium.app"],
            Browser::Firefox => &["Firefox.app", "Firefox Developer Edition.app", "Firefox Nightly.app"],
        };
        let mut dirs = vec![PathBuf::from("/Applications")];
        dirs.extend(user_homes().into_iter().map(|h| h.join("Applications")));
        any_exists(dirs.iter().flat_map(|d| apps.iter().map(move |a| d.join(a))))
    }

    pub fn status(browsers: &[Browser]) -> Vec<BrowserStatus> {
        let ledger = Ledger::load(&Ledger::path()).unwrap_or_default();
        let profile = fs::read_to_string(macos_profile_path()).ok();
        let ours_installed = browsers.iter().any(Browser::is_chromium) && profile_installed();
        browsers
            .iter()
            .map(|&b| {
                let managed = read_or_empty(&managed_domain(b));
                let prefs = read_or_empty(&prefs_domain(b));
                let owned = ledger.owned_defaults(&prefs_domain(b));
                let in_profile_file = profile.as_deref().is_some_and(|x| browsers_in_profile(x).contains(&b));
                let mut parts = Vec::new();
                let (secure_dns, managed_by_us) = if b.is_chromium() {
                    let ours_profile = ours_installed && (profile.is_none() || in_profile_file);
                    if let Some(s) = summarize(b, &|n| lookup(&managed, n), &BTreeMap::new(), "policy") {
                        let ours = ours_profile && lookup(&managed, DOH_MODE) == Some(Val::Str("off".into()));
                        let source = if ours { "the ItsAlwaysDNS configuration profile" } else { "another configuration profile or MDM" };
                        parts.push(format!("{MANAGED_DIR}/{}.plist (mandatory, from {source})", b.macos_domain()));
                        parts.push(s.note);
                        (s.text, ours)
                    } else if let Some(s) = summarize(b, &|n| lookup(&prefs, n), &owned, "recommended") {
                        parts.push(format!(
                            "{}.plist: recommended level only, a default the user can still change in settings; \
                             the ItsAlwaysDNS configuration profile makes it mandatory",
                            prefs_domain(b)
                        ));
                        parts.push(s.note);
                        (s.text, s.ours)
                    } else {
                        let (text, users) = not_managed(b);
                        parts.push(users);
                        (text, false)
                    }
                } else {
                    // Firefox merges every level; mandatory (profile) values win.
                    let current = |n: &str| lookup(&managed, n).or_else(|| lookup(&prefs, n));
                    match summarize(b, &current, &owned, "policy") {
                        Some(s) => {
                            let from_profile = summarize(b, &|n| lookup(&managed, n), &BTreeMap::new(), "policy").is_some();
                            parts.push(if from_profile {
                                format!("{MANAGED_DIR}/{}.plist (configuration profile or MDM)", b.macos_domain())
                            } else {
                                format!("{}.plist", prefs_domain(b))
                            });
                            parts.push(s.note);
                            if current(FF_POLICIES_ENABLED) != Some(Val::Bool(true)) {
                                parts.push("inactive: EnterprisePoliciesEnabled is not set, so Firefox ignores these policies".into());
                            }
                            (s.text, s.ours && !from_profile)
                        }
                        None => {
                            let (text, users) = not_managed(b);
                            parts.push(users);
                            (text, false)
                        }
                    }
                };
                if b.is_chromium() && in_profile_file && !ours_installed {
                    parts.push(format!(
                        "the ItsAlwaysDNS profile is waiting for approval: run {} as your user, then System Settings > General > Device Management",
                        macos_open_command()
                    ));
                }
                BrowserStatus {
                    browser: b,
                    installed: installed(b),
                    secure_dns,
                    managed_by_itsalwaysdns: managed_by_us,
                    detail: join_nonempty(&parts),
                    needs_restart: false,
                }
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Linux: JSON policy files.

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod linux {
    use super::*;

    /// Our file in each Chromium-family managed policy directory (the name is the ownership marker).
    pub const OUR_FILE: &str = "itsalwaysdns.json";
    const BACKUP_SUFFIX: &str = ".itsalwaysdns-backup";

    /// Filesystem root, so tests can run against a temporary directory.
    pub struct Roots {
        pub base: PathBuf,
    }

    impl Roots {
        pub fn system() -> Roots {
            Roots { base: PathBuf::from("/") }
        }

        fn p(&self, rel: &str) -> PathBuf {
            self.base.join(rel)
        }

        pub fn chromium_dirs(&self, b: Browser) -> Vec<PathBuf> {
            match b {
                Browser::Chrome => vec![self.p("etc/opt/chrome/policies/managed")],
                Browser::Edge => vec![self.p("etc/opt/edge/policies/managed")],
                Browser::Brave => vec![self.p("etc/brave/policies/managed")],
                Browser::Chromium => {
                    let mut v = vec![self.p("etc/chromium/policies/managed")];
                    // Ubuntu's chromium-browser package and the Chromium snap read this one.
                    if self.p("etc/chromium-browser").is_dir() || self.p("snap/bin/chromium").exists() {
                        v.push(self.p("etc/chromium-browser/policies/managed"));
                    }
                    v
                }
                Browser::Firefox => vec![],
            }
        }

        pub fn firefox_policies(&self) -> PathBuf {
            self.p("etc/firefox/policies/policies.json")
        }

        /// Install-dir policies Firefox uses only while the /etc file does not exist.
        pub fn firefox_distribution(&self) -> Vec<PathBuf> {
            [
                "usr/lib/firefox/distribution/policies.json",
                "usr/lib64/firefox/distribution/policies.json",
                "usr/lib/firefox-esr/distribution/policies.json",
                "opt/firefox/distribution/policies.json",
            ]
            .iter()
            .map(|r| self.p(r))
            .collect()
        }
    }

    /// One Chromium `policies/managed` directory: our values live in [`OUR_FILE`]; other files there
    /// belong to someone else and take precedence in our view (Chrome's merge of duplicates is undefined).
    pub struct ChromiumDirStore {
        pub dir: PathBuf,
        pub ours: serde_json::Map<String, Value>,
        others: Vec<serde_json::Map<String, Value>>,
        dirty: bool,
    }

    impl ChromiumDirStore {
        pub fn load(dir: &Path) -> ChromiumDirStore {
            let mut ours = serde_json::Map::new();
            let mut others = Vec::new();
            let mut files: Vec<PathBuf> = fs::read_dir(dir)
                .map(|rd| {
                    rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "json")).collect()
                })
                .unwrap_or_default();
            files.sort();
            for p in files {
                let parsed = fs::read_to_string(&p).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok());
                let Some(Value::Object(m)) = parsed else { continue };
                if p.file_name().is_some_and(|n| n == OUR_FILE) {
                    ours = m;
                } else {
                    others.push(m);
                }
            }
            ChromiumDirStore { dir: dir.to_path_buf(), ours, others, dirty: false }
        }

        pub fn finish(&mut self) -> anyhow::Result<()> {
            if !self.dirty {
                return Ok(());
            }
            let path = self.dir.join(OUR_FILE);
            if self.ours.is_empty() {
                match fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io_err("remove", &path, e)),
                    _ => {}
                }
            } else {
                create_dir_0755(&self.dir)?;
                let text = serde_json::to_string_pretty(&Value::Object(self.ours.clone()))? + "\n";
                write_file_atomic(&path, text.as_bytes())?;
            }
            self.dirty = false;
            Ok(())
        }
    }

    impl PolicyStore for ChromiumDirStore {
        fn location(&self) -> String {
            self.dir.display().to_string()
        }

        fn current(&self, name: &str) -> Option<Val> {
            self.others.iter().find_map(|m| m.get(name)).or_else(|| self.ours.get(name)).and_then(Val::from_json)
        }

        fn owned(&self) -> BTreeMap<String, String> {
            self.ours.iter().filter_map(|(k, v)| Some((k.clone(), Val::from_json(v)?.canonical()))).collect()
        }

        fn write(&mut self, s: &Setting) -> anyhow::Result<()> {
            self.ours.insert(s.name.to_string(), s.val.to_json());
            self.dirty = true;
            Ok(())
        }

        fn remove(&mut self, name: &str) -> anyhow::Result<bool> {
            self.forget(name)?;
            Ok(true)
        }

        fn forget(&mut self, name: &str) -> anyhow::Result<()> {
            self.dirty |= self.ours.remove(name).is_some();
            Ok(())
        }
    }

    /// Firefox's single system policies.json, merged key by key; ownership in the ledger.
    pub struct FirefoxJsonStore<'a> {
        pub path: PathBuf,
        /// The document without `policies`, which is kept in `policies`.
        top: serde_json::Map<String, Value>,
        pub policies: serde_json::Map<String, Value>,
        existed: bool,
        /// Distribution `policies` copied into a newly created file (Firefox ignores the
        /// distribution file once /etc/firefox/policies/policies.json exists).
        seed: Option<(PathBuf, Value)>,
        ledger: &'a mut Ledger,
        doc_dirty: bool,
        ledger_dirty: bool,
    }

    impl<'a> FirefoxJsonStore<'a> {
        pub fn load(
            path: &Path,
            distribution: &[PathBuf],
            ledger: &'a mut Ledger,
        ) -> anyhow::Result<FirefoxJsonStore<'a>> {
            let (doc, existed, seed) = match fs::read_to_string(path) {
                Ok(text) => {
                    let doc: Value = serde_json::from_str(&text).map_err(|e| {
                        anyhow!(
                            "{} is not valid JSON ({e}); fix it first, ItsAlwaysDNS will not overwrite it",
                            path.display()
                        )
                    })?;
                    (doc, true, None)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let seed = distribution.iter().find_map(|p| {
                        let v: Value = serde_json::from_str(&fs::read_to_string(p).ok()?).ok()?;
                        let pol = v.get("policies").filter(|x| x.is_object())?.clone();
                        Some((p.clone(), pol))
                    });
                    let policies =
                        seed.as_ref().map(|s| s.1.clone()).unwrap_or_else(|| Value::Object(Default::default()));
                    (serde_json::json!({ "policies": policies }), false, seed)
                }
                Err(e) => return Err(io_err("read", path, e)),
            };
            let Value::Object(mut top) = doc else {
                anyhow::bail!("{} is not a JSON object; not modifying it", path.display());
            };
            let policies = match top.remove("policies") {
                None => serde_json::Map::new(),
                Some(Value::Object(m)) => m,
                Some(_) => anyhow::bail!("\"policies\" in {} is not an object; not modifying it", path.display()),
            };
            Ok(FirefoxJsonStore {
                path: path.to_path_buf(),
                top,
                policies,
                existed,
                seed,
                ledger,
                doc_dirty: false,
                ledger_dirty: false,
            })
        }

        fn record(&mut self) -> Option<&mut FirefoxJsonRecord> {
            let path = self.path.display().to_string();
            self.ledger.firefox_json.as_mut().filter(|r| r.path == path)
        }

        fn document(&self) -> Value {
            let mut doc = self.top.clone();
            doc.insert("policies".into(), Value::Object(self.policies.clone()));
            Value::Object(doc)
        }

        /// Writes (or deletes) the file and the ownership record. Returns extra actions.
        pub fn finish(&mut self) -> anyhow::Result<Vec<String>> {
            let mut actions = Vec::new();
            if !self.doc_dirty && !self.ledger_dirty {
                return Ok(actions);
            }
            let rec = self.record().cloned();
            let ours_left = rec.as_ref().is_some_and(|r| !r.values.is_empty());
            let created = rec.as_ref().is_some_and(|r| r.created_file);
            let seed = rec.as_ref().and_then(|r| r.seed.clone()).unwrap_or_else(|| Value::Object(Default::default()));
            if !ours_left && created && Value::Object(self.policies.clone()) == seed {
                match fs::remove_file(&self.path) {
                    Ok(()) => {
                        actions.push(format!("Firefox: deleted {} (ItsAlwaysDNS had created it)", self.path.display()))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_err("remove", &self.path, e)),
                }
            } else if self.doc_dirty {
                let mut backup = self.path.as_os_str().to_owned();
                backup.push(BACKUP_SUFFIX);
                let backup = PathBuf::from(backup);
                if self.existed && !created && !backup.exists() {
                    fs::copy(&self.path, &backup).map_err(|e| io_err("back up", &self.path, e))?;
                    actions.push(format!("Firefox: saved the original policies.json as {}", backup.display()));
                }
                if let Some(dir) = self.path.parent() {
                    create_dir_0755(dir)?;
                }
                let text = serde_json::to_string_pretty(&self.document())? + "\n";
                write_file_atomic(&self.path, text.as_bytes())?;
                if !self.existed
                    && let Some((from, _)) = &self.seed
                {
                    actions.push(format!(
                        "Firefox: created {} starting from {} (Firefox ignores that file once this one exists)",
                        self.path.display(),
                        from.display()
                    ));
                }
                self.existed = true;
            }
            if !ours_left {
                self.ledger.firefox_json = None;
            }
            self.doc_dirty = false;
            self.ledger_dirty = false;
            Ok(actions)
        }
    }

    impl PolicyStore for FirefoxJsonStore<'_> {
        fn location(&self) -> String {
            self.path.display().to_string()
        }

        fn current(&self, name: &str) -> Option<Val> {
            let mut segs = name.split('.');
            let mut v = self.policies.get(segs.next()?)?;
            for seg in segs {
                v = v.get(seg)?;
            }
            Val::from_json(v)
        }

        fn owned(&self) -> BTreeMap<String, String> {
            let path = self.path.display().to_string();
            self.ledger.firefox_json.as_ref().filter(|r| r.path == path).map(|r| r.values.clone()).unwrap_or_default()
        }

        fn write(&mut self, s: &Setting) -> anyhow::Result<()> {
            let segs: Vec<&str> = s.name.split('.').collect();
            let Some((leaf, parents)) = segs.split_last() else { return Ok(()) };
            let mut obj = &mut self.policies;
            for seg in parents {
                let next = obj.entry(seg.to_string()).or_insert_with(|| Value::Object(Default::default()));
                obj = next
                    .as_object_mut()
                    .ok_or_else(|| anyhow!("\"{seg}\" in {} is not an object", self.path.display()))?;
            }
            obj.insert(leaf.to_string(), s.val.to_json());
            let path = self.path.display().to_string();
            let (created_file, seed) = (!self.existed, self.seed.as_ref().map(|s| s.1.clone()));
            if self.ledger.firefox_json.as_ref().is_none_or(|r| r.path != path) {
                self.ledger.firefox_json =
                    Some(FirefoxJsonRecord { path, created_file, seed, values: BTreeMap::new() });
            }
            if let Some(r) = self.record() {
                r.values.insert(s.name.to_string(), s.val.canonical());
            }
            self.doc_dirty = true;
            self.ledger_dirty = true;
            Ok(())
        }

        fn remove(&mut self, name: &str) -> anyhow::Result<bool> {
            let segs: Vec<&str> = name.split('.').collect();
            remove_path(&mut self.policies, &segs);
            self.doc_dirty = true;
            self.forget(name)?;
            Ok(true)
        }

        fn forget(&mut self, name: &str) -> anyhow::Result<()> {
            if let Some(r) = self.record() {
                r.values.remove(name);
            }
            self.ledger_dirty = true;
            Ok(())
        }
    }

    /// Removes `segs` from `obj`, dropping objects left empty on the way back up.
    fn remove_path(obj: &mut serde_json::Map<String, Value>, segs: &[&str]) {
        match segs {
            [] => {}
            [last] => {
                obj.remove(*last);
            }
            [first, rest @ ..] => {
                if let Some(Value::Object(inner)) = obj.get_mut(*first) {
                    remove_path(inner, rest);
                    if inner.is_empty() {
                        obj.remove(*first);
                    }
                }
            }
        }
    }

    pub fn disable(
        browsers: &[Browser],
        opts: &PolicyOptions,
        roots: &Roots,
        ledger: &mut Ledger,
        report: &mut Report,
    ) -> anyhow::Result<()> {
        for &b in browsers {
            if b.is_chromium() {
                for dir in roots.chromium_dirs(b) {
                    let mut st = ChromiumDirStore::load(&dir);
                    let o = apply_settings(&mut st, b.label(), &desired_settings(b, opts))?;
                    st.finish()?;
                    report.add(b, o);
                }
            } else {
                let mut st = FirefoxJsonStore::load(&roots.firefox_policies(), &roots.firefox_distribution(), ledger)?;
                let mut o = apply_settings(&mut st, b.label(), &desired_settings(b, opts))?;
                o.actions.extend(st.finish()?);
                report.add(b, o);
            }
        }
        Ok(())
    }

    pub fn restore(
        browsers: &[Browser],
        roots: &Roots,
        ledger: &mut Ledger,
        report: &mut Report,
    ) -> anyhow::Result<()> {
        for &b in browsers {
            if b.is_chromium() {
                for dir in roots.chromium_dirs(b) {
                    let mut st = ChromiumDirStore::load(&dir);
                    let o = restore_settings(&mut st, b.label())?;
                    st.finish()?;
                    report.add(b, o);
                }
            } else if ledger.firefox_json.is_some() {
                let mut st = FirefoxJsonStore::load(&roots.firefox_policies(), &[], ledger)?;
                let mut o = restore_settings(&mut st, b.label())?;
                o.actions.extend(st.finish()?);
                report.add(b, o);
            }
        }
        Ok(())
    }

    /// Runs `f` with the ledger at `path`, saving it even when `f` fails part-way.
    pub fn with_ledger(
        path: &Path,
        f: impl FnOnce(&mut Ledger, &mut Report) -> anyhow::Result<()>,
        disabling: bool,
    ) -> anyhow::Result<Vec<String>> {
        let mut ledger = Ledger::load(path)?;
        let mut report = Report::default();
        let r = f(&mut ledger, &mut report);
        let saved = ledger.save(path);
        report.finish(disabling, r.and(saved))
    }

    fn installed(b: Browser, roots: &Roots) -> (Option<bool>, String) {
        let (bins, flatpak): (&[&str], &str) = match b {
            Browser::Chrome => (
                &["google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable"],
                "com.google.Chrome",
            ),
            Browser::Edge => (
                &["microsoft-edge", "microsoft-edge-stable", "microsoft-edge-beta", "microsoft-edge-dev"],
                "com.microsoft.Edge",
            ),
            Browser::Brave => (
                &["brave-browser", "brave-browser-stable", "brave", "brave-browser-beta", "brave-browser-nightly"],
                "com.brave.Browser",
            ),
            Browser::Chromium => (&["chromium", "chromium-browser"], "org.chromium.Chromium"),
            Browser::Firefox => (&["firefox", "firefox-esr"], "org.mozilla.firefox"),
        };
        let mut dirs: Vec<PathBuf> =
            std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
        dirs.extend(
            [
                "usr/bin",
                "usr/local/bin",
                "snap/bin",
                "opt/google/chrome",
                "opt/microsoft/msedge",
                "opt/brave.com/brave",
            ]
            .map(|d| roots.p(d)),
        );
        let native = dirs.iter().any(|d| bins.iter().any(|bin| d.join(bin).is_file()));
        let flat =
            ["var/lib/flatpak/app", ".local/share/flatpak/app"].iter().any(|d| roots.p(d).join(flatpak).is_dir())
                || user_homes().iter().any(|h| h.join(".local/share/flatpak/app").join(flatpak).is_dir());
        let note = if flat {
            format!(
                "Flatpak build ({flatpak}) found: it cannot read policies under /etc, so this setting does not reach it"
            )
        } else {
            String::new()
        };
        (Some(native || flat), note)
    }

    pub fn status(browsers: &[Browser], roots: &Roots) -> Vec<BrowserStatus> {
        let ledger = Ledger::load(&Ledger::path()).unwrap_or_default();
        browsers.iter().map(|&b| status_one(b, roots, &ledger)).collect()
    }

    pub fn status_one(b: Browser, roots: &Roots, ledger: &Ledger) -> BrowserStatus {
        let (installed, inst_note) = installed(b, roots);
        let mut parts = Vec::new();
        let mut found = None;
        if b.is_chromium() {
            for dir in roots.chromium_dirs(b) {
                let st = ChromiumDirStore::load(&dir);
                if let Some(s) = summarize(b, &|n| st.current(n), &st.owned(), "policy") {
                    let source =
                        if s.ours { OUR_FILE.to_string() } else { "a file not written by ItsAlwaysDNS".to_string() };
                    parts.push(format!("{} ({source})", dir.display()));
                    parts.push(s.note.clone());
                    found.get_or_insert(s);
                }
            }
        } else {
            let mut scratch = ledger.clone();
            let path = roots.firefox_policies();
            let sources = if path.exists() { vec![path] } else { roots.firefox_distribution() };
            if let Some(p) = sources.into_iter().find(|p| p.exists()) {
                match FirefoxJsonStore::load(&p, &[], &mut scratch) {
                    Ok(st) => {
                        if let Some(s) = summarize(b, &|n| st.current(n), &st.owned(), "policy") {
                            parts.push(p.display().to_string());
                            parts.push(s.note.clone());
                            found = Some(s);
                        }
                    }
                    Err(e) => parts.push(format!("{e:#}")),
                }
            }
        }
        let (secure_dns, ours) = match found {
            Some(s) => (s.text, s.ours),
            None => {
                let (text, users) = not_managed(b);
                parts.insert(0, users);
                (text, false)
            }
        };
        parts.push(inst_note);
        BrowserStatus {
            browser: b,
            installed,
            secure_dns,
            managed_by_itsalwaysdns: ours,
            detail: join_nonempty(&parts),
            needs_restart: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- A minimal XML plist reader, to check the generated profile parses back. ---

    #[derive(Debug, Clone, PartialEq)]
    enum PV {
        Str(String),
        Int(i64),
        Bool(bool),
        Array(Vec<PV>),
        Dict(Vec<(String, PV)>),
    }

    impl PV {
        fn get(&self, key: &str) -> Option<&PV> {
            match self {
                PV::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }
        fn idx(&self, i: usize) -> Option<&PV> {
            match self {
                PV::Array(a) => a.get(i),
                _ => None,
            }
        }
        fn s(&self) -> Option<&str> {
            match self {
                PV::Str(s) => Some(s),
                _ => None,
            }
        }
    }

    enum Tok {
        Open(String),
        Close(String),
        Empty(String),
        Text(String),
    }

    fn unescape(s: &str) -> String {
        s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
    }

    fn tokenize(xml: &str) -> Vec<Tok> {
        let mut out = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find('<') {
            let text = rest[..start].trim();
            if !text.is_empty() {
                out.push(Tok::Text(unescape(text)));
            }
            let end = rest[start..].find('>').expect("unterminated tag") + start;
            let tag = &rest[start + 1..end];
            if !(tag.starts_with('?') || tag.starts_with('!')) {
                let name = tag.trim_end_matches('/').split_whitespace().next().unwrap_or("").to_string();
                out.push(if let Some(n) = name.strip_prefix('/') {
                    Tok::Close(n.to_string())
                } else if tag.ends_with('/') {
                    Tok::Empty(name)
                } else {
                    Tok::Open(name)
                });
            }
            rest = &rest[end + 1..];
        }
        assert!(rest.trim().is_empty(), "trailing text");
        out
    }

    fn parse_value(t: &[Tok], i: &mut usize) -> PV {
        let tok = &t[*i];
        *i += 1;
        let expect_close = |t: &[Tok], i: &mut usize, name: &str| {
            match &t[*i] {
                Tok::Close(n) if n == name => {}
                _ => panic!("expected </{name}>"),
            }
            *i += 1;
        };
        let text = |t: &[Tok], i: &mut usize| -> String {
            if let Tok::Text(s) = &t[*i] {
                *i += 1;
                s.clone()
            } else {
                String::new()
            }
        };
        match tok {
            Tok::Empty(n) if n == "true" => PV::Bool(true),
            Tok::Empty(n) if n == "false" => PV::Bool(false),
            Tok::Empty(n) if n == "dict" => PV::Dict(vec![]),
            Tok::Empty(n) if n == "array" => PV::Array(vec![]),
            Tok::Open(n) if n == "string" => {
                let s = text(t, i);
                expect_close(t, i, "string");
                PV::Str(s)
            }
            Tok::Open(n) if n == "integer" => {
                let s = text(t, i);
                expect_close(t, i, "integer");
                PV::Int(s.parse().expect("integer"))
            }
            Tok::Open(n) if n == "array" => {
                let mut a = Vec::new();
                while !matches!(&t[*i], Tok::Close(n) if n == "array") {
                    a.push(parse_value(t, i));
                }
                *i += 1;
                PV::Array(a)
            }
            Tok::Open(n) if n == "dict" => {
                let mut d = Vec::new();
                while !matches!(&t[*i], Tok::Close(n) if n == "dict") {
                    assert!(matches!(&t[*i], Tok::Open(n) if n == "key"), "expected <key>");
                    *i += 1;
                    let k = text(t, i);
                    expect_close(t, i, "key");
                    let v = parse_value(t, i);
                    d.push((k, v));
                }
                *i += 1;
                PV::Dict(d)
            }
            _ => panic!("unexpected token"),
        }
    }

    fn parse_plist_xml(xml: &str) -> PV {
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\""));
        let t = tokenize(xml);
        assert!(matches!(&t[0], Tok::Open(n) if n == "plist"));
        let mut i = 1;
        let v = parse_value(&t, &mut i);
        assert!(matches!(&t[i], Tok::Close(n) if n == "plist"));
        assert_eq!(i + 1, t.len(), "content after </plist>");
        v
    }

    fn is_uuid(s: &str) -> bool {
        s.len() == 36
            && s.chars()
                .enumerate()
                .all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() })
    }

    #[test]
    fn browser_names() {
        assert_eq!(Browser::parse(" Chrome "), Some(Browser::Chrome));
        assert_eq!(Browser::parse("msedge"), Some(Browser::Edge));
        assert_eq!(Browser::parse("firefox"), Some(Browser::Firefox));
        assert_eq!(Browser::parse("safari"), None);
        for b in Browser::all() {
            assert_eq!(Browser::parse(b.id()), Some(b));
            assert_eq!(serde_json::to_string(&b).unwrap(), format!("\"{}\"", b.id()));
        }
        assert_eq!(
            parse_list(&["chrome".into(), "Chrome".into(), "firefox".into()]).unwrap(),
            vec![Browser::Chrome, Browser::Firefox]
        );
        assert!(parse_list(&["opera".into()]).unwrap_err().to_string().contains("unknown browser 'opera'"));
        let cfg = BrowserConfig::default();
        assert_eq!(parse_list(&cfg.browsers).unwrap(), Browser::all().to_vec());
    }

    #[test]
    fn desired_settings_per_mode() {
        let opts = PolicyOptions { disable_builtin_dns_client: true, firefox_excluded_domains: None };
        assert_eq!(
            desired_settings(Browser::Edge, &opts),
            vec![
                Setting { name: DOH_MODE, val: Val::Str("off".into()) },
                Setting { name: BUILTIN_DNS, val: Val::Bool(false) }
            ]
        );
        assert_eq!(desired_settings(Browser::Firefox, &opts)[0], Setting { name: FF_ENABLED, val: Val::Bool(false) });
        let excl = PolicyOptions {
            disable_builtin_dns_client: false,
            firefox_excluded_domains: Some(vec![
                "*.Lab.Example".into(),
                "corp.example.".into(),
                "lab.example".into(),
                "bad domain".into(),
            ]),
        };
        assert_eq!(
            desired_settings(Browser::Firefox, &excl),
            vec![
                Setting { name: FF_EXCLUDED, val: Val::List(vec!["corp.example".into(), "lab.example".into()]) },
                Setting { name: FF_LOCKED, val: Val::Bool(true) },
            ]
        );
        let empty = PolicyOptions { disable_builtin_dns_client: false, firefox_excluded_domains: Some(vec![]) };
        assert_eq!(desired_settings(Browser::Firefox, &empty)[0].name, FF_ENABLED);
    }

    #[test]
    fn mobileconfig_is_a_valid_profile() {
        let opts = PolicyOptions { disable_builtin_dns_client: false, firefox_excluded_domains: None };
        let xml = macos_mobileconfig(&Browser::all(), &opts);
        let p = parse_plist_xml(&xml);
        assert_eq!(p.get("PayloadType").and_then(PV::s), Some("Configuration"));
        assert_eq!(p.get("PayloadIdentifier").and_then(PV::s), Some(MACOS_PROFILE_IDENTIFIER));
        assert_eq!(p.get("PayloadScope").and_then(PV::s), Some("System"));
        assert_eq!(p.get("PayloadVersion"), Some(&PV::Int(1)));
        assert_eq!(p.get("PayloadDisplayName").and_then(PV::s), Some(MACOS_PROFILE_NAME));
        assert!(is_uuid(p.get("PayloadUUID").and_then(PV::s).unwrap()));
        let payload = p.get("PayloadContent").and_then(|c| c.idx(0)).unwrap();
        assert!(p.get("PayloadContent").and_then(|c| c.idx(1)).is_none());
        assert_eq!(payload.get("PayloadType").and_then(PV::s), Some("com.apple.ManagedClient.preferences"));
        assert_eq!(payload.get("PayloadIdentifier").and_then(PV::s), Some("com.itsalwaysdns.browser-securedns.prefs"));
        assert!(is_uuid(payload.get("PayloadUUID").and_then(PV::s).unwrap()));
        assert_ne!(payload.get("PayloadUUID"), p.get("PayloadUUID"));
        let domains = payload.get("PayloadContent").unwrap();
        for b in [Browser::Chrome, Browser::Edge, Browser::Brave, Browser::Chromium] {
            let settings = domains
                .get(b.macos_domain())
                .and_then(|d| d.get("Forced"))
                .and_then(|f| f.idx(0))
                .and_then(|f| f.get("mcx_preference_settings"))
                .unwrap_or_else(|| panic!("{} missing", b.macos_domain()));
            assert_eq!(settings.get(DOH_MODE).and_then(PV::s), Some("off"));
            assert_eq!(settings.get(BUILTIN_DNS), None);
        }
        assert!(domains.get("org.mozilla.firefox").is_none(), "Firefox is configured with defaults, not the profile");
        // Deterministic.
        assert_eq!(xml, macos_mobileconfig(&Browser::all(), &opts));
    }

    #[test]
    fn mobileconfig_options_and_identity() {
        let plain = PolicyOptions::default();
        let builtin = PolicyOptions { disable_builtin_dns_client: true, firefox_excluded_domains: None };
        let a = macos_mobileconfig(&[Browser::Chrome], &plain);
        let b = macos_mobileconfig(&[Browser::Chrome], &builtin);
        let pb = parse_plist_xml(&b);
        let settings = pb
            .get("PayloadContent")
            .and_then(|c| c.idx(0))
            .and_then(|c| c.get("PayloadContent"))
            .and_then(|c| c.get("com.google.Chrome"))
            .and_then(|d| d.get("Forced"))
            .and_then(|f| f.idx(0))
            .and_then(|f| f.get("mcx_preference_settings"))
            .unwrap();
        assert_eq!(settings.get(BUILTIN_DNS), Some(&PV::Bool(false)));
        let pa = parse_plist_xml(&a);
        // Same identifier (installing replaces), different UUID (new content).
        assert_eq!(pa.get("PayloadIdentifier"), pb.get("PayloadIdentifier"));
        assert_ne!(pa.get("PayloadUUID"), pb.get("PayloadUUID"));
        assert!(!a.contains("com.microsoft.Edge"));
        assert_eq!(browsers_in_profile(&a), vec![Browser::Chrome]);
        assert_eq!(browsers_in_profile(&macos_mobileconfig(&Browser::all(), &plain)).len(), 4);
        // Order and duplicates of the input do not matter for the content.
        let x = macos_mobileconfig(&[Browser::Edge, Browser::Chrome, Browser::Edge], &plain);
        assert_eq!(browsers_in_profile(&x), vec![Browser::Chrome, Browser::Edge]);
        // No browsers still yields a well-formed profile.
        parse_plist_xml(&macos_mobileconfig(&[Browser::Firefox], &plain));
        assert!(xml_escape("a<b>&\"").eq("a&lt;b&gt;&amp;&quot;"));
        assert_eq!(stable_uuid("x"), stable_uuid("x"));
        assert_eq!(&stable_uuid("x")[14..15], "8");
    }

    // --- Windows: reg.exe output parsing and command generation (runs on every OS). ---

    const REG_CHROME: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\r\n    DnsOverHttpsMode    REG_SZ    off\r\n    BuiltInDnsClientEnabled    REG_DWORD    0x0\r\n    HomepageLocation    REG_SZ    https://intranet.example/a b\r\n    Empty    REG_SZ    \r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist\r\n";
    const REG_FIREFOX: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\r\n    Locked    REG_DWORD    0x1\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\\ExcludedDomains\r\n    2    REG_SZ    lab.example\r\n    1    REG_SZ    corp.example\r\n\r\n";
    const REG_MARKERS: &str = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\ItsAlwaysDNS\\BrowserPolicies\r\n    chrome.DnsOverHttpsMode    REG_SZ    off\r\n    firefox.DNSOverHTTPS.Locked    REG_SZ    true\r\n    firefox.DNSOverHTTPS.ExcludedDomains    REG_SZ    corp.example,lab.example\r\n\r\n";

    #[test]
    fn reg_query_parsing() {
        let d = win::RegDump::parse(REG_CHROME);
        assert_eq!(d.keys.len(), 2);
        assert_eq!(d.values.len(), 4);
        let h = d.value(r"HKLM\SOFTWARE\Policies\Google\Chrome", "homepagelocation").unwrap();
        assert_eq!((h.kind.as_str(), h.data.as_str()), ("REG_SZ", "https://intranet.example/a b"));
        assert_eq!(d.value(r"HKLM\SOFTWARE\Policies\Google\Chrome", "Empty").unwrap().data, "");
        assert_eq!(d.setting(Browser::Chrome, DOH_MODE), Some(Val::Str("off".into())));
        assert_eq!(d.setting(Browser::Chrome, BUILTIN_DNS), Some(Val::Bool(false)));
        assert_eq!(d.setting(Browser::Edge, DOH_MODE), None);
        assert!(!d.is_empty_listing(r"HKLM\SOFTWARE\Policies\Google\Chrome"));
        // Real reg.exe output: an existing key without values prints only a blank line; one with
        // only subkeys prints just their paths.
        assert!(win::RegDump::parse("\r\n").is_empty_listing(r"HKLM\SOFTWARE\Policies\Google"));
        let only_sub = win::RegDump::parse("\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\r\n");
        assert!(!only_sub.is_empty_listing(r"HKLM\SOFTWARE\Policies\Google"));
        assert!(only_sub.has_key(r"HKLM\SOFTWARE\Policies\Google\Chrome"));

        let f = win::RegDump::parse(REG_FIREFOX);
        assert_eq!(f.setting(Browser::Firefox, FF_LOCKED), Some(Val::Bool(true)));
        assert_eq!(f.setting(Browser::Firefox, FF_ENABLED), None);
        // Sorted by the numeric value name.
        assert_eq!(
            f.setting(Browser::Firefox, FF_EXCLUDED),
            Some(Val::List(vec!["corp.example".into(), "lab.example".into()]))
        );
        assert_eq!(
            win::location_of(Browser::Firefox, FF_ENABLED),
            (r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS".into(), "Enabled".into())
        );
    }

    fn win_reg(policies: &str, markers: &str) -> win::WinReg {
        win::WinReg::new(win::RegDump::parse(policies), win::RegDump::parse(markers), false)
    }

    fn joined(log: &[Vec<String>]) -> Vec<String> {
        log.iter().map(|a| a.join(" ")).collect()
    }

    #[test]
    fn windows_disable_fresh_machine() {
        let mut reg = win_reg("", "");
        let mut report = Report::default();
        let opts = PolicyOptions { disable_builtin_dns_client: true, firefox_excluded_domains: None };
        win::disable_with(&mut reg, &[Browser::Chrome, Browser::Firefox], &opts, &mut report).unwrap();
        assert_eq!(
            joined(&reg.log),
            vec![
                r"add HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v chrome.DnsOverHttpsMode /t REG_SZ /d off /f /reg:64",
                r"add HKLM\SOFTWARE\Policies\Google\Chrome /v DnsOverHttpsMode /t REG_SZ /d off /f /reg:64",
                r"add HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v chrome.BuiltInDnsClientEnabled /t REG_SZ /d false /f /reg:64",
                r"add HKLM\SOFTWARE\Policies\Google\Chrome /v BuiltInDnsClientEnabled /t REG_DWORD /d 0 /f /reg:64",
                r"add HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v firefox.DNSOverHTTPS.Enabled /t REG_SZ /d false /f /reg:64",
                r"add HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS /v Enabled /t REG_DWORD /d 0 /f /reg:64",
                r"add HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v firefox.DNSOverHTTPS.Locked /t REG_SZ /d true /f /reg:64",
                r"add HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS /v Locked /t REG_DWORD /d 1 /f /reg:64",
            ]
        );
        assert!(report.chromium_changed && report.firefox_changed);
        let actions = report.finish(true, Ok(())).unwrap();
        assert!(actions[0].starts_with(r"Google Chrome: set DnsOverHttpsMode=off, BuiltInDnsClientEnabled=false in HKLM\SOFTWARE\Policies\Google\Chrome"));
        assert!(actions.iter().any(|a| a.contains("Managed by your organization")));
        assert!(actions.iter().any(|a| a.contains("Restart Firefox")));
    }

    #[test]
    fn windows_disable_is_idempotent_and_respects_foreign_policy() {
        // Chrome already ours; Edge set to "secure" by Group Policy; Brave already off by someone else.
        let policies = format!(
            "{REG_CHROME}\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge\r\n    DnsOverHttpsMode    REG_SZ    secure\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\BraveSoftware\\Brave\r\n    DnsOverHttpsMode    REG_SZ    off\r\n"
        );
        let mut reg = win_reg(&policies, REG_MARKERS);
        let mut report = Report::default();
        win::disable_with(
            &mut reg,
            &[Browser::Chrome, Browser::Edge, Browser::Brave],
            &PolicyOptions::default(),
            &mut report,
        )
        .unwrap();
        assert!(reg.log.is_empty(), "nothing to write: {:?}", reg.log);
        assert!(report.actions[0].contains("Google Chrome: already in place"), "{:?}", report.actions);
        assert!(
            report.actions[1].contains("Microsoft Edge: not changed. DnsOverHttpsMode is already set to \"secure\"")
        );
        assert!(report.actions[2].contains("Brave: DnsOverHttpsMode=off already set"));
        assert!(!report.chromium_changed);

        // Status reads the same state.
        let (text, ours, detail) = win::describe(&reg, Browser::Chrome);
        assert_eq!((text.as_str(), ours), ("off (policy)", true));
        assert!(detail.contains("written by ItsAlwaysDNS") && detail.contains("BuiltInDnsClientEnabled=false"));
        let (text, ours, detail) = win::describe(&reg, Browser::Edge);
        assert_eq!((text.as_str(), ours), ("secure (policy)", false));
        assert!(detail.contains("another policy source"));
        let (text, ours, _) = win::describe(&reg, Browser::Brave);
        assert_eq!((text.as_str(), ours), ("off (policy)", false));
    }

    #[test]
    fn windows_firefox_switch_to_excluded_domains_and_restore() {
        let enabled_off = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\r\n    Enabled    REG_DWORD    0x0\r\n    Locked    REG_DWORD    0x1\r\n";
        let markers = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\ItsAlwaysDNS\\BrowserPolicies\r\n    firefox.DNSOverHTTPS.Enabled    REG_SZ    false\r\n    firefox.DNSOverHTTPS.Locked    REG_SZ    true\r\n";
        let mut reg = win_reg(enabled_off, markers);
        let mut report = Report::default();
        let opts = PolicyOptions {
            disable_builtin_dns_client: false,
            firefox_excluded_domains: Some(vec!["lab.example".into()]),
        };
        win::disable_with(&mut reg, &[Browser::Firefox], &opts, &mut report).unwrap();
        assert_eq!(
            joined(&reg.log),
            vec![
                r"delete HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS /v Enabled /f /reg:64",
                r"delete HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v firefox.DNSOverHTTPS.Enabled /f /reg:64",
                r"add HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v firefox.DNSOverHTTPS.ExcludedDomains /t REG_SZ /d lab.example /f /reg:64",
                r"add HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\ExcludedDomains /v 1 /t REG_SZ /d lab.example /f /reg:64",
            ]
        );

        // Restore: Locked still ours -> removed; ExcludedDomains changed by an admin -> left alone.
        let changed = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\r\n    Locked    REG_DWORD    0x1\r\n\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\\ExcludedDomains\r\n    1    REG_SZ    lab.example\r\n    2    REG_SZ    other.example\r\n";
        let markers = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\ItsAlwaysDNS\\BrowserPolicies\r\n    firefox.DNSOverHTTPS.ExcludedDomains    REG_SZ    lab.example\r\n    firefox.DNSOverHTTPS.Locked    REG_SZ    true\r\n    chrome.DnsOverHttpsMode    REG_SZ    off\r\n";
        let mut reg = win_reg(changed, markers);
        let mut report = Report::default();
        win::restore_with(&mut reg, &[Browser::Firefox], &mut report).unwrap();
        assert_eq!(
            joined(&reg.log),
            vec![
                r"delete HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v firefox.DNSOverHTTPS.ExcludedDomains /f /reg:64",
                r"delete HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS /v Locked /f /reg:64",
                r"delete HKLM\SOFTWARE\ItsAlwaysDNS\BrowserPolicies /v firefox.DNSOverHTTPS.Locked /f /reg:64",
            ]
        );
        assert!(
            report
                .actions
                .iter()
                .any(|a| a.contains("left DNSOverHTTPS.ExcludedDomains = \"lab.example, other.example\""))
        );
        // Chrome's marker was not touched (not requested).
        assert_eq!(reg.markers.keys().collect::<Vec<_>>(), vec!["chrome.DnsOverHttpsMode"]);

        // Our own ExcludedDomains subkey is deleted as a whole.
        let ours = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS\\ExcludedDomains\r\n    1    REG_SZ    lab.example\r\n";
        let markers = "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\ItsAlwaysDNS\\BrowserPolicies\r\n    firefox.DNSOverHTTPS.ExcludedDomains    REG_SZ    lab.example\r\n";
        let mut reg = win_reg(ours, markers);
        win::restore_with(&mut reg, &[Browser::Firefox], &mut Report::default()).unwrap();
        assert_eq!(
            joined(&reg.log)[0],
            r"delete HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\ExcludedDomains /f /reg:64"
        );
    }

    #[test]
    fn report_wraps_partial_failures() {
        let mut r = Report::default();
        r.actions.push("did one thing".into());
        let err = r.finish(true, Err(anyhow!("boom"))).unwrap_err().to_string();
        assert_eq!(err, "boom (done before the error: did one thing)");
        let err = Report::default().finish(true, Err(anyhow!("needs administrator rights"))).unwrap_err().to_string();
        assert_eq!(err, "needs administrator rights");
        assert_eq!(
            Report::default().finish(false, Ok(())).unwrap()[0],
            "Nothing to restore: ItsAlwaysDNS has not set any browser policy"
        );
    }

    // --- macOS: `defaults` output parsing and command generation. ---

    #[test]
    fn defaults_read_parsing() {
        let out = cmd::Output {
            code: Some(0),
            stdout: "{\n    BuiltInDnsClientEnabled = 0;\n    DnsOverHttpsMode = off;\n    \"DNSOverHTTPS__ExcludedDomains\" =     (\n        \"lab.example\",\n        \"corp.example\"\n    );\n    \"DNSOverHTTPS__Locked\" = 1;\n    EnterprisePoliciesEnabled = 1;\n    Nested =     {\n        Enabled = 0;\n        \"Provider URL\" = \"https://x.example/dns-query?a=\\\"b\\\"\";\n    };\n    Blob = <0fbd7788 00ff>;\n}\n".into(),
            ..Default::default()
        };
        let d = mac::interpret_defaults_read(&out).unwrap().unwrap();
        assert_eq!(mac::lookup(&d, DOH_MODE), Some(Val::Str("off".into())));
        assert_eq!(mac::lookup(&d, BUILTIN_DNS), Some(Val::Bool(false)));
        assert_eq!(mac::lookup(&d, FF_LOCKED), Some(Val::Bool(true)));
        assert_eq!(mac::lookup(&d, FF_ENABLED), None);
        assert_eq!(mac::lookup(&d, FF_POLICIES_ENABLED), Some(Val::Bool(true)));
        assert_eq!(mac::lookup(&d, FF_EXCLUDED), Some(Val::List(vec!["lab.example".into(), "corp.example".into()])));
        let Some(mac::Plist::Dict(n)) = d.get("Nested") else { panic!("nested dict") };
        assert_eq!(n.get("Provider URL"), Some(&mac::Plist::Str("https://x.example/dns-query?a=\"b\"".into())));
        assert_eq!(d.get("Blob"), Some(&mac::Plist::Data));

        // Nested DNSOverHTTPS dictionary (the unflattened form) is understood too.
        let nested = mac::parse_defaults("{ DNSOverHTTPS = { Enabled = 0; Locked = 1; }; }").unwrap();
        let mac::Plist::Dict(nested) = nested else { panic!() };
        assert_eq!(mac::lookup(&nested, FF_ENABLED), Some(Val::Bool(false)));
        assert_eq!(
            summarize(Browser::Firefox, &|n| mac::lookup(&nested, n), &BTreeMap::new(), "policy").unwrap().text,
            "off (policy)"
        );

        let missing = cmd::Output {
            code: Some(1),
            stderr: "\nDomain /Library/Preferences/com.google.Chrome does not exist\n".into(),
            ..Default::default()
        };
        assert_eq!(mac::interpret_defaults_read(&missing).unwrap(), None);
        let failed = cmd::Output { code: Some(1), stderr: "something else".into(), ..Default::default() };
        assert!(mac::interpret_defaults_read(&failed).is_err());
        let garbage = cmd::Output { code: Some(0), stdout: "{ unterminated".into(), ..Default::default() };
        assert!(mac::interpret_defaults_read(&garbage).is_err());
        assert_eq!(mac::parse_defaults("off\n"), Some(mac::Plist::Str("off".into())));
        assert_eq!(mac::parse_defaults("\"caf\\U00e9 \\101\""), Some(mac::Plist::Str("café A".into())));
    }

    #[test]
    fn defaults_store_writes_and_restores_only_ours() {
        let domain = mac::prefs_domain(Browser::Firefox);
        assert_eq!(domain, "/Library/Preferences/org.mozilla.firefox");
        let mut ledger = Ledger::default();
        let opts = PolicyOptions::default();
        let mut desired = desired_settings(Browser::Firefox, &opts);
        desired.push(Setting { name: FF_POLICIES_ENABLED, val: Val::Bool(true) });
        let mut st = mac::DefaultsStore {
            domain: domain.clone(),
            prefs: BTreeMap::new(),
            ledger: &mut ledger,
            exec: false,
            log: vec![],
        };
        apply_settings(&mut st, "Firefox", &desired).unwrap();
        assert_eq!(
            joined(&st.log),
            vec![
                "write /Library/Preferences/org.mozilla.firefox DNSOverHTTPS__Enabled -bool false",
                "write /Library/Preferences/org.mozilla.firefox DNSOverHTTPS__Locked -bool true",
                "write /Library/Preferences/org.mozilla.firefox EnterprisePoliciesEnabled -bool true",
            ]
        );
        assert_eq!(ledger.defaults.len(), 3);

        // An admin added another Firefox policy meanwhile: EnterprisePoliciesEnabled must stay.
        let prefs = mac::parse_defaults(
            "{ \"DNSOverHTTPS__Enabled\" = 0; \"DNSOverHTTPS__Locked\" = 1; EnterprisePoliciesEnabled = 1; DisableTelemetry = 1; }",
        )
        .map(|p| if let mac::Plist::Dict(d) = p { d } else { panic!() })
        .unwrap();
        let mut st =
            mac::DefaultsStore { domain: domain.clone(), prefs, ledger: &mut ledger, exec: false, log: vec![] };
        let o = restore_settings(&mut st, "Firefox").unwrap();
        assert_eq!(
            joined(&st.log),
            vec![
                "delete /Library/Preferences/org.mozilla.firefox DNSOverHTTPS__Enabled",
                "delete /Library/Preferences/org.mozilla.firefox DNSOverHTTPS__Locked",
            ]
        );
        assert!(o.actions.iter().any(|a| a.contains("kept EnterprisePoliciesEnabled")));
        assert!(ledger.defaults.is_empty());

        assert_eq!(
            mac::defaults_write_args(
                "/Library/Preferences/org.mozilla.firefox",
                FF_EXCLUDED,
                &Val::List(vec!["a.example".into(), "b.example".into()])
            ),
            [
                "write",
                "/Library/Preferences/org.mozilla.firefox",
                "DNSOverHTTPS__ExcludedDomains",
                "-array",
                "a.example",
                "b.example"
            ]
        );
        assert_eq!(
            mac::defaults_write_args(&mac::prefs_domain(Browser::Brave), DOH_MODE, &Val::Str("off".into())),
            ["write", "/Library/Preferences/com.brave.Browser", "DnsOverHttpsMode", "-string", "off"]
        );
        assert_eq!(mac::managed_domain(Browser::Edge), "/Library/Managed Preferences/com.microsoft.Edge");
    }

    #[test]
    fn recommended_level_status_text() {
        let prefs = BTreeMap::from([(DOH_MODE.to_string(), mac::Plist::Str("off".into()))]);
        let owned = BTreeMap::from([(DOH_MODE.to_string(), "off".to_string())]);
        let s = summarize(Browser::Chrome, &|n| mac::lookup(&prefs, n), &owned, "recommended").unwrap();
        assert_eq!((s.text.as_str(), s.ours), ("off (recommended)", true));
    }

    // --- Linux: JSON policy files in a temporary root. ---

    fn roots(dir: &Path) -> linux::Roots {
        linux::Roots { base: dir.to_path_buf() }
    }

    fn read_json(p: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
    }

    #[test]
    fn linux_chromium_files() {
        let tmp = tempfile::tempdir().unwrap();
        let r = roots(tmp.path());
        let ledger_path = tmp.path().join("state/browser-policies.json");
        // Someone else's file sets Edge to automatic; Brave has an unrelated policy file.
        let edge = tmp.path().join("etc/opt/edge/policies/managed");
        fs::create_dir_all(&edge).unwrap();
        fs::write(edge.join("corp.json"), r#"{"DnsOverHttpsMode":"automatic"}"#).unwrap();
        let brave = tmp.path().join("etc/brave/policies/managed");
        fs::create_dir_all(&brave).unwrap();
        fs::write(brave.join("corp.json"), r#"{"HomepageLocation":"https://intranet.example"}"#).unwrap();
        fs::create_dir_all(tmp.path().join("etc/chromium-browser")).unwrap();

        let opts = PolicyOptions { disable_builtin_dns_client: true, firefox_excluded_domains: None };
        let browsers = [Browser::Chrome, Browser::Edge, Browser::Brave, Browser::Chromium];
        let actions =
            linux::with_ledger(&ledger_path, |l, rep| linux::disable(&browsers, &opts, &r, l, rep), true).unwrap();
        let chrome_file = tmp.path().join("etc/opt/chrome/policies/managed").join(linux::OUR_FILE);
        assert_eq!(
            read_json(&chrome_file),
            serde_json::json!({"DnsOverHttpsMode": "off", "BuiltInDnsClientEnabled": false})
        );
        assert!(!edge.join(linux::OUR_FILE).exists(), "must not compete with corp.json");
        assert!(actions.iter().any(|a| a.contains("Microsoft Edge: not changed") && a.contains("\"automatic\"")));
        assert!(brave.join(linux::OUR_FILE).exists());
        assert!(tmp.path().join("etc/chromium/policies/managed").join(linux::OUR_FILE).exists());
        assert!(tmp.path().join("etc/chromium-browser/policies/managed").join(linux::OUR_FILE).exists());
        assert!(!ledger_path.exists(), "Chromium ownership is the file name, no ledger needed");

        // Status.
        let ledger = Ledger::default();
        let s = linux::status_one(Browser::Chrome, &r, &ledger);
        assert_eq!((s.secure_dns.as_str(), s.managed_by_itsalwaysdns), ("off (policy)", true));
        let s = linux::status_one(Browser::Edge, &r, &ledger);
        assert_eq!((s.secure_dns.as_str(), s.managed_by_itsalwaysdns), ("automatic (policy)", false));

        // Idempotent.
        let again =
            linux::with_ledger(&ledger_path, |l, rep| linux::disable(&browsers, &opts, &r, l, rep), true).unwrap();
        assert!(again.iter().any(|a| a.starts_with("Google Chrome: already in place")), "{again:?}");
        assert!(!again.iter().any(|a| a.contains("Managed by your organization")));

        // Dropping the option removes only that key.
        linux::with_ledger(
            &ledger_path,
            |l, rep| linux::disable(&[Browser::Chrome], &PolicyOptions::default(), &r, l, rep),
            true,
        )
        .unwrap();
        assert_eq!(read_json(&chrome_file), serde_json::json!({"DnsOverHttpsMode": "off"}));

        // Restore deletes our files only.
        linux::with_ledger(&ledger_path, |l, rep| linux::restore(&browsers, &r, l, rep), false).unwrap();
        assert!(!chrome_file.exists());
        assert!(!brave.join(linux::OUR_FILE).exists());
        assert!(edge.join("corp.json").exists() && brave.join("corp.json").exists());
    }

    #[test]
    fn linux_firefox_merge_and_unmerge() {
        let tmp = tempfile::tempdir().unwrap();
        let r = roots(tmp.path());
        let ledger_path = tmp.path().join("state/browser-policies.json");
        let policies = r.firefox_policies();
        fs::create_dir_all(policies.parent().unwrap()).unwrap();
        let original =
            r#"{"policies":{"DisableTelemetry":true,"DNSOverHTTPS":{"ProviderURL":"https://doh.example/dns-query"}}}"#;
        fs::write(&policies, original).unwrap();

        let excl = PolicyOptions {
            disable_builtin_dns_client: false,
            firefox_excluded_domains: Some(vec!["*.lab.example".into()]),
        };
        let actions =
            linux::with_ledger(&ledger_path, |l, rep| linux::disable(&[Browser::Firefox], &excl, &r, l, rep), true)
                .unwrap();
        assert_eq!(
            read_json(&policies),
            serde_json::json!({"policies": {"DisableTelemetry": true, "DNSOverHTTPS": {
                "ProviderURL": "https://doh.example/dns-query", "ExcludedDomains": ["lab.example"], "Locked": true}}})
        );
        let backup = tmp.path().join("etc/firefox/policies/policies.json.itsalwaysdns-backup");
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);
        assert!(actions.iter().any(|a| a.contains("Restart Firefox")));
        let ledger = Ledger::load(&ledger_path).unwrap();
        let rec = ledger.firefox_json.clone().unwrap();
        assert!(!rec.created_file);
        assert_eq!(rec.values.len(), 2);

        let s = linux::status_one(Browser::Firefox, &r, &ledger);
        assert_eq!((s.secure_dns.as_str(), s.managed_by_itsalwaysdns), ("domains excluded (policy)", true));
        assert!(s.detail.contains("excluded from DoH: lab.example"), "{}", s.detail);

        // Switch to DoH off: ExcludedDomains goes, Enabled=false comes, Locked stays.
        linux::with_ledger(
            &ledger_path,
            |l, rep| linux::disable(&[Browser::Firefox], &PolicyOptions::default(), &r, l, rep),
            true,
        )
        .unwrap();
        assert_eq!(
            read_json(&policies)["policies"]["DNSOverHTTPS"],
            serde_json::json!({"ProviderURL": "https://doh.example/dns-query", "Enabled": false, "Locked": true})
        );
        // The backup keeps the original.
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);

        // An admin edits the file meanwhile; restore removes only our keys.
        let mut doc = read_json(&policies);
        doc["policies"]["BlockAboutConfig"] = Value::Bool(true);
        fs::write(&policies, serde_json::to_string(&doc).unwrap()).unwrap();
        linux::with_ledger(&ledger_path, |l, rep| linux::restore(&[Browser::Firefox], &r, l, rep), false).unwrap();
        assert_eq!(
            read_json(&policies),
            serde_json::json!({"policies": {"DisableTelemetry": true, "BlockAboutConfig": true,
                "DNSOverHTTPS": {"ProviderURL": "https://doh.example/dns-query"}}})
        );
        assert!(!ledger_path.exists(), "empty ledger is removed");
    }

    #[test]
    fn linux_firefox_created_file_is_seeded_and_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let r = roots(tmp.path());
        let ledger_path = tmp.path().join("state/browser-policies.json");
        let dist = tmp.path().join("usr/lib/firefox/distribution/policies.json");
        fs::create_dir_all(dist.parent().unwrap()).unwrap();
        fs::write(&dist, r#"{"policies":{"DisableAppUpdate":true}}"#).unwrap();

        let actions = linux::with_ledger(
            &ledger_path,
            |l, rep| linux::disable(&[Browser::Firefox], &PolicyOptions::default(), &r, l, rep),
            true,
        )
        .unwrap();
        let policies = r.firefox_policies();
        assert_eq!(
            read_json(&policies),
            serde_json::json!({"policies": {"DisableAppUpdate": true, "DNSOverHTTPS": {"Enabled": false, "Locked": true}}})
        );
        assert!(actions.iter().any(|a| a.contains("starting from")), "{actions:?}");
        assert!(!tmp.path().join("etc/firefox/policies/policies.json.itsalwaysdns-backup").exists());
        let s = linux::status_one(Browser::Firefox, &r, &Ledger::load(&ledger_path).unwrap());
        assert_eq!((s.secure_dns.as_str(), s.managed_by_itsalwaysdns), ("off (policy)", true));

        let actions =
            linux::with_ledger(&ledger_path, |l, rep| linux::restore(&[Browser::Firefox], &r, l, rep), false).unwrap();
        assert!(!policies.exists(), "the file we created goes away, so Firefox uses the distribution file again");
        assert!(actions.iter().any(|a| a.contains("deleted")));
        assert!(dist.exists());
    }

    #[test]
    fn linux_firefox_foreign_policy_and_bad_json() {
        let tmp = tempfile::tempdir().unwrap();
        let r = roots(tmp.path());
        let ledger_path = tmp.path().join("state/browser-policies.json");
        let policies = r.firefox_policies();
        fs::create_dir_all(policies.parent().unwrap()).unwrap();
        let admin = r#"{"policies":{"DNSOverHTTPS":{"Enabled":true,"ProviderURL":"https://doh.example/dns-query","Locked":true}}}"#;
        fs::write(&policies, admin).unwrap();
        let actions = linux::with_ledger(
            &ledger_path,
            |l, rep| linux::disable(&[Browser::Firefox], &PolicyOptions::default(), &r, l, rep),
            true,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&policies).unwrap(), admin, "untouched");
        assert!(actions[0].contains("Firefox: not changed"), "{actions:?}");
        let s = linux::status_one(Browser::Firefox, &r, &Ledger::default());
        assert_eq!((s.secure_dns.as_str(), s.managed_by_itsalwaysdns), ("on (policy)", false));

        fs::write(&policies, "{ not json").unwrap();
        let err = linux::with_ledger(
            &ledger_path,
            |l, rep| linux::disable(&[Browser::Firefox], &PolicyOptions::default(), &r, l, rep),
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("is not valid JSON"), "{err}");
        assert_eq!(fs::read_to_string(&policies).unwrap(), "{ not json");
    }

    // --- Misc parsing. ---

    #[test]
    fn user_settings_and_processes() {
        assert_eq!(
            local_state_doh_mode(r#"{"dns_over_https":{"mode":"secure","templates":"https://x"}}"#).as_deref(),
            Some("secure")
        );
        assert_eq!(local_state_doh_mode(r#"{"browser":{}}"#).as_deref(), Some("automatic (default)"));
        assert_eq!(local_state_doh_mode("garbage"), None);
        assert_eq!(prefs_js_trr_mode("user_pref(\"network.trr.mode\", 3);\nuser_pref(\"x\", 1);"), "on (DoH only)");
        assert_eq!(prefs_js_trr_mode("user_pref(\"network.trr.mode\", 5);"), "off");
        assert_eq!(prefs_js_trr_mode(""), "default");
        assert!(
            doh_rank("secure") > doh_rank("automatic (default)") && doh_rank("automatic (default)") > doh_rank("off")
        );

        assert_eq!(parse_etime("05:07"), Some(307));
        assert_eq!(parse_etime("01:00:00"), Some(3600));
        assert_eq!(parse_etime("2-00:00:01"), Some(172801));
        assert_eq!(parse_etime("x"), None);
        let ps = "  01:02 /Applications/Firefox Developer Edition.app/Contents/MacOS/firefox\n 10:00 /Applications/Firefox.app/Contents/MacOS/plugin-container.app/Contents/MacOS/plugin-container\n1-00:00:00 firefox-esr\n  00:05 Isolated Web Co\n";
        assert_eq!(parse_ps_firefox_ages(ps), vec![62, 86400]);
    }

    /// Read-only: runs the real status on this machine (never writes).
    #[test]
    fn real_status_is_read_only_and_complete() {
        let st = status(&Browser::all());
        assert_eq!(st.len(), 5);
        for s in &st {
            assert!(!s.secure_dns.is_empty());
            eprintln!(
                "{:?}: installed={:?} secure_dns={} ours={} detail={}",
                s.browser, s.installed, s.secure_dns, s.managed_by_itsalwaysdns, s.detail
            );
        }
        assert_eq!(serde_json::to_value(&st[0]).unwrap()["browser"], "chrome");
    }
}
