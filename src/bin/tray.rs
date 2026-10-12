//! `itsalwaysdns-tray` — menu bar (macOS) / system tray (Windows, Linux) companion.
//!
//! Shows overall state in the icon color and one submenu per DNS server with whether it is
//! reachable and resolving, plus pause/resume, cache flush, reload and links to the dashboard.
//! Talks to the daemon over the loopback control API; never needs admin rights itself.

#![cfg_attr(windows, windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tray_icon::menu::{IsMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use itsalwaysdns::client::ApiClient;
use itsalwaysdns::platform::paths;
use itsalwaysdns::querylog::now_ms;

const POLL: Duration = Duration::from_secs(4);
/// Held for the app's lifetime so a second copy exits instead of adding another icon.
const INSTANCE_PORT: u16 = 53801;

#[derive(Debug, Clone, Default)]
struct Snapshot {
    status: Option<Value>,
    servers: Vec<Value>,
    error: Option<String>,
    dashboard: String,
}

enum UserEvent {
    Snapshot(Box<Snapshot>),
    Menu(MenuEvent),
    Notice(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Overall {
    Ok,
    Degraded,
    Down,
    Paused,
    Offline,
}

impl Overall {
    fn rgb(self) -> [u8; 3] {
        match self {
            Overall::Ok => [46, 157, 91],
            Overall::Degraded => [217, 154, 30],
            Overall::Down => [214, 69, 69],
            Overall::Paused => [74, 123, 208],
            Overall::Offline => [138, 138, 138],
        }
    }
}

fn dot(state: &str) -> &'static str {
    match state {
        "ok" => "🟢",
        "degraded" => "🟡",
        "down" => "🔴",
        _ => "⚪",
    }
}

fn ago(ms: Option<u64>) -> String {
    let Some(t) = ms else { return "never".into() };
    let s = now_ms().saturating_sub(t) / 1000;
    match s {
        0..=4 => "just now".into(),
        5..=59 => format!("{s} s ago"),
        60..=3599 => format!("{} min ago", s / 60),
        _ => format!("{} h ago", s / 3600),
    }
}

/// A filled, anti-aliased status disc with a white ring, as RGBA.
fn icon(state: Overall) -> Icon {
    const N: u32 = 32;
    let [r, g, b] = state.rgb();
    let mut px = Vec::with_capacity((N * N * 4) as usize);
    let c = (N as f32 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            let outer = (14.5 - d).clamp(0.0, 1.0);
            let ring = ((d - 7.0).abs() < 1.6) as u8 as f32 * (1.6 - (d - 7.0).abs()).clamp(0.0, 1.0);
            let (pr, pg, pb) = (
                (r as f32 * (1.0 - ring) + 255.0 * ring) as u8,
                (g as f32 * (1.0 - ring) + 255.0 * ring) as u8,
                (b as f32 * (1.0 - ring) + 255.0 * ring) as u8,
            );
            px.extend_from_slice(&[pr, pg, pb, (outer * 255.0) as u8]);
        }
    }
    Icon::from_rgba(px, N, N).expect("valid icon")
}

fn item(id: &str, text: &str, enabled: bool) -> MenuItem {
    MenuItem::with_id(id, text, enabled, None)
}

fn info(text: &str) -> MenuItem {
    MenuItem::new(text, false, None)
}

fn overall(s: &Snapshot) -> Overall {
    let Some(st) = &s.status else { return Overall::Offline };
    let ic = &st["interception"];
    if ic["paused"].as_bool() == Some(true) {
        return Overall::Paused;
    }
    let states: Vec<&str> = s
        .servers
        .iter()
        .filter(|v| v["enabled"].as_bool() != Some(false))
        .map(|v| v["health"]["state"].as_str().unwrap_or("unknown"))
        .collect();
    if ic["selftest_ok"].as_bool() == Some(false) || states.contains(&"down") {
        Overall::Down
    } else if states.contains(&"degraded") || st["warnings"].as_array().is_some_and(|w| !w.is_empty()) {
        Overall::Degraded
    } else {
        Overall::Ok
    }
}

fn build_menu(s: &Snapshot) -> Menu {
    let menu = Menu::new();
    let add = |i: &dyn IsMenuItem| {
        let _ = menu.append(i);
    };
    let sep = || PredefinedMenuItem::separator();

    let Some(st) = &s.status else {
        add(&info("ItsAlwaysDNS — not running"));
        if let Some(e) = &s.error {
            add(&info(&truncate(e, 70)));
        }
        add(&sep());
        add(&item("repair", "Repair DNS (remove redirection)…", true));
        add(&item("restart", "Start the ItsAlwaysDNS service…", true));
        add(&sep());
        add(&item("quit", "Quit menu bar app", true));
        return menu;
    };

    let ic = &st["interception"];
    let paused = ic["paused"].as_bool() == Some(true);
    let headline = if paused {
        match ic["paused_until_ms"].as_u64() {
            Some(t) => format!("ItsAlwaysDNS — paused ({} min left)", (t.saturating_sub(now_ms()) / 60_000) + 1),
            None => "ItsAlwaysDNS — paused".into(),
        }
    } else {
        "ItsAlwaysDNS — routing".into()
    };
    add(&info(&headline));
    let mode = ic["mode"].as_str().unwrap_or("?");
    let interception = match ic["selftest_ok"].as_bool() {
        Some(true) => format!("✓ Interception working ({mode})"),
        Some(false) => format!("⚠ Interception NOT working ({mode}) — run Doctor"),
        None => format!("Interception: {mode}{}", if paused { " (paused)" } else { "" }),
    };
    add(&info(&interception));
    for w in st["warnings"].as_array().into_iter().flatten().take(3) {
        add(&info(&format!("⚠ {}", truncate(w.as_str().unwrap_or(""), 70))));
    }
    add(&sep());

    add(&info("DNS servers"));
    if s.servers.is_empty() {
        add(&info("   (none configured)"));
    }
    for v in &s.servers {
        let name = v["name"].as_str().unwrap_or("?");
        let addr = v["address"].as_str().unwrap_or("");
        let h = &v["health"];
        let enabled = v["enabled"].as_bool() != Some(false);
        let state = if enabled { h["state"].as_str().unwrap_or("unknown") } else { "disabled" };
        let latency = h["latency_ms"].as_f64().map(|l| format!(" · {l:.0} ms")).unwrap_or_default();
        let title = format!("{} {name} — {addr}{latency}", if enabled { dot(state) } else { "⚫" });
        let sub = Submenu::new(&title, true);
        if !enabled {
            let _ = sub.append(&info("Disabled in the config"));
        } else {
            let yes_no = |b: &Value| match b.as_bool() {
                Some(true) => "yes",
                Some(false) => "no",
                None => "not checked yet",
            };
            let _ = sub.append(&info(&format!("Status: {}", state.to_uppercase())));
            let _ = sub.append(&info(&format!("Reachable: {}", yes_no(&h["reachable"]))));
            let answers = h["probe_answers"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).take(2).collect::<Vec<_>>().join(", "))
                .unwrap_or_default();
            let resolves = format!(
                "Resolves: {} ({}{})",
                yes_no(&h["resolves"]),
                h["probe"].as_str().unwrap_or("probe"),
                if answers.is_empty() { String::new() } else { format!(" → {}", truncate(&answers, 40)) }
            );
            let _ = sub.append(&info(&resolves));
            if let Some(l) = h["latency_ms"].as_f64() {
                let avg = h["avg_ms"].as_f64().map(|a| format!(", avg {a:.0} ms")).unwrap_or_default();
                let _ = sub.append(&info(&format!("Latency: {l:.0} ms{avg}")));
            }
            let _ = sub.append(&info(&format!("Last check: {}", ago(h["last_check_ms"].as_u64()))));
            if let Some(d) = h["detail"].as_str().filter(|d| !d.is_empty()) {
                let _ = sub.append(&info(&truncate(d, 80)));
            }
            let used: Vec<&str> = v["used_by"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
            if !used.is_empty() {
                let _ = sub.append(&info(&format!("Used by: {}", used.join(", "))));
            }
            let _ = sub.append(&sep());
            let _ = sub.append(&item(&format!("check:{name}"), "Check now", true));
        }
        add(&sub);
    }
    add(&item("check_all", "Check all servers", true));
    add(&sep());

    if paused {
        add(&item("resume", "Resume routing", true));
    } else {
        let p = Submenu::new("Pause routing", true);
        let _ = p.append(&item("pause:15", "For 15 minutes", true));
        let _ = p.append(&item("pause:60", "For 1 hour", true));
        let _ = p.append(&item("pause:0", "Until I resume", true));
        add(&p);
    }
    add(&item("flush", "Flush DNS caches", true));
    add(&item("reload", "Reload config", true));
    add(&sep());
    add(&item("dashboard", "Open dashboard…", true));
    add(&item("log", "Query log…", true));
    add(&item("config", "Edit rules and servers…", true));
    add(&item("doctor", "Run doctor…", true));
    add(&sep());
    add(&item("quit", "Quit menu bar app", true));
    menu
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

fn open_url(url: &str) {
    let _ = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
}

/// Runs `itsalwaysdns <args>` with an admin prompt (repair / restart when the daemon is down).
fn run_elevated(args: &[&str]) {
    let cli = std::env::current_exe()
        .ok()
        .map(|p| p.with_file_name(if cfg!(windows) { "itsalwaysdns.exe" } else { "itsalwaysdns" }));
    let Some(cli) = cli else { return };
    if cfg!(target_os = "macos") {
        let cmd = format!("'{}' {}", cli.display(), args.join(" "));
        let script = format!("do shell script \"{}\" with administrator privileges", cmd.replace('"', "\\\""));
        let _ = std::process::Command::new("osascript").args(["-e", &script]).status();
    } else if cfg!(windows) {
        let ps = format!(
            "Start-Process -Verb RunAs -WindowStyle Hidden -FilePath '{}' -ArgumentList '{}'",
            cli.display(),
            args.join(" ")
        );
        let _ = std::process::Command::new("powershell.exe").args(["-NoProfile", "-Command", &ps]).status();
    } else {
        let _ = std::process::Command::new("pkexec").arg(&cli).args(args).status();
    }
}

fn restart_service() {
    if cfg!(target_os = "macos") {
        let script = "do shell script \"launchctl kickstart -k system/com.itsalwaysdns.daemon || launchctl bootstrap system /Library/LaunchDaemons/com.itsalwaysdns.daemon.plist\" with administrator privileges";
        let _ = std::process::Command::new("osascript").args(["-e", script]).status();
    } else if cfg!(windows) {
        let ps = "Start-Process -Verb RunAs -WindowStyle Hidden -FilePath sc.exe -ArgumentList 'start ItsAlwaysDNS'";
        let _ = std::process::Command::new("powershell.exe").args(["-NoProfile", "-Command", ps]).status();
    } else {
        let _ = std::process::Command::new("pkexec").args(["systemctl", "restart", "itsalwaysdns"]).status();
    }
}

/// Desktop notifications on state transitions (never for the first snapshot).
#[derive(Default)]
struct Notifier {
    servers: std::collections::HashMap<String, String>,
    selftest: Option<bool>,
    online: Option<bool>,
}

impl Notifier {
    fn update(&mut self, s: &Snapshot) {
        let mut msgs = Vec::new();
        let online = s.status.is_some();
        if self.online == Some(true) && !online {
            msgs.push(
                "The ItsAlwaysDNS service stopped. Use the menu bar icon to repair DNS or restart it.".to_string(),
            );
        }
        if self.online == Some(false) && online {
            msgs.push("The ItsAlwaysDNS service is running again.".to_string());
        }
        if let Some(st) = &s.status {
            let selftest = st["interception"]["selftest_ok"].as_bool();
            if self.selftest == Some(true) && selftest == Some(false) {
                msgs.push("DNS interception stopped working. Open the menu and run Doctor.".to_string());
            }
            for v in &s.servers {
                let name = v["name"].as_str().unwrap_or("?").to_string();
                let state = v["health"]["state"].as_str().unwrap_or("unknown").to_string();
                if let Some(prev) = self.servers.get(&name) {
                    if prev != "down" && state == "down" {
                        msgs.push(format!("{name} DNS is down: {}", v["health"]["detail"].as_str().unwrap_or("")));
                    } else if prev == "down" && state == "ok" {
                        msgs.push(format!("{name} DNS is reachable again."));
                    }
                }
                self.servers.insert(name, state);
            }
            if selftest.is_some() {
                self.selftest = selftest;
            }
        }
        self.online = Some(online);
        for m in msgs {
            notify(&m);
        }
    }
}

fn notify(message: &str) {
    let message = truncate(message, 200);
    if cfg!(target_os = "macos") {
        let esc = message.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("display notification \"{esc}\" with title \"ItsAlwaysDNS\"");
        let _ = std::process::Command::new("osascript").args(["-e", &script]).spawn();
    } else if cfg!(target_os = "linux") {
        let _ = std::process::Command::new("notify-send").args(["ItsAlwaysDNS", &message]).spawn();
    }
    // Windows: the icon color and tooltip carry the state; no toast without an app identity.
}

fn poll(config: &std::path::Path) -> Snapshot {
    match ApiClient::from_config(config) {
        Ok(c) => {
            let dashboard = c.dashboard_url();
            match c.get::<Value>("/api/status") {
                Ok(status) => Snapshot {
                    servers: c.get::<Vec<Value>>("/api/servers").unwrap_or_default(),
                    status: Some(status),
                    error: None,
                    dashboard,
                },
                Err(e) => Snapshot { error: Some(e.to_string()), dashboard, ..Default::default() },
            }
        }
        Err(e) => {
            Snapshot { error: Some(e.to_string()), dashboard: "http://127.0.0.1:5380/".into(), ..Default::default() }
        }
    }
}

/// Performs a menu action against the API on a worker thread.
fn act(config: PathBuf, id: String, proxy: EventLoopProxy<UserEvent>, refresh: mpsc::Sender<()>) {
    std::thread::spawn(move || {
        let result: Result<(), String> = (|| {
            let c = ApiClient::from_config(&config).map_err(|e| e.to_string())?;
            let post = |path: &str, body: Value| c.post::<Value>(path, &body).map(|_| ()).map_err(|e| e.to_string());
            match id.as_str() {
                "check_all" => post("/api/check", json!({})),
                "resume" => post("/api/resume", json!({})),
                "flush" => post("/api/cache/flush", json!({})),
                "reload" => post("/api/reload", json!({})),
                x if x.starts_with("pause:") => {
                    let m: u64 = x[6..].parse().unwrap_or(0);
                    post("/api/pause", if m == 0 { json!({}) } else { json!({ "minutes": m }) })
                }
                x if x.starts_with("check:") => {
                    let name: String = x[6..]
                        .bytes()
                        .map(|b| {
                            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                                (b as char).to_string()
                            } else {
                                format!("%{b:02X}")
                            }
                        })
                        .collect();
                    post(&format!("/api/servers/{name}/check"), json!({}))
                }
                _ => Ok(()),
            }
        })();
        if let Err(e) = result {
            let _ = proxy.send_event(UserEvent::Notice(e));
        }
        let _ = refresh.send(());
    });
}

fn main() {
    let _instance = match std::net::TcpListener::bind(("127.0.0.1", INSTANCE_PORT)) {
        Ok(l) => l,
        Err(_) => return, // already running
    };
    let config = std::env::args()
        .skip_while(|a| a != "--config")
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(paths::default_config);

    #[allow(unused_mut)]
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
    }
    let proxy = event_loop.create_proxy();
    {
        let p = proxy.clone();
        MenuEvent::set_event_handler(Some(move |e| {
            let _ = p.send_event(UserEvent::Menu(e));
        }));
    }
    let (refresh_tx, refresh_rx) = mpsc::channel::<()>();
    {
        let p = proxy.clone();
        let cfg = config.clone();
        std::thread::spawn(move || {
            loop {
                if p.send_event(UserEvent::Snapshot(Box::new(poll(&cfg)))).is_err() {
                    return;
                }
                let _ = refresh_rx.recv_timeout(POLL);
            }
        });
    }

    let mut tray: Option<TrayIcon> = None;
    let mut last = Snapshot::default();
    let mut last_overall = Overall::Offline;
    let mut last_menu_key = String::new();
    let mut notice: Option<String> = None;
    let mut notifier = Notifier::default();
    let notifications = !std::env::args().any(|a| a == "--no-notifications");

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                tray = TrayIconBuilder::new()
                    .with_icon(icon(Overall::Offline))
                    .with_tooltip("ItsAlwaysDNS")
                    .with_menu(Box::new(build_menu(&last)))
                    .build()
                    .ok();
            }
            Event::UserEvent(UserEvent::Snapshot(s)) => {
                let o = overall(&s);
                if let Some(t) = &tray {
                    if o != last_overall {
                        let _ = t.set_icon(Some(icon(o)));
                        last_overall = o;
                    }
                    let mut menu_key = format!(
                        "{:?}{:?}{:?}",
                        s.status.as_ref().map(|v| (&v["interception"], &v["warnings"])),
                        s.servers,
                        s.error
                    );
                    if let Some(n) = &notice {
                        menu_key.push_str(n);
                    }
                    if menu_key != last_menu_key {
                        let menu = build_menu(&s);
                        if let Some(n) = &notice {
                            let _ = menu.insert(&MenuItem::new(format!("⚠ {}", truncate(n, 70)), false, None), 2);
                        }
                        t.set_menu(Some(Box::new(menu)));
                        last_menu_key = menu_key;
                    }
                    let ok = s.servers.iter().filter(|v| v["health"]["state"] == "ok").count();
                    let tip = match o {
                        Overall::Offline => "ItsAlwaysDNS: not running".to_string(),
                        Overall::Paused => "ItsAlwaysDNS: paused".to_string(),
                        _ => format!("ItsAlwaysDNS: {ok}/{} servers OK", s.servers.len()),
                    };
                    let _ = t.set_tooltip(Some(tip));
                }
                if notifications {
                    notifier.update(&s);
                }
                last = *s;
            }
            Event::UserEvent(UserEvent::Notice(n)) => {
                notice = Some(n);
                last_menu_key.clear();
                let _ = refresh_tx.send(());
            }
            Event::UserEvent(UserEvent::Menu(e)) => {
                let id = e.id.0.clone();
                notice = None;
                let base = if last.dashboard.is_empty() {
                    "http://127.0.0.1:5380/".to_string()
                } else {
                    last.dashboard.clone()
                };
                match id.as_str() {
                    "quit" => *control_flow = ControlFlow::Exit,
                    "dashboard" => open_url(&base),
                    "log" => open_url(&format!("{base}#log")),
                    "config" => open_url(&format!("{base}#config")),
                    "doctor" => open_url(&format!("{base}#doctor")),
                    "repair" => {
                        std::thread::spawn(|| run_elevated(&["panic"]));
                    }
                    "restart" => {
                        std::thread::spawn(restart_service);
                    }
                    _ => act(config.clone(), id, proxy.clone(), refresh_tx.clone()),
                }
            }
            _ => {}
        }
    });
}
