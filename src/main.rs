//! `itsalwaysdns` — daemon and command-line interface.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use itsalwaysdns::client::ApiClient;
use itsalwaysdns::config::Config;
use itsalwaysdns::daemon;
use itsalwaysdns::platform::{self, paths};
use itsalwaysdns::querylog::LogEntry;

#[derive(Parser)]
#[command(name = "itsalwaysdns", version, about = "Per-domain DNS routing for developers on full-tunnel VPNs")]
struct Cli {
    /// Config file (default: the system-wide one)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon in the foreground (needs administrator/root for interception)
    Run {
        /// Run under the Windows Service Control Manager
        #[arg(long)]
        service: bool,
        /// Write the daemon log to this file instead of stderr
        #[arg(long)]
        log_file: Option<PathBuf>,
    },
    /// Install and start the background service (and the menu bar app at login)
    Install {
        /// Do not start the menu bar / tray app at login
        #[arg(long)]
        no_tray: bool,
    },
    /// Stop and remove the background service (keeps the config)
    Uninstall,
    /// Emergency: remove every DNS redirection ItsAlwaysDNS may have left behind
    Panic,
    /// Print the token that lets the dashboard change the config (new after every service start)
    AdminToken,
    /// Show daemon and interception status
    Status,
    /// List DNS servers with their health
    Servers,
    /// Run health checks now (all servers, or one)
    Check { name: Option<String> },
    /// Resolve a name through the rules and show what happened
    Query {
        name: String,
        #[arg(default_value = "A")]
        qtype: String,
    },
    /// Show recent queries
    Log {
        /// Keep printing new queries
        #[arg(short, long)]
        follow: bool,
        /// Number of entries
        #[arg(short = 'n', long, default_value_t = 30)]
        limit: usize,
        /// Only entries containing this text
        #[arg(long)]
        filter: Option<String>,
        /// Include self-test probes
        #[arg(long)]
        all: bool,
        /// Also show who asked (client, or "pid N (dns-proxy)") and the server it asked
        #[arg(short, long)]
        wide: bool,
    },
    /// Stop routing (everything goes to the system DNS) for N minutes, or until `resume`
    Pause { minutes: Option<u64> },
    /// Resume routing after `pause`
    Resume,
    /// Re-read the config file
    Reload,
    /// Flush ItsAlwaysDNS's cache and the OS resolver cache
    Flush,
    /// Configuration helpers
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Diagnose interception, VPN interaction and resolution problems
    Doctor {
        /// Include raw command output
        #[arg(short, long)]
        verbose: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Use this domain for the live lookup test (e.g. your lab zone) when the config has none
        #[arg(long)]
        test_domain: Option<String>,
    },
    /// Browser Secure DNS (DNS-over-HTTPS) policies
    Browser {
        #[command(subcommand)]
        cmd: BrowserCmd,
    },
    /// Decode a DNS stamp (sdns://...)
    Stamp { stamp: String },
    /// Turn a public resolver list (dnscrypt-resolvers markdown) into [[server]] entries
    ImportServers {
        /// Markdown file
        file: PathBuf,
        /// Only resolvers whose name/description contains this text
        #[arg(long)]
        filter: Option<String>,
    },
    /// Convert a YogaDNS profile (Configuration.xml) into an ItsAlwaysDNS config
    ImportYogadns {
        /// Path to Configuration.xml (default: %APPDATA%\YogaDNS\Configuration.xml)
        file: Option<PathBuf>,
        /// Write the result here instead of printing it
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Open the dashboard in a browser
    Dashboard,
    #[cfg(target_os = "macos")]
    #[command(hide = true)]
    Guardian,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print the config file path
    Path,
    /// Print the effective configuration
    Show,
    /// Check a config file (default: the active one)
    Validate { file: Option<PathBuf> },
    /// Write the starter config
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Validate FILE, install it as the active config and reload the daemon
    Load { file: PathBuf },
}

#[derive(Subcommand)]
enum BrowserCmd {
    /// Show each browser's Secure DNS policy
    Status,
    /// Write policies that turn Secure DNS off (needs admin)
    Disable {
        #[arg(long = "browser")]
        browsers: Vec<String>,
    },
    /// Remove the policies ItsAlwaysDNS wrote (needs admin)
    Restore {
        #[arg(long = "browser")]
        browsers: Vec<String>,
    },
    /// Write the macOS configuration profile to PATH (Chromium-family browsers)
    Mobileconfig { path: PathBuf },
}

fn main() {
    let cli = Cli::parse();
    let config_path = cli.config.clone().unwrap_or_else(paths::default_config);
    let code = match run_cli(cli.cmd, config_path) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

fn init_logging(level: &str, file: Option<&PathBuf>) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_env("ITSALWAYSDNS_LOG")
        .unwrap_or_else(|_| EnvFilter::new(format!("itsalwaysdns={level},warn")));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    match file.and_then(|p| {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        std::fs::OpenOptions::new().create(true).append(true).open(p).ok()
    }) {
        Some(f) => builder.with_ansi(false).with_writer(std::sync::Mutex::new(f)).init(),
        None => builder.init(),
    }
}

static RUN_CONFIG: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Daemon entry used both in the foreground and under a service manager.
fn daemon_main(shutdown: tokio::sync::watch::Receiver<bool>) -> anyhow::Result<()> {
    let config_path = RUN_CONFIG.get().cloned().unwrap_or_else(paths::default_config);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let create = config_path == paths::default_config();
    rt.block_on(daemon::run(daemon::RunOptions { config_path, create_config: create }, shutdown))
}

fn client(config_path: &std::path::Path) -> anyhow::Result<ApiClient> {
    Ok(ApiClient::from_config(config_path)?)
}

fn run_cli(cmd: Cmd, config_path: PathBuf) -> anyhow::Result<()> {
    match cmd {
        Cmd::Run { service, log_file } => {
            let level = Config::load(&config_path).map(|c| c.log.level).unwrap_or_else(|_| "info".into());
            let log_file = log_file.or_else(|| service.then(|| paths::log_dir().join("daemon.log")));
            init_logging(&level, log_file.as_ref());
            let _ = RUN_CONFIG.set(config_path);
            if service {
                #[cfg(windows)]
                return platform::os::run_service(daemon_main);
                #[cfg(not(windows))]
                anyhow::bail!("--service is only used on Windows; launchd/systemd run `itsalwaysdns run` directly");
            }
            let (tx, rx) = tokio::sync::watch::channel(false);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                rt.block_on(async {
                    #[cfg(unix)]
                    {
                        use tokio::signal::unix::{SignalKind, signal};
                        let mut term = signal(SignalKind::terminate()).unwrap();
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = term.recv() => {}
                        }
                    }
                    #[cfg(not(unix))]
                    let _ = tokio::signal::ctrl_c().await;
                });
                let _ = tx.send(true);
            });
            daemon_main(rx)
        }
        Cmd::Install { no_tray } => {
            require_admin("install")?;
            let _ = std::fs::remove_file(platform::panic_marker());
            let exe = std::env::current_exe()?;
            let tray = (!no_tray).then(|| tray_binary_next_to(&exe)).flatten();
            let actions = platform::os::service_install(&platform::ServiceOptions {
                binary: exe,
                tray_binary: tray,
                config_path: config_path.clone(),
            })?;
            print_actions(&actions);
            println!("\nConfig: {}\nDashboard: http://127.0.0.1:5380/", config_path.display());
            Ok(())
        }
        Cmd::Uninstall => {
            require_admin("uninstall")?;
            print_actions(&platform::os::service_uninstall()?);
            Ok(())
        }
        Cmd::Panic => {
            require_admin("panic")?;
            // A running daemon would re-apply its layers on the next watchdog pass, so leave a
            // marker that keeps it paused, then clean up (twice: a pass may be mid-apply).
            let marker = platform::panic_marker();
            if let Some(dir) = marker.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            std::fs::write(&marker, format!("{}\n", itsalwaysdns::querylog::now_ms()))?;
            let actions = platform::os::cleanup_all();
            if actions.is_empty() {
                println!("Nothing to clean up.");
            } else {
                print_actions(&actions);
            }
            std::thread::sleep(std::time::Duration::from_secs(6));
            let _ = platform::os::cleanup_all();
            let _ = platform::os::flush_os_cache();
            println!(
                "System DNS is back to normal. ItsAlwaysDNS stays paused until `itsalwaysdns resume` (or `install`)."
            );
            Ok(())
        }
        Cmd::Status => print_status(&client(&config_path)?),
        Cmd::Servers => {
            print_servers(&client(&config_path)?.get::<Vec<Value>>("/api/servers")?);
            Ok(())
        }
        Cmd::Check { name } => {
            let c = client(&config_path)?;
            match name {
                Some(n) => {
                    c.post::<Value>(&format!("/api/servers/{}/check", urlencode(&n)), &json!({}))?;
                    let all: Vec<Value> = c.get("/api/servers")?;
                    print_servers(
                        &all.into_iter().filter(|s| s["name"].as_str() == Some(n.as_str())).collect::<Vec<_>>(),
                    );
                }
                None => print_servers(&c.post::<Vec<Value>>("/api/check", &json!({}))?),
            }
            Ok(())
        }
        Cmd::Query { name, qtype } => {
            let c = client(&config_path)?;
            let r: Value = c.post("/api/query", &json!({"name": name, "type": qtype}))?;
            match r.get("entry").and_then(|e| serde_json::from_value::<LogEntry>(e.clone()).ok()) {
                Some(e) => {
                    println!("{} {}", e.name, e.qtype);
                    println!("  rule      {}", e.rule);
                    println!("  action    {}", e.action);
                    if let Some(u) = &e.upstream {
                        println!("  upstream  {u} ({})", e.upstream_addr.clone().unwrap_or_default());
                    }
                    if let Some(i) = &e.interface {
                        println!("  interface {i}");
                    }
                    println!("  result    {}{}", e.rcode, if e.cached { " (cached)" } else { "" });
                    for a in &e.answers {
                        println!("            {a}");
                    }
                    if let Some(err) = &e.error {
                        println!("  error     {err}");
                    }
                    println!("  time      {:.1} ms", e.latency_ms);
                }
                None => println!("{r:#}"),
            }
            Ok(())
        }
        Cmd::Log { follow, limit, filter, all, wide } => {
            let c = client(&config_path)?;
            let mut after = 0u64;
            let mut first = true;
            loop {
                let mut path = format!("/api/log?after={after}&limit={limit}");
                if !all {
                    path.push_str("&hide_selftest=true");
                }
                if let Some(f) = &filter {
                    path.push_str(&format!("&q={}", urlencode(f)));
                }
                let r: Value = c.get(&path)?;
                let entries: Vec<LogEntry> = serde_json::from_value(r["entries"].clone()).unwrap_or_default();
                for e in &entries {
                    print_log_line(e, wide);
                }
                after = r["last_id"].as_u64().unwrap_or(after).max(entries.last().map(|e| e.id).unwrap_or(0));
                if !follow {
                    if first && entries.is_empty() {
                        println!("(no queries yet)");
                    }
                    return Ok(());
                }
                first = false;
                std::thread::sleep(Duration::from_millis(700));
            }
        }
        Cmd::Pause { minutes } => {
            client(&config_path)?.post::<Value>("/api/pause", &json!({"minutes": minutes}))?;
            match minutes {
                Some(m) => println!("Paused for {m} minutes: all queries go to the system DNS."),
                None => println!("Paused until `itsalwaysdns resume`."),
            }
            Ok(())
        }
        Cmd::Resume => {
            client(&config_path)?.post::<Value>("/api/resume", &json!({}))?;
            println!("Routing resumed.");
            Ok(())
        }
        Cmd::Reload => {
            let r: Value = client(&config_path)?.post("/api/reload", &json!({}))?;
            println!("Configuration reloaded.");
            print_warnings(&r);
            Ok(())
        }
        Cmd::Flush => {
            let r: Value = client(&config_path)?.post("/api/cache/flush", &json!({}))?;
            println!(
                "Cache flushed{}.",
                if r["os_cache_flushed"].as_bool() == Some(true) { " (and the OS resolver cache)" } else { "" }
            );
            Ok(())
        }
        Cmd::Config { cmd } => config_cmd(cmd, &config_path),
        Cmd::Doctor { verbose, json, test_domain } => {
            let cfg = Config::load(&config_path);
            let mut sections = Vec::new();
            let mut general = platform::doctor::DoctorSection::new("ItsAlwaysDNS");
            match &cfg {
                Ok(_) => general.ok("Configuration is valid", config_path.display().to_string()),
                Err(e) => {
                    general.fail("Configuration has errors", e.to_string(), "Fix the file, then `itsalwaysdns reload`")
                }
            }
            if !platform::os::is_elevated() {
                general.warn(
                    "Not running elevated",
                    "Some checks need administrator/root",
                    "Re-run with sudo / as administrator",
                );
            }
            match ApiClient::from_config(&config_path).and_then(|c| c.get::<Value>("/api/status")) {
                Ok(s) => {
                    general.ok(
                        "Daemon is running",
                        format!("version {}, mode {}", s["version"], s["interception"]["mode"]),
                    );
                    match s["interception"]["selftest_ok"].as_bool() {
                        Some(true) => {
                            general.ok("Self-test passed", s["interception"]["selftest_detail"].as_str().unwrap_or(""))
                        }
                        Some(false) => general.fail(
                            "Self-test failed",
                            s["interception"]["selftest_detail"].as_str().unwrap_or(""),
                            "See the interception sections below",
                        ),
                        None => general
                            .info("Self-test not run", s["interception"]["selftest_detail"].as_str().unwrap_or("")),
                    }
                    for w in s["warnings"].as_array().into_iter().flatten() {
                        general.warn("Daemon warning", w.as_str().unwrap_or(""), "");
                    }
                }
                Err(e) => general.fail(
                    "Daemon is not reachable",
                    e.to_string(),
                    "Start it with `itsalwaysdns install` (or `itsalwaysdns run`)",
                ),
            }
            sections.push(general);
            // Diagnose even without a (valid) config: fall back to defaults, plus the test domain.
            let mut diag_cfg = cfg.as_ref().cloned().unwrap_or_default();
            if let Some(d) = &test_domain {
                diag_cfg.rules.insert(
                    0,
                    itsalwaysdns::config::RuleConfig {
                        name: Some("doctor test domain".into()),
                        domains: vec![d.clone()],
                        action: itsalwaysdns::config::Action::Block,
                        ..Default::default()
                    },
                );
            }
            sections.extend(platform::os::doctor(&diag_cfg));
            if json {
                println!("{}", serde_json::to_string_pretty(&sections)?);
            } else {
                print!("{}", platform::doctor::render_text(&sections, verbose));
            }
            Ok(())
        }
        Cmd::Browser { cmd } => browser_cmd(cmd, &config_path),
        Cmd::Stamp { stamp } => {
            let s = itsalwaysdns::upstream::stamp::Stamp::parse(&stamp).map_err(anyhow::Error::msg)?;
            println!("{} ({})", s.protocol_name(), stamp);
            println!("{s:#?}");
            match itsalwaysdns::upstream::address::ServerAddress::from_stamp(&s) {
                Ok(a) => println!("\nUsable as: address = \"{stamp}\"  →  {}", a.display()),
                Err(e) => println!("\nNot usable as a server: {e}"),
            }
            Ok(())
        }
        Cmd::ImportServers { file, filter } => {
            let text = std::fs::read_to_string(&file)?;
            let list = itsalwaysdns::resolvers::parse_list(&text);
            let (toml_text, n) = itsalwaysdns::resolvers::to_toml(&list, filter.as_deref());
            print!("{toml_text}");
            eprintln!("# {n} usable server(s) out of {} listed; paste the ones you want into the config.", list.len());
            Ok(())
        }
        Cmd::ImportYogadns { file, output } => {
            let file = file
                .or_else(|| {
                    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("YogaDNS").join("Configuration.xml"))
                })
                .ok_or_else(|| anyhow::anyhow!("give the path to YogaDNS's Configuration.xml"))?;
            let xml =
                std::fs::read_to_string(&file).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", file.display()))?;
            let base = Config::load(&config_path).unwrap_or_default();
            let imported = itsalwaysdns::yogadns::import_into(&xml, file.parent(), base).map_err(anyhow::Error::msg)?;
            let text = itsalwaysdns::yogadns::render(&imported);
            match output {
                Some(out) => {
                    std::fs::write(&out, &text)?;
                    println!(
                        "Wrote {} ({} servers, {} pools, {} rules).",
                        out.display(),
                        imported.config.servers.len(),
                        imported.config.pools.len(),
                        imported.config.rules.len()
                    );
                }
                None => print!("{text}"),
            }
            for n in &imported.notes {
                eprintln!("note: {n}");
            }
            Ok(())
        }
        Cmd::AdminToken => {
            require_admin("admin-token")?;
            let path = paths::admin_token();
            let token = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}; is the service running?", path.display()))?;
            println!("{}", token.trim());
            Ok(())
        }
        Cmd::Dashboard => {
            let url =
                client(&config_path).map(|c| c.dashboard_url()).unwrap_or_else(|_| "http://127.0.0.1:5380/".into());
            open_url(&url);
            println!("{url}");
            Ok(())
        }
        #[cfg(target_os = "macos")]
        Cmd::Guardian => platform::os::guardian_main(),
    }
}

fn config_cmd(cmd: ConfigCmd, config_path: &std::path::Path) -> anyhow::Result<()> {
    match cmd {
        ConfigCmd::Path => println!("{}", config_path.display()),
        ConfigCmd::Show => print!("{}", Config::load(config_path)?.to_toml()),
        ConfigCmd::Validate { file } => {
            let path = file.unwrap_or_else(|| config_path.to_path_buf());
            let cfg = Config::load(&path)?;
            let engine = itsalwaysdns::engine::Engine::build(cfg)?;
            println!(
                "{} is valid: {} server(s), {} rule(s).",
                path.display(),
                engine.servers.len(),
                engine.compiled.len()
            );
            for w in &engine.warnings {
                println!("warning: {w}");
            }
        }
        ConfigCmd::Init { force } => {
            if config_path.exists() && !force {
                anyhow::bail!("{} already exists (use --force to overwrite)", config_path.display());
            }
            if let Some(d) = config_path.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(config_path, itsalwaysdns::config::EXAMPLE_CONFIG)?;
            println!("Wrote {}", config_path.display());
        }
        ConfigCmd::Load { file } => {
            let text = std::fs::read_to_string(&file)?;
            let engine = itsalwaysdns::engine::Engine::build(Config::parse(&text)?)?;
            match ApiClient::from_config(config_path).map(ApiClient::with_admin) {
                Ok(c) => {
                    let r: Value = c.put_text("/api/config", &text)?;
                    println!("Loaded {} into the running daemon.", file.display());
                    print_warnings(&r);
                }
                Err(_) => {
                    std::fs::write(config_path, &text)?;
                    println!("Daemon not running; wrote {} ({} rules).", config_path.display(), engine.compiled.len());
                }
            }
        }
    }
    Ok(())
}

fn browser_cmd(cmd: BrowserCmd, config_path: &std::path::Path) -> anyhow::Result<()> {
    use itsalwaysdns::browser::{self, Browser, PolicyOptions};
    let cfg = Config::load(config_path).unwrap_or_default();
    let pick = |names: &[String]| -> Vec<Browser> {
        let src = if names.is_empty() { &cfg.browsers.browsers } else { names };
        let v: Vec<Browser> = src.iter().filter_map(|b| Browser::parse(b)).collect();
        if v.is_empty() { Browser::all().to_vec() } else { v }
    };
    let opts = PolicyOptions {
        disable_builtin_dns_client: cfg.browsers.disable_builtin_dns_client,
        firefox_excluded_domains: None,
    };
    match cmd {
        BrowserCmd::Status => {
            for s in browser::status(&pick(&[])) {
                let installed = match s.installed {
                    Some(true) => "installed",
                    Some(false) => "not installed",
                    None => "",
                };
                println!(
                    "{:<10} {:<24} {:<14} {}{}",
                    s.browser.label(),
                    s.secure_dns,
                    installed,
                    s.detail,
                    if s.managed_by_itsalwaysdns { "  [ItsAlwaysDNS]" } else { "" }
                );
            }
        }
        BrowserCmd::Disable { browsers } => {
            require_admin("browser disable")?;
            print_actions(&browser::disable_secure_dns(&pick(&browsers), &opts)?);
        }
        BrowserCmd::Restore { browsers } => {
            require_admin("browser restore")?;
            print_actions(&browser::restore(&pick(&browsers))?);
        }
        BrowserCmd::Mobileconfig { path } => {
            std::fs::write(&path, browser::macos_mobileconfig(&pick(&[]), &opts))?;
            println!(
                "Wrote {}. Open it, then approve it in System Settings > General > Device Management.",
                path.display()
            );
        }
    }
    Ok(())
}

fn require_admin(what: &str) -> anyhow::Result<()> {
    if !platform::os::is_elevated() {
        let how = if cfg!(windows) { "from an elevated (Run as administrator) terminal" } else { "with sudo" };
        anyhow::bail!("`itsalwaysdns {what}` needs administrator rights; run it {how}");
    }
    Ok(())
}

fn tray_binary_next_to(exe: &std::path::Path) -> Option<PathBuf> {
    let name = if cfg!(windows) { "itsalwaysdns-tray.exe" } else { "itsalwaysdns-tray" };
    let p = exe.with_file_name(name);
    p.exists().then_some(p)
}

fn print_actions(actions: &[String]) {
    for a in actions {
        println!("• {a}");
    }
}

fn print_warnings(v: &Value) {
    for w in v["warnings"].as_array().into_iter().flatten() {
        println!("warning: {}", w.as_str().unwrap_or(""));
    }
}

fn print_status(c: &ApiClient) -> anyhow::Result<()> {
    let s: Value = c.get("/api/status")?;
    let i = &s["interception"];
    let paused = i["paused"].as_bool() == Some(true);
    println!(
        "ItsAlwaysDNS {} on {} — {}",
        s["version"].as_str().unwrap_or("?"),
        s["platform"].as_str().unwrap_or("?"),
        if paused { "PAUSED" } else { "routing" }
    );
    println!("  dashboard   {}", c.dashboard_url());
    println!(
        "  listening   {}",
        s["listen"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
            .unwrap_or_default()
    );
    println!("  mode        {}", i["mode"].as_str().unwrap_or("?"));
    for l in i["layers"].as_array().into_iter().flatten() {
        println!(
            "    {} {:<14} {}",
            if l["active"].as_bool() == Some(true) { "●" } else { "○" },
            l["name"].as_str().unwrap_or(""),
            l["detail"].as_str().unwrap_or("")
        );
    }
    let st = match i["selftest_ok"].as_bool() {
        Some(true) => "passed",
        Some(false) => "FAILED",
        None => "not run",
    };
    println!("  self-test   {st} — {}", i["selftest_detail"].as_str().unwrap_or(""));
    let stats = &s["stats"];
    println!(
        "  queries     {} total, {} routed, {} bypassed, {} blocked, {} cached, {} failed",
        stats["total"], stats["forwarded"], stats["bypassed"], stats["blocked"], stats["cached"], stats["failed"]
    );
    for w in s["warnings"].as_array().into_iter().flatten() {
        println!("  warning     {}", w.as_str().unwrap_or(""));
    }
    println!();
    print_servers(&c.get::<Vec<Value>>("/api/servers")?);
    Ok(())
}

fn print_servers(list: &[Value]) {
    for s in list {
        let h = &s["health"];
        let state = h["state"].as_str().unwrap_or("unknown");
        let dot = match state {
            "ok" => "🟢",
            "degraded" => "🟡",
            "down" => "🔴",
            _ => "⚪",
        };
        let latency = h["latency_ms"].as_f64().map(|l| format!("{l:.0} ms")).unwrap_or_default();
        println!(
            "{dot} {:<16} {:<28} {:<9} {}",
            s["name"].as_str().unwrap_or(""),
            s["address"].as_str().unwrap_or(""),
            latency,
            h["detail"].as_str().unwrap_or("")
        );
    }
}

fn print_log_line(e: &LogEntry, wide: bool) {
    let time = {
        let secs = (e.ts_ms / 1000) % 86_400;
        format!("{:02}:{:02}:{:02}", secs / 3600, (secs / 60) % 60, secs % 60)
    };
    let target = e.upstream.clone().unwrap_or_default();
    let answers = if e.answers.is_empty() { e.rcode.clone() } else { e.answers.join(", ") };
    let origin = if wide {
        format!("  [from {}, asked {}]", e.client, e.original_server.as_deref().unwrap_or("?"))
    } else {
        String::new()
    };
    println!(
        "{time} {:<6} {:<38} {:<8} {:<14} {:<12} {}{}{}{origin}",
        e.qtype,
        e.name,
        e.action,
        e.rule,
        target,
        answers,
        if e.cached { " (cached)" } else { "" },
        e.error.as_ref().map(|x| format!("  ! {x}")).unwrap_or_default()
    );
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn open_url(url: &str) {
    let _ = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
}
