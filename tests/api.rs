//! Control API: auth, Host checks, and the main endpoints over a real HTTP listener.

mod common;

use std::net::SocketAddr;

use common::*;
use itsalwaysdns::client::ApiClient;
use itsalwaysdns::config::Config;
use itsalwaysdns::daemon::Daemon;
use itsalwaysdns::engine::{Engine, Runtime};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ADMIN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210";
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

async fn start_api(toml: &str) -> (SocketAddr, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, toml).unwrap();
    let rt = Runtime::new(Engine::build(Config::parse(toml).unwrap()).unwrap());
    let d = Daemon::detached(path, rt, TOKEN.into(), ADMIN.into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, itsalwaysdns::api::router(d)).await;
    });
    (addr, dir)
}

async fn raw_http(addr: SocketAddr, req: String) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

fn client(addr: SocketAddr) -> ApiClient {
    ApiClient {
        addr,
        token: TOKEN.into(),
        admin_token: Some(ADMIN.into()),
        timeout: std::time::Duration::from_secs(10),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_host_and_endpoints() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let toml = format!(
        r#"
        [api]
        listen = "127.0.0.1:0"
        [[server]]
        name = "lab"
        address = "{lab}"
        [[rule]]
        name = "Lab"
        domains = ["lab.example"]
        target = "lab"
        "#,
        lab = lab.addr
    );
    let (addr, _dir) = start_api(&toml).await;

    // No token → 401; wrong Host → 403 (DNS rebinding); dashboard embeds the token.
    let r = raw_http(
        addr,
        format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", addr.port()),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    let r =
        raw_http(addr, format!("GET / HTTP/1.1\r\nHost: evil.example:{}\r\nConnection: close\r\n\r\n", addr.port()))
            .await;
    assert!(r.starts_with("HTTP/1.1 403"), "{r}");
    let r = raw_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".into()).await;
    assert!(r.starts_with("HTTP/1.1 200") && r.contains(TOKEN), "dashboard must embed the token");

    // The blocking client runs on a worker thread.
    tokio::task::spawn_blocking(move || {
        let c = client(addr);
        let status: Value = c.get("/api/status").unwrap();
        assert_eq!(status["rules"], 1);
        let q: Value = c.post("/api/query", &json!({"name": "db.lab.example", "type": "A"})).unwrap();
        assert_eq!(q["entry"]["rule"], "Lab");
        assert_eq!(q["entry"]["answers"][0], "A 10.1.1.20");
        let checked: Value = c.post("/api/servers/lab/check", &json!({})).unwrap();
        assert_eq!(checked["state"], "ok", "{checked}");
        // This handler never reads the request body; on Windows that used to abort some connections.
        for _ in 0..100 {
            c.post::<Value>("/api/servers/lab/check", &json!({})).unwrap();
        }
        let servers: Vec<Value> = c.get("/api/servers").unwrap();
        assert_eq!(servers[0]["used_by"][0], "Lab");
        let rules: Vec<Value> = c.get("/api/rules").unwrap();
        assert_eq!(rules.last().unwrap()["name"], "Default");
        let log: Value = c.get("/api/log?after=0").unwrap();
        assert!(log["entries"].as_array().unwrap().iter().any(|e| e["name"] == "db.lab.example"));

        // Invalid config is rejected without touching the file; a valid one is applied.
        let bad = c.put_text::<Value>("/api/config", "[[rule]]\ndomains = [\"x\"]\ntarget = \"nope\"\n");
        assert!(bad.unwrap_err().to_string().contains("unknown target"));
        let v: Value = c.post("/api/pause", &json!({"minutes": 5})).unwrap();
        assert_eq!(v["ok"], true);
        let status: Value = c.get("/api/status").unwrap();
        assert_eq!(status["interception"]["paused"], true);
        c.post::<Value>("/api/resume", &json!({})).unwrap();
        let mut cfg: Value = c.get("/api/config").unwrap();
        let text = cfg["text"].as_str().unwrap().replace("name = \"Lab\"", "name = \"Lab2\"");
        let r: Value = c.put_text("/api/config", &text).unwrap();
        assert_eq!(r["ok"], true);
        cfg = c.get("/api/rules").unwrap();
        assert_eq!(cfg[0]["name"], "Lab2");
    })
    .await
    .unwrap();
}

/// The API token alone (readable by every local user) must not change config or policies.
#[tokio::test(flavor = "multi_thread")]
async fn changes_need_the_admin_token() {
    let toml = "[api]\nlisten = \"127.0.0.1:0\"\n";
    let (addr, dir) = start_api(toml).await;
    tokio::task::spawn_blocking(move || {
        let config = dir.path().join("config.toml");
        for admin_token in [None, Some(TOKEN.to_string()), Some(String::new())] {
            let c = ApiClient { admin_token, ..client(addr) };
            c.get::<Value>("/api/config").unwrap();
            c.get::<Value>("/api/config/json").unwrap();
            c.post::<Value>("/api/pause", &json!({})).unwrap();
            c.post::<Value>("/api/resume", &json!({})).unwrap();
            for e in [
                c.put_text::<Value>("/api/config", toml),
                c.put_text::<Value>("/api/config/json", "{}"),
                c.post::<Value>("/api/config/validate", &json!({})),
                c.post::<Value>("/api/config/json/validate", &json!({})),
                c.post::<Value>("/api/browsers/secure-dns", &json!({"disable": true, "browsers": []})),
            ] {
                let e = e.unwrap_err().to_string();
                assert!(e.contains("HTTP 403") && e.contains("administrator"), "{e}");
            }
        }
        // The admin token adds to the API token; it does not replace it.
        let c = ApiClient { token: ADMIN.into(), ..client(addr) };
        assert!(c.put_text::<Value>("/api/config", toml).unwrap_err().to_string().contains("HTTP 401"));
        assert_eq!(std::fs::read_to_string(&config).unwrap(), toml, "config untouched");

        // Even an administrator cannot point the log file outside the log folder over the API.
        let c = client(addr);
        let target = dir.path().join("elsewhere.jsonl");
        let bad = format!("{toml}[log]\nquery_log_file = '{}'\n", target.display());
        let e = c.put_text::<Value>("/api/config", &bad).unwrap_err().to_string();
        assert!(e.contains("HTTP 422") && e.contains("log.query_log_file"), "{e}");
        assert!(!target.exists());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), toml, "config untouched");
        c.put_text::<Value>("/api/config", toml).unwrap();
    })
    .await
    .unwrap();
}
