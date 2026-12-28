//! End-to-end routing tests: real listeners, fake upstream servers on loopback.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::*;
use itsalwaysdns::config::Config;
use itsalwaysdns::dns;
use itsalwaysdns::engine::{Engine, Runtime};

async fn start(toml: &str) -> (Arc<Runtime>, SocketAddr) {
    let mut cfg = Config::parse(toml).unwrap();
    cfg.listen.addresses = vec!["127.0.0.1:0".parse().unwrap()];
    let rt = Runtime::new(Engine::build(cfg).unwrap());
    let (bound, _) = itsalwaysdns::server::start(&["127.0.0.1:0".parse().unwrap()], rt.clone()).unwrap();
    *rt.listen.write() = bound.clone();
    (rt, bound[0])
}

#[tokio::test]
async fn routes_by_domain_and_bypasses_the_rest() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let staging = fake_server("10.2.2.20", FakeOpts::default()).await;
    let system = fake_server("93.184.216.34", FakeOpts::default()).await;
    let toml = format!(
        r#"
        [defaults]
        system_servers = ["{sys}"]

        [[server]]
        name = "lab"
        address = "{lab}"

        [[server]]
        name = "staging"
        address = "{stg}"

        [[rule]]
        name = "Lab"
        domains = ["*.lab.example"]
        target = "lab"

        [[rule]]
        name = "Staging"
        domains = ["staging.example"]
        action = "process"
        target = "staging"
        "#,
        sys = system.addr,
        lab = lab.addr,
        stg = staging.addr
    );
    let (rt, dns_addr) = start(&toml).await;

    let r = query(dns_addr, "db.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.1.1.20"]);
    let r = query(dns_addr, "lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.1.1.20"], "*.lab.example covers the apex");
    let r = query(dns_addr, "api.staging.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.2.2.20"]);
    let r = query(dns_addr, "example.com", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 93.184.216.34"]);

    let log = rt.log.query(&Default::default());
    let actions: Vec<(&str, &str)> = log.iter().map(|e| (e.rule.as_str(), e.action.as_str())).collect();
    assert_eq!(actions, vec![("Lab", "forward"), ("Lab", "forward"), ("Staging", "forward"), ("Default", "bypass")]);
    assert_eq!(rt.health.get("lab").unwrap().queries, 2);
}

#[tokio::test]
async fn block_answer_cache_and_selftest() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let toml = format!(
        r#"
        [defaults]
        fallback = "block"
        block_mode = "nxdomain"

        [[server]]
        name = "lab"
        address = "{lab}"

        [[rule]]
        domains = ["lab.example"]
        target = "lab"

        [[rule]]
        name = "Pinned"
        domains = ["=api.local.test"]
        action = "answer"
        answers = ["A 127.0.0.1", "AAAA ::1"]

        [[rule]]
        name = "Zero"
        domains = ["ads.example"]
        action = "block"
        block_mode = "zero"
        "#,
        lab = lab.addr
    );
    let (rt, dns_addr) = start(&toml).await;

    // Cache: the second identical query never reaches the upstream.
    query(dns_addr, "x.lab.example", dns::TYPE_A).await.unwrap();
    let r = query(dns_addr, "x.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.1.1.20"]);
    assert_eq!(lab.hits(), 1);
    assert_eq!(rt.stats.snapshot().cached, 1);

    let r = query(dns_addr, "api.local.test", dns::TYPE_AAAA).await.unwrap();
    assert_eq!(answers(&r), vec!["AAAA ::1"]);
    let r = query(dns_addr, "t.ads.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 0.0.0.0"]);
    let r = query(dns_addr, "google.com", dns::TYPE_A).await.unwrap();
    assert_eq!(rcode(&r), dns::RCODE_NXDOMAIN, "fallback = block");

    let r = query(dns_addr, "abc123.selftest.itsalwaysdns.internal", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 127.0.0.153"]);
    assert!(rt.selftest_seen("abc123"));

    let r = query(dns_addr, "_dns.resolver.arpa", dns::TYPE_SVCB).await.unwrap();
    assert_eq!(rcode(&r), dns::RCODE_NOERROR);
    assert!(answers(&r).is_empty(), "DDR must get NODATA");
}

#[tokio::test]
async fn pool_failover_and_tcp_fallback() {
    let dead = dead_addr().await;
    let good = fake_server("10.9.9.9", FakeOpts { truncate_udp: true, ..Default::default() }).await;
    let toml = format!(
        r#"
        [defaults]
        timeout_ms = 400

        [[server]]
        name = "primary"
        address = "{dead}"

        [[server]]
        name = "secondary"
        address = "{good}"

        [[pool]]
        name = "lab-pool"
        servers = ["primary", "secondary"]
        strategy = "failover"

        [[rule]]
        domains = ["lab.example"]
        target = "lab-pool"
        cache = false
        "#,
        good = good.addr
    );
    let (rt, dns_addr) = start(&toml).await;
    let r = query(dns_addr, "h.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.9.9.9"], "falls over to secondary, which needs TCP");
    assert!(good.hits() >= 2, "UDP (truncated) then TCP");
    let h = rt.health.get("primary").unwrap();
    assert_eq!(h.failures, 1);
}

#[tokio::test]
async fn reject_unsigned_requires_ad_bit() {
    let unsigned = fake_server("10.0.0.1", FakeOpts::default()).await;
    let signed = fake_server("10.0.0.2", FakeOpts { ad: true, ..Default::default() }).await;
    let toml = format!(
        r#"
        [[server]]
        name = "u"
        address = "{u}"
        [[server]]
        name = "s"
        address = "{s}"
        [[rule]]
        domains = ["unsigned.example"]
        target = "u"
        reject_unsigned = true
        [[rule]]
        domains = ["signed.example"]
        target = "s"
        reject_unsigned = true
        "#,
        u = unsigned.addr,
        s = signed.addr
    );
    let (_rt, dns_addr) = start(&toml).await;
    let r = query(dns_addr, "unsigned.example", dns::TYPE_A).await.unwrap();
    assert_eq!(rcode(&r), dns::RCODE_SERVFAIL);
    let r = query(dns_addr, "signed.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.0.0.2"]);
}

#[tokio::test]
async fn pause_bypasses_rules() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let system = fake_server("10.0.0.99", FakeOpts::default()).await;
    let toml = format!(
        r#"
        [defaults]
        system_servers = ["{sys}"]
        [[server]]
        name = "lab"
        address = "{lab}"
        [[rule]]
        domains = ["lab.example"]
        target = "lab"
        "#,
        sys = system.addr,
        lab = lab.addr
    );
    let (rt, dns_addr) = start(&toml).await;
    rt.pause(None);
    let r = query(dns_addr, "p.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.0.0.99"]);
    rt.resume();
    let r = query(dns_addr, "p.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.1.1.20"]);
}

#[test]
fn starter_config_routes_example_zones() {
    let engine = Engine::build(Config::parse(itsalwaysdns::config::EXAMPLE_CONFIG).unwrap()).unwrap();
    let snap = itsalwaysdns::netstate::NetSnapshot::default();
    let cases = [
        ("lab.example", "lab", "10.0.10.53"),
        ("db.lab.example", "lab", "10.0.10.53"),
        ("api.staging.example", "staging", "10.0.20.53"),
    ];
    for (name, server, ip) in cases {
        let raw = dns::build_query(1, name, dns::TYPE_A, true, None).unwrap();
        let q = dns::parse_query(&raw).unwrap();
        let (_, rule) = engine.select(&q, &snap);
        match &rule.target {
            Some(itsalwaysdns::engine::Target::Server(u)) => {
                assert_eq!(u.name, server, "{name}");
                assert_eq!(u.display(), ip, "{name}");
            }
            _ => panic!("{name} did not route to a server"),
        }
    }
    // A VPN-resolved domain is an explicit bypass and never gets a supplemental resolver.
    let raw = dns::build_query(1, "mdm.corp.example", dns::TYPE_A, true, None).unwrap();
    let (idx, rule) = engine.select(&dns::parse_query(&raw).unwrap(), &snap);
    assert_eq!(idx, Some(0));
    assert_eq!(rule.action, itsalwaysdns::config::Action::System);
    assert!(!engine.routed_domains.iter().any(|d| d.contains("corp.example")));
    // Everything else bypasses to the system DNS.
    let raw = dns::build_query(1, "github.com", dns::TYPE_A, true, None).unwrap();
    let (idx, _) = engine.select(&dns::parse_query(&raw).unwrap(), &snap);
    assert!(idx.is_none());
}

/// A system-wide DNS proxy (GlobalProtect with Prisma Access) captures the daemon's own upstream
/// queries and re-sends them, and pf hands them back to the daemon: a loop. The fake "lab server"
/// here does exactly that. The in-flight cap must end it quickly and leave nothing outstanding.
#[tokio::test]
async fn hijacking_upstream_loop_is_bounded() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use tokio::net::UdpSocket;

    let hijacker = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let hijack_addr = hijacker.local_addr().unwrap();
    let daemon_addr: Arc<parking_lot::Mutex<Option<SocketAddr>>> = Default::default();
    {
        let (hijacker, daemon_addr) = (hijacker.clone(), daemon_addr.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = hijacker.recv_from(&mut buf).await {
                let msg = buf[..n].to_vec();
                let (hijacker, target) = (hijacker.clone(), daemon_addr.lock().unwrap());
                tokio::spawn(async move {
                    // Re-send the captured query to the daemon, relay its answer back.
                    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    s.send_to(&msg, target).await.unwrap();
                    let mut b = [0u8; 4096];
                    if let Ok(Ok(m)) = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut b)).await {
                        let _ = hijacker.send_to(&b[..m], peer).await;
                    }
                });
            }
        });
    }
    let toml = format!(
        r#"
        [defaults]
        timeout_ms = 2000

        [[server]]
        name = "lab"
        address = "{hijack_addr}"

        [[rule]]
        domains = ["lab.example"]
        target = "lab"
        "#
    );
    let (rt, dns_addr) = start(&toml).await;
    *daemon_addr.lock() = Some(dns_addr);

    let t = Instant::now();
    let r = query(dns_addr, "db.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(dns::rcode(&r), Some(dns::RCODE_SERVFAIL));
    assert!(t.elapsed() < Duration::from_secs(3), "the loop must be cut short, took {:?}", t.elapsed());
    let total = rt.stats.total.load(Ordering::Relaxed);
    assert!(total <= itsalwaysdns::guard::MAX_SAME_QUESTION as u64 + 2, "{total} queries: the loop ran away");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rt.inflight.total(), 0);
    assert!(
        rt.log.query(&Default::default()).iter().any(|e| e.error.as_deref().is_some_and(|x| x.contains("DNS loop")))
    );

    // The daemon's hijack probe, handed back to it, is refused at once and counted.
    let r = query(dns_addr, "abc123.hijack-probe.itsalwaysdns.internal", dns::TYPE_A).await.unwrap();
    assert_eq!(dns::rcode(&r), Some(dns::RCODE_REFUSED));
    assert_eq!(rt.probe_echoes.load(Ordering::Relaxed), 1);
}
