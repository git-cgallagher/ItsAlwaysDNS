//! The DNS-proxy listener: header-framed queries from the macOS extension (`proxyproto.rs`),
//! against real listeners and fake upstream servers on loopback.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use itsalwaysdns::config::Config;
use itsalwaysdns::dns;
use itsalwaysdns::engine::{Engine, Runtime};
use itsalwaysdns::proxyproto::ProxyHeader;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Returns the runtime, the plain listener and the proxy listener.
async fn start(toml: &str) -> (Arc<Runtime>, SocketAddr, SocketAddr) {
    let mut cfg = Config::parse(toml).unwrap();
    cfg.listen.addresses = vec!["127.0.0.1:0".parse().unwrap()];
    let rt = Runtime::new(Engine::build(cfg).unwrap());
    let (bound, _) = itsalwaysdns::server::start(&["127.0.0.1:0".parse().unwrap()], rt.clone()).unwrap();
    *rt.listen.write() = bound.clone();
    let (proxy, _) = itsalwaysdns::server::start_proxy(&["127.0.0.1:0".parse().unwrap()], rt.clone());
    (rt, bound[0], proxy[0])
}

fn config(lab: SocketAddr, system: SocketAddr) -> String {
    format!(
        r#"
        [defaults]
        system_servers = ["{system}"]

        [[server]]
        name = "lab"
        address = "{lab}"

        [[rule]]
        name = "Lab"
        domains = ["*.lab.example"]
        target = "lab"
        "#
    )
}

/// Sends one header-framed UDP query; returns (echoed header, DNS response).
async fn proxied_udp(proxy: SocketAddr, header: ProxyHeader, name: &str, wait: Duration) -> Option<(Vec<u8>, Vec<u8>)> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut out = header.encode();
    out.extend_from_slice(&dns::build_query(0x5151, name, dns::TYPE_A, true, Some(1232)).unwrap());
    sock.send_to(&out, proxy).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(wait, sock.recv(&mut buf)).await.ok()?.ok()?;
    let hlen = header.encode().len();
    Some((buf[..hlen].to_vec(), buf[hlen..n].to_vec()))
}

const WAIT: Duration = Duration::from_secs(4);

#[tokio::test]
async fn udp_routes_by_name_and_bypasses_to_the_original_server() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let system = fake_server("93.184.216.34", FakeOpts::default()).await;
    // The server the app was asking (e.g. GlobalProtect's resolver), not in the config at all.
    let original = fake_server("192.0.2.53", FakeOpts::default()).await;
    let (rt, _, proxy) = start(&config(lab.addr, system.addr)).await;

    let header = ProxyHeader { original: Some(original.addr), pid: 4242 };
    let (echo, r) = proxied_udp(proxy, header, "db.lab.example", WAIT).await.unwrap();
    assert_eq!(echo, header.encode(), "the reply echoes the request header");
    assert_eq!(answers(&r), vec!["A 10.1.1.20"]);

    let (_, r) = proxied_udp(proxy, header, "example.com", WAIT).await.unwrap();
    assert_eq!(answers(&r), vec!["A 192.0.2.53"], "unrouted names go to the flow's original server");
    assert_eq!(system.hits(), 0);

    // Without an original server, bypass falls back to the system servers, as for plain queries.
    let unknown = ProxyHeader { original: None, pid: 0 };
    let (echo, r) = proxied_udp(proxy, unknown, "example.org", WAIT).await.unwrap();
    assert_eq!(echo, unknown.encode());
    assert_eq!(answers(&r), vec!["A 93.184.216.34"]);

    let log = rt.log.query(&Default::default());
    let rows: Vec<(&str, &str, &str, Option<String>)> = log
        .iter()
        .map(|e| (e.client.as_str(), e.rule.as_str(), e.action.as_str(), e.original_server.clone()))
        .collect();
    let orig = Some(original.addr.to_string());
    assert_eq!(
        rows,
        vec![
            ("pid 4242 (dns-proxy)", "Lab", "forward", orig.clone()),
            ("pid 4242 (dns-proxy)", "Default", "bypass", orig),
            ("dns-proxy", "Default", "bypass", None),
        ]
    );
}

#[tokio::test]
async fn tcp_stream_starts_with_one_header() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let system = fake_server("93.184.216.34", FakeOpts::default()).await;
    let original = fake_server("192.0.2.53", FakeOpts::default()).await;
    let (_rt, _, proxy) = start(&config(lab.addr, system.addr)).await;

    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut out = ProxyHeader { original: Some(original.addr), pid: 77 }.encode();
    for (id, name) in [(1u16, "db.lab.example"), (2, "example.com")] {
        let q = dns::build_query(id, name, dns::TYPE_A, true, None).unwrap();
        out.extend_from_slice(&(q.len() as u16).to_be_bytes());
        out.extend_from_slice(&q);
    }
    s.write_all(&out).await.unwrap();
    let mut got = Vec::new();
    for _ in 0..2 {
        let mut len = [0u8; 2];
        tokio::time::timeout(WAIT, s.read_exact(&mut len)).await.unwrap().unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut resp).await.unwrap();
        got.push((dns::id(&resp).unwrap(), answers(&resp)));
    }
    got.sort();
    assert_eq!(got, vec![(1, vec!["A 10.1.1.20".to_string()]), (2, vec!["A 192.0.2.53".to_string()])]);
    assert_eq!(system.hits(), 0);
}

#[tokio::test]
async fn refuses_the_daemons_own_queries_and_ignores_unframed_traffic() {
    let lab = fake_server("10.1.1.20", FakeOpts::default()).await;
    let system = fake_server("93.184.216.34", FakeOpts::default()).await;
    let (rt, plain, proxy) = start(&config(lab.addr, system.addr)).await;

    // The extension failed to recognise one of our own upstream queries and handed it back.
    let own = ProxyHeader { original: Some(lab.addr), pid: std::process::id() };
    let (_, r) = proxied_udp(proxy, own, "db.lab.example", WAIT).await.unwrap();
    assert_eq!(rcode(&r), dns::RCODE_REFUSED);
    assert_eq!(lab.hits(), 0, "a looped query must not be forwarded again");
    let last = rt.log.query(&Default::default()).pop().unwrap();
    assert_eq!((last.rule.as_str(), last.action.as_str()), ("Loop guard", "block"));

    // A plain DNS query sent to the proxy port is dropped, and the plain port is unaffected.
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&dns::build_query(9, "db.lab.example", dns::TYPE_A, true, None).unwrap(), proxy).await.unwrap();
    let mut buf = [0u8; 512];
    let reply = tokio::time::timeout(Duration::from_millis(300), sock.recv(&mut buf)).await;
    assert!(reply.is_err(), "unframed datagrams get no reply");
    let r = query(plain, "db.lab.example", dns::TYPE_A).await.unwrap();
    assert_eq!(answers(&r), vec!["A 10.1.1.20"]);
}
