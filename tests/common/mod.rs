#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use itsalwaysdns::dns::{self, RData};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[derive(Clone, Default)]
pub struct FakeOpts {
    /// Over UDP, answer with TC set and no records (forces TCP retry).
    pub truncate_udp: bool,
    pub rcode: u8,
    /// Set the AD (DNSSEC-validated) flag.
    pub ad: bool,
}

pub struct Fake {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
}

impl Fake {
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn answer(raw: &[u8], ip: &str, opts: &FakeOpts, tcp: bool) -> Vec<u8> {
    let q = dns::parse_query(raw).unwrap();
    if opts.truncate_udp && !tcp {
        let mut r = dns::build_response(raw, &q, 0, &[], 60, true);
        r[2] |= 0x02;
        return r;
    }
    let answers =
        if q.question.qtype == dns::TYPE_A && opts.rcode == 0 { vec![RData::A(ip.parse().unwrap())] } else { vec![] };
    let mut r = dns::build_response(raw, &q, opts.rcode, &answers, 120, true);
    if opts.ad {
        r[3] |= 0x20;
    }
    r
}

/// A loopback DNS server answering every A query with `ip` over UDP and TCP.
pub async fn fake_server(ip: &'static str, opts: FakeOpts) -> Fake {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let (h1, o1) = (hits.clone(), opts.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else { continue };
            h1.fetch_add(1, Ordering::SeqCst);
            let resp = answer(&buf[..n], ip, &o1, false);
            let _ = udp.send_to(&resp, peer).await;
        }
    });
    let (h2, o2) = (hits.clone(), opts);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else { continue };
            let (h, o) = (h2.clone(), o2.clone());
            tokio::spawn(async move {
                let mut len = [0u8; 2];
                while s.read_exact(&mut len).await.is_ok() {
                    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
                    if s.read_exact(&mut msg).await.is_err() {
                        return;
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let resp = answer(&msg, ip, &o, true);
                    let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&resp);
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Fake { addr, hits }
}

/// An address where nothing answers (bound then dropped).
pub async fn dead_addr() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap()
}

/// Sends a UDP query to `server` and returns the raw response (None on timeout).
pub async fn query(server: SocketAddr, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = dns::build_query(rand_id(), name, qtype, true, Some(1232)).unwrap();
    sock.send_to(&q, server).await.unwrap();
    let mut buf = vec![0u8; 65535];
    match tokio::time::timeout(Duration::from_secs(4), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

fn rand_id() -> u16 {
    use std::time::{SystemTime, UNIX_EPOCH};
    (SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos() & 0xffff) as u16
}

pub fn answers(resp: &[u8]) -> Vec<String> {
    dns::analyze_response(resp).unwrap().answers
}

pub fn rcode(resp: &[u8]) -> u8 {
    dns::rcode(resp).unwrap()
}
