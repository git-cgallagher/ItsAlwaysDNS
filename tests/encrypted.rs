//! DNS-over-TLS and DNS-over-HTTPS end to end against local TLS servers (self-signed certs),
//! including certificate pinning.

#![cfg(feature = "tls")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use itsalwaysdns::config::ServerConfig;
use itsalwaysdns::dns::{self, RData};
use itsalwaysdns::upstream::Upstream;
use itsalwaysdns::upstream::tls::tbs_certificate;
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig as TlsServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn answer(raw: &[u8]) -> Vec<u8> {
    let q = dns::parse_query(raw).unwrap();
    dns::build_response(raw, &q, 0, &[RData::A("10.7.7.7".parse().unwrap())], 60, true)
}

fn tls_acceptor(alpn: &[&[u8]]) -> (TlsAcceptor, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    #[allow(deprecated)] // see `ring_provider` in src/upstream/tls.rs
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = TlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
        .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    (TlsAcceptor::from(Arc::new(cfg)), cert_der)
}

/// DoT server: length-prefixed DNS over TLS, any number of queries per connection.
async fn spawn_dot() -> (std::net::SocketAddr, Vec<u8>) {
    let (acceptor, cert) = tls_acceptor(&[]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else { return };
                let mut len = [0u8; 2];
                while s.read_exact(&mut len).await.is_ok() {
                    let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
                    s.read_exact(&mut msg).await.unwrap();
                    let r = answer(&msg);
                    let mut out = (r.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&r);
                    s.write_all(&out).await.unwrap();
                }
            });
        }
    });
    (addr, cert)
}

/// DoH server over HTTP/2 (POST application/dns-message).
async fn spawn_doh() -> (std::net::SocketAddr, Vec<u8>) {
    let (acceptor, cert) = tls_acceptor(&[b"h2"]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let mut conn = h2::server::handshake(tls).await.unwrap();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    assert_eq!(req.uri().path(), "/dns-query");
                    assert_eq!(req.headers()["content-type"], "application/dns-message");
                    let mut body = req.into_body();
                    let mut msg = Vec::new();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        msg.extend_from_slice(&chunk);
                    }
                    assert_eq!(dns::id(&msg), Some(0), "DoH queries use ID 0");
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from(answer(&msg)), true).unwrap();
                }
            });
        }
    });
    (addr, cert)
}

fn pin_of(cert: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(tbs_certificate(cert).unwrap()))
}

async fn resolve(cfg: ServerConfig) -> Result<Vec<String>, String> {
    let up = Upstream::from_config(&cfg, Duration::from_secs(3))?;
    let raw = dns::build_query(0x5151, "secure.example", dns::TYPE_A, true, None).unwrap();
    let q = dns::parse_query(&raw).unwrap();
    let resp = up.exchange(&raw, &q.question, None).await.map_err(|e| e.to_string())?;
    assert_eq!(dns::id(&resp), Some(0x5151));
    Ok(dns::analyze_response(&resp).unwrap().answers)
}

#[tokio::test]
async fn dot_with_pins() {
    let (addr, cert) = spawn_dot().await;
    let base = ServerConfig {
        name: "dot".into(),
        address: format!("tls://127.0.0.1:{}", addr.port()),
        tls_name: Some("localhost".into()),
        tls_insecure: true,
        ..Default::default()
    };
    assert_eq!(resolve(base.clone()).await.unwrap(), vec!["A 10.7.7.7"]);
    // Two queries over one pooled connection.
    let up = Upstream::from_config(&base, Duration::from_secs(3)).unwrap();
    for _ in 0..2 {
        let raw = dns::build_query(7, "x.example", dns::TYPE_A, true, None).unwrap();
        let q = dns::parse_query(&raw).unwrap();
        up.exchange(&raw, &q.question, None).await.unwrap();
    }
    let pinned = ServerConfig { pins: vec![pin_of(&cert)], ..base.clone() };
    assert_eq!(resolve(pinned).await.unwrap(), vec!["A 10.7.7.7"]);
    let wrong = ServerConfig { pins: vec!["00".repeat(32)], ..base.clone() };
    let err = resolve(wrong).await.unwrap_err();
    assert!(err.contains("pins"), "{err}");
    // Without tls_insecure the self-signed certificate must be rejected.
    let strict = ServerConfig { tls_insecure: false, ..base };
    assert!(resolve(strict).await.unwrap_err().contains("TLS"));
}

#[tokio::test]
async fn doh_over_http2() {
    let (addr, cert) = spawn_doh().await;
    let cfg = ServerConfig {
        name: "doh".into(),
        address: format!("https://127.0.0.1:{}/dns-query", addr.port()),
        tls_name: Some("localhost".into()),
        tls_insecure: true,
        pins: vec![pin_of(&cert)],
        ..Default::default()
    };
    assert_eq!(resolve(cfg.clone()).await.unwrap(), vec!["A 10.7.7.7"]);
    let up = Upstream::from_config(&cfg, Duration::from_secs(3)).unwrap();
    for i in 0..3 {
        let raw = dns::build_query(100 + i, "multi.example", dns::TYPE_A, true, None).unwrap();
        let q = dns::parse_query(&raw).unwrap();
        let resp = up.exchange(&raw, &q.question, None).await.unwrap();
        assert_eq!(dns::id(&resp), Some(100 + i));
    }
}

#[test]
fn tbs_extraction() {
    let ck = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
    let der = ck.cert.der().to_vec();
    let tbs = tbs_certificate(&der).unwrap();
    assert_eq!(tbs[0], 0x30);
    assert!(tbs.len() < der.len());
    // The element after tbsCertificate is the signature AlgorithmIdentifier (another SEQUENCE).
    let offset = der.windows(tbs.len()).position(|w| w == tbs).unwrap();
    assert_eq!(der[offset + tbs.len()], 0x30);
    assert!(tbs_certificate(&[0x02, 0x01, 0x00]).is_none());
}

/// DoQ server (RFC 9250) on loopback.
#[cfg(feature = "quic")]
async fn spawn_doq() -> (std::net::SocketAddr, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    #[allow(deprecated)] // see `ring_provider` in src/upstream/tls.rs
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut tls = TlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
        .unwrap();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let ep = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = ep.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let data = recv.read_to_end(65537).await.unwrap();
                    let msg = &data[2..];
                    assert_eq!(dns::id(msg), Some(0), "DoQ queries use ID 0");
                    let r = answer(msg);
                    let mut out = (r.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&r);
                    send.write_all(&out).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });
    (addr, cert_der)
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn doq_with_pins() {
    let (addr, cert) = spawn_doq().await;
    let cfg = ServerConfig {
        name: "doq".into(),
        address: format!("quic://127.0.0.1:{}", addr.port()),
        tls_name: Some("localhost".into()),
        tls_insecure: true,
        pins: vec![pin_of(&cert)],
        ..Default::default()
    };
    assert_eq!(resolve(cfg.clone()).await.unwrap(), vec!["A 10.7.7.7"]);
    let up = Upstream::from_config(&cfg, Duration::from_secs(3)).unwrap();
    for i in 0..3 {
        let raw = dns::build_query(200 + i, "quic.example", dns::TYPE_A, true, None).unwrap();
        let q = dns::parse_query(&raw).unwrap();
        assert_eq!(dns::id(&up.exchange(&raw, &q.question, None).await.unwrap()), Some(200 + i));
    }
    let wrong = ServerConfig { pins: vec!["11".repeat(32)], ..cfg };
    assert!(resolve(wrong).await.is_err());
}
