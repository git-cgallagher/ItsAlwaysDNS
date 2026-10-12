//! DNSCrypt v2 client (X25519-XSalsa20Poly1305 and X25519-XChaCha20Poly1305).
//!
//! Wire format, per the public DNSCrypt protocol specification:
//! - certificates are TXT records of the provider name: "DNSC", es-version, minor, an Ed25519
//!   signature, then resolver key, client magic, serial, validity window;
//! - queries are `client-magic | client-pk | client-nonce(12) | box(padded query)`;
//! - responses are `"r6fnvWj8" | nonce(24) | box(padded response)`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crypto_box::aead::AeadInPlace;
use crypto_box::aead::generic_array::GenericArray;
use crypto_box::{ChaChaBox, PublicKey, SalsaBox, SecretKey};
use ed25519_dalek::{Signature, VerifyingKey};
use tokio::sync::Mutex;

use super::net::{self, Iface};
use super::plain::exchange_framed;
use super::{UpstreamError, fresh_id};
use crate::dns::{self, Question};

pub const CERT_MAGIC: &[u8; 4] = b"DNSC";
pub const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWj8";
pub const ES_XSALSA20: u16 = 1;
pub const ES_XCHACHA20: u16 = 2;
const MIN_UDP_QUERY: usize = 256;
const CERT_REFRESH: Duration = Duration::from_secs(4 * 3600);
/// Anonymized DNSCrypt: prefix telling a relay where to forward the packet.
pub const ANON_MAGIC: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cert {
    pub es_version: u16,
    pub resolver_pk: [u8; 32],
    pub client_magic: [u8; 8],
    pub serial: u32,
    pub ts_start: u32,
    pub ts_end: u32,
}

/// Parses and verifies one certificate against the provider's Ed25519 key.
pub fn parse_cert(bin: &[u8], provider_pk: &VerifyingKey) -> Result<Cert, String> {
    if bin.len() < 124 {
        return Err("certificate too short".into());
    }
    if &bin[..4] != CERT_MAGIC {
        return Err("bad certificate magic".into());
    }
    let es_version = u16::from_be_bytes([bin[4], bin[5]]);
    if es_version != ES_XSALSA20 && es_version != ES_XCHACHA20 {
        return Err(format!("unsupported encryption system {es_version}"));
    }
    let sig_bytes: [u8; 64] = bin[8..72].try_into().unwrap();
    let signature = Signature::from_bytes(&sig_bytes);
    provider_pk
        .verify_strict(&bin[72..], &signature)
        .map_err(|_| "certificate signature does not verify against the provider key".to_string())?;
    let u32_at = |p: usize| u32::from_be_bytes(bin[p..p + 4].try_into().unwrap());
    Ok(Cert {
        es_version,
        resolver_pk: bin[72..104].try_into().unwrap(),
        client_magic: bin[104..112].try_into().unwrap(),
        serial: u32_at(112),
        ts_start: u32_at(116),
        ts_end: u32_at(120),
    })
}

enum Cipher {
    Salsa(SalsaBox),
    ChaCha(ChaChaBox),
}

impl Cipher {
    fn new(es_version: u16, resolver_pk: &[u8; 32], sk: &SecretKey) -> Cipher {
        let pk = PublicKey::from(*resolver_pk);
        if es_version == ES_XCHACHA20 {
            Cipher::ChaCha(ChaChaBox::new(&pk, sk))
        } else {
            Cipher::Salsa(SalsaBox::new(&pk, sk))
        }
    }

    /// NaCl box layout: 16-byte tag followed by the ciphertext.
    fn seal(&self, nonce: &[u8; 24], plain: &[u8]) -> Vec<u8> {
        let mut buf = plain.to_vec();
        let n = GenericArray::from_slice(nonce);
        let tag = match self {
            Cipher::Salsa(b) => b.encrypt_in_place_detached(n, b"", &mut buf),
            Cipher::ChaCha(b) => b.encrypt_in_place_detached(n, b"", &mut buf),
        }
        .expect("in-memory encryption cannot fail");
        let mut out = Vec::with_capacity(16 + buf.len());
        out.extend_from_slice(&tag);
        out.extend_from_slice(&buf);
        out
    }

    fn open(&self, nonce: &[u8; 24], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < 16 {
            return None;
        }
        let (tag, ct) = sealed.split_at(16);
        let mut buf = ct.to_vec();
        let n = GenericArray::from_slice(nonce);
        let t = GenericArray::from_slice(tag);
        match self {
            Cipher::Salsa(b) => b.decrypt_in_place_detached(n, b"", &mut buf, t),
            Cipher::ChaCha(b) => b.decrypt_in_place_detached(n, b"", &mut buf, t),
        }
        .ok()?;
        Some(buf)
    }
}

/// ISO/IEC 7816-4 padding to a multiple of 64 bytes, at least `min_len`.
pub fn pad(msg: &[u8], min_len: usize) -> Vec<u8> {
    let target = (msg.len() + 1).max(min_len).div_ceil(64) * 64;
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(msg);
    out.push(0x80);
    out.resize(target, 0);
    out
}

pub fn unpad(buf: &[u8]) -> Option<&[u8]> {
    let end = buf.iter().rposition(|&b| b != 0)?;
    (buf[end] == 0x80).then(|| &buf[..end])
}

struct Session {
    cert: Cert,
    cipher: Cipher,
    client_pk: [u8; 32],
    fetched: Instant,
}

pub struct DnsCryptClient {
    addr: SocketAddr,
    provider_name: String,
    provider_pk: VerifyingKey,
    session: Mutex<Option<Arc<Session>>>,
    relays: Vec<SocketAddr>,
    force_tcp: bool,
}

fn now_unix() -> u32 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

impl DnsCryptClient {
    pub fn new(addr: SocketAddr, provider_name: &str, provider_pk: &[u8; 32]) -> Result<DnsCryptClient, String> {
        Ok(DnsCryptClient {
            addr,
            provider_name: provider_name.trim_end_matches('.').to_string(),
            provider_pk: VerifyingKey::from_bytes(provider_pk).map_err(|_| "invalid DNSCrypt provider public key")?,
            session: Mutex::new(None),
            relays: Vec::new(),
            force_tcp: false,
        })
    }

    /// Anonymized DNSCrypt relays and TCP-only operation.
    pub fn with_options(mut self, relays: Vec<SocketAddr>, force_tcp: bool) -> Self {
        self.relays = relays;
        self.force_tcp = force_tcp;
        self
    }

    /// Where packets go (a random relay, or the server) and the header that addresses the
    /// server through the relay.
    fn route(&self) -> (SocketAddr, Vec<u8>) {
        if self.relays.is_empty() {
            return (self.addr, Vec::new());
        }
        let relay = self.relays[rand::random_range(0..self.relays.len())];
        let mut header = ANON_MAGIC.to_vec();
        let v6 = match self.addr.ip() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            std::net::IpAddr::V6(v6) => v6,
        };
        header.extend_from_slice(&v6.octets());
        header.extend_from_slice(&self.addr.port().to_be_bytes());
        (relay, header)
    }

    /// Sends one packet (via a relay when configured) and returns the first reply `accept` takes.
    async fn send(
        &self,
        packet: &[u8],
        iface: Option<&Iface>,
        timeout: Duration,
        tcp: bool,
        accept: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>, UpstreamError> {
        let (dest, mut wire) = self.route();
        wire.extend_from_slice(packet);
        if tcp {
            let mut stream = net::tcp_connect(dest, iface, timeout).await?;
            let reply = exchange_framed(&mut stream, &wire).await?;
            return accept(&reply).ok_or_else(|| UpstreamError::Protocol("DNSCrypt response failed to decrypt".into()));
        }
        let sock = net::udp_connected(dest, iface)?;
        sock.send(&wire).await?;
        let mut buf = vec![0u8; 65535];
        loop {
            let n = sock.recv(&mut buf).await?;
            if let Some(msg) = accept(&buf[..n]) {
                return Ok(msg);
            }
        }
    }

    async fn session(&self, iface: Option<&Iface>, timeout: Duration) -> Result<Arc<Session>, UpstreamError> {
        let mut guard = self.session.lock().await;
        if let Some(s) = guard.as_ref()
            && s.fetched.elapsed() < CERT_REFRESH
            && now_unix() < s.cert.ts_end
        {
            return Ok(s.clone());
        }
        let cert = self.fetch_cert(iface, timeout).await?;
        let mut sk_bytes = [0u8; 32];
        rand::fill(&mut sk_bytes);
        let sk = SecretKey::from(sk_bytes);
        let client_pk = *sk.public_key().as_bytes();
        let session = Arc::new(Session {
            cipher: Cipher::new(cert.es_version, &cert.resolver_pk, &sk),
            cert,
            client_pk,
            fetched: Instant::now(),
        });
        *guard = Some(session.clone());
        Ok(session)
    }

    async fn fetch_cert(&self, iface: Option<&Iface>, timeout: Duration) -> Result<Cert, UpstreamError> {
        let id = fresh_id();
        let query = dns::build_query(id, &self.provider_name, dns::TYPE_TXT, true, Some(4096))
            .map_err(|e| UpstreamError::Config(format!("provider name: {e}")))?;
        let q = Question { name: self.provider_name.to_ascii_lowercase(), qtype: dns::TYPE_TXT, qclass: dns::CLASS_IN };
        let accept = |r: &[u8]| (dns::id(r) == Some(id) && dns::response_matches(&q, r)).then(|| r.to_vec());
        let mut resp = self.send(&query, iface, timeout, self.force_tcp, accept).await?;
        if dns::is_truncated(&resp) && !self.force_tcp {
            resp = self.send(&query, iface, timeout, true, accept).await?;
        }
        let now = now_unix();
        let mut best: Option<Cert> = None;
        let mut last_err = String::from("no certificate TXT records");
        for txt in dns::txt_records(&resp).map_err(|e| UpstreamError::Protocol(e.to_string()))? {
            match parse_cert(&txt, &self.provider_pk) {
                Ok(c) if c.ts_start <= now && now <= c.ts_end => {
                    if best.as_ref().is_none_or(|b| (c.serial, c.es_version) > (b.serial, b.es_version)) {
                        best = Some(c);
                    }
                }
                Ok(_) => last_err = "certificate expired or not yet valid".into(),
                Err(e) => last_err = e,
            }
        }
        best.ok_or_else(|| UpstreamError::Protocol(format!("DNSCrypt certificate: {last_err}")))
    }

    pub async fn exchange(
        &self,
        raw: &[u8],
        q: &Question,
        iface: Option<&Iface>,
        timeout: Duration,
    ) -> Result<Vec<u8>, UpstreamError> {
        let session = self.session(iface, timeout).await?;
        let id = fresh_id();
        let mut query = raw.to_vec();
        dns::set_id(&mut query, id);
        if self.force_tcp {
            return self.round_trip(&session, &query, q, iface, timeout, true).await;
        }
        let resp = self.round_trip(&session, &query, q, iface, timeout, false).await?;
        if dns::is_truncated(&resp) {
            return self.round_trip(&session, &query, q, iface, timeout, true).await;
        }
        Ok(resp)
    }

    async fn round_trip(
        &self,
        s: &Session,
        query: &[u8],
        q: &Question,
        iface: Option<&Iface>,
        timeout: Duration,
        tcp: bool,
    ) -> Result<Vec<u8>, UpstreamError> {
        let mut client_nonce = [0u8; 12];
        rand::fill(&mut client_nonce);
        let mut nonce = [0u8; 24];
        nonce[..12].copy_from_slice(&client_nonce);
        let padded = pad(query, if tcp { 0 } else { MIN_UDP_QUERY });
        let mut packet = Vec::with_capacity(52 + padded.len() + 16);
        packet.extend_from_slice(&s.cert.client_magic);
        packet.extend_from_slice(&s.client_pk);
        packet.extend_from_slice(&client_nonce);
        packet.extend_from_slice(&s.cipher.seal(&nonce, &padded));

        let id = dns::id(query);
        let decode = |datagram: &[u8]| -> Option<Vec<u8>> {
            if datagram.len() < 8 + 24 + 16 || &datagram[..8] != RESOLVER_MAGIC || datagram[8..20] != client_nonce {
                return None;
            }
            let rnonce: [u8; 24] = datagram[8..32].try_into().ok()?;
            let plain = s.cipher.open(&rnonce, &datagram[32..])?;
            let msg = unpad(&plain)?.to_vec();
            (dns::id(&msg) == id && dns::response_matches(q, &msg)).then_some(msg)
        };
        self.send(&packet, iface, timeout, tcp, decode).await
    }
}

#[cfg(test)]
pub(crate) mod testserver {
    //! A minimal DNSCrypt responder used to exercise the client end to end.
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::net::UdpSocket;

    pub struct TestServer {
        pub addr: SocketAddr,
        pub provider_pk: [u8; 32],
        pub provider_name: String,
    }

    pub fn make_cert(
        signing: &SigningKey,
        es_version: u16,
        resolver_pk: &[u8; 32],
        magic: [u8; 8],
        serial: u32,
    ) -> Vec<u8> {
        let now = now_unix();
        let mut signed = Vec::new();
        signed.extend_from_slice(resolver_pk);
        signed.extend_from_slice(&magic);
        signed.extend_from_slice(&serial.to_be_bytes());
        signed.extend_from_slice(&(now - 60).to_be_bytes());
        signed.extend_from_slice(&(now + 3600).to_be_bytes());
        let sig = signing.sign(&signed);
        let mut cert = Vec::new();
        cert.extend_from_slice(CERT_MAGIC);
        cert.extend_from_slice(&es_version.to_be_bytes());
        cert.extend_from_slice(&0u16.to_be_bytes());
        cert.extend_from_slice(&sig.to_bytes());
        cert.extend_from_slice(&signed);
        cert
    }

    /// Answers the certificate TXT query and encrypted A queries with 192.0.2.1.
    pub async fn spawn(es_version: u16) -> TestServer {
        let signing = SigningKey::from_bytes(&[42u8; 32]);
        let provider_pk = signing.verifying_key().to_bytes();
        let server_sk = SecretKey::from([9u8; 32]);
        let server_pk = *server_sk.public_key().as_bytes();
        let magic = *b"testmagc";
        let cert = make_cert(&signing, es_version, &server_pk, magic, 7);
        let provider_name = "2.dnscrypt-cert.test".to_string();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
                let pkt = buf[..n].to_vec();
                if pkt.len() >= 8 && pkt[..8] == magic {
                    let client_pk: [u8; 32] = pkt[8..40].try_into().unwrap();
                    let mut nonce = [0u8; 24];
                    nonce[..12].copy_from_slice(&pkt[40..52]);
                    let cipher = Cipher::new(es_version, &client_pk, &server_sk);
                    let Some(plain) = cipher.open(&nonce, &pkt[52..]) else { continue };
                    assert_eq!(plain.len() % 64, 0);
                    assert!(plain.len() >= MIN_UDP_QUERY);
                    let query = unpad(&plain).unwrap().to_vec();
                    let parsed = dns::parse_query(&query).unwrap();
                    let resp = dns::build_response(
                        &query,
                        &parsed,
                        0,
                        &[dns::RData::A("192.0.2.1".parse().unwrap())],
                        30,
                        true,
                    );
                    nonce[12..].copy_from_slice(&[5u8; 12]);
                    let mut out = RESOLVER_MAGIC.to_vec();
                    out.extend_from_slice(&nonce);
                    out.extend_from_slice(&cipher.seal(&nonce, &pad(&resp, 0)));
                    sock.send_to(&out, peer).await.unwrap();
                } else if let Ok(q) = dns::parse_query(&pkt) {
                    let resp = dns::build_response(&pkt, &q, 0, &[], 60, true);
                    // Append the TXT record by hand (RData::Txt splits at 255 bytes, which is fine here).
                    let mut resp = resp;
                    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                    let has_opt = q.edns.is_some();
                    let opt = if has_opt { resp.split_off(resp.len() - 11) } else { Vec::new() };
                    resp.extend_from_slice(&[0xc0, 12]);
                    resp.extend_from_slice(&dns::TYPE_TXT.to_be_bytes());
                    resp.extend_from_slice(&dns::CLASS_IN.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&((cert.len() + 1) as u16).to_be_bytes());
                    resp.push(cert.len() as u8);
                    resp.extend_from_slice(&cert);
                    resp.extend_from_slice(&opt);
                    sock.send_to(&resp, peer).await.unwrap();
                }
            }
        });
        TestServer { addr, provider_pk, provider_name }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_roundtrip() {
        let p = pad(b"hello", 256);
        assert_eq!(p.len(), 256);
        assert_eq!(unpad(&p), Some(&b"hello"[..]));
        let p = pad(&[1u8; 63], 0);
        assert_eq!(p.len(), 64);
        let p = pad(&[1u8; 64], 0);
        assert_eq!(p.len(), 128);
        assert_eq!(unpad(&[1, 2, 0, 0]), None);
    }

    #[test]
    fn cert_signature_checked() {
        use ed25519_dalek::SigningKey;
        let signing = SigningKey::from_bytes(&[1u8; 32]);
        let mut cert = testserver::make_cert(&signing, ES_XCHACHA20, &[3u8; 32], *b"abcdefgh", 1);
        let pk = signing.verifying_key();
        let parsed = parse_cert(&cert, &pk).unwrap();
        assert_eq!(parsed.client_magic, *b"abcdefgh");
        assert_eq!(parsed.es_version, ES_XCHACHA20);
        cert[110] ^= 1;
        assert!(parse_cert(&cert, &pk).is_err());
    }

    async fn roundtrip(es: u16) {
        let server = testserver::spawn(es).await;
        let client = DnsCryptClient::new(server.addr, &server.provider_name, &server.provider_pk).unwrap();
        let raw = dns::build_query(0x4242, "host.example", dns::TYPE_A, true, None).unwrap();
        let q = dns::parse_query(&raw).unwrap();
        let resp = client.exchange(&raw, &q.question, None, Duration::from_secs(2)).await.unwrap();
        let info = dns::analyze_response(&resp).unwrap();
        assert_eq!(info.answers, vec!["A 192.0.2.1"]);
    }

    #[tokio::test]
    async fn xsalsa_roundtrip() {
        roundtrip(ES_XSALSA20).await;
    }

    #[tokio::test]
    async fn xchacha_roundtrip() {
        roundtrip(ES_XCHACHA20).await;
    }

    /// A relay that checks the anonymization header and forwards the inner packet.
    async fn spawn_relay(expect: SocketAddr) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
                let pkt = buf[..n].to_vec();
                assert_eq!(pkt[..10], ANON_MAGIC);
                let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[10..26]).unwrap());
                let port = u16::from_be_bytes([pkt[26], pkt[27]]);
                assert_eq!(SocketAddr::new(ip.to_ipv4_mapped().unwrap().into(), port), expect);
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                up.send_to(&pkt[28..], expect).await.unwrap();
                let mut r = vec![0u8; 65535];
                let (m, _) = up.recv_from(&mut r).await.unwrap();
                sock.send_to(&r[..m], peer).await.unwrap();
            }
        });
        (addr, hits)
    }

    #[tokio::test]
    async fn anonymized_through_relay() {
        let server = testserver::spawn(ES_XCHACHA20).await;
        let (relay, hits) = spawn_relay(server.addr).await;
        let client = DnsCryptClient::new(server.addr, &server.provider_name, &server.provider_pk)
            .unwrap()
            .with_options(vec![relay], false);
        let raw = dns::build_query(0x1111, "anon.example", dns::TYPE_A, true, None).unwrap();
        let q = dns::parse_query(&raw).unwrap();
        let resp = client.exchange(&raw, &q.question, None, Duration::from_secs(2)).await.unwrap();
        assert_eq!(dns::analyze_response(&resp).unwrap().answers, vec!["A 192.0.2.1"]);
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "certificate fetch and query both go through the relay"
        );
    }
}
