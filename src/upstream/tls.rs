//! DNS-over-TLS (RFC 7858) plus the TLS plumbing shared with DNS-over-HTTPS.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex;
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::net::{self, Iface};
use super::plain::exchange_framed;
use super::{UpstreamError, fresh_id};
use crate::dns::{self, Question};

/// rustls 0.23.48 deprecated `ring`'s provider because it has no post-quantum key exchange. It works as
/// before; see "Dependency advisories" in docs/development.md for why it stays.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Builds a client config: platform trust store (or no verification for lab servers with
/// self-signed certificates), optionally pinned to certificate TBS hashes.
pub fn client_config(insecure: bool, alpn: &[&[u8]], pins: &[[u8; 32]]) -> Result<Arc<ClientConfig>, String> {
    client_config_with(insecure, alpn, pins, false)
}

/// Like [`client_config`], optionally restricted to TLS 1.3 (required by QUIC).
static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

pub fn client_config_with(
    insecure: bool,
    alpn: &[&[u8]],
    pins: &[[u8; 32]],
    tls13_only: bool,
) -> Result<Arc<ClientConfig>, String> {
    static VERIFIED: OnceLock<Result<Arc<dyn ServerCertVerifier>, String>> = OnceLock::new();
    let provider = Arc::new(ring_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(if tls13_only { TLS13_ONLY } else { rustls::DEFAULT_VERSIONS })
        .map_err(|e| e.to_string())?;
    let base: Arc<dyn ServerCertVerifier> = if insecure {
        Arc::new(NoVerify(provider))
    } else {
        VERIFIED
            .get_or_init(|| {
                rustls_platform_verifier::Verifier::new(Arc::new(ring_provider()))
                    .map(|v| Arc::new(v) as Arc<dyn ServerCertVerifier>)
                    .map_err(|e| e.to_string())
            })
            .clone()?
    };
    let verifier: Arc<dyn ServerCertVerifier> =
        if pins.is_empty() { base } else { Arc::new(PinningVerifier { inner: base, pins: pins.to_vec() }) };
    let mut cfg = builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// The DER `tbsCertificate` element (tag and length included) of an X.509 certificate.
pub fn tbs_certificate(cert: &[u8]) -> Option<&[u8]> {
    fn header(buf: &[u8]) -> Option<(usize, usize)> {
        let first = *buf.get(1)?;
        if first & 0x80 == 0 {
            return Some((2, first as usize));
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let len = buf.get(2..2 + n)?.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
        Some((2 + n, len))
    }
    if *cert.first()? != 0x30 {
        return None;
    }
    let (h, _) = header(cert)?;
    let inner = cert.get(h..)?;
    if *inner.first()? != 0x30 {
        return None;
    }
    let (h2, len) = header(inner)?;
    inner.get(..h2 + len)
}

/// Accepts the chain only if the inner verifier does and some certificate's TBS hash is pinned.
#[derive(Debug)]
struct PinningVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        use sha2::Digest;
        let pinned = std::iter::once(end_entity).chain(intermediates).any(|c| {
            tbs_certificate(c).is_some_and(|tbs| {
                let digest: [u8; 32] = sha2::Sha256::digest(tbs).into();
                self.pins.contains(&digest)
            })
        });
        if pinned {
            Ok(verified)
        } else {
            Err(rustls::Error::General("certificate does not match the configured pins".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Where a hostname-based encrypted server lives.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub bootstrap: Vec<IpAddr>,
    pub server_name: ServerName<'static>,
    /// The TLS name as text (QUIC needs it as a string).
    pub name: String,
}

impl Endpoint {
    pub fn new(
        host: &str,
        port: u16,
        ip: Option<IpAddr>,
        bootstrap: Vec<IpAddr>,
        tls_name: Option<&str>,
    ) -> Result<Endpoint, String> {
        let name = tls_name.unwrap_or(host).trim_start_matches('[').trim_end_matches(']').to_string();
        let server_name =
            ServerName::try_from(name.clone()).map_err(|_| format!("invalid TLS server name '{name}'"))?;
        Ok(Endpoint {
            host: host.to_string(),
            port,
            ip: ip.or_else(|| host.parse().ok()),
            bootstrap,
            server_name,
            name,
        })
    }

    /// Candidate socket addresses: fixed IP, then bootstrap IPs, then the system resolver.
    pub async fn addrs(&self) -> Result<Vec<SocketAddr>, UpstreamError> {
        if let Some(ip) = self.ip {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        if !self.bootstrap.is_empty() {
            return Ok(self.bootstrap.iter().map(|ip| SocketAddr::new(*ip, self.port)).collect());
        }
        let found: Vec<SocketAddr> = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .map_err(|e| UpstreamError::Config(format!("cannot resolve {}: {e} (set `bootstrap` IPs)", self.host)))?
            .collect();
        if found.is_empty() {
            return Err(UpstreamError::Config(format!("{} has no addresses (set `bootstrap` IPs)", self.host)));
        }
        Ok(found)
    }

    pub async fn connect(
        &self,
        connector: &TlsConnector,
        iface: Option<&Iface>,
        timeout: Duration,
    ) -> Result<TlsStream<TcpStream>, UpstreamError> {
        let mut last = UpstreamError::Config(format!("no address for {}", self.host));
        for addr in self.addrs().await? {
            match net::tcp_connect(addr, iface, timeout).await {
                Ok(tcp) => {
                    return connector
                        .connect(self.server_name.clone(), tcp)
                        .await
                        .map_err(|e| UpstreamError::Tls(format!("{addr}: {e}")));
                }
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }
}

pub struct DotClient {
    endpoint: Endpoint,
    connector: TlsConnector,
    idle: Mutex<Vec<TlsStream<TcpStream>>>,
}

impl DotClient {
    pub fn new(endpoint: Endpoint, insecure: bool, pins: &[[u8; 32]]) -> Result<DotClient, String> {
        Ok(DotClient {
            endpoint,
            connector: TlsConnector::from(client_config(insecure, &[], pins)?),
            idle: Mutex::new(Vec::new()),
        })
    }

    pub async fn exchange(
        &self,
        raw: &[u8],
        _q: &Question,
        iface: Option<&Iface>,
        pooled: bool,
        timeout: Duration,
    ) -> Result<Vec<u8>, UpstreamError> {
        let id = fresh_id();
        let mut query = raw.to_vec();
        dns::set_id(&mut query, id);
        if pooled {
            let reused = self.idle.lock().pop();
            if let Some(mut conn) = reused
                && let Ok(resp) = exchange_framed(&mut conn, &query).await
                && dns::id(&resp) == Some(id)
            {
                self.park(conn);
                return Ok(resp);
            }
            // Stale connection (server closed it); fall through to a fresh one.
        }
        let mut conn = self.endpoint.connect(&self.connector, iface, timeout).await?;
        let resp = exchange_framed(&mut conn, &query).await?;
        if dns::id(&resp) != Some(id) {
            return Err(UpstreamError::Protocol("DoT response ID mismatch".into()));
        }
        if pooled {
            self.park(conn);
        }
        Ok(resp)
    }

    fn park(&self, conn: TlsStream<TcpStream>) {
        let mut idle = self.idle.lock();
        if idle.len() < 4 {
            idle.push(conn);
        }
    }
}
