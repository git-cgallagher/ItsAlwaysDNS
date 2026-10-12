//! Upstream DNS servers: plain UDP/TCP, DNS-over-TLS, DNS-over-HTTPS and DNSCrypt.

pub mod address;
pub mod dnscrypt;
#[cfg(feature = "tls")]
pub mod https;
pub mod net;
pub mod plain;
#[cfg(feature = "quic")]
pub mod quic;
pub mod stamp;
#[cfg(feature = "tls")]
pub mod tls;

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use address::ServerAddress;

use crate::config::ServerConfig;
use crate::dns::{self, Question};

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum UpstreamError {
    #[error("timed out after {0} ms")]
    Timeout(u64),
    #[error("connection refused (nothing listening / port unreachable)")]
    Refused,
    #[error("unreachable: {0}")]
    Unreachable(String),
    #[error("{0}")]
    Io(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("HTTP: {0}")]
    Http(String),
    #[error("bad response: {0}")]
    Protocol(String),
    #[error("{0}")]
    Config(String),
}

impl UpstreamError {
    /// True when the failure means we never got anything back from the server.
    pub fn is_unreachable(&self) -> bool {
        matches!(
            self,
            UpstreamError::Timeout(_) | UpstreamError::Refused | UpstreamError::Unreachable(_) | UpstreamError::Io(_)
        )
    }
}

impl From<io::Error> for UpstreamError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => UpstreamError::Refused,
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable | io::ErrorKind::AddrNotAvailable => {
                UpstreamError::Unreachable(e.to_string())
            }
            io::ErrorKind::TimedOut => UpstreamError::Timeout(0),
            io::ErrorKind::NotFound | io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported => {
                UpstreamError::Config(e.to_string())
            }
            _ => UpstreamError::Io(e.to_string()),
        }
    }
}

enum Transport {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    #[cfg(feature = "tls")]
    Tls(tls::DotClient),
    #[cfg(feature = "tls")]
    Https(https::DohClient),
    #[cfg(feature = "quic")]
    Quic(quic::DoqClient),
    DnsCrypt(dnscrypt::DnsCryptClient),
}

/// One configured upstream server.
pub struct Upstream {
    pub name: String,
    pub address: ServerAddress,
    /// Interface from the server config (rules may override per query).
    pub iface: Option<String>,
    pub timeout: Duration,
    transport: Transport,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream").field("name", &self.name).field("address", &self.address.display()).finish()
    }
}

impl Upstream {
    pub fn from_config(cfg: &ServerConfig, default_timeout: Duration) -> Result<Upstream, String> {
        let mut address = ServerAddress::parse(&cfg.address)?;
        let extra_bootstrap: Vec<std::net::IpAddr> =
            cfg.bootstrap.iter().filter_map(|b| address::ip_port(b, 0).ok().map(|sa| sa.ip())).collect();
        let extra_pins: Vec<[u8; 32]> = cfg
            .pins
            .iter()
            .filter_map(|p| hex::decode(p.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()))
            .collect();
        match &mut address {
            ServerAddress::Tls { bootstrap, hashes, .. }
            | ServerAddress::Https { bootstrap, hashes, .. }
            | ServerAddress::Quic { bootstrap, hashes, .. } => {
                bootstrap.extend(extra_bootstrap);
                hashes.extend(extra_pins);
            }
            _ => {}
        }
        if cfg.force_tcp
            && let ServerAddress::Udp(a) = address
        {
            address = ServerAddress::Tcp(a);
        }
        let timeout = cfg.timeout_ms.map(Duration::from_millis).unwrap_or(default_timeout);
        let transport = match &address {
            ServerAddress::Udp(a) => Transport::Udp(*a),
            ServerAddress::Tcp(a) => Transport::Tcp(*a),
            #[cfg(feature = "tls")]
            ServerAddress::Tls { host, port, ip, bootstrap, hashes } => Transport::Tls(tls::DotClient::new(
                tls::Endpoint::new(host, *port, *ip, bootstrap.clone(), cfg.tls_name.as_deref())?,
                cfg.tls_insecure,
                hashes,
            )?),
            #[cfg(feature = "tls")]
            ServerAddress::Https { host, port, path, ip, bootstrap, hashes } => {
                Transport::Https(https::DohClient::new(
                    tls::Endpoint::new(host, *port, *ip, bootstrap.clone(), cfg.tls_name.as_deref())?,
                    path,
                    cfg.tls_insecure,
                    hashes,
                )?)
            }
            #[cfg(not(feature = "tls"))]
            ServerAddress::Tls { .. } | ServerAddress::Https { .. } => {
                return Err("this build has no TLS support (rebuild with the 'tls' feature)".into());
            }
            #[cfg(feature = "quic")]
            ServerAddress::Quic { host, port, ip, bootstrap, hashes } => Transport::Quic(quic::DoqClient::new(
                tls::Endpoint::new(host, *port, *ip, bootstrap.clone(), cfg.tls_name.as_deref())?,
                cfg.tls_insecure,
                hashes,
            )?),
            #[cfg(not(feature = "quic"))]
            ServerAddress::Quic { .. } => {
                return Err("this build has no DNS-over-QUIC support (rebuild with the 'quic' feature)".into());
            }
            ServerAddress::DnsCrypt { addr, provider_name, provider_pk } => {
                let relays = cfg.relays.iter().map(|r| address::parse_relay(r)).collect::<Result<Vec<_>, _>>()?;
                Transport::DnsCrypt(
                    dnscrypt::DnsCryptClient::new(*addr, provider_name, provider_pk)?
                        .with_options(relays, cfg.force_tcp),
                )
            }
        };
        Ok(Upstream { name: cfg.name.clone(), address, iface: cfg.interface.clone(), timeout, transport })
    }

    /// An ad-hoc plain DNS upstream (system resolvers, original destinations, adapter DNS).
    pub fn plain(name: impl Into<String>, addr: SocketAddr, timeout: Duration) -> Upstream {
        Upstream {
            name: name.into(),
            address: ServerAddress::Udp(addr),
            iface: None,
            timeout,
            transport: Transport::Udp(addr),
        }
    }

    pub fn protocol(&self) -> &'static str {
        self.address.protocol()
    }

    pub fn display(&self) -> String {
        self.address.display()
    }

    /// Sends `raw` (a client query whose parsed question is `q`) and returns the response with
    /// the client's original transaction ID. `iface` overrides the server's interface binding.
    pub async fn exchange(&self, raw: &[u8], q: &Question, iface: Option<&str>) -> Result<Vec<u8>, UpstreamError> {
        let iface_spec = iface.or(self.iface.as_deref());
        let pinned = match iface_spec {
            Some(spec) => {
                Some(net::resolve_iface(spec).map_err(|e| UpstreamError::Config(format!("interface '{spec}': {e}")))?)
            }
            None => None,
        };
        let pooled = iface.is_none() || iface == self.iface.as_deref();
        let original_id = dns::id(raw).unwrap_or(0);
        let fut = async {
            match &self.transport {
                Transport::Udp(addr) => plain::udp(*addr, raw, q, pinned.as_ref(), self.timeout).await,
                Transport::Tcp(addr) => plain::tcp(*addr, raw, q, pinned.as_ref(), self.timeout).await,
                #[cfg(feature = "tls")]
                Transport::Tls(c) => c.exchange(raw, q, pinned.as_ref(), pooled, self.timeout).await,
                #[cfg(feature = "tls")]
                Transport::Https(c) => c.exchange(raw, q, pinned.as_ref(), pooled, self.timeout).await,
                #[cfg(feature = "quic")]
                Transport::Quic(c) => c.exchange(raw, q, pinned.as_ref(), pooled, self.timeout).await,
                Transport::DnsCrypt(c) => c.exchange(raw, q, pinned.as_ref(), self.timeout).await,
            }
        };
        let _ = pooled;
        let mut resp = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| UpstreamError::Timeout(self.timeout.as_millis() as u64))?
            .map_err(|e| match e {
                UpstreamError::Timeout(0) => UpstreamError::Timeout(self.timeout.as_millis() as u64),
                other => other,
            })?;
        if resp.len() < dns::HEADER_LEN {
            return Err(UpstreamError::Protocol("response shorter than a DNS header".into()));
        }
        if !dns::response_matches(q, &resp) {
            return Err(UpstreamError::Protocol("response does not match the question".into()));
        }
        dns::set_id(&mut resp, original_id);
        Ok(resp)
    }
}

/// Random 16-bit transaction ID for upstream queries.
pub(crate) fn fresh_id() -> u16 {
    rand::random()
}
