//! DNS-over-QUIC (RFC 9250): one bidirectional stream per query on a reused connection,
//! messages framed with a 2-byte length, DNS ID 0, ALPN "doq".

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;

use super::UpstreamError;
use super::net::{self, Iface};
use super::tls::{Endpoint, client_config_with};
use crate::dns::{self, Question};

pub struct DoqClient {
    endpoint: Endpoint,
    config: quinn::ClientConfig,
    conn: Mutex<Option<(quinn::Endpoint, quinn::Connection)>>,
}

impl DoqClient {
    pub fn new(endpoint: Endpoint, insecure: bool, pins: &[[u8; 32]]) -> Result<DoqClient, String> {
        let tls = client_config_with(insecure, &[b"doq"], pins, true)?;
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| format!("QUIC TLS config: {e}"))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().map_err(|_| "idle timeout")?));
        config.transport_config(Arc::new(transport));
        Ok(DoqClient { endpoint, config, conn: Mutex::new(None) })
    }

    async fn connect(&self, iface: Option<&Iface>) -> Result<(quinn::Endpoint, quinn::Connection), UpstreamError> {
        let mut last = UpstreamError::Config(format!("no address for {}", self.endpoint.host));
        for addr in self.endpoint.addrs().await? {
            let sock = net::udp_unconnected(addr, iface)?;
            let ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), None, sock, Arc::new(quinn::TokioRuntime))
                .map_err(UpstreamError::from)?;
            let connecting = ep
                .connect_with(self.config.clone(), addr, &self.endpoint.name)
                .map_err(|e| UpstreamError::Config(format!("QUIC connect: {e}")))?;
            match connecting.await {
                Ok(conn) => return Ok((ep, conn)),
                Err(e) => last = quic_error(&e.to_string(), addr),
            }
        }
        Err(last)
    }

    pub async fn exchange(
        &self,
        raw: &[u8],
        _q: &Question,
        iface: Option<&Iface>,
        pooled: bool,
        _timeout: Duration,
    ) -> Result<Vec<u8>, UpstreamError> {
        let mut query = raw.to_vec();
        dns::set_id(&mut query, 0);
        if !pooled {
            let (_ep, conn) = self.connect(iface).await?;
            return ask(&conn, &query).await;
        }
        let existing =
            self.conn.lock().await.as_ref().filter(|(_, c)| c.close_reason().is_none()).map(|(_, c)| c.clone());
        if let Some(conn) = existing
            && let Ok(resp) = ask(&conn, &query).await
        {
            return Ok(resp);
        }
        let (ep, conn) = self.connect(iface).await?;
        let resp = ask(&conn, &query).await;
        *self.conn.lock().await = Some((ep, conn));
        resp
    }
}

fn quic_error(msg: &str, addr: std::net::SocketAddr) -> UpstreamError {
    if msg.contains("timed out") {
        UpstreamError::Timeout(0)
    } else if msg.to_ascii_lowercase().contains("tls") || msg.contains("certificate") || msg.contains("pins") {
        UpstreamError::Tls(format!("{addr}: {msg}"))
    } else {
        UpstreamError::Io(format!("QUIC {addr}: {msg}"))
    }
}

async fn ask(conn: &quinn::Connection, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| UpstreamError::Io(format!("QUIC stream: {e}")))?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    send.write_all(&framed).await.map_err(|e| UpstreamError::Io(format!("QUIC write: {e}")))?;
    send.finish().map_err(|e| UpstreamError::Io(format!("QUIC finish: {e}")))?;
    let data = recv.read_to_end(65537).await.map_err(|e| UpstreamError::Io(format!("QUIC read: {e}")))?;
    if data.len() < 2 {
        return Err(UpstreamError::Protocol("short DoQ response".into()));
    }
    let len = u16::from_be_bytes([data[0], data[1]]) as usize;
    data.get(2..2 + len).map(<[u8]>::to_vec).ok_or_else(|| UpstreamError::Protocol("truncated DoQ response".into()))
}
