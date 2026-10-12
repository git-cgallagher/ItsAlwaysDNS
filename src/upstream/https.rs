//! DNS-over-HTTPS (RFC 8484): POST application/dns-message over a reused HTTP/2 connection.

use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, header};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use super::UpstreamError;
use super::net::Iface;
use super::tls::{Endpoint, client_config};
use crate::dns::{self, Question};

const MAX_BODY: usize = 65535;

pub struct DohClient {
    endpoint: Endpoint,
    uri: String,
    connector: TlsConnector,
    conn: Mutex<Option<SendRequest<Bytes>>>,
}

impl DohClient {
    pub fn new(endpoint: Endpoint, path: &str, insecure: bool, pins: &[[u8; 32]]) -> Result<DohClient, String> {
        let host = &endpoint.host;
        let authority = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        let authority = if endpoint.port == 443 { authority } else { format!("{authority}:{}", endpoint.port) };
        Ok(DohClient {
            uri: format!("https://{authority}{path}"),
            endpoint,
            connector: TlsConnector::from(client_config(insecure, &[b"h2"], pins)?),
            conn: Mutex::new(None),
        })
    }

    async fn connect(&self, iface: Option<&Iface>, timeout: Duration) -> Result<SendRequest<Bytes>, UpstreamError> {
        let tls = self.endpoint.connect(&self.connector, iface, timeout).await?;
        let (send, connection) =
            h2::client::handshake(tls).await.map_err(|e| UpstreamError::Http(format!("HTTP/2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(send)
    }

    pub async fn exchange(
        &self,
        raw: &[u8],
        _q: &Question,
        iface: Option<&Iface>,
        pooled: bool,
        timeout: Duration,
    ) -> Result<Vec<u8>, UpstreamError> {
        // RFC 8484 recommends ID 0 so responses are cache-friendly.
        let mut query = raw.to_vec();
        dns::set_id(&mut query, 0);
        if !pooled {
            let send = self.connect(iface, timeout).await?;
            return self.post(send, &query).await;
        }
        let existing = self.conn.lock().await.clone();
        if let Some(send) = existing {
            match self.post(send, &query).await {
                Ok(resp) => return Ok(resp),
                Err(UpstreamError::Http(_)) | Err(UpstreamError::Io(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let send = self.connect(iface, timeout).await?;
        *self.conn.lock().await = Some(send.clone());
        self.post(send, &query).await
    }

    async fn post(&self, send: SendRequest<Bytes>, query: &[u8]) -> Result<Vec<u8>, UpstreamError> {
        let mut send = send.ready().await.map_err(|e| UpstreamError::Http(e.to_string()))?;
        let req = Request::builder()
            .method(Method::POST)
            .uri(&self.uri)
            .header(header::CONTENT_TYPE, "application/dns-message")
            .header(header::ACCEPT, "application/dns-message")
            .header(header::CONTENT_LENGTH, query.len())
            .body(())
            .map_err(|e| UpstreamError::Config(e.to_string()))?;
        let (resp_fut, mut body_tx) = send.send_request(req, false).map_err(|e| UpstreamError::Http(e.to_string()))?;
        body_tx.send_data(Bytes::copy_from_slice(query), true).map_err(|e| UpstreamError::Http(e.to_string()))?;
        let resp = resp_fut.await.map_err(|e| UpstreamError::Http(e.to_string()))?;
        if resp.status() != StatusCode::OK {
            return Err(UpstreamError::Protocol(format!("HTTP status {}", resp.status())));
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| UpstreamError::Http(e.to_string()))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            out.extend_from_slice(&chunk);
            if out.len() > MAX_BODY {
                return Err(UpstreamError::Protocol("DoH response too large".into()));
            }
        }
        Ok(out)
    }
}
