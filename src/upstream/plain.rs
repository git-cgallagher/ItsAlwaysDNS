//! Plain DNS over UDP (with TCP fallback on truncation) and TCP.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::net::{self, Iface};
use super::{UpstreamError, fresh_id};
use crate::dns::{self, Question};

pub async fn udp(
    addr: SocketAddr,
    raw: &[u8],
    q: &Question,
    iface: Option<&Iface>,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamError> {
    let sock = net::udp_connected(addr, iface)?;
    let id = fresh_id();
    let mut query = raw.to_vec();
    dns::set_id(&mut query, id);
    sock.send(&query).await?;
    let mut buf = vec![0u8; 65535];
    loop {
        let n = sock.recv(&mut buf).await?;
        let resp = &buf[..n];
        // Ignore stray or spoofed datagrams; the caller's timeout bounds the wait.
        if dns::id(resp) != Some(id) || !dns::response_matches(q, resp) {
            continue;
        }
        if dns::is_truncated(resp) {
            return tcp(addr, raw, q, iface, timeout).await;
        }
        return Ok(resp.to_vec());
    }
}

pub async fn tcp(
    addr: SocketAddr,
    raw: &[u8],
    _q: &Question,
    iface: Option<&Iface>,
    timeout: Duration,
) -> Result<Vec<u8>, UpstreamError> {
    let mut stream = net::tcp_connect(addr, iface, timeout).await?;
    let id = fresh_id();
    let mut query = raw.to_vec();
    dns::set_id(&mut query, id);
    let resp = exchange_framed(&mut stream, &query).await?;
    if dns::id(&resp) != Some(id) {
        return Err(UpstreamError::Protocol("TCP response ID mismatch".into()));
    }
    Ok(resp)
}

/// One length-prefixed (RFC 1035 §4.2.2) request/response on an established stream.
pub async fn exchange_framed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    msg: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(msg.len() + 2);
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg);
    stream.write_all(&out).await?;
    stream.flush().await?;
    read_framed(stream).await
}

pub async fn read_framed<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}
