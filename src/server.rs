//! UDP and TCP DNS listeners feeding the [`Runtime`]: plain DNS, and the header-framed variant
//! used by the macOS DNS-proxy extension ([`crate::proxyproto`]).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use crate::engine::{QueryContext, Runtime};
use crate::proxyproto::{self, ProxyHeader};

const TCP_IDLE: Duration = Duration::from_secs(10);

fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_recv_buffer_size(1 << 20).ok();
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    TcpListener::from_std(sock.into())
}

/// Binds UDP+TCP on every address and starts serving. Fails if any address cannot be bound
/// (except IPv6 loopback on hosts without IPv6, which is skipped with a warning).
pub fn start(addrs: &[SocketAddr], rt: Arc<Runtime>) -> anyhow::Result<(Vec<SocketAddr>, Vec<JoinHandle<()>>)> {
    let mut handles = Vec::new();
    let mut bound = Vec::new();
    for &addr in addrs {
        let udp = match bind_udp(addr) {
            Ok(s) => s,
            Err(e) if addr.is_ipv6() && addrs.iter().any(|a| a.is_ipv4()) => {
                tracing::warn!("skipping {addr}: {e}");
                continue;
            }
            Err(e) => return Err(bind_error(addr, e)),
        };
        let local = udp.local_addr()?;
        let tcp = bind_tcp(local).map_err(|e| bind_error(local, e))?;
        tracing::info!("listening for DNS on {local} (udp+tcp)");
        bound.push(local);
        handles.push(tokio::spawn(serve_udp(Arc::new(udp), local, rt.clone())));
        handles.push(tokio::spawn(serve_tcp(tcp, local, rt.clone())));
    }
    Ok((bound, handles))
}

fn bind_error(addr: SocketAddr, e: std::io::Error) -> anyhow::Error {
    let hint = match e.kind() {
        std::io::ErrorKind::AddrInUse => " (another DNS service is using this port; change [listen] addresses)",
        std::io::ErrorKind::PermissionDenied => " (ports below 1024 need administrator/root rights)",
        _ => "",
    };
    anyhow::anyhow!("cannot listen on {addr}: {e}{hint}")
}

/// Binds the DNS-proxy listeners (header framing, see [`crate::proxyproto`]). Unlike [`start`],
/// an address that cannot be bound only logs a warning: the extension then sends queries
/// straight to their servers, so this listener must never keep the daemon from starting.
pub fn start_proxy(addrs: &[SocketAddr], rt: Arc<Runtime>) -> (Vec<SocketAddr>, Vec<JoinHandle<()>>) {
    let mut handles = Vec::new();
    let mut bound = Vec::new();
    for &addr in addrs {
        let bound_pair = bind_udp(addr).and_then(|udp| {
            let local = udp.local_addr()?;
            Ok((udp, bind_tcp(local)?, local))
        });
        let (udp, tcp, local) = match bound_pair {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("{} (the DNS proxy extension will bypass ItsAlwaysDNS)", bind_error(addr, e));
                continue;
            }
        };
        tracing::info!("listening for DNS-proxy flows on {local} (udp+tcp)");
        bound.push(local);
        handles.push(tokio::spawn(serve_proxy_udp(Arc::new(udp), local, rt.clone())));
        handles.push(tokio::spawn(serve_proxy_tcp(tcp, local, rt.clone())));
    }
    (bound, handles)
}

async fn serve_udp(sock: Arc<UdpSocket>, local: SocketAddr, rt: Arc<Runtime>) {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            // Windows reports ICMP port-unreachable for earlier sends as a recv error; ignore.
            Err(_) => continue,
        };
        let msg = buf[..n].to_vec();
        let sock = sock.clone();
        let rt = rt.clone();
        tokio::spawn(async move {
            let ctx = QueryContext { client: peer, local, tcp: false, proxy: None };
            if let Some(resp) = rt.handle(&msg, &ctx).await {
                let _ = sock.send_to(&resp, peer).await;
            }
        });
    }
}

/// Like [`serve_udp`], but every datagram starts with a proxy header, which the reply echoes.
async fn serve_proxy_udp(sock: Arc<UdpSocket>, local: SocketAddr, rt: Arc<Runtime>) {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let (header, hlen) = match ProxyHeader::decode(&buf[..n]) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("dns-proxy: dropping a datagram from {peer}: {e}");
                continue;
            }
        };
        let echo = buf[..hlen].to_vec();
        let msg = buf[hlen..n].to_vec();
        let sock = sock.clone();
        let rt = rt.clone();
        tokio::spawn(async move {
            let ctx = QueryContext { client: peer, local, tcp: false, proxy: Some(header) };
            if let Some(resp) = rt.handle(&msg, &ctx).await {
                let mut out = echo;
                out.extend_from_slice(&resp);
                let _ = sock.send_to(&out, peer).await;
            }
        });
    }
}

async fn serve_tcp(listener: TcpListener, local: SocketAddr, rt: Arc<Runtime>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let ctx = QueryContext { client: peer, local, tcp: true, proxy: None };
        tokio::spawn(serve_stream(stream, ctx, rt.clone()));
    }
}

/// Like [`serve_tcp`], but each connection starts with one proxy header.
async fn serve_proxy_tcp(listener: TcpListener, local: SocketAddr, rt: Arc<Runtime>) {
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let rt = rt.clone();
        tokio::spawn(async move {
            let header = match tokio::time::timeout(TCP_IDLE, read_proxy_header(&mut stream)).await {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => {
                    tracing::debug!("dns-proxy: closing a connection from {peer}: {e}");
                    return;
                }
                Err(_) => return,
            };
            serve_stream(stream, QueryContext { client: peer, local, tcp: true, proxy: Some(header) }, rt).await;
        });
    }
}

async fn read_proxy_header(stream: &mut TcpStream) -> std::io::Result<ProxyHeader> {
    let invalid = |e: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string());
    let mut buf = vec![0u8; proxyproto::FIXED_LEN];
    stream.read_exact(&mut buf).await?;
    let len = ProxyHeader::header_len(&buf).map_err(invalid)?;
    buf.resize(len, 0);
    stream.read_exact(&mut buf[proxyproto::FIXED_LEN..]).await?;
    Ok(ProxyHeader::decode(&buf).map_err(invalid)?.0)
}

/// Answers length-prefixed queries on one connection until it closes or idles out.
async fn serve_stream(mut stream: TcpStream, ctx: QueryContext, rt: Arc<Runtime>) {
    loop {
        let mut len = [0u8; 2];
        match tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
        if tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut msg)).await.map(|r| r.is_err()).unwrap_or(true) {
            return;
        }
        if let Some(resp) = rt.handle(&msg, &ctx).await {
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            out.extend_from_slice(&resp);
            if stream.write_all(&out).await.is_err() {
                return;
            }
        }
    }
}
