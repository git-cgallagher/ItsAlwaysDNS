//! Outbound socket helpers: interface binding ("Process via adapter") and the reserved
//! source-port range that keeps our own plain-DNS traffic out of pf redirection.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use parking_lot::RwLock;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::config::PortRange;

static RESERVED_PORTS: RwLock<Option<PortRange>> = RwLock::new(None);

/// Called by interception backends that redirect port-53 traffic (pf). While set, every
/// plain-DNS upstream socket binds a source port from this range so the redirect rule can
/// exempt it.
pub fn set_reserved_ports(range: Option<PortRange>) {
    *RESERVED_PORTS.write() = range;
}

pub fn reserved_ports() -> Option<PortRange> {
    *RESERVED_PORTS.read()
}

/// Where to pin an outbound socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Iface {
    /// OS interface index (en0, utun4, "Ethernet 2", ...).
    Index(u32),
    /// Bind to this local address.
    Ip(IpAddr),
}

/// Resolves `en0`, `Wi-Fi`, `12` (an index) or `192.168.1.20` (a local IP).
pub fn resolve_iface(spec: &str) -> io::Result<Iface> {
    let spec = spec.trim();
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(Iface::Ip(ip));
    }
    if let Ok(idx) = spec.parse::<u32>() {
        return Ok(Iface::Index(idx));
    }
    interface_index(spec).map(Iface::Index)
}

#[cfg(unix)]
pub fn interface_index(name: &str) -> io::Result<u32> {
    let c =
        std::ffi::CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad interface name"))?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        Err(io::Error::new(io::ErrorKind::NotFound, format!("network interface '{name}' not found")))
    } else {
        Ok(idx)
    }
}

#[cfg(windows)]
pub fn interface_index(name: &str) -> io::Result<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex};
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) != 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("network interface '{name}' not found")));
        }
        let mut idx = 0u32;
        if ConvertInterfaceLuidToIndex(&luid, &mut idx) != 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("network interface '{name}' has no index")));
        }
        Ok(idx)
    }
}

#[cfg(not(any(unix, windows)))]
pub fn interface_index(name: &str) -> io::Result<u32> {
    Err(io::Error::new(io::ErrorKind::Unsupported, format!("cannot bind to interface '{name}' on this OS")))
}

fn pin_to_index(sock: &Socket, target: &SocketAddr, idx: u32) -> io::Result<()> {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux", target_os = "android"))]
    {
        let nz = std::num::NonZeroU32::new(idx);
        if target.is_ipv4() { sock.bind_device_by_index_v4(nz) } else { sock.bind_device_by_index_v6(nz) }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt,
        };
        // IPv4 wants the index in network byte order, IPv6 in host order.
        let (level, opt, value) = if target.is_ipv4() {
            (IPPROTO_IP, IP_UNICAST_IF, idx.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, idx)
        };
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                level,
                opt,
                &value as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", target_os = "android", windows)))]
    {
        let _ = (sock, target, idx);
        Err(io::Error::new(io::ErrorKind::Unsupported, "interface binding is not supported on this OS"))
    }
}

fn unspecified(target: &SocketAddr) -> IpAddr {
    if target.is_ipv4() { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) }
}

/// Creates a socket for `target`, applying interface pinning and (for port-53 targets while
/// pf redirection is active) a source port from the reserved range.
fn prepare(target: SocketAddr, ty: Type, proto: Protocol, iface: Option<&Iface>) -> io::Result<Socket> {
    let domain = if target.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, ty, Some(proto))?;
    sock.set_nonblocking(true)?;
    let mut local_ip = unspecified(&target);
    if let Some(iface) = iface {
        match iface {
            Iface::Index(idx) => pin_to_index(&sock, &target, *idx)?,
            Iface::Ip(ip) => {
                if ip.is_ipv4() != target.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("interface address {ip} cannot reach {target} (address family mismatch)"),
                    ));
                }
                local_ip = *ip;
            }
        }
    }
    let reserved = if target.port() == 53 { reserved_ports() } else { None };
    match reserved {
        Some(range) => {
            let span = (range.end - range.start) as u32 + 1;
            let mut last_err = None;
            for _ in 0..64 {
                let port = range.start + (rand::random::<u32>() % span) as u16;
                match sock.bind(&SockAddr::from(SocketAddr::new(local_ip, port))) {
                    Ok(()) => return Ok(sock),
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse => last_err = Some(e),
                    Err(e) => return Err(e),
                }
            }
            Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrInUse, "reserved port range exhausted")))
        }
        None => {
            if !local_ip.is_unspecified() {
                sock.bind(&SockAddr::from(SocketAddr::new(local_ip, 0)))?;
            }
            Ok(sock)
        }
    }
}

/// A UDP socket connected to `target`.
pub fn udp_connected(target: SocketAddr, iface: Option<&Iface>) -> io::Result<UdpSocket> {
    let sock = prepare(target, Type::DGRAM, Protocol::UDP, iface)?;
    sock.connect(&SockAddr::from(target))?;
    UdpSocket::from_std(sock.into())
}

/// An unconnected, non-blocking, bound UDP socket suitable for reaching `target` (QUIC).
pub fn udp_unconnected(target: SocketAddr, iface: Option<&Iface>) -> io::Result<std::net::UdpSocket> {
    let sock = prepare(target, Type::DGRAM, Protocol::UDP, iface)?;
    let bound = sock.local_addr().ok().and_then(|a| a.as_socket()).is_some_and(|a| a.port() != 0);
    if !bound {
        sock.bind(&SockAddr::from(SocketAddr::new(unspecified(&target), 0)))?;
    }
    Ok(sock.into())
}

/// A TCP connection to `target` with a connect timeout.
pub async fn tcp_connect(target: SocketAddr, iface: Option<&Iface>, timeout: Duration) -> io::Result<TcpStream> {
    let sock = prepare(target, Type::STREAM, Protocol::TCP, iface)?;
    let std_stream: std::net::TcpStream = sock.into();
    let tcp = TcpSocket::from_std_stream(std_stream);
    let stream = tokio::time::timeout(timeout, tcp.connect(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("TCP connect to {target} timed out")))??;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iface_specs() {
        assert_eq!(resolve_iface("10.0.0.5").unwrap(), Iface::Ip("10.0.0.5".parse().unwrap()));
        assert_eq!(resolve_iface("7").unwrap(), Iface::Index(7));
        assert!(resolve_iface("definitely-not-an-interface-xyz").is_err());
    }

    #[tokio::test]
    async fn loopback_udp_roundtrip_with_local_ip_binding() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = udp_connected(addr, Some(&Iface::Ip("127.0.0.1".parse().unwrap()))).unwrap();
        client.send(b"ping").await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(from.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
    }
}
