//! Framing for queries handed over by the macOS DNS-proxy system extension
//! (`macos/DNSProxyExtension`). A Network Extension DNS proxy takes queries over at the socket
//! layer, before they become packets, so pf's DIOCNATLOOK cannot say where they were headed.
//! The extension sends that instead, in a small header on a dedicated loopback port
//! (`[listen] proxy`). The plain listeners and pf mode are unchanged.
//!
//! Header (integers big-endian):
//!
//! | Offset | Size      | Field                                                |
//! |--------|-----------|------------------------------------------------------|
//! | 0      | 2         | magic `IA` (0x49 0x41)                               |
//! | 2      | 1         | version, 1                                           |
//! | 3      | 1         | family of the original server: 0 unknown, 4, 6       |
//! | 4      | 2         | original server port                                 |
//! | 6      | 4         | pid of the app that sent the query (0 unknown)       |
//! | 10     | 0, 4 or 16 | original server address                             |
//!
//! - UDP: each datagram is a header followed by one DNS message. Each reply echoes the request's
//!   header bytes, then the DNS response, so the extension knows which server the reply stands
//!   in for.
//! - TCP: one header at the start of the stream, then ordinary RFC 1035 length-prefixed messages
//!   in both directions.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC: [u8; 2] = *b"IA";
pub const VERSION: u8 = 1;
/// Length of the header before the address.
pub const FIXED_LEN: usize = 10;

/// What the extension knows about one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProxyHeader {
    /// The server the app (or mDNSResponder on its behalf) sent the query to.
    pub original: Option<SocketAddr>,
    /// The sending app's pid from the flow's audit token; 0 when unknown.
    pub pid: u32,
}

impl ProxyHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + 16);
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        let (family, port, addr): (u8, u16, Vec<u8>) = match self.original {
            None => (0, 0, vec![]),
            Some(SocketAddr::V4(a)) => (4, a.port(), a.ip().octets().to_vec()),
            Some(SocketAddr::V6(a)) => (6, a.port(), a.ip().octets().to_vec()),
        };
        out.push(family);
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&self.pid.to_be_bytes());
        out.extend_from_slice(&addr);
        out
    }

    /// Total header length announced by the fixed part (`buf` needs at least [`FIXED_LEN`]
    /// bytes). Lets a stream reader know how much more to read.
    pub fn header_len(fixed: &[u8]) -> Result<usize, &'static str> {
        if fixed.len() < FIXED_LEN {
            return Err("header truncated");
        }
        if fixed[..2] != MAGIC {
            return Err("bad magic (not from the DNS proxy extension)");
        }
        if fixed[2] != VERSION {
            return Err("unsupported header version");
        }
        match fixed[3] {
            0 => Ok(FIXED_LEN),
            4 => Ok(FIXED_LEN + 4),
            6 => Ok(FIXED_LEN + 16),
            _ => Err("bad address family"),
        }
    }

    /// Parses the header at the start of `buf`; returns it and its length.
    pub fn decode(buf: &[u8]) -> Result<(ProxyHeader, usize), &'static str> {
        let len = Self::header_len(buf)?;
        if buf.len() < len {
            return Err("header truncated");
        }
        let port = u16::from_be_bytes([buf[4], buf[5]]);
        let pid = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let addr = &buf[FIXED_LEN..len];
        let ip = match buf[3] {
            4 => Some(IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]))),
            6 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap()))),
            _ => None,
        };
        // An unspecified address or port 0 carries no usable destination.
        let original = ip.filter(|ip| !ip.is_unspecified() && port != 0).map(|ip| SocketAddr::new(ip, port));
        Ok((ProxyHeader { original, pid }, len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_v4_v6_and_unknown() {
        for h in [
            ProxyHeader { original: Some("10.0.10.53:53".parse().unwrap()), pid: 4242 },
            ProxyHeader { original: Some("[fd00::53]:53".parse().unwrap()), pid: 1 },
            ProxyHeader { original: None, pid: 0 },
        ] {
            let mut buf = h.encode();
            let hlen = buf.len();
            buf.extend_from_slice(b"dns message");
            assert_eq!(ProxyHeader::header_len(&buf[..FIXED_LEN]), Ok(hlen));
            let (back, n) = ProxyHeader::decode(&buf).unwrap();
            assert_eq!((back, n), (h, hlen));
            assert_eq!(&buf[n..], b"dns message");
        }
    }

    #[test]
    fn exact_bytes() {
        let h = ProxyHeader { original: Some("10.0.10.53:53".parse().unwrap()), pid: 0x01020304 };
        assert_eq!(h.encode(), [b'I', b'A', 1, 4, 0, 53, 1, 2, 3, 4, 10, 0, 10, 53]);
    }

    #[test]
    fn rejects_garbage() {
        let good = ProxyHeader { original: Some("10.0.10.53:53".parse().unwrap()), pid: 7 }.encode();
        assert!(ProxyHeader::decode(&good[..FIXED_LEN - 1]).is_err(), "short fixed part");
        assert!(ProxyHeader::decode(&good[..good.len() - 1]).is_err(), "short address");
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(ProxyHeader::decode(&bad).is_err(), "magic");
        let mut bad = good.clone();
        bad[2] = 2;
        assert!(ProxyHeader::decode(&bad).is_err(), "version");
        let mut bad = good;
        bad[3] = 5;
        assert!(ProxyHeader::decode(&bad).is_err(), "family");
        // A plain DNS query sent to the proxy port by mistake.
        let q = crate::dns::build_query(0x1234, "example.com", crate::dns::TYPE_A, true, None).unwrap();
        assert!(ProxyHeader::decode(&q).is_err());
    }

    #[test]
    fn unspecified_destination_is_unknown() {
        let mut buf = ProxyHeader { original: Some("0.0.0.0:53".parse().unwrap()), pid: 9 }.encode();
        assert_eq!(ProxyHeader::decode(&buf).unwrap().0, ProxyHeader { original: None, pid: 9 });
        buf = ProxyHeader { original: Some("10.0.0.1:0".parse().unwrap()), pid: 9 }.encode();
        assert_eq!(ProxyHeader::decode(&buf).unwrap().0.original, None);
    }
}
