//! Parsing of `[[server]] address` strings.

use std::net::{IpAddr, SocketAddr};

use super::stamp::Stamp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerAddress {
    /// Plain DNS over UDP, retried over TCP when the answer is truncated.
    Udp(SocketAddr),
    /// Plain DNS over TCP only.
    Tcp(SocketAddr),
    /// DNS-over-TLS. `ip` is set when the address (or stamp) names a fixed IP.
    Tls { host: String, port: u16, ip: Option<IpAddr>, bootstrap: Vec<IpAddr>, hashes: Vec<[u8; 32]> },
    /// DNS-over-HTTPS (RFC 8484, POST, HTTP/2).
    Https { host: String, port: u16, path: String, ip: Option<IpAddr>, bootstrap: Vec<IpAddr>, hashes: Vec<[u8; 32]> },
    /// DNS-over-QUIC (RFC 9250).
    Quic { host: String, port: u16, ip: Option<IpAddr>, bootstrap: Vec<IpAddr>, hashes: Vec<[u8; 32]> },
    /// DNSCrypt v2.
    DnsCrypt { addr: SocketAddr, provider_name: String, provider_pk: [u8; 32] },
}

impl ServerAddress {
    pub fn parse(s: &str) -> Result<ServerAddress, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("empty server address".into());
        }
        if s.starts_with("sdns://") {
            return Self::from_stamp(&Stamp::parse(s)?);
        }
        if let Some((scheme, rest)) = s.split_once("://") {
            return match scheme.to_ascii_lowercase().as_str() {
                "udp" | "dns" => Ok(ServerAddress::Udp(ip_port(rest, 53)?)),
                "tcp" => Ok(ServerAddress::Tcp(ip_port(rest, 53)?)),
                "tls" | "dot" => {
                    let (host, port) = host_port(rest.trim_end_matches('/'), 853)?;
                    let ip = host.parse().ok();
                    Ok(ServerAddress::Tls { host, port, ip, bootstrap: Vec::new(), hashes: Vec::new() })
                }
                "https" => {
                    let (authority, path) = match rest.find('/') {
                        Some(p) => (&rest[..p], rest[p..].to_string()),
                        None => (rest, "/dns-query".to_string()),
                    };
                    let (host, port) = host_port(authority, 443)?;
                    let ip = host.parse().ok();
                    Ok(ServerAddress::Https { host, port, path, ip, bootstrap: Vec::new(), hashes: Vec::new() })
                }
                "quic" | "doq" => {
                    let (host, port) = host_port(rest.trim_end_matches('/'), 853)?;
                    let ip = host.parse().ok();
                    Ok(ServerAddress::Quic { host, port, ip, bootstrap: Vec::new(), hashes: Vec::new() })
                }
                "h3" => Err("DNS-over-HTTP/3 is not supported; use https:// (HTTP/2) or quic://".into()),
                other => Err(format!("unknown scheme '{other}://' (use udp, tcp, tls, https or sdns)")),
            };
        }
        Ok(ServerAddress::Udp(ip_port(s, 53)?))
    }

    pub fn from_stamp(stamp: &Stamp) -> Result<ServerAddress, String> {
        let parse_ips =
            |v: &[String]| v.iter().filter_map(|b| ip_port(b, 0).ok().map(|sa| sa.ip())).collect::<Vec<_>>();
        match stamp {
            Stamp::Plain { addr, .. } => Ok(ServerAddress::Udp(ip_port(addr, 53)?)),
            Stamp::DnsCrypt { addr, provider_pk, provider_name, .. } => Ok(ServerAddress::DnsCrypt {
                addr: ip_port(addr, 443)?,
                provider_name: provider_name.trim_end_matches('.').to_string(),
                provider_pk: *provider_pk,
            }),
            Stamp::Doh { addr, hostname, path, bootstrap, hashes, .. } => {
                let (host, port) = host_port(hostname, 443)?;
                let ip = stamp_ip(addr)?;
                Ok(ServerAddress::Https {
                    host,
                    port,
                    path: path.clone(),
                    ip,
                    bootstrap: parse_ips(bootstrap),
                    hashes: pins(hashes),
                })
            }
            Stamp::Dot { addr, hostname, bootstrap, hashes, .. } => {
                let (host, port) = host_port(hostname, 853)?;
                let ip = stamp_ip(addr)?;
                Ok(ServerAddress::Tls { host, port, ip, bootstrap: parse_ips(bootstrap), hashes: pins(hashes) })
            }
            Stamp::Doq { addr, hostname, bootstrap, hashes, .. } => {
                let (host, port) = host_port(hostname, 853)?;
                let ip = stamp_ip(addr)?;
                Ok(ServerAddress::Quic { host, port, ip, bootstrap: parse_ips(bootstrap), hashes: pins(hashes) })
            }
            other => Err(format!("{} stamps are not supported yet", other.protocol_name())),
        }
    }

    pub fn protocol(&self) -> &'static str {
        match self {
            ServerAddress::Udp(_) => "udp",
            ServerAddress::Tcp(_) => "tcp",
            ServerAddress::Tls { .. } => "tls",
            ServerAddress::Https { .. } => "https",
            ServerAddress::Quic { .. } => "quic",
            ServerAddress::DnsCrypt { .. } => "dnscrypt",
        }
    }

    /// Short human-readable form for menus and logs.
    pub fn display(&self) -> String {
        match self {
            ServerAddress::Udp(a) if a.port() == 53 => a.ip().to_string(),
            ServerAddress::Udp(a) => a.to_string(),
            ServerAddress::Tcp(a) => format!("tcp://{a}"),
            ServerAddress::Tls { host, port, .. } if *port == 853 => format!("tls://{host}"),
            ServerAddress::Tls { host, port, .. } => format!("tls://{host}:{port}"),
            ServerAddress::Https { host, port, path, .. } if *port == 443 => format!("https://{host}{path}"),
            ServerAddress::Https { host, port, path, .. } => format!("https://{host}:{port}{path}"),
            ServerAddress::Quic { host, port, .. } if *port == 853 => format!("quic://{host}"),
            ServerAddress::Quic { host, port, .. } => format!("quic://{host}:{port}"),
            ServerAddress::DnsCrypt { addr, provider_name, .. } => format!("dnscrypt://{provider_name}@{addr}"),
        }
    }

    /// True when this is plain DNS on port 53, which pf mode would otherwise redirect.
    pub fn is_plain(&self) -> bool {
        matches!(self, ServerAddress::Udp(_) | ServerAddress::Tcp(_))
    }
}

/// Stamp certificate hashes (SHA-256 of a certificate's TBS part); other lengths are ignored.
fn pins(hashes: &[Vec<u8>]) -> Vec<[u8; 32]> {
    hashes.iter().filter_map(|h| <[u8; 32]>::try_from(h.as_slice()).ok()).collect()
}

/// An anonymized-DNSCrypt relay: `ip:port` (default 443) or an `sdns://` relay stamp.
pub fn parse_relay(s: &str) -> Result<SocketAddr, String> {
    let s = s.trim();
    if s.starts_with("sdns://") {
        return match Stamp::parse(s)? {
            Stamp::DnsCryptRelay { addr } => ip_port(&addr, 443),
            other => Err(format!("{} stamp is not a relay", other.protocol_name())),
        };
    }
    ip_port(s, 443)
}

fn stamp_ip(addr: &str) -> Result<Option<IpAddr>, String> {
    if addr.is_empty() {
        return Ok(None);
    }
    Ok(Some(ip_port(addr, 0)?.ip()))
}

/// Parses `1.2.3.4`, `1.2.3.4:53`, `::1`, `[::1]`, `[::1]:53`.
pub fn ip_port(s: &str, default_port: u16) -> Result<SocketAddr, String> {
    let s = s.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let bare = s.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, default_port))
        .map_err(|_| format!("'{s}' is not an IP address (plain DNS servers must be given by IP)"))
}

/// Parses `host`, `host:port`, `[v6]`, `[v6]:port`.
pub fn host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("missing host".into());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| format!("bad address '{s}'"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| format!("bad port in '{s}'"))?,
            None if after.is_empty() => default_port,
            None => return Err(format!("bad address '{s}'")),
        };
        return Ok((host.to_string(), port));
    }
    if s.matches(':').count() > 1 {
        // Bare IPv6 without brackets.
        return Ok((s.to_string(), default_port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().map_err(|_| format!("bad port in '{s}'"))?)),
        None => Ok((s.to_string(), default_port)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_forms() {
        assert_eq!(ServerAddress::parse("10.0.10.53").unwrap(), ServerAddress::Udp("10.0.10.53:53".parse().unwrap()));
        assert_eq!(
            ServerAddress::parse("10.0.10.53:5353").unwrap(),
            ServerAddress::Udp("10.0.10.53:5353".parse().unwrap())
        );
        assert_eq!(ServerAddress::parse("fd00::1").unwrap(), ServerAddress::Udp("[fd00::1]:53".parse().unwrap()));
        assert_eq!(
            ServerAddress::parse("tcp://[fd00::1]:54").unwrap(),
            ServerAddress::Tcp("[fd00::1]:54".parse().unwrap())
        );
        assert!(ServerAddress::parse("dns.example.com").is_err());
    }

    #[test]
    fn encrypted_forms() {
        match ServerAddress::parse("tls://dns.quad9.net").unwrap() {
            ServerAddress::Tls { host, port, ip, .. } => {
                assert_eq!((host.as_str(), port, ip), ("dns.quad9.net", 853, None));
            }
            other => panic!("{other:?}"),
        }
        match ServerAddress::parse("https://1.1.1.1").unwrap() {
            ServerAddress::Https { host, port, path, ip, .. } => {
                assert_eq!(host, "1.1.1.1");
                assert_eq!(port, 443);
                assert_eq!(path, "/dns-query");
                assert_eq!(ip, Some("1.1.1.1".parse().unwrap()));
            }
            other => panic!("{other:?}"),
        }
        match ServerAddress::parse("https://doh.example:8443/q").unwrap() {
            ServerAddress::Https { port, path, .. } => assert_eq!((port, path.as_str()), (8443, "/q")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            ServerAddress::parse("quic://dns.adguard-dns.com").unwrap(),
            ServerAddress::Quic { port: 853, .. }
        ));
        assert!(ServerAddress::parse("h3://x").is_err());
    }

    #[test]
    fn stamp_forms() {
        let stamp = Stamp::DnsCrypt {
            props: 0,
            addr: "1.2.3.4".into(),
            provider_pk: [1; 32],
            provider_name: "2.dnscrypt-cert.example.".into(),
        };
        match ServerAddress::parse(&stamp.encode()).unwrap() {
            ServerAddress::DnsCrypt { addr, provider_name, .. } => {
                assert_eq!(addr, "1.2.3.4:443".parse().unwrap());
                assert_eq!(provider_name, "2.dnscrypt-cert.example");
            }
            other => panic!("{other:?}"),
        }
    }
}
