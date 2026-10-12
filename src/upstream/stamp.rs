//! DNS stamps (`sdns://...`): the compact server descriptions used by the public resolver lists.
//! Format: base64url(no padding) of a protocol byte, 8 bytes of little-endian properties, then
//! length-prefixed fields that depend on the protocol.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stamp {
    Plain { props: u64, addr: String },
    DnsCrypt { props: u64, addr: String, provider_pk: [u8; 32], provider_name: String },
    Doh { props: u64, addr: String, hashes: Vec<Vec<u8>>, hostname: String, path: String, bootstrap: Vec<String> },
    Dot { props: u64, addr: String, hashes: Vec<Vec<u8>>, hostname: String, bootstrap: Vec<String> },
    Doq { props: u64, addr: String, hashes: Vec<Vec<u8>>, hostname: String, bootstrap: Vec<String> },
    OdohTarget { props: u64, hostname: String, path: String },
    DnsCryptRelay { addr: String },
    OdohRelay { props: u64, addr: String, hashes: Vec<Vec<u8>>, hostname: String, path: String, bootstrap: Vec<String> },
}

/// Stamp property bits.
pub const PROP_DNSSEC: u64 = 1;
pub const PROP_NO_LOGS: u64 = 2;
pub const PROP_NO_FILTER: u64 = 4;

impl Stamp {
    pub fn protocol_name(&self) -> &'static str {
        match self {
            Stamp::Plain { .. } => "plain DNS",
            Stamp::DnsCrypt { .. } => "DNSCrypt",
            Stamp::Doh { .. } => "DNS-over-HTTPS",
            Stamp::Dot { .. } => "DNS-over-TLS",
            Stamp::Doq { .. } => "DNS-over-QUIC",
            Stamp::OdohTarget { .. } => "Oblivious DoH target",
            Stamp::DnsCryptRelay { .. } => "Anonymized DNSCrypt relay",
            Stamp::OdohRelay { .. } => "Oblivious DoH relay",
        }
    }

    pub fn props(&self) -> u64 {
        match self {
            Stamp::Plain { props, .. }
            | Stamp::DnsCrypt { props, .. }
            | Stamp::Doh { props, .. }
            | Stamp::Dot { props, .. }
            | Stamp::Doq { props, .. }
            | Stamp::OdohTarget { props, .. }
            | Stamp::OdohRelay { props, .. } => *props,
            Stamp::DnsCryptRelay { .. } => 0,
        }
    }

    pub fn parse(s: &str) -> Result<Stamp, String> {
        let body = s.trim().strip_prefix("sdns://").ok_or("stamp must start with sdns://")?;
        let bin = URL_SAFE_NO_PAD.decode(body.trim_end_matches('=')).map_err(|e| format!("bad stamp encoding: {e}"))?;
        let mut r = Reader { buf: &bin, pos: 0 };
        let proto = r.byte()?;
        if proto == 0x81 {
            return Ok(Stamp::DnsCryptRelay { addr: r.lp_string()? });
        }
        let props = r.u64_le()?;
        let stamp = match proto {
            0x00 => Stamp::Plain { props, addr: r.lp_string()? },
            0x01 => {
                let addr = r.lp_string()?;
                let pk = r.lp()?;
                let provider_pk: [u8; 32] = pk.try_into().map_err(|_| "DNSCrypt provider key must be 32 bytes")?;
                let provider_name = r.lp_string()?;
                Stamp::DnsCrypt { props, addr, provider_pk, provider_name }
            }
            0x02 => {
                let addr = r.lp_string()?;
                let hashes = r.vlp()?;
                let hostname = r.lp_string()?;
                let path = r.lp_string()?;
                let bootstrap = r.optional_vlp_strings()?;
                Stamp::Doh { props, addr, hashes, hostname, path, bootstrap }
            }
            0x03 | 0x04 => {
                let addr = r.lp_string()?;
                let hashes = r.vlp()?;
                let hostname = r.lp_string()?;
                let bootstrap = r.optional_vlp_strings()?;
                if proto == 0x03 {
                    Stamp::Dot { props, addr, hashes, hostname, bootstrap }
                } else {
                    Stamp::Doq { props, addr, hashes, hostname, bootstrap }
                }
            }
            0x05 => Stamp::OdohTarget { props, hostname: r.lp_string()?, path: r.lp_string()? },
            0x85 => {
                let addr = r.lp_string()?;
                let hashes = r.vlp()?;
                let hostname = r.lp_string()?;
                let path = r.lp_string()?;
                let bootstrap = r.optional_vlp_strings()?;
                Stamp::OdohRelay { props, addr, hashes, hostname, path, bootstrap }
            }
            other => return Err(format!("unknown stamp protocol 0x{other:02x}")),
        };
        Ok(stamp)
    }

    pub fn encode(&self) -> String {
        let mut w = Vec::new();
        let lp = |w: &mut Vec<u8>, b: &[u8]| {
            w.push(b.len() as u8);
            w.extend_from_slice(b);
        };
        let vlp = |w: &mut Vec<u8>, items: &[Vec<u8>]| {
            if items.is_empty() {
                w.push(0);
            }
            for (i, it) in items.iter().enumerate() {
                let more = if i + 1 < items.len() { 0x80 } else { 0 };
                w.push(it.len() as u8 | more);
                w.extend_from_slice(it);
            }
        };
        let strs = |v: &[String]| v.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        match self {
            Stamp::Plain { props, addr } => {
                w.push(0x00);
                w.extend_from_slice(&props.to_le_bytes());
                lp(&mut w, addr.as_bytes());
            }
            Stamp::DnsCrypt { props, addr, provider_pk, provider_name } => {
                w.push(0x01);
                w.extend_from_slice(&props.to_le_bytes());
                lp(&mut w, addr.as_bytes());
                lp(&mut w, provider_pk);
                lp(&mut w, provider_name.as_bytes());
            }
            Stamp::Doh { props, addr, hashes, hostname, path, bootstrap } => {
                w.push(0x02);
                w.extend_from_slice(&props.to_le_bytes());
                lp(&mut w, addr.as_bytes());
                vlp(&mut w, hashes);
                lp(&mut w, hostname.as_bytes());
                lp(&mut w, path.as_bytes());
                if !bootstrap.is_empty() {
                    vlp(&mut w, &strs(bootstrap));
                }
            }
            Stamp::Dot { props, addr, hashes, hostname, bootstrap }
            | Stamp::Doq { props, addr, hashes, hostname, bootstrap } => {
                w.push(if matches!(self, Stamp::Dot { .. }) { 0x03 } else { 0x04 });
                w.extend_from_slice(&props.to_le_bytes());
                lp(&mut w, addr.as_bytes());
                vlp(&mut w, hashes);
                lp(&mut w, hostname.as_bytes());
                if !bootstrap.is_empty() {
                    vlp(&mut w, &strs(bootstrap));
                }
            }
            Stamp::OdohTarget { props, hostname, path } => {
                w.push(0x05);
                w.extend_from_slice(&props.to_le_bytes());
                lp(&mut w, hostname.as_bytes());
                lp(&mut w, path.as_bytes());
            }
            Stamp::DnsCryptRelay { addr } => {
                w.push(0x81);
                lp(&mut w, addr.as_bytes());
            }
            Stamp::OdohRelay { props, addr, hashes, hostname, path, bootstrap } => {
                w.push(0x85);
                w.extend_from_slice(&props.to_le_bytes());
                lp(&mut w, addr.as_bytes());
                vlp(&mut w, hashes);
                lp(&mut w, hostname.as_bytes());
                lp(&mut w, path.as_bytes());
                if !bootstrap.is_empty() {
                    vlp(&mut w, &strs(bootstrap));
                }
            }
        }
        format!("sdns://{}", URL_SAFE_NO_PAD.encode(w))
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("stamp truncated")?;
        self.pos += 1;
        Ok(b)
    }

    fn u64_le(&mut self) -> Result<u64, String> {
        let b = self.buf.get(self.pos..self.pos + 8).ok_or("stamp truncated")?;
        self.pos += 8;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn lp(&mut self) -> Result<&'a [u8], String> {
        let len = self.byte()? as usize;
        let b = self.buf.get(self.pos..self.pos + len).ok_or("stamp truncated")?;
        self.pos += len;
        Ok(b)
    }

    fn lp_string(&mut self) -> Result<String, String> {
        String::from_utf8(self.lp()?.to_vec()).map_err(|_| "stamp field is not UTF-8".into())
    }

    fn vlp(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let mut out = Vec::new();
        loop {
            let len_byte = self.byte()?;
            let len = (len_byte & 0x7f) as usize;
            let b = self.buf.get(self.pos..self.pos + len).ok_or("stamp truncated")?;
            self.pos += len;
            if len > 0 {
                out.push(b.to_vec());
            }
            if len_byte & 0x80 == 0 {
                break;
            }
        }
        Ok(out)
    }

    fn optional_vlp_strings(&mut self) -> Result<Vec<String>, String> {
        if self.pos >= self.buf.len() {
            return Ok(Vec::new());
        }
        Ok(self.vlp()?.into_iter().filter_map(|b| String::from_utf8(b).ok()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_kinds() {
        let stamps = vec![
            Stamp::Plain { props: PROP_DNSSEC, addr: "9.9.9.9".into() },
            Stamp::DnsCrypt {
                props: PROP_DNSSEC | PROP_NO_LOGS,
                addr: "1.2.3.4:5443".into(),
                provider_pk: [7u8; 32],
                provider_name: "2.dnscrypt-cert.example".into(),
            },
            Stamp::Doh {
                props: 0,
                addr: "1.1.1.1".into(),
                hashes: vec![vec![1; 32]],
                hostname: "cloudflare-dns.com".into(),
                path: "/dns-query".into(),
                bootstrap: vec!["1.0.0.1".into()],
            },
            Stamp::Dot {
                props: 0,
                addr: "".into(),
                hashes: vec![],
                hostname: "dns.quad9.net".into(),
                bootstrap: vec![],
            },
            Stamp::DnsCryptRelay { addr: "5.6.7.8:443".into() },
        ];
        for s in stamps {
            let enc = s.encode();
            assert_eq!(Stamp::parse(&enc).unwrap(), s, "{enc}");
        }
    }

    #[test]
    fn known_public_stamp() {
        // Cloudflare DoH stamp as published in the public resolver lists.
        let s = Stamp::parse("sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5").unwrap();
        match s {
            Stamp::Doh { addr, hostname, path, .. } => {
                assert_eq!(addr, "1.0.0.1");
                assert_eq!(hostname, "dns.cloudflare.com");
                assert_eq!(path, "/dns-query");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(Stamp::parse("https://x").is_err());
        assert!(Stamp::parse("sdns://!!!").is_err());
        assert!(Stamp::parse("sdns://AQ").is_err());
    }
}
