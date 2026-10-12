//! Minimal DNS wire-format helpers.
//!
//! ItsAlwaysDNS forwards upstream answers byte-for-byte, so this module only parses what
//! routing, caching and logging need: the question, EDNS flags, TTL positions, the rcode
//! and a printable summary of the answer records.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const HEADER_LEN: usize = 12;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_ANY: u16 = 255;

pub const CLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

const FLAG_QR: u16 = 0x8000;
const FLAG_AA: u16 = 0x0400;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const FLAG_CD: u16 = 0x0010;
const OPCODE_MASK: u16 = 0x7800;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WireError {
    #[error("message truncated")]
    Truncated,
    #[error("bad label")]
    BadLabel,
    #[error("compression loop")]
    PointerLoop,
    #[error("name too long")]
    NameTooLong,
    #[error("not a query")]
    NotQuery,
    #[error("expected exactly one question, found {0}")]
    QuestionCount(u16),
}

pub type Result<T> = std::result::Result<T, WireError>;

fn u16_at(buf: &[u8], pos: usize) -> Result<u16> {
    buf.get(pos..pos + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or(WireError::Truncated)
}

fn u32_at(buf: &[u8], pos: usize) -> Result<u32> {
    buf.get(pos..pos + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok_or(WireError::Truncated)
}

pub fn id(buf: &[u8]) -> Option<u16> {
    u16_at(buf, 0).ok()
}

pub fn set_id(buf: &mut [u8], id: u16) {
    if buf.len() >= 2 {
        buf[..2].copy_from_slice(&id.to_be_bytes());
    }
}

pub fn rcode(buf: &[u8]) -> Option<u8> {
    buf.get(3).map(|b| b & 0x0f)
}

pub fn is_truncated(buf: &[u8]) -> bool {
    u16_at(buf, 2).map(|f| f & FLAG_TC != 0).unwrap_or(false)
}

const FLAG_AD: u16 = 0x0020;

/// "Authenticated data": the upstream validated the answer with DNSSEC.
pub fn has_ad(buf: &[u8]) -> bool {
    u16_at(buf, 2).map(|f| f & FLAG_AD != 0).unwrap_or(false)
}

/// Asks the upstream to report DNSSEC validation (RFC 6840 §5.7).
pub fn set_ad(buf: &mut [u8]) {
    if let Ok(f) = u16_at(buf, 2) {
        buf[2..4].copy_from_slice(&(f | FLAG_AD).to_be_bytes());
    }
}

/// A bare FORMERR reply for messages we could not parse (needs at least an ID).
pub fn formerr(raw: &[u8]) -> Option<Vec<u8>> {
    let id = u16_at(raw, 0).ok()?;
    let flags = u16_at(raw, 2).unwrap_or(0);
    if flags & FLAG_QR != 0 {
        return None; // never answer responses
    }
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(FLAG_QR | (flags & OPCODE_MASK) | RCODE_FORMERR as u16).to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    Some(out)
}

/// Reads a (possibly compressed) domain name starting at `pos`.
/// Returns the lowercased presentation form without trailing dot ("" for the root) and the
/// position just past the name in the original (uncompressed) stream.
pub fn read_name(buf: &[u8], pos: usize) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut cur = pos;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    let mut total = 0usize;
    loop {
        let len = *buf.get(cur).ok_or(WireError::Truncated)? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    if end.is_none() {
                        end = Some(cur + 1);
                    }
                    break;
                }
                let label = buf.get(cur + 1..cur + 1 + len).ok_or(WireError::Truncated)?;
                total += len + 1;
                if total > 255 {
                    return Err(WireError::NameTooLong);
                }
                if !out.is_empty() {
                    out.push('.');
                }
                for &b in label {
                    match b {
                        b'.' | b'\\' => {
                            out.push('\\');
                            out.push(b as char);
                        }
                        0x21..=0x7e => out.push(b.to_ascii_lowercase() as char),
                        _ => {
                            let _ = write!(out, "\\{:03}", b);
                        }
                    }
                }
                cur += 1 + len;
            }
            0xc0 => {
                let b2 = *buf.get(cur + 1).ok_or(WireError::Truncated)? as usize;
                if end.is_none() {
                    end = Some(cur + 2);
                }
                jumps += 1;
                if jumps > 64 {
                    return Err(WireError::PointerLoop);
                }
                cur = ((len & 0x3f) << 8) | b2;
            }
            _ => return Err(WireError::BadLabel),
        }
    }
    Ok((out, end.unwrap_or(cur + 1)))
}

/// Skips over a name without decoding it.
pub fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        let len = *buf.get(pos).ok_or(WireError::Truncated)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => return Ok(pos + 1),
            0x00 => pos += 1 + len,
            0xc0 => return Ok(pos + 2),
            _ => return Err(WireError::BadLabel),
        }
    }
}

/// Encodes a presentation-form name (no escapes beyond plain labels) into wire format.
pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<()> {
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            let bytes = label.as_bytes();
            if bytes.is_empty() || bytes.len() > 63 {
                return Err(WireError::BadLabel);
            }
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.push(0);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// Lowercased, without trailing dot; empty for the root.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct Query {
    pub id: u16,
    pub flags: u16,
    pub question: Question,
    /// Byte range of the question section in the original message (preserves 0x20 case).
    pub question_raw: std::ops::Range<usize>,
    pub edns: Option<Edns>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    pub udp_size: u16,
    pub do_bit: bool,
}

impl Query {
    pub fn do_bit(&self) -> bool {
        self.edns.map(|e| e.do_bit).unwrap_or(false)
    }

    pub fn rd(&self) -> bool {
        self.flags & FLAG_RD != 0
    }

    /// Largest UDP response the client accepts.
    pub fn max_udp_size(&self) -> usize {
        self.edns.map(|e| e.udp_size.max(512) as usize).unwrap_or(512)
    }
}

pub fn parse_query(buf: &[u8]) -> Result<Query> {
    if buf.len() < HEADER_LEN {
        return Err(WireError::Truncated);
    }
    let id = u16_at(buf, 0)?;
    let flags = u16_at(buf, 2)?;
    if flags & FLAG_QR != 0 {
        return Err(WireError::NotQuery);
    }
    let qd = u16_at(buf, 4)?;
    if qd != 1 {
        return Err(WireError::QuestionCount(qd));
    }
    let an = u16_at(buf, 6)?;
    let ns = u16_at(buf, 8)?;
    let ar = u16_at(buf, 10)?;
    let (name, pos) = read_name(buf, HEADER_LEN)?;
    let qtype = u16_at(buf, pos)?;
    let qclass = u16_at(buf, pos + 2)?;
    let qend = pos + 4;
    let mut cur = qend;
    for _ in 0..(an as usize + ns as usize) {
        cur = skip_rr(buf, cur)?;
    }
    let mut edns = None;
    for _ in 0..ar {
        let rr_start = cur;
        let after_name = skip_name(buf, rr_start)?;
        let rtype = u16_at(buf, after_name)?;
        if rtype == TYPE_OPT {
            let class = u16_at(buf, after_name + 2)?;
            let ttl = u32_at(buf, after_name + 4)?;
            edns = Some(Edns { udp_size: class, do_bit: ttl & 0x8000 != 0 });
        }
        cur = skip_rr(buf, rr_start)?;
    }
    Ok(Query { id, flags, question: Question { name, qtype, qclass }, question_raw: HEADER_LEN..qend, edns })
}

fn skip_rr(buf: &[u8], pos: usize) -> Result<usize> {
    let p = skip_name(buf, pos)?;
    let rdlen = u16_at(buf, p + 8)? as usize;
    let end = p + 10 + rdlen;
    if end > buf.len() {
        return Err(WireError::Truncated);
    }
    Ok(end)
}

/// Builds a standalone query, used by health probes and DNSCrypt certificate fetches.
pub fn build_query(id: u16, name: &str, qtype: u16, rd: bool, edns_udp: Option<u16>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(if rd { FLAG_RD } else { 0 }).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(if edns_udp.is_some() { 1u16 } else { 0 }).to_be_bytes());
    encode_name(name, &mut out)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if let Some(size) = edns_udp {
        push_opt(&mut out, size, false);
    }
    Ok(out)
}

fn push_opt(out: &mut Vec<u8>, udp_size: u16, do_bit: bool) {
    out.push(0); // root name
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_size.to_be_bytes());
    let ttl: u32 = if do_bit { 0x8000 } else { 0 };
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
}

/// Record data for answers we synthesize ourselves (static answers, self-test).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Txt(String),
}

impl std::fmt::Display for RData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RData::A(ip) => write!(f, "A {ip}"),
            RData::Aaaa(ip) => write!(f, "AAAA {ip}"),
            RData::Cname(name) => write!(f, "CNAME {name}"),
            RData::Txt(text) => write!(f, "TXT \"{text}\""),
        }
    }
}

impl RData {
    pub fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => TYPE_A,
            RData::Aaaa(_) => TYPE_AAAA,
            RData::Cname(_) => TYPE_CNAME,
            RData::Txt(_) => TYPE_TXT,
        }
    }

    /// Parses "A 10.0.0.1", "AAAA ::1", "CNAME host.example", "TXT some text", or a bare IP.
    pub fn parse(s: &str) -> std::result::Result<RData, String> {
        let s = s.trim();
        if let Ok(ip) = s.parse::<std::net::IpAddr>() {
            return Ok(match ip {
                std::net::IpAddr::V4(v4) => RData::A(v4),
                std::net::IpAddr::V6(v6) => RData::Aaaa(v6),
            });
        }
        let (kind, rest) = s.split_once(char::is_whitespace).ok_or_else(|| format!("cannot parse answer '{s}'"))?;
        let rest = rest.trim();
        match kind.to_ascii_uppercase().as_str() {
            "A" => rest.parse().map(RData::A).map_err(|_| format!("bad IPv4 address '{rest}'")),
            "AAAA" => rest.parse().map(RData::Aaaa).map_err(|_| format!("bad IPv6 address '{rest}'")),
            "CNAME" => {
                let mut tmp = Vec::new();
                encode_name(rest, &mut tmp).map_err(|_| format!("bad CNAME target '{rest}'"))?;
                Ok(RData::Cname(rest.trim_end_matches('.').to_ascii_lowercase()))
            }
            "TXT" => Ok(RData::Txt(rest.trim_matches('"').to_string())),
            other => Err(format!("unsupported answer type '{other}' (use A, AAAA, CNAME or TXT)")),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            RData::A(ip) => out.extend_from_slice(&ip.octets()),
            RData::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
            RData::Cname(name) => {
                let _ = encode_name(name, out);
            }
            RData::Txt(text) => {
                for chunk in text.as_bytes().chunks(255) {
                    out.push(chunk.len() as u8);
                    out.extend_from_slice(chunk);
                }
                if text.is_empty() {
                    out.push(0);
                }
            }
        }
    }
}

/// Builds a response to `query` (raw bytes + parsed form) with the given rcode and answers.
/// Answer owner names point at the question name via compression.
pub fn build_response(
    raw: &[u8],
    query: &Query,
    rcode: u8,
    answers: &[RData],
    ttl: u32,
    authoritative: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16 * answers.len() + 16);
    out.extend_from_slice(&query.id.to_be_bytes());
    let mut flags = FLAG_QR | FLAG_RA | (query.flags & (OPCODE_MASK | FLAG_RD | FLAG_CD));
    if authoritative {
        flags |= FLAG_AA;
    }
    flags |= rcode as u16 & 0x0f;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(if query.edns.is_some() { 1u16 } else { 0 }).to_be_bytes());
    out.extend_from_slice(&raw[query.question_raw.clone()]);
    for rd in answers {
        out.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
        out.extend_from_slice(&rd.rtype().to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        let len_pos = out.len();
        out.extend_from_slice(&[0, 0]);
        rd.encode(&mut out);
        let rdlen = (out.len() - len_pos - 2) as u16;
        out[len_pos..len_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
    }
    if let Some(edns) = query.edns {
        push_opt(&mut out, 1232, edns.do_bit);
    }
    out
}

/// Returns a header-plus-question copy of `resp` with TC set, for clients whose UDP size is too small.
pub fn truncate_response(resp: &[u8]) -> Option<Vec<u8>> {
    let qend = skip_name(resp, HEADER_LEN).ok()? + 4;
    if qend > resp.len() {
        return None;
    }
    let mut out = resp[..qend].to_vec();
    let flags = u16_at(&out, 2).ok()? | FLAG_TC;
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    for i in [6, 8, 10] {
        out[i] = 0;
        out[i + 1] = 0;
    }
    Some(out)
}

/// What we learn from an upstream response.
#[derive(Debug, Clone, Default)]
pub struct ResponseInfo {
    pub id: u16,
    pub rcode: u8,
    pub truncated: bool,
    pub question: Option<Question>,
    pub answer_count: u16,
    /// Byte offsets of every TTL field outside the OPT pseudo-record.
    pub ttl_offsets: Vec<usize>,
    /// Smallest TTL among answer/authority/additional records (excluding OPT).
    pub min_ttl: Option<u32>,
    /// For negative answers: min(SOA TTL, SOA MINIMUM) from the authority section.
    pub negative_ttl: Option<u32>,
    /// Human-readable answer records, e.g. "A 10.1.1.20".
    pub answers: Vec<String>,
}

pub fn analyze_response(buf: &[u8]) -> Result<ResponseInfo> {
    if buf.len() < HEADER_LEN {
        return Err(WireError::Truncated);
    }
    let flags = u16_at(buf, 2)?;
    let qd = u16_at(buf, 4)?;
    let an = u16_at(buf, 6)?;
    let ns = u16_at(buf, 8)?;
    let ar = u16_at(buf, 10)?;
    let mut info = ResponseInfo {
        id: u16_at(buf, 0)?,
        rcode: (flags & 0x0f) as u8,
        truncated: flags & FLAG_TC != 0,
        answer_count: an,
        ..Default::default()
    };
    let mut cur = HEADER_LEN;
    for i in 0..qd {
        let (name, p) = read_name(buf, cur)?;
        let qtype = u16_at(buf, p)?;
        let qclass = u16_at(buf, p + 2)?;
        if i == 0 {
            info.question = Some(Question { name, qtype, qclass });
        }
        cur = p + 4;
    }
    let sections = [(an, 0u8), (ns, 1u8), (ar, 2u8)];
    for (count, section) in sections {
        for _ in 0..count {
            let p = skip_name(buf, cur)?;
            let rtype = u16_at(buf, p)?;
            let ttl = u32_at(buf, p + 4)?;
            let rdlen = u16_at(buf, p + 8)? as usize;
            let rdata = p + 10;
            if rdata + rdlen > buf.len() {
                return Err(WireError::Truncated);
            }
            if rtype != TYPE_OPT {
                info.ttl_offsets.push(p + 4);
                info.min_ttl = Some(info.min_ttl.map_or(ttl, |m| m.min(ttl)));
            }
            if section == 0 && info.answers.len() < 12 {
                info.answers.push(format_rdata(buf, rtype, rdata, rdlen));
            }
            if section == 1
                && rtype == TYPE_SOA
                && let Ok(p1) = skip_name(buf, rdata)
                && let Ok(p2) = skip_name(buf, p1)
                && let Ok(minimum) = u32_at(buf, p2 + 16)
            {
                let neg = ttl.min(minimum);
                info.negative_ttl = Some(info.negative_ttl.map_or(neg, |m| m.min(neg)));
            }
            cur = rdata + rdlen;
        }
    }
    Ok(info)
}

pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_SOA => "SOA".into(),
        TYPE_PTR => "PTR".into(),
        TYPE_MX => "MX".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_SRV => "SRV".into(),
        TYPE_OPT => "OPT".into(),
        TYPE_SVCB => "SVCB".into(),
        TYPE_HTTPS => "HTTPS".into(),
        TYPE_ANY => "ANY".into(),
        43 => "DS".into(),
        46 => "RRSIG".into(),
        47 => "NSEC".into(),
        48 => "DNSKEY".into(),
        257 => "CAA".into(),
        other => format!("TYPE{other}"),
    }
}

pub fn type_from_name(s: &str) -> Option<u16> {
    let up = s.trim().to_ascii_uppercase();
    let t = match up.as_str() {
        "A" => TYPE_A,
        "NS" => TYPE_NS,
        "CNAME" => TYPE_CNAME,
        "SOA" => TYPE_SOA,
        "PTR" => TYPE_PTR,
        "MX" => TYPE_MX,
        "TXT" => TYPE_TXT,
        "AAAA" => TYPE_AAAA,
        "SRV" => TYPE_SRV,
        "SVCB" => TYPE_SVCB,
        "HTTPS" => TYPE_HTTPS,
        "ANY" => TYPE_ANY,
        "DS" => 43,
        "DNSKEY" => 48,
        "CAA" => 257,
        _ => return up.strip_prefix("TYPE").and_then(|n| n.parse().ok()),
    };
    Some(t)
}

pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        RCODE_NOERROR => "NOERROR",
        RCODE_FORMERR => "FORMERR",
        RCODE_SERVFAIL => "SERVFAIL",
        RCODE_NXDOMAIN => "NXDOMAIN",
        RCODE_NOTIMP => "NOTIMP",
        RCODE_REFUSED => "REFUSED",
        6 => "YXDOMAIN",
        9 => "NOTAUTH",
        _ => "RCODE?",
    }
}

fn format_rdata(buf: &[u8], rtype: u16, pos: usize, len: usize) -> String {
    let data = &buf[pos..pos + len];
    let name_at = |p: usize| read_name(buf, p).map(|(n, _)| if n.is_empty() { ".".to_string() } else { n });
    let body = match rtype {
        TYPE_A if len == 4 => Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        TYPE_AAAA if len == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(data);
            Ipv6Addr::from(o).to_string()
        }
        TYPE_CNAME | TYPE_NS | TYPE_PTR => name_at(pos).unwrap_or_else(|_| "?".into()),
        TYPE_MX if len >= 3 => {
            let pref = u16::from_be_bytes([data[0], data[1]]);
            format!("{pref} {}", name_at(pos + 2).unwrap_or_else(|_| "?".into()))
        }
        TYPE_SRV if len >= 7 => {
            let prio = u16::from_be_bytes([data[0], data[1]]);
            let weight = u16::from_be_bytes([data[2], data[3]]);
            let port = u16::from_be_bytes([data[4], data[5]]);
            format!("{prio} {weight} {port} {}", name_at(pos + 6).unwrap_or_else(|_| "?".into()))
        }
        TYPE_TXT => {
            let mut s = String::new();
            let mut i = 0;
            while i < data.len() {
                let l = data[i] as usize;
                let chunk = data.get(i + 1..i + 1 + l).unwrap_or(&[]);
                if !s.is_empty() {
                    s.push(' ');
                }
                s.push('"');
                s.push_str(&String::from_utf8_lossy(chunk));
                s.push('"');
                i += 1 + l;
            }
            if s.len() > 120 {
                s.truncate(117);
                s.push_str("...");
            }
            s
        }
        TYPE_SOA => name_at(pos).unwrap_or_else(|_| "?".into()),
        _ => format!("({len} bytes)"),
    };
    format!("{} {}", type_name(rtype), body)
}

/// Raw TXT payloads in the answer section (character-strings of each record concatenated).
pub fn txt_records(buf: &[u8]) -> Result<Vec<Vec<u8>>> {
    let qd = u16_at(buf, 4)?;
    let an = u16_at(buf, 6)?;
    let mut cur = HEADER_LEN;
    for _ in 0..qd {
        cur = skip_name(buf, cur)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let p = skip_name(buf, cur)?;
        let rtype = u16_at(buf, p)?;
        let rdlen = u16_at(buf, p + 8)? as usize;
        let rdata = buf.get(p + 10..p + 10 + rdlen).ok_or(WireError::Truncated)?;
        if rtype == TYPE_TXT {
            let mut txt = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let l = rdata[i] as usize;
                txt.extend_from_slice(rdata.get(i + 1..i + 1 + l).ok_or(WireError::Truncated)?);
                i += 1 + l;
            }
            out.push(txt);
        }
        cur = p + 10 + rdlen;
    }
    Ok(out)
}

/// Rewrites every TTL at `offsets` with `f(old)`.
pub fn rewrite_ttls(buf: &mut [u8], offsets: &[usize], f: impl Fn(u32) -> u32) {
    for &off in offsets {
        if let Some(slot) = buf.get_mut(off..off + 4) {
            let old = u32::from_be_bytes([slot[0], slot[1], slot[2], slot[3]]);
            slot.copy_from_slice(&f(old).to_be_bytes());
        }
    }
}

/// True if `resp` answers `q` (same question, ignoring case).
pub fn response_matches(q: &Question, resp: &[u8]) -> bool {
    let Ok(qd) = u16_at(resp, 4) else { return false };
    if qd == 0 {
        // Some servers omit the question on errors (e.g. FORMERR/NOTIMP); accept those.
        return true;
    }
    match read_name(resp, HEADER_LEN) {
        Ok((name, p)) => {
            name == q.name && u16_at(resp, p).ok() == Some(q.qtype) && u16_at(resp, p + 2).ok() == Some(q.qclass)
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip() {
        let q = build_query(0x1234, "Host.Lab.Example", TYPE_A, true, Some(1232)).unwrap();
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.question.name, "host.lab.example");
        assert_eq!(parsed.question.qtype, TYPE_A);
        assert!(parsed.rd());
        assert_eq!(parsed.edns, Some(Edns { udp_size: 1232, do_bit: false }));
    }

    #[test]
    fn root_query() {
        let q = build_query(1, ".", TYPE_NS, true, None).unwrap();
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.question.name, "");
        assert!(parsed.edns.is_none());
    }

    #[test]
    fn synthesized_response_parses() {
        let raw = build_query(7, "a.example", TYPE_A, true, Some(4096)).unwrap();
        let q = parse_query(&raw).unwrap();
        let resp = build_response(
            &raw,
            &q,
            RCODE_NOERROR,
            &[RData::A("10.0.0.1".parse().unwrap()), RData::Cname("b.example".into())],
            60,
            true,
        );
        let info = analyze_response(&resp).unwrap();
        assert_eq!(info.id, 7);
        assert_eq!(info.rcode, RCODE_NOERROR);
        assert_eq!(info.answer_count, 2);
        assert_eq!(info.min_ttl, Some(60));
        assert_eq!(info.answers, vec!["A 10.0.0.1", "CNAME b.example"]);
        assert_eq!(info.ttl_offsets.len(), 2);
        assert!(response_matches(&q.question, &resp));
    }

    #[test]
    fn ttl_rewrite_and_truncate() {
        let raw = build_query(9, "x.example", TYPE_TXT, false, None).unwrap();
        let q = parse_query(&raw).unwrap();
        let mut resp = build_response(&raw, &q, RCODE_NOERROR, &[RData::Txt("hello".into())], 300, false);
        let info = analyze_response(&resp).unwrap();
        rewrite_ttls(&mut resp, &info.ttl_offsets, |t| t - 100);
        assert_eq!(analyze_response(&resp).unwrap().min_ttl, Some(200));
        let tc = truncate_response(&resp).unwrap();
        assert!(is_truncated(&tc));
        assert_eq!(analyze_response(&tc).unwrap().answer_count, 0);
    }

    #[test]
    fn compression_loop_detected() {
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[0xc0, 12]);
        assert_eq!(read_name(&buf, 12), Err(WireError::PointerLoop));
    }

    #[test]
    fn rdata_parse() {
        assert_eq!(RData::parse("10.0.10.53").unwrap(), RData::A("10.0.10.53".parse().unwrap()));
        assert_eq!(RData::parse("aaaa ::1").unwrap(), RData::Aaaa("::1".parse().unwrap()));
        assert_eq!(RData::parse("CNAME Foo.Example.").unwrap(), RData::Cname("foo.example".into()));
        assert!(RData::parse("MX 10 mail").is_err());
    }
}
