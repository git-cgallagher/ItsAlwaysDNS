//! Safety guards against DNS loops.
//!
//! A system-wide DNS proxy (GlobalProtect's network extension with Prisma Access, for example)
//! can capture *every* port-53 flow on the machine, the daemon's own upstream queries included,
//! and re-send them from its own process. In pf mode those re-sent packets are redirected back to
//! the daemon, which forwards them again: an amplifying loop that exhausts file descriptors and
//! takes all DNS down. These guards detect that situation and fail open:
//!
//! - [`hijack_probe`]: a query to a documentation address where no DNS server can exist
//!   (RFC 5737 TEST-NET-2). Any answer means something on this machine intercepts port 53.
//! - [`InFlight`]: caps identical and total outstanding upstream queries, so a loop that slips
//!   through cannot run away.
//! - [`Suspension`]: lets the daemon drop its capture layer (pf) for a while, with a reason.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use parking_lot::Mutex;

use crate::dns;
use crate::querylog::now_ms;
use crate::upstream::Upstream;

/// RFC 5737 TEST-NET-2: never routed on the Internet, so no DNS server answers here.
pub const HIJACK_PROBE_TARGET: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 53));
/// Probe names end in this suffix; the engine refuses them at once if they come back to it.
pub const HIJACK_SUFFIX: &str = "hijack-probe.itsalwaysdns.internal";
/// Outstanding upstream queries allowed for one (name, type) before new ones are refused.
pub const MAX_SAME_QUESTION: u32 = 8;
/// Outstanding upstream queries allowed in total.
pub const MAX_TOTAL: u32 = 512;

fn probe_name() -> String {
    let mut nonce = [0u8; 6];
    rand::fill(&mut nonce);
    format!("{}.{HIJACK_SUFFIX}", hex::encode(nonce))
}

pub fn is_probe_name(name: &str) -> bool {
    name == HIJACK_SUFFIX || name.ends_with(&format!(".{HIJACK_SUFFIX}"))
}

fn describe(target: SocketAddr, resp: &[u8]) -> String {
    let rcode = dns::rcode(resp).map(dns::rcode_name).unwrap_or("?");
    format!(
        "a DNS query to {target}, where no DNS server exists, was answered ({rcode}): another program (a VPN DNS proxy?) intercepts all port-53 traffic, including ItsAlwaysDNS's own upstream queries"
    )
}

/// Sends one query to `target` the way the daemon sends upstream queries (from a reserved source
/// port when pf is active). Some(explanation) if anything answered.
pub async fn hijack_probe(target: SocketAddr, timeout: Duration) -> Option<String> {
    let name = probe_name();
    let raw = dns::build_query(rand::random(), &name, dns::TYPE_A, true, None).ok()?;
    let q = dns::parse_query(&raw).ok()?.question;
    let up = Upstream::plain("hijack-probe", target, timeout);
    match up.exchange(&raw, &q, None).await {
        Ok(resp) => Some(describe(target, &resp)),
        Err(_) => None,
    }
}

/// Blocking variant for `doctor` (no runtime, no reserved ports).
pub fn hijack_probe_blocking(target: SocketAddr, timeout: Duration) -> Option<String> {
    let name = probe_name();
    let id: u16 = rand::random();
    let raw = dns::build_query(id, &name, dns::TYPE_A, true, None).ok()?;
    let bind: SocketAddr = if target.is_ipv4() { "0.0.0.0:0".parse().ok()? } else { "[::]:0".parse().ok()? };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.connect(target).ok()?;
    sock.send(&raw).ok()?;
    let mut buf = [0u8; 4096];
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        match sock.recv(&mut buf) {
            Ok(n) if dns::id(&buf[..n]) == Some(id) => return Some(describe(target, &buf[..n])),
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Outstanding count per (lowercased name, qtype), plus the total.
type Counts = (HashMap<(String, u16), u32>, u32);

/// Counts outstanding upstream queries.
#[derive(Default)]
pub struct InFlight {
    inner: Mutex<Counts>,
}

pub struct InFlightGuard<'a> {
    owner: &'a InFlight,
    key: (String, u16),
}

impl InFlight {
    /// Registers one upstream query, or says why it must be refused.
    pub fn enter(&self, name: &str, qtype: u16) -> Result<InFlightGuard<'_>, String> {
        let key = (name.to_ascii_lowercase(), qtype);
        let mut g = self.inner.lock();
        if g.1 >= MAX_TOTAL {
            return Err(format!("{MAX_TOTAL} upstream queries already outstanding (DNS loop?)"));
        }
        let n = g.0.entry(key.clone()).or_insert(0);
        if *n >= MAX_SAME_QUESTION {
            return Err(format!("{MAX_SAME_QUESTION} identical queries already outstanding (DNS loop?)"));
        }
        *n += 1;
        g.1 += 1;
        Ok(InFlightGuard { owner: self, key })
    }

    pub fn total(&self) -> u32 {
        self.inner.lock().1
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.owner.inner.lock();
        g.1 = g.1.saturating_sub(1);
        if let Some(n) = g.0.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                g.0.remove(&self.key);
            }
        }
    }
}

/// "Capture layers off until T, because R." Re-suspending while suspended keeps the later end.
#[derive(Default)]
pub struct Suspension {
    inner: Mutex<Option<(u64, String)>>,
}

impl Suspension {
    pub fn suspend(&self, for_ms: u64, reason: impl Into<String>) {
        let until = now_ms() + for_ms;
        let mut g = self.inner.lock();
        let until = g.as_ref().map_or(until, |(u, _)| (*u).max(until));
        *g = Some((until, reason.into()));
    }

    pub fn clear(&self) {
        *self.inner.lock() = None;
    }

    /// The reason, while suspended (an expired suspension is cleared).
    pub fn active(&self) -> Option<String> {
        let mut g = self.inner.lock();
        match g.as_ref() {
            Some((until, _)) if now_ms() >= *until => {
                *g = None;
                None
            }
            Some((_, reason)) => Some(reason.clone()),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflight_caps_identical_and_total() {
        let f = InFlight::default();
        let held: Vec<_> = (0..MAX_SAME_QUESTION).map(|_| f.enter("A.lab.example", 1).unwrap()).collect();
        assert!(f.enter("a.lab.example", 1).is_err(), "identical question must be capped (case-insensitive)");
        assert!(f.enter("a.lab.example", 28).is_ok(), "another type is a different question");
        drop(held);
        assert_eq!(f.total(), 0);
        assert!(f.enter("a.lab.example", 1).is_ok());
        let many: Vec<_> = (0..MAX_TOTAL).map(|i| f.enter(&format!("h{i}.example"), 1).unwrap()).collect();
        assert!(f.enter("one-more.example", 1).is_err());
        drop(many);
    }

    #[test]
    fn suspension_expires_and_keeps_later_end() {
        let s = Suspension::default();
        assert!(s.active().is_none());
        s.suspend(60_000, "first");
        s.suspend(0, "second");
        assert_eq!(s.active().as_deref(), Some("second"));
        s.clear();
        assert!(s.active().is_none());
        s.suspend(0, "expired");
        std::thread::sleep(Duration::from_millis(5));
        assert!(s.active().is_none());
    }

    #[test]
    fn probe_names() {
        assert!(is_probe_name(&probe_name()));
        assert!(!is_probe_name("hijack-probe.example"));
    }

    #[tokio::test]
    async fn probe_detects_an_interceptor_and_not_silence() {
        // An "interceptor": answers anything sent to it.
        let hijacker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = hijacker.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = hijacker.recv_from(&mut buf).await {
                let q = dns::parse_query(&buf[..n]).unwrap();
                let r = dns::build_response(&buf[..n], &q, dns::RCODE_NXDOMAIN, &[], 0, false);
                let _ = hijacker.send_to(&r, peer).await;
            }
        });
        let found = hijack_probe(target, Duration::from_millis(800)).await;
        assert!(found.is_some_and(|d| d.contains("NXDOMAIN")));
        let t2 = target;
        let found =
            tokio::task::spawn_blocking(move || hijack_probe_blocking(t2, Duration::from_millis(800))).await.unwrap();
        assert!(found.is_some());

        // Silence: a bound socket that never answers.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = silent.local_addr().unwrap();
        assert!(hijack_probe(target, Duration::from_millis(300)).await.is_none());
        assert!(hijack_probe_blocking(target, Duration::from_millis(300)).is_none());
    }
}
