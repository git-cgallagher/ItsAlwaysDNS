//! pf anchor rules for macOS pf mode. Pure text generation, compiled everywhere for testing.

use std::fmt::Write as _;

use super::InterceptPlan;

pub const ANCHOR: &str = "com.apple/itsalwaysdns";

fn valid_ifname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.chars().all(|c| c.is_ascii_alphanumeric())
}

/// The anchor contents for `plan`: rdr everything bound for port 53 to the daemon, exempt the
/// daemon's own upstream source ports, and route every other outbound DNS packet via lo0.
pub fn render_rules(plan: &InterceptPlan) -> anyhow::Result<String> {
    let v4 = plan
        .listen_v4()
        .ok_or_else(|| anyhow::anyhow!("pf mode needs an IPv4 listener (127.0.0.1:<port>) in [listen]"))?;
    if !v4.ip().is_loopback() {
        anyhow::bail!("pf mode needs the IPv4 listener on 127.0.0.1, not {v4}");
    }
    if v4.port() == 53 {
        anyhow::bail!("pf mode redirects port 53, so the listener must use another port (e.g. 127.0.0.1:53535)");
    }
    let v6 = if plan.ipv6 { plan.listen_v6().filter(|a| a.ip().is_loopback() && a.port() != 53) } else { None };
    let (lo, hi) = (plan.source_ports.start, plan.source_ports.end);
    let mut r = String::new();
    let _ = writeln!(r, "# ItsAlwaysDNS: generated, do not edit. Remove with `sudo itsalwaysdns panic`.");
    let _ = writeln!(
        r,
        "rdr pass on lo0 inet proto {{ udp tcp }} from any to ! 127.0.0.0/8 port 53 -> 127.0.0.1 port {}",
        v4.port()
    );
    if let Some(v6) = v6 {
        let _ = writeln!(
            r,
            "rdr pass on lo0 inet6 proto {{ udp tcp }} from any to ! ::1 port 53 -> ::1 port {}",
            v6.port()
        );
    }
    let _ = writeln!(r, "pass out quick proto {{ udp tcp }} from any port {lo}:{hi} to any port 53 keep state");
    for ifname in &plan.skip_interfaces {
        if !valid_ifname(ifname) {
            anyhow::bail!("skip_interfaces: '{ifname}' is not a valid interface name");
        }
        let _ = writeln!(r, "pass out quick on {ifname} proto {{ udp tcp }} to any port 53 keep state");
    }
    let _ = writeln!(
        r,
        "pass out quick on ! lo0 route-to lo0 inet proto {{ udp tcp }} from any to ! 127.0.0.0/8 port 53 keep state"
    );
    if v6.is_some() {
        let _ = writeln!(
            r,
            "pass out quick on ! lo0 route-to lo0 inet6 proto {{ udp tcp }} from any to ! ::1 port 53 keep state"
        );
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PortRange;

    fn plan(listen: &[&str]) -> InterceptPlan {
        InterceptPlan {
            listen: listen.iter().map(|s| s.parse().unwrap()).collect(),
            domains: vec![],
            full_capture: false,
            source_ports: PortRange { start: 30000, end: 30999 },
            ipv6: true,
            skip_interfaces: vec!["bridge100".into()],
        }
    }

    #[test]
    fn rules_cover_v4_v6_and_exemptions() {
        let r = render_rules(&plan(&["127.0.0.1:53535", "[::1]:53535"])).unwrap();
        let lines: Vec<&str> = r.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            lines[0],
            "rdr pass on lo0 inet proto { udp tcp } from any to ! 127.0.0.0/8 port 53 -> 127.0.0.1 port 53535"
        );
        assert!(lines[1].starts_with("rdr pass on lo0 inet6"));
        // Translation rules first, then filter rules; every filter rule is quick.
        assert!(lines[2..].iter().all(|l| l.starts_with("pass out quick")));
        assert!(r.contains("from any port 30000:30999 to any port 53"));
        assert!(r.contains("pass out quick on bridge100"));
        let exempt = r.find("port 30000:30999").unwrap();
        let steal = r.find("route-to lo0 inet ").unwrap();
        assert!(exempt < steal, "our own sockets must be exempted before the route-to rule");
    }

    #[test]
    fn rejects_bad_plans() {
        assert!(render_rules(&plan(&["127.0.0.1:53"])).is_err());
        assert!(render_rules(&plan(&["[::1]:53535"])).is_err());
        let mut p = plan(&["127.0.0.1:53535"]);
        p.skip_interfaces = vec!["en0; pass all".into()];
        assert!(render_rules(&p).is_err());
        p.skip_interfaces.clear();
        p.ipv6 = false;
        assert!(!render_rules(&p).unwrap().contains("inet6"));
    }
}
