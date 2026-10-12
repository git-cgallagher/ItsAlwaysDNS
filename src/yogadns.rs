//! Import a YogaDNS profile (`%APPDATA%\YogaDNS\Configuration.xml`) as an ItsAlwaysDNS config.
//! The schema follows the documented observations in
//! docs/clean-room/yogadns-behavior-observations.md §7.1.

use std::collections::HashMap;
use std::path::Path;

use crate::config::{Action, BlockMode, Config, PoolConfig, RuleCondition, RuleConfig, ServerConfig, Strategy};
use crate::rules::split_patterns;

#[derive(Debug, Clone, Default)]
struct Element {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Element>,
}

impl Element {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    fn flag(&self, key: &str) -> Option<bool> {
        self.attr(key).map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    }
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let ent = &tail[1..end];
        let decoded = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// A small XML reader for the flat, attribute-only YogaDNS profile format.
fn parse_xml(text: &str) -> Result<Element, String> {
    let mut stack: Vec<Element> = vec![Element { name: "#document".into(), ..Default::default() }];
    let mut rest = text.trim_start_matches('\u{feff}');
    while let Some(lt) = rest.find('<') {
        rest = &rest[lt..];
        if rest.starts_with("<?") {
            rest = &rest[rest.find("?>").ok_or("unterminated <?")? + 2..];
        } else if rest.starts_with("<!--") {
            rest = &rest[rest.find("-->").ok_or("unterminated comment")? + 3..];
        } else if rest.starts_with("<!") {
            rest = &rest[rest.find('>').ok_or("unterminated <!")? + 1..];
        } else if rest.starts_with("</") {
            let end = rest.find('>').ok_or("unterminated closing tag")?;
            let name = rest[2..end].trim();
            let el = stack.pop().ok_or("unbalanced XML")?;
            if el.name != name {
                return Err(format!("expected </{}>, found </{name}>", el.name));
            }
            stack.last_mut().ok_or("unbalanced XML")?.children.push(el);
            rest = &rest[end + 1..];
        } else {
            // Opening or self-closing tag; attribute values may contain '>' only when quoted.
            let mut i = 1;
            let bytes = rest.as_bytes();
            let mut quote: Option<u8> = None;
            while i < bytes.len() {
                match (quote, bytes[i]) {
                    (None, b'"') | (None, b'\'') => quote = Some(bytes[i]),
                    (Some(q), c) if c == q => quote = None,
                    (None, b'>') => break,
                    _ => {}
                }
                i += 1;
            }
            if i >= bytes.len() {
                return Err("unterminated tag".into());
            }
            let inner = &rest[1..i];
            let self_closing = inner.trim_end().ends_with('/');
            let inner = inner.trim_end().trim_end_matches('/');
            let name_end = inner.find(|c: char| c.is_whitespace()).unwrap_or(inner.len());
            let mut el = Element { name: inner[..name_end].to_string(), ..Default::default() };
            let mut a = inner[name_end..].trim();
            while !a.is_empty() {
                let eq = a.find('=').ok_or_else(|| format!("bad attribute in <{}>", el.name))?;
                let key = a[..eq].trim().to_string();
                let after = a[eq + 1..].trim_start();
                let q = after.chars().next().ok_or("missing attribute value")?;
                if q != '"' && q != '\'' {
                    return Err(format!("unquoted attribute '{key}'"));
                }
                let close = after[1..].find(q).ok_or("unterminated attribute value")? + 1;
                el.attrs.push((key, decode_entities(&after[1..close])));
                a = after[close + 1..].trim_start();
            }
            if self_closing {
                stack.last_mut().ok_or("unbalanced XML")?.children.push(el);
            } else {
                stack.push(el);
            }
            rest = &rest[i + 1..];
        }
    }
    if stack.len() != 1 {
        return Err("unclosed elements at end of file".into());
    }
    stack.pop().unwrap().children.into_iter().next().ok_or_else(|| "empty document".into())
}

pub struct Imported {
    pub config: Config,
    /// Things the user should know or fix by hand.
    pub notes: Vec<String>,
}

fn unique_name(wanted: &str, taken: &mut Vec<String>) -> String {
    let base: String = wanted.trim().chars().map(|c| if c == '"' { '\'' } else { c }).collect();
    let base = if base.is_empty() { "server".to_string() } else { base };
    let mut name = base.clone();
    let mut n = 2;
    while taken.iter().any(|t| t.eq_ignore_ascii_case(&name))
        || matches!(name.to_ascii_lowercase().as_str(), "system" | "default" | "block")
    {
        name = format!("{base}-{n}");
        n += 1;
    }
    taken.push(name.clone());
    name
}

fn server_address(s: &Element) -> Option<String> {
    if let Some(stamp) = s.attrs.iter().map(|(_, v)| v).find(|v| v.starts_with("sdns://")) {
        return Some(stamp.clone());
    }
    let proto = s.attr("protocol").unwrap_or("plain").to_ascii_lowercase();
    let ip = s.attr("ip").filter(|v| !v.is_empty());
    let port = s.attr("port").and_then(|p| p.parse::<u16>().ok());
    let host_port = |default: u16| {
        ip.map(|ip| {
            let ip = if ip.contains(':') && !ip.starts_with('[') { format!("[{ip}]") } else { ip.to_string() };
            match port {
                Some(p) if p != default => format!("{ip}:{p}"),
                _ => ip,
            }
        })
    };
    match proto.as_str() {
        "plain" => {
            let hp = host_port(53)?;
            Some(if s.flag("plain_use_tcp") == Some(true) { format!("tcp://{hp}") } else { hp })
        }
        p if p.contains("https") || p.contains("doh") => s.attr("url").map(str::to_string),
        p if p.contains("tls") || p == "dot" => {
            s.attr("hostname").map(|h| format!("tls://{h}")).or_else(|| host_port(853).map(|h| format!("tls://{h}")))
        }
        p if p.contains("quic") || p == "doq" => {
            s.attr("hostname").map(|h| format!("quic://{h}")).or_else(|| host_port(853).map(|h| format!("quic://{h}")))
        }
        _ => None,
    }
}

/// Converts a YogaDNS profile. `profile_dir` is where its imported hosts files live.
pub fn import(xml: &str, profile_dir: Option<&Path>) -> Result<Imported, String> {
    import_into(xml, profile_dir, Config::default())
}

/// Like [`import`], but keeps everything in `base` that a YogaDNS profile does not describe
/// (listen/API/log/browser/interception mode); servers, pools and rules are replaced.
pub fn import_into(xml: &str, profile_dir: Option<&Path>, base: Config) -> Result<Imported, String> {
    let root = parse_xml(xml)?;
    if !root.name.eq_ignore_ascii_case("YogaDnsProfile") {
        return Err(format!("not a YogaDNS profile (root element <{}>)", root.name));
    }
    let mut cfg = Config { servers: Vec::new(), pools: Vec::new(), rules: Vec::new(), ..base };
    let mut notes = Vec::new();
    let mut taken = Vec::new();
    // Servers and pools share one id space.
    let mut by_id: HashMap<String, String> = HashMap::new();

    for s in root.children.iter().filter(|e| e.name == "DnsServer") {
        let raw_name = s.attr("name").unwrap_or("server");
        let proto = s.attr("protocol").unwrap_or("plain").to_ascii_lowercase();
        if proto.contains("relay") {
            notes.push(format!("relay '{raw_name}': add it to a DNSCrypt server's `relays` list"));
            continue;
        }
        let Some(address) = server_address(s) else {
            notes.push(format!("server '{raw_name}' ({proto}) could not be converted; add it by hand"));
            continue;
        };
        let name = unique_name(raw_name, &mut taken);
        if let Some(id) = s.attr("id") {
            by_id.insert(id.to_string(), name.clone());
        }
        cfg.servers.push(ServerConfig { name, address, ..Default::default() });
    }

    let mut min_recheck: Option<u64> = None;
    for p in root.children.iter().filter(|e| e.name == "DnsPool") {
        let name = unique_name(p.attr("name").unwrap_or("pool"), &mut taken);
        let members: Vec<String> =
            p.children.iter().filter_map(|m| m.attr("id")).filter_map(|id| by_id.get(id).cloned()).collect();
        if members.is_empty() {
            notes.push(format!("pool '{name}' has no convertible members; skipped"));
            continue;
        }
        let strategy = match p.attr("type") {
            Some("balancing") => Strategy::Random,
            _ => {
                if let Some(s) = p.attr("redundancy_recheck_delay").and_then(|v| v.parse::<u64>().ok()) {
                    min_recheck = Some(min_recheck.map_or(s, |m| m.min(s)));
                }
                Strategy::Fastest
            }
        };
        if let Some(id) = p.attr("id") {
            by_id.insert(id.to_string(), name.clone());
        }
        cfg.pools.push(PoolConfig { name, servers: members, strategy, description: None });
    }
    if let Some(secs) = min_recheck {
        cfg.health.interval_secs = secs.clamp(5, 3600);
    }

    if let Some(settings) = root.children.iter().find(|e| e.name == "Settings") {
        if let Some(v) = settings.flag("ignore_rule_if_interface_down") {
            cfg.defaults.skip_rules_when_interface_down = v;
        }
        if let Some(v) = settings.flag("clearDnsCache") {
            cfg.interception.flush_os_cache = v;
        }
        let ttl = |k: &str| settings.attr(k).and_then(|v| v.parse::<u64>().ok());
        cfg.defaults.ttl_min = ttl("ttlMin").unwrap_or(0).min(u32::MAX as u64) as u32;
        cfg.defaults.ttl_max = match ttl("ttlMax") {
            Some(v) if v < 2_147_483_647 => v as u32,
            _ => 0,
        };
        if settings.flag("blockTcpPort53") == Some(true) {
            notes.push("blockTcpPort53: not needed; ItsAlwaysDNS applies the rules to DNS over TCP too".into());
        }
    }

    let target_of = |r: &Element| -> Option<String> {
        match r.attr("action_id") {
            Some("0") | None => Some("default".into()),
            Some(id) => by_id.get(id).cloned(),
        }
    };

    for r in root.children.iter().filter(|e| e.name == "Rule") {
        let name = r.attr("name").unwrap_or("").to_string();
        let action = r.attr("action").unwrap_or("bypass");
        let is_default = name == "Default" && r.attr("hostnames").map(str::trim) == Some("*");
        let block_mode = if r.flag("block_return_zero_ip") == Some(false) { BlockMode::Drop } else { BlockMode::Zero };
        if is_default {
            cfg.defaults.fallback = match action {
                "bypass" => "system".into(),
                "block" => {
                    cfg.defaults.block_mode = block_mode;
                    "block".into()
                }
                _ => target_of(r).unwrap_or_else(|| {
                    notes.push("Default rule target not found; using system".into());
                    "system".into()
                }),
            };
            continue;
        }
        let mut domains = Vec::new();
        let mut domain_files = Vec::new();
        for m in split_patterns(r.attr("hostnames").unwrap_or("")) {
            if let Some(file) = m.strip_prefix("file://") {
                let path = profile_dir.map(|d| d.join(file)).unwrap_or_else(|| file.into());
                notes.push(format!(
                    "rule '{name}': hosts file {} — copy it next to the ItsAlwaysDNS config and fix the path",
                    path.display()
                ));
                domain_files.push(path);
            } else if m.starts_with('.') || m.ends_with('.') {
                notes.push(format!("rule '{name}': mask '{m}' never matches in YogaDNS; dropped"));
            } else if m.contains('*') || m.contains('?') {
                domains.push(m.to_string());
            } else {
                // YogaDNS matches a bare name exactly; ItsAlwaysDNS needs '=' for that.
                domains.push(format!("={m}"));
            }
        }
        if domains.is_empty() && domain_files.is_empty() {
            notes.push(format!("rule '{name}': no usable hostnames; skipped"));
            continue;
        }
        let mut rule = RuleConfig {
            name: (!name.is_empty()).then(|| name.clone()),
            domains,
            domain_files,
            enabled: r.flag("enabled") != Some(false),
            reject_unsigned: r.flag("dnssec_reject_unsigned") == Some(true),
            ..Default::default()
        };
        if r.flag("dnssec_local_validation") == Some(true) {
            notes.push(format!(
                "rule '{name}': local DNSSEC validation is not supported; using reject_unsigned (upstream AD bit)"
            ));
            rule.reject_unsigned = true;
        }
        match action {
            "bypass" => rule.action = Action::System,
            "block" => {
                rule.action = Action::Block;
                rule.block_mode = Some(block_mode);
            }
            "process_server" | "process_pool" => {
                rule.action = Action::Forward;
                match target_of(r) {
                    Some(t) => rule.target = Some(t),
                    None => {
                        notes.push(format!("rule '{name}': its server/pool could not be converted; rule disabled"));
                        rule.target = Some("default".into());
                        rule.enabled = false;
                    }
                }
            }
            other => {
                notes.push(format!("rule '{name}': unknown action '{other}'; skipped"));
                continue;
            }
        }
        let id = r.attr("interface_id").unwrap_or("");
        if !id.is_empty() {
            match r.attr("interface_id_type").unwrap_or("id") {
                "name" => rule.interface = Some(id.to_string()),
                "ssid" => {
                    rule.when = RuleCondition { ssid: Some(id.to_string()), ..Default::default() };
                    notes.push(format!(
                        "rule '{name}': YogaDNS also binds to the Wi-Fi adapter; set `interface` if needed"
                    ));
                }
                "dns_suffix" => {
                    rule.when = RuleCondition { dns_suffix: Some(id.to_string()), ..Default::default() };
                    notes.push(format!(
                        "rule '{name}': YogaDNS also binds to that connection; set `interface` if needed"
                    ));
                }
                _ => {
                    let adapter = r.attr("interface_name").filter(|n| !n.is_empty()).unwrap_or(id);
                    rule.interface = Some(adapter.to_string());
                    notes.push(format!("rule '{name}': bound to Windows adapter '{adapter}'; on macOS use a name like en0 or a glob in `when.interface`"));
                }
            }
        }
        cfg.rules.push(rule);
    }

    let errors = cfg.validate();
    if !errors.is_empty() {
        notes.extend(errors.into_iter().map(|e| format!("needs attention: {e}")));
    }
    Ok(Imported { config: cfg, notes })
}

/// The imported config as TOML with the notes as a header comment.
pub fn render(imported: &Imported) -> String {
    let mut s = String::from("# Imported from a YogaDNS profile by `itsalwaysdns import-yogadns`.\n");
    if !imported.notes.is_empty() {
        s.push_str("#\n# Review:\n");
        for n in &imported.notes {
            s.push_str(&format!("#  - {}\n", n.replace('\n', " ")));
        }
    }
    s.push('\n');
    s.push_str(&imported.config.to_toml());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<YogaDnsProfile file_format="3" product_id="1" product_min_version="100">
  <Settings ignore_rule_if_interface_down="0" blockTcpPort53="1" clearDnsCache="1" ttlMin="0" ttlMax="2147483647">
    <DnsChecker testTarget="iana.org" testsPerTime="15" importUrls="https://example.invalid/list.md" />
  </Settings>
  <Rule name="Lab" enabled="1" dnssec_local_validation="0" dnssec_reject_unsigned="0" hostnames="*.lab.example;&#13;&#10;db.staging.example" action="process_server" action_id="1000" interface_id="" interface_id_type="id" interface_name="" />
  <Rule name="Pool rule" enabled="1" hostnames="api-*.example" action="process_pool" action_id="1002" interface_id="" interface_id_type="id" interface_name="" />
  <Rule name="Via VPN" enabled="0" hostnames="corp.example" action="process_server" action_id="0" interface_id="{0000-GUID}" interface_id_type="id" interface_name="PANGP Virtual Ethernet Adapter" />
  <Rule name="Office only" enabled="1" hostnames="printer.office" action="process_server" action_id="1000" interface_id="Office Wi-Fi" interface_id_type="ssid" interface_name="" />
  <Rule name="Ads" enabled="1" block_return_zero_ip="0" hostnames="ads.example;.bad.example" action="block" action_id="0" interface_id="" interface_id_type="id" interface_name="" />
  <Rule name="Default" enabled="1" hostnames="*" action="bypass" action_id="0" interface_id="" interface_id_type="id" interface_name="" />
  <DnsPool id="1002" name="Stage" type="redundancy" redundancy_test_host="iana.org" redundancy_recheck_delay="15"><DnsServer id="1000" /><DnsServer id="1001" /></DnsPool>
  <DnsServer id="1000" name="Lab &amp; Co" port="53" protocol="plain" af="2" ip="10.0.10.53" plain_use_tcp="0" />
  <DnsServer id="1001" name="Staging" port="5353" protocol="plain" af="2" ip="10.0.20.53" plain_use_tcp="1" />
</YogaDnsProfile>"#;

    #[test]
    fn imports_documented_profile_shape() {
        let imp = import(PROFILE, None).unwrap();
        let c = &imp.config;
        assert_eq!(c.servers[0].name, "Lab & Co");
        assert_eq!(c.servers[0].address, "10.0.10.53");
        assert_eq!(c.servers[1].address, "tcp://10.0.20.53:5353");
        assert_eq!(c.pools[0].strategy, Strategy::Fastest);
        assert_eq!(c.pools[0].servers, vec!["Lab & Co", "Staging"]);
        assert_eq!(c.health.interval_secs, 15);
        assert!(!c.defaults.skip_rules_when_interface_down);
        assert_eq!(c.defaults.ttl_max, 0);
        assert_eq!(c.defaults.fallback, "system");
        assert_eq!(c.rules[0].domains, vec!["*.lab.example", "=db.staging.example"]);
        assert_eq!(c.rules[0].target.as_deref(), Some("Lab & Co"));
        assert_eq!(c.rules[1].target.as_deref(), Some("Stage"));
        assert_eq!(c.rules[2].target.as_deref(), Some("default"));
        assert_eq!(c.rules[2].interface.as_deref(), Some("PANGP Virtual Ethernet Adapter"));
        assert!(!c.rules[2].enabled);
        assert_eq!(c.rules[3].when.ssid.as_deref(), Some("Office Wi-Fi"));
        assert_eq!(c.rules[4].block_mode, Some(BlockMode::Drop));
        assert_eq!(c.rules[4].domains, vec!["=ads.example"]);
        assert!(imp.notes.iter().any(|n| n.contains(".bad.example")));
        // The rendered TOML is a valid ItsAlwaysDNS config.
        let parsed = Config::parse(&render(&imp)).unwrap();
        assert_eq!(parsed.rules.len(), 5);
    }

    #[test]
    fn rejects_other_xml() {
        assert!(import("<root/>", None).is_err());
        assert!(import("<YogaDnsProfile><Rule></YogaDnsProfile>", None).is_err());
    }
}
