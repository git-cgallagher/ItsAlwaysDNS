//! Public resolver lists (the dnscrypt-resolvers markdown format: `## name`, description lines,
//! one or more `sdns://` stamps) → `[[server]]` config entries.

use crate::upstream::address::ServerAddress;
use crate::upstream::stamp::Stamp;

#[derive(Debug, Clone, PartialEq)]
pub struct ListedResolver {
    pub name: String,
    pub description: String,
    pub stamps: Vec<String>,
}

pub fn parse_list(text: &str) -> Vec<ListedResolver> {
    let mut out: Vec<ListedResolver> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(name) = t.strip_prefix("## ") {
            out.push(ListedResolver { name: name.trim().to_string(), description: String::new(), stamps: vec![] });
        } else if let Some(cur) = out.last_mut() {
            if t.starts_with("sdns://") {
                cur.stamps.push(t.to_string());
            } else if !t.is_empty() && cur.stamps.is_empty() && cur.description.len() < 300 {
                if !cur.description.is_empty() {
                    cur.description.push(' ');
                }
                cur.description.push_str(t);
            }
        }
    }
    out.retain(|r| !r.stamps.is_empty());
    out
}

/// Renders supported resolvers as `[[server]]` TOML blocks (unsupported stamp kinds are skipped).
pub fn to_toml(list: &[ListedResolver], filter: Option<&str>) -> (String, usize) {
    let mut s = String::new();
    let mut n = 0;
    let filter = filter.map(|f| f.to_ascii_lowercase());
    for r in list {
        if filter.as_ref().is_some_and(|f| {
            !r.name.to_ascii_lowercase().contains(f) && !r.description.to_ascii_lowercase().contains(f)
        }) {
            continue;
        }
        let Some(stamp) =
            r.stamps.iter().find(|st| Stamp::parse(st).ok().is_some_and(|p| ServerAddress::from_stamp(&p).is_ok()))
        else {
            continue;
        };
        let proto = Stamp::parse(stamp).map(|p| p.protocol_name()).unwrap_or("?");
        let desc: String = r.description.chars().take(120).collect::<String>().replace('"', "'");
        s.push_str(&format!(
            "[[server]]\nname = \"{}\"\naddress = \"{}\"\ndescription = \"{} — {}\"\n\n",
            r.name.replace('"', ""),
            stamp,
            proto,
            desc
        ));
        n += 1;
    }
    (s, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_renders() {
        let doh = Stamp::Doh {
            props: 0,
            addr: "1.1.1.1".into(),
            hashes: vec![],
            hostname: "cloudflare-dns.com".into(),
            path: "/dns-query".into(),
            bootstrap: vec![],
        }
        .encode();
        let relay = Stamp::DnsCryptRelay { addr: "1.2.3.4:443".into() }.encode();
        let md = format!(
            "# Title\n\nintro\n\n## cloudflare\n\nFast \"public\" resolver\n\n{doh}\n\n## some-relay\n\nrelay only\n\n{relay}\n\n## empty\n\nno stamp\n"
        );
        let list = parse_list(&md);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].description, "Fast \"public\" resolver");
        let (toml_text, n) = to_toml(&list, None);
        assert_eq!(n, 1, "relays are not usable servers");
        let cfg = crate::config::Config::parse(&toml_text).unwrap();
        assert_eq!(cfg.servers[0].name, "cloudflare");
        assert_eq!(to_toml(&list, Some("nothing-matches")).1, 0);
    }
}
