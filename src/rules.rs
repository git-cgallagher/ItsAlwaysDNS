//! Domain pattern matching. Rules are evaluated in order; the first matching, enabled,
//! active rule whose type filter accepts the query wins.

use std::collections::HashMap;

use regex::Regex;

use crate::config::RuleConfig;
use crate::dns;

#[derive(Debug, Clone)]
pub enum Pattern {
    /// `*` — matches every name.
    All,
    /// `example.com`, `.example.com` or `*.example.com` — the domain and all subdomains
    /// (YogaDNS treats `*.example.com` as covering the apex too).
    Suffix(String),
    /// `??SimpleHostnames??` / `single-label` — names without a dot, e.g. `fileserver`.
    SingleLabel,
    /// `=host.example.com` — exactly this name.
    Exact(String),
    /// `/regex/` or a glob such as `api-*.example.com`.
    Regex(Regex),
    /// A glob such as `api-*.example.com` (`*` spans dots, `?` is one character, anchored).
    /// Like YogaDNS, a glob that starts with `*` also matches with a dot prepended, so
    /// `*.*.mw.example` matches `a.mw.example` and `**.ds.example` matches `ds.example`.
    Glob(Regex, bool),
}

impl Pattern {
    pub fn parse(raw: &str) -> Result<Pattern, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty domain pattern".into());
        }
        if s == "*" || s == "." {
            return Ok(Pattern::All);
        }
        if s.eq_ignore_ascii_case("??SimpleHostnames??") || s.eq_ignore_ascii_case("single-label") {
            return Ok(Pattern::SingleLabel);
        }
        if s.len() >= 2 && s.starts_with('/') && s.ends_with('/') {
            let body = &s[1..s.len() - 1];
            return Regex::new(&format!("(?i){body}")).map(Pattern::Regex).map_err(|e| format!("bad regex '{s}': {e}"));
        }
        let lower = s.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix('=') {
            return Ok(Pattern::Exact(normalize(rest)?));
        }
        if let Some(rest) = lower.strip_prefix("*.")
            && !rest.contains('*')
            && !rest.contains('?')
        {
            return Ok(Pattern::Suffix(normalize(rest)?));
        }
        if lower.contains('*') || lower.contains('?') {
            let mut re = String::from("(?i)^");
            for c in lower.trim_end_matches('.').chars() {
                match c {
                    '*' => re.push_str(".*"),
                    '?' => re.push('.'),
                    c => re.push_str(&regex::escape(&c.to_string())),
                }
            }
            re.push('$');
            let apex = lower.starts_with('*');
            return Regex::new(&re).map(|r| Pattern::Glob(r, apex)).map_err(|e| format!("bad glob '{s}': {e}"));
        }
        Ok(Pattern::Suffix(normalize(lower.trim_start_matches('.'))?))
    }

    /// The plain domain this pattern routes, if it can be expressed as a DNS suffix
    /// (used by per-domain interception modes).
    pub fn routing_domain(&self) -> Option<&str> {
        match self {
            Pattern::Suffix(d) | Pattern::Exact(d) => Some(d),
            _ => None,
        }
    }
}

fn normalize(s: &str) -> Result<String, String> {
    let d = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || d.split('.').any(|l| l.is_empty() || l.len() > 63) {
        return Err(format!("bad domain '{s}'"));
    }
    if d.chars().any(|c| c.is_whitespace() || c == '/' || c == '\\' || c == ';') {
        return Err(format!("bad domain '{s}'"));
    }
    Ok(d)
}

/// Splits a YogaDNS-style hostname list ("a.example; *.b.example") into individual patterns.
pub fn split_patterns(s: &str) -> impl Iterator<Item = &str> {
    s.split([';', '\n', '\r']).map(str::trim).filter(|p| !p.is_empty())
}

/// Compiled rule set. Exact/suffix patterns are hashed so large block lists stay fast.
#[derive(Debug, Default)]
pub struct RuleSet {
    suffix: HashMap<String, Vec<u32>>,
    exact: HashMap<String, Vec<u32>>,
    single_label: Vec<u32>,
    regexes: Vec<(Regex, u32, bool)>,
    all: Vec<u32>,
    types: Vec<Vec<u16>>,
    enabled: Vec<bool>,
}

impl RuleSet {
    /// Compiles `rules`; `extra` supplies additional patterns per rule index (from domain files).
    pub fn build(rules: &[RuleConfig], extra: &HashMap<usize, Vec<String>>) -> Result<RuleSet, String> {
        let mut set = RuleSet::default();
        for (i, rule) in rules.iter().enumerate() {
            let idx = i as u32;
            set.types.push(rule.types.iter().filter_map(|t| dns::type_from_name(t)).collect());
            set.enabled.push(rule.enabled);
            let patterns = rule.domains.iter().chain(extra.get(&i).into_iter().flatten());
            for raw in patterns.flat_map(|p| split_patterns(p)) {
                match Pattern::parse(raw)? {
                    Pattern::All => set.all.push(idx),
                    Pattern::SingleLabel => set.single_label.push(idx),
                    Pattern::Suffix(d) => set.suffix.entry(d).or_default().push(idx),
                    Pattern::Exact(d) => set.exact.entry(d).or_default().push(idx),
                    Pattern::Regex(r) => set.regexes.push((r, idx, false)),
                    Pattern::Glob(r, apex) => set.regexes.push((r, idx, apex)),
                }
            }
        }
        Ok(set)
    }

    /// Returns the index of the first rule matching `name` (lowercase, no trailing dot) and
    /// `qtype` for which `active(index)` is true (network conditions, interface state).
    pub fn find_with(&self, name: &str, qtype: u16, active: impl Fn(usize) -> bool) -> Option<usize> {
        let mut candidates: Vec<u32> = Vec::new();
        if let Some(v) = self.exact.get(name) {
            candidates.extend(v);
        }
        // Walk label-boundary suffixes: "a.b.c" -> "a.b.c", "b.c", "c".
        let mut rest = name;
        loop {
            if let Some(v) = self.suffix.get(rest) {
                candidates.extend(v);
            }
            match rest.find('.') {
                Some(p) => rest = &rest[p + 1..],
                None => break,
            }
        }
        if !name.is_empty() && !name.contains('.') {
            candidates.extend(&self.single_label);
        }
        candidates.extend(&self.all);
        let usable = |i: u32| {
            let i = i as usize;
            self.enabled[i] && (self.types[i].is_empty() || self.types[i].contains(&qtype)) && active(i)
        };
        candidates.sort_unstable();
        candidates.dedup();
        let mut best = candidates.into_iter().find(|&c| usable(c));
        // Regexes are the slow path: only evaluate ones that could beat the best hashed match.
        for (re, idx, apex) in &self.regexes {
            let hit = || re.is_match(name) || (*apex && re.is_match(&format!(".{name}")));
            if best.is_none_or(|b| *idx < b) && usable(*idx) && hit() {
                best = Some(*idx);
            }
        }
        best.map(|b| b as usize)
    }

    pub fn find(&self, name: &str, qtype: u16) -> Option<usize> {
        self.find_with(name, qtype, |_| true)
    }

    pub fn len(&self) -> usize {
        self.enabled.len()
    }

    pub fn is_empty(&self) -> bool {
        self.enabled.is_empty()
    }
}

/// Reads a pattern file: one pattern per line, `#` comments, and hosts-file lines
/// (`0.0.0.0 ads.example.com`) reduced to their host names.
pub fn read_pattern_file(path: &std::path::Path) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        if first.parse::<std::net::IpAddr>().is_ok() {
            for host in parts {
                if host != "localhost" && Pattern::parse(host).is_ok() {
                    out.push(host.to_string());
                }
            }
        } else if Pattern::parse(first).is_ok() {
            out.push(first.to_string());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(domains: &[&str]) -> RuleConfig {
        RuleConfig { domains: domains.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    fn set(rules: Vec<RuleConfig>) -> RuleSet {
        RuleSet::build(&rules, &HashMap::new()).unwrap()
    }

    #[test]
    fn suffix_matches_domain_and_subdomains() {
        let s = set(vec![rule(&["Lab.Example."])]);
        assert_eq!(s.find("lab.example", 1), Some(0));
        assert_eq!(s.find("db.lab.example", 1), Some(0));
        assert_eq!(s.find("a.b.lab.example", 1), Some(0));
        assert_eq!(s.find("notlab.example", 1), None);
        assert_eq!(s.find("example", 1), None);
    }

    #[test]
    fn star_dot_covers_apex_and_exact_is_exact() {
        let s = set(vec![rule(&["*.svc.example"]), rule(&["=host.example"])]);
        assert_eq!(s.find("svc.example", 1), Some(0));
        assert_eq!(s.find("a.b.svc.example", 1), Some(0));
        assert_eq!(s.find("host.example", 1), Some(1));
        assert_eq!(s.find("x.host.example", 1), None);
    }

    #[test]
    fn semicolon_lists_and_single_label() {
        let s = set(vec![rule(&["a.example; *.b.example"]), rule(&["??SimpleHostnames??"])]);
        assert_eq!(s.find("x.a.example", 1), Some(0));
        assert_eq!(s.find("b.example", 1), Some(0));
        assert_eq!(s.find("fileserver", 1), Some(1));
        assert_eq!(s.find("fileserver.corp", 1), None);
    }

    #[test]
    fn first_match_wins() {
        let s = set(vec![rule(&["=special.lab.example"]), rule(&["lab.example"]), rule(&["*"])]);
        assert_eq!(s.find("special.lab.example", 1), Some(0));
        assert_eq!(s.find("other.lab.example", 1), Some(1));
        assert_eq!(s.find("google.com", 1), Some(2));
        assert_eq!(s.find("", 2), Some(2));
    }

    #[test]
    fn globs_and_regexes() {
        let s = set(vec![rule(&["api-*.example.com"]), rule(&["/^db[0-9]+\\.lab\\./"])]);
        assert_eq!(s.find("api-v2.example.com", 1), Some(0));
        assert_eq!(s.find("api.example.com", 1), None);
        assert_eq!(s.find("db12.lab.example", 1), Some(1));
        assert_eq!(s.find("dbx.lab.example", 1), None);
    }

    /// Mirrors the glob behaviour observed in YogaDNS (docs/clean-room/yogadns-behavior-observations.md §2).
    #[test]
    fn yogadns_glob_semantics() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "ads*.mid.yt",
                &["ads1.mid.yt", "ads.mid.yt", "ads1.x.mid.yt"],
                &["xads1.mid.yt", "a.ads1.mid.yt", "mid.yt"],
            ),
            ("ads*.ex2.*", &["ads9.ex2.com", "ads9.ex2.a.b", "ads.ex2.com"], &["ex2.com"]),
            ("q?.qm.yt", &["q1.qm.yt"], &["q12.qm.yt", "q.qm.yt"]),
            ("*lead.yt", &["lead.yt", "xlead.yt", "a.lead.yt"], &[]),
            ("**.ds.yt", &["ds.yt", "x.ds.yt", "a.b.ds.yt"], &[]),
            ("*.*.mw.yt", &["a.mw.yt", "a.b.mw.yt"], &["mw.yt"]),
            ("a*b*c.ms.yt", &["abc.ms.yt", "axbyc.ms.yt"], &["ac.ms.yt"]),
            ("in.*.yt", &["in.x.yt", "in.x.y.yt"], &["in.yt"]),
            ("*zqcont*", &["abczqcontdef.yt", "a.zqcont.b"], &[]),
        ];
        for (mask, yes, no) in cases {
            let s = set(vec![rule(&[mask])]);
            for n in *yes {
                assert_eq!(s.find(n, 1), Some(0), "{mask} should match {n}");
            }
            for n in *no {
                assert_eq!(s.find(n, 1), None, "{mask} should not match {n}");
            }
        }
    }

    #[test]
    fn regex_wins_when_earlier_than_filtered_candidate() {
        let mut aaaa_only = rule(&["lab.example"]);
        aaaa_only.types = vec!["AAAA".into()];
        let s = set(vec![aaaa_only, rule(&["/lab/"]), rule(&["*"])]);
        assert_eq!(s.find("x.lab.example", dns::TYPE_A), Some(1));
    }

    #[test]
    fn type_filter_disabled_and_inactive() {
        let mut aaaa_only = rule(&["lab.example"]);
        aaaa_only.types = vec!["AAAA".into()];
        let mut disabled = rule(&["lab.example"]);
        disabled.enabled = false;
        let s = set(vec![aaaa_only, disabled, rule(&["example"]), rule(&["*"])]);
        assert_eq!(s.find("x.lab.example", dns::TYPE_AAAA), Some(0));
        assert_eq!(s.find("x.lab.example", dns::TYPE_A), Some(2));
        assert_eq!(s.find_with("x.lab.example", dns::TYPE_A, |i| i != 2), Some(3));
    }

    #[test]
    fn bad_patterns() {
        assert!(Pattern::parse("").is_err());
        assert!(Pattern::parse("a..b").is_err());
        assert!(Pattern::parse("/(/").is_err());
    }

    #[test]
    fn pattern_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("list.txt");
        std::fs::write(&p, "# comment\nads.example\n0.0.0.0 tracker.example other.example\n127.0.0.1 localhost\n\n")
            .unwrap();
        assert_eq!(read_pattern_file(&p).unwrap(), vec!["ads.example", "tracker.example", "other.example"]);
    }
}
