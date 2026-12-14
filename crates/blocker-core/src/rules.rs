//! Keyword/domain rule language and high-speed matching engine with false-positive overrides.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    Suffix,
    Exact,
    Glob,
    Keyword,
    Allow,
    AllowExact,
    AllowGlob,
    AllowKeyword,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: RuleKind,
    pub value: String,
}

impl Rule {
    /// Canonical normalized form used for deduplication and tamper-ratchet diffing.
    pub fn canon(&self) -> String {
        let one_label = !self.value.contains('.');
        match self.kind {
            RuleKind::Exact => format!("={}", self.value),
            RuleKind::Keyword => format!("kw:{}", self.value),
            RuleKind::Allow => {
                if one_label {
                    format!("!.{}", self.value)
                } else {
                    format!("!{}", self.value)
                }
            }
            RuleKind::AllowExact => format!("!={}", self.value),
            RuleKind::AllowGlob => format!("!{}", self.value),
            RuleKind::AllowKeyword => format!("!kw:{}", self.value),
            RuleKind::Suffix => {
                if one_label {
                    format!(".{}", self.value)
                } else {
                    self.value.clone()
                }
            }
            RuleKind::Glob => self.value.clone(),
        }
    }

    pub fn is_allow(&self) -> bool {
        matches!(
            self.kind,
            RuleKind::Allow | RuleKind::AllowExact | RuleKind::AllowGlob | RuleKind::AllowKeyword
        )
    }

    pub fn as_allow(&self) -> Self {
        let kind = match self.kind {
            RuleKind::Suffix => RuleKind::Allow,
            RuleKind::Exact => RuleKind::AllowExact,
            RuleKind::Glob => RuleKind::AllowGlob,
            RuleKind::Keyword => RuleKind::AllowKeyword,
            other => other,
        };
        Self {
            kind,
            value: self.value.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineResult {
    pub rule: Option<Rule>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ParsedText {
    pub rules: Vec<Rule>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    pub blocked: bool,
    pub builtin: bool,
    pub reason: String,
}

fn valid_char(c: char, allow_wild: bool) -> bool {
    c.is_ascii_lowercase()
        || c.is_ascii_digit()
        || c == '-'
        || c == '_'
        || c == '.'
        || (allow_wild && (c == '*' || c == '?'))
}

fn check_domain(raw: &str) -> Result<String, String> {
    let d = raw.trim_matches('.');
    if d.is_empty() {
        return Err("empty domain".to_string());
    }
    if d.len() > 253 {
        return Err("domain too long".to_string());
    }
    let mut label = 0usize;
    for c in d.chars() {
        if !valid_char(c, false) {
            return Err(format!(
                "invalid character '{}' (use punycode for non-ASCII names)",
                c
            ));
        }
        if c == '.' {
            if label == 0 {
                return Err("empty label".to_string());
            }
            label = 0;
        } else {
            label += 1;
            if label > 63 {
                return Err("label longer than 63 characters".to_string());
            }
        }
    }
    if label == 0 {
        return Err("empty label".to_string());
    }
    Ok(d.to_string())
}

fn is_hosts_boilerplate(h: &str) -> bool {
    matches!(
        h,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "0.0.0.0"
    )
}

pub fn parse_rule_line(raw: &str) -> LineResult {
    let before_comment = match raw.find('#') {
        Some(idx) => &raw[..idx],
        None => raw,
    };
    let trimmed = before_comment.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return LineResult {
            rule: None,
            error: None,
        };
    }

    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    let mut s: String = if toks.len() == 2 && toks[0].parse::<IpAddr>().is_ok() {
        if is_hosts_boilerplate(toks[1]) {
            return LineResult {
                rule: None,
                error: None,
            };
        }
        toks[1].to_string()
    } else if toks.len() == 1 {
        toks[0].to_string()
    } else {
        return LineResult {
            rule: None,
            error: Some("unexpected whitespace".to_string()),
        };
    };

    if s.contains('/') || s.contains("://") {
        return LineResult {
            rule: None,
            error: Some(
                "URL paths/queries cannot be enforced by a DNS filter; use a domain, glob or kw: rule"
                    .to_string(),
            ),
        };
    }

    let mut allow = false;
    if s.starts_with('!') {
        allow = true;
        s.remove(0);
        if s.is_empty() {
            return LineResult {
                rule: None,
                error: Some("empty allow rule".to_string()),
            };
        }
    }

    let mut rule = if let Some(rest) = s.strip_prefix('=') {
        match check_domain(rest) {
            Ok(d) => Rule {
                kind: RuleKind::Exact,
                value: d,
            },
            Err(e) => {
                return LineResult {
                    rule: None,
                    error: Some(e),
                };
            }
        }
    } else if let Some(rest) = s.strip_prefix("kw:") {
        if rest.len() < 3 {
            return LineResult {
                rule: None,
                error: Some("keyword must be at least 3 characters".to_string()),
            };
        }
        if !rest.chars().all(|c| valid_char(c, false)) {
            return LineResult {
                rule: None,
                error: Some("keyword may only contain a-z 0-9 - _ .".to_string()),
            };
        }
        Rule {
            kind: RuleKind::Keyword,
            value: rest.to_string(),
        }
    } else if s.contains('*') || s.contains('?') {
        let mut literal = 0usize;
        for c in s.chars() {
            if !valid_char(c, true) {
                return LineResult {
                    rule: None,
                    error: Some(format!("invalid character '{}' in glob", c)),
                };
            }
            if c != '*' && c != '?' {
                literal += 1;
            }
        }
        if literal < 3 {
            return LineResult {
                rule: None,
                error: Some("glob needs at least 3 literal characters".to_string()),
            };
        }
        Rule {
            kind: RuleKind::Glob,
            value: s,
        }
    } else {
        let leading_dot = s.starts_with('.');
        match check_domain(&s) {
            Ok(d) => {
                let kind = if !leading_dot && !d.contains('.') {
                    if d.len() < 3 {
                        return LineResult {
                            rule: None,
                            error: Some(
                                "a bare word must be at least 3 characters (write .tld for a TLD)"
                                    .to_string(),
                            ),
                        };
                    }
                    RuleKind::Keyword
                } else {
                    RuleKind::Suffix
                };
                Rule { kind, value: d }
            }
            Err(e) => {
                return LineResult {
                    rule: None,
                    error: Some(e),
                };
            }
        }
    };

    if allow {
        rule = rule.as_allow();
    }

    LineResult {
        rule: Some(rule),
        error: None,
    }
}

pub fn parse_text(text: &str, allow_only: bool, label: &str) -> ParsedText {
    let mut out = ParsedText::default();
    for (idx, line) in text.lines().enumerate() {
        let lr = parse_rule_line(line);
        if let Some(err) = lr.error {
            out.warnings
                .push(format!("{} line {}: {}", label, idx + 1, err));
        } else if let Some(rule) = lr.rule {
            out.rules
                .push(if allow_only { rule.as_allow() } else { rule });
        }
    }
    out
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let s = text.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = si;
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone)]
struct KeywordEntry {
    raw: String,
    lead_sep: bool,
    trail_sep: bool,
    core: String,
    has_sep: bool,
    norm: String,
    compact: String,
}

#[derive(Debug, Clone)]
struct SubstringEntry {
    raw: String,
    has_sep: bool,
    norm: String,
    compact: String,
}

#[derive(Debug, Default)]
pub struct RuleSet {
    pub block_canon: BTreeSet<String>,
    pub allow_canon: BTreeSet<String>,
    allow: HashSet<String>,
    allow_exact: HashSet<String>,
    suffix: HashSet<String>,
    exact: HashSet<String>,
    builtin: HashSet<String>,
    globs: Vec<String>,
    keywords: Vec<KeywordEntry>,
    substrings: Vec<SubstringEntry>,
    allow_kw: Vec<String>,
    allow_sub: Vec<String>,
    allow_globs: Vec<String>,
}

fn substring_of(g: &str) -> Option<String> {
    if g.len() > 2 && g.starts_with('*') && g.ends_with('*') {
        let inner = &g[1..g.len() - 1];
        if !inner.contains('*') && !inner.contains('?') {
            return Some(inner.to_string());
        }
    }
    None
}

fn normalize_sep(s: &str) -> String {
    s.chars()
        .map(|c| if c == '_' { '-' } else { c })
        .collect()
}

fn compact_sep(s: &str) -> String {
    s.chars().filter(|&c| c != '-' && c != '_').collect()
}

#[inline]
fn is_delim(b: Option<u8>) -> bool {
    matches!(b, None | Some(b'-') | Some(b'_') | Some(b'.'))
}

impl RuleSet {
    pub fn build(rules: &[Rule], builtin_suffixes: &[String]) -> Arc<Self> {
        let mut rs = Self::default();
        for r in rules {
            match r.kind {
                RuleKind::Allow => {
                    rs.allow_canon.insert(r.canon());
                    rs.allow.insert(r.value.clone());
                }
                RuleKind::AllowExact => {
                    rs.allow_canon.insert(r.canon());
                    rs.allow_exact.insert(r.value.clone());
                }
                RuleKind::AllowKeyword => {
                    rs.allow_canon.insert(r.canon());
                    rs.allow_kw.push(r.value.clone());
                }
                RuleKind::AllowGlob => {
                    rs.allow_canon.insert(r.canon());
                    if let Some(sub) = substring_of(&r.value) {
                        rs.allow_sub.push(sub);
                    } else {
                        rs.allow_globs.push(r.value.clone());
                    }
                }
                RuleKind::Suffix => {
                    rs.block_canon.insert(r.canon());
                    rs.suffix.insert(r.value.clone());
                }
                RuleKind::Exact => {
                    rs.block_canon.insert(r.canon());
                    rs.exact.insert(r.value.clone());
                }
                RuleKind::Keyword => {
                    rs.block_canon.insert(r.canon());
                    let lead_sep = r.value.starts_with('-') || r.value.starts_with('_');
                    let trail_sep = r.value.ends_with('-') || r.value.ends_with('_');
                    let core = r.value.trim_matches(|c| c == '-' || c == '_').to_string();
                    let has_sep = r.value.contains('-') || r.value.contains('_');
                    let norm = normalize_sep(&r.value);
                    let compact = compact_sep(&r.value);
                    rs.keywords.push(KeywordEntry {
                        raw: r.value.clone(),
                        lead_sep,
                        trail_sep,
                        core,
                        has_sep,
                        norm,
                        compact,
                    });
                }
                RuleKind::Glob => {
                    rs.block_canon.insert(r.canon());
                    if let Some(sub) = substring_of(&r.value) {
                        let has_sep = sub.contains('-') || sub.contains('_');
                        let norm = normalize_sep(&sub);
                        let compact = compact_sep(&sub);
                        rs.substrings.push(SubstringEntry {
                            raw: sub,
                            has_sep,
                            norm,
                            compact,
                        });
                    } else {
                        rs.globs.push(r.value.clone());
                    }
                }
            }
        }
        for b in builtin_suffixes {
            rs.builtin.insert(b.clone());
        }
        Arc::new(rs)
    }

    pub fn block_rules(&self) -> usize {
        self.block_canon.len()
    }

    pub fn allow_rules(&self) -> usize {
        self.allow_canon.len()
    }

    fn walk_suffix<'a>(set: &HashSet<String>, mut host: &'a str) -> Option<&'a str> {
        loop {
            if set.contains(host) {
                return Some(host);
            }
            match host.find('.') {
                Some(dot) => host = &host[dot + 1..],
                None => return None,
            }
        }
    }

    /// True if EVERY occurrence of `needle` inside `text` lies within an occurrence of some whitelisted word.
    fn covered(&self, text: &str, needle: &str) -> bool {
        if (self.allow_kw.is_empty() && self.allow_sub.is_empty()) || needle.is_empty() {
            return false;
        }
        let mut pos = 0usize;
        let mut any = false;
        while let Some(rel) = text[pos..].find(needle) {
            let start = pos + rel;
            any = true;
            let end = start + needle.len();
            let mut cov = false;
            for list in [&self.allow_kw, &self.allow_sub] {
                for a in list {
                    if a.len() < needle.len() || a.len() > text.len() {
                        continue;
                    }
                    let min_q = end.saturating_sub(a.len());
                    let max_q = start.min(text.len() - a.len());
                    let mut q = min_q;
                    while q <= max_q {
                        if text.is_char_boundary(q)
                            && text.is_char_boundary(q + a.len())
                            && &text[q..q + a.len()] == a.as_str()
                        {
                            cov = true;
                            break;
                        }
                        q += 1;
                    }
                    if cov {
                        break;
                    }
                }
                if cov {
                    break;
                }
            }
            if !cov {
                return false;
            }
            pos = start + 1;
            while pos < text.len() && !text.is_char_boundary(pos) {
                pos += 1;
            }
        }
        any
    }

    pub fn check(&self, host: &str) -> Verdict {
        let mut v = Verdict::default();
        if host.is_empty() {
            return v;
        }

        // 1) Whitelisted domain / exact host wins over everything
        if !self.allow.is_empty() {
            if let Some(hit) = Self::walk_suffix(&self.allow, host) {
                v.reason = format!("whitelisted domain {}", hit);
                return v;
            }
        }
        if !self.allow_exact.is_empty() && self.allow_exact.contains(host) {
            v.reason = format!("whitelisted host {}", host);
            return v;
        }

        // 2) Built-in DoH/DoT bypass list
        if !self.builtin.is_empty() {
            if let Some(hit) = Self::walk_suffix(&self.builtin, host) {
                v.blocked = true;
                v.builtin = true;
                v.reason = format!("built-in bypass list {}", hit);
                return v;
            }
        }

        // 3) Explicit blocks: exact host, domain + subdomains (never overridden by word/glob whitelists)
        if !self.exact.is_empty() && self.exact.contains(host) {
            v.blocked = true;
            v.reason = format!("host {}", host);
            return v;
        }
        if !self.suffix.is_empty() {
            if let Some(hit) = Self::walk_suffix(&self.suffix, host) {
                v.blocked = true;
                v.reason = format!("domain {}", hit);
                return v;
            }
        }

        // 4) Fuzzy blocks: keywords, *word* substrings, general globs
        if self.keywords.is_empty() && self.substrings.is_empty() && self.globs.is_empty() {
            return v;
        }
        for g in &self.allow_globs {
            if glob_match(g, host) {
                v.reason = format!("whitelisted by glob {}", g);
                return v;
            }
        }

        let mut note = String::new();
        let has_sep = host.contains('-') || host.contains('_');
        let (norm_host, compact_host) = if has_sep && (!self.keywords.is_empty() || !self.substrings.is_empty()) {
            (Some(normalize_sep(host)), Some(compact_sep(host)))
        } else {
            (None, None)
        };

        let host_bytes = host.as_bytes();

        for k in &self.keywords {
            if k.raw.is_empty() {
                continue;
            }
            if k.lead_sep || k.trail_sep {
                if !k.core.is_empty() {
                    let mut pos = 0usize;
                    let mut found = false;
                    while let Some(rel) = host[pos..].find(&k.core) {
                        let start = pos + rel;
                        let end = start + k.core.len();
                        let left = if start > 0 { Some(host_bytes[start - 1]) } else { None };
                        let right = if end < host_bytes.len() {
                            Some(host_bytes[end])
                        } else {
                            None
                        };
                        let left_ok = !k.lead_sep || is_delim(left);
                        let right_ok = !k.trail_sep || is_delim(right);
                        if left_ok && right_ok {
                            found = true;
                            break;
                        }
                        pos = start + 1;
                    }
                    if found {
                        if self.covered(host, &k.core) {
                            note = format!(
                                "keyword '{}' only occurs inside whitelisted word(s)",
                                k.raw
                            );
                        } else {
                            v.blocked = true;
                            v.reason = format!("keyword {}", k.raw);
                            return v;
                        }
                    }
                }
                continue;
            }

            if host.contains(&k.raw) {
                if self.covered(host, &k.raw) {
                    note = format!(
                        "keyword '{}' only occurs inside whitelisted word(s)",
                        k.raw
                    );
                    continue;
                }
                v.blocked = true;
                v.reason = format!("keyword {}", k.raw);
                return v;
            }

            if has_sep || k.has_sep {
                let h_norm = norm_host.as_deref().unwrap_or(host);
                if h_norm.contains(&k.norm) {
                    if self.covered(h_norm, &k.norm) {
                        note = format!(
                            "keyword '{}' only occurs inside whitelisted word(s)",
                            k.raw
                        );
                        continue;
                    }
                    v.blocked = true;
                    v.reason = format!("keyword {}", k.raw);
                    return v;
                }
                let h_compact = compact_host.as_deref().unwrap_or(host);
                if !k.compact.is_empty() && h_compact.contains(&k.compact) {
                    if self.covered(h_compact, &k.compact) {
                        note = format!(
                            "keyword '{}' only occurs inside whitelisted word(s)",
                            k.raw
                        );
                        continue;
                    }
                    v.blocked = true;
                    v.reason = format!("keyword {}", k.raw);
                    return v;
                }
            }
        }

        for sub in &self.substrings {
            let mut matched = host.contains(&sub.raw);
            if !matched && (has_sep || sub.has_sep) {
                let h_norm = norm_host.as_deref().unwrap_or(host);
                if h_norm.contains(&sub.norm) {
                    matched = true;
                } else {
                    let h_compact = compact_host.as_deref().unwrap_or(host);
                    if !sub.compact.is_empty() && h_compact.contains(&sub.compact) {
                        matched = true;
                    }
                }
            }
            if !matched {
                continue;
            }
            if self.covered(host, &sub.raw) {
                note = format!(
                    "glob *{}* only matches inside whitelisted word(s)",
                    sub.raw
                );
                continue;
            }
            v.blocked = true;
            v.reason = format!("glob *{}*", sub.raw);
            return v;
        }

        for g in &self.globs {
            if !glob_match(g, host) {
                continue;
            }
            let rescued = self.allow_kw.iter().any(|a| host.contains(a.as_str()))
                || self.allow_sub.iter().any(|a| host.contains(a.as_str()));
            if rescued {
                note = format!("glob {} overridden by a whitelisted word", g);
                continue;
            }
            v.blocked = true;
            v.reason = format!("glob {}", g);
            return v;
        }

        v.reason = note;
        v
    }
}

pub fn builtin_bypass_domains() -> Vec<String> {
    [
        "dns.google",
        "cloudflare-dns.com",
        "one.one.one.one",
        "1dot1dot1dot1.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "dns10.quad9.net",
        "dns11.quad9.net",
        "doh.opendns.com",
        "doh.familyshield.opendns.com",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "family.adguard-dns.com",
        "unfiltered.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "dns.cleanbrowsing.org",
        "doh.libredns.gr",
        "dns.sb",
        "doh.dns.sb",
        "doh.mullvad.net",
        "dns.mullvad.net",
        "dns.controld.com",
        "freedns.controld.com",
        "dns0.eu",
        "doh.applied-privacy.net",
        "dns.alidns.com",
        "doh.pub",
        "dns.twnic.tw",
        "dnsforge.de",
        "doh.li",
        "doh.tiar.app",
        "jp.tiar.app",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}
