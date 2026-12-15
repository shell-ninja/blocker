//! Configuration parser and serializer compatible with `blocker.conf`.

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockMode {
    Password,
    Delay,
    Both,
}

impl LockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LockMode::Password => "password",
            LockMode::Delay => "delay",
            LockMode::Both => "both",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "password" => Some(LockMode::Password),
            "delay" => Some(LockMode::Delay),
            "both" => Some(LockMode::Both),
            _ => None,
        }
    }
}

pub fn parse_endpoint(input: &str, default_port: u16) -> Option<SocketAddr> {
    let s = input.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return None;
        }
        return Some(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        if default_port == 0 {
            return None;
        }
        return Some(SocketAddr::new(ip, default_port));
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub listen: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
    pub workers: usize,
    pub upstream_timeout_ms: u64,
    pub cache_entries: usize,
    pub cache_max_ttl: u32,
    pub safesearch: bool,
    pub block_doh: bool,
    pub firewall: bool,
    pub browser_policies: bool,
    pub block_instagram_explore: bool,
    pub block_reddit_nsfw: bool,
    pub curfew: bool,
    pub curfew_start_hour: u8,
    pub curfew_start_min: u8,
    pub curfew_end_hour: u8,
    pub curfew_end_min: u8,
    pub curfew_boot_grace_sec: u64,
    pub takeover_resolver: bool,
    pub log_blocked: bool,
    pub redirect: bool,
    pub redirect_url: String,
    pub redirect_port: u16,
    pub hide_rules: bool,
    pub popup: bool,
    pub popup_title: String,
    pub popup_message: String,
    pub popup_seconds: u64,
    pub popup_cooldown: u64,
    pub popup_helper: String,
    pub log_queries: bool,
    pub lock_mode: LockMode,
    pub unlock_delay: u64,
    pub unlock_window: u64,
    pub kdf_iterations: u32,
    pub shield_ext_id: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:53".parse().unwrap(),
            upstreams: vec![
                "1.1.1.3:53".parse().unwrap(),
                "1.0.0.3:53".parse().unwrap(),
            ],
            workers: 32,
            upstream_timeout_ms: 1500,
            cache_entries: 16384,
            cache_max_ttl: 300,
            safesearch: true,
            block_doh: true,
            firewall: true,
            browser_policies: true,
            block_instagram_explore: true,
            block_reddit_nsfw: true,
            curfew: true,
            curfew_start_hour: 1,
            curfew_start_min: 0,
            curfew_end_hour: 4,
            curfew_end_min: 0,
            curfew_boot_grace_sec: 15,
            takeover_resolver: true,
            log_blocked: true,
            redirect: true,
            redirect_url: "local://blocked".to_string(),
            redirect_port: 80,
            hide_rules: true,
            popup: false,
            popup_title: "Website blocked".to_string(),
            popup_message:
                "This site is blocked by Blocker.\\nStay focused - you set this up for a reason."
                    .to_string(),
            popup_seconds: 5,
            popup_cooldown: 30,
            popup_helper: String::new(),
            log_queries: false,
            lock_mode: LockMode::Both,
            unlock_delay: 24 * 3600,
            unlock_window: 30 * 60,
            kdf_iterations: 200_000,
            shield_ext_id: String::new(),
        }
    }
}

pub fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "on" | "1" => Some(true),
        "no" | "false" | "off" | "0" => Some(false),
        _ => None,
    }
}

pub fn parse_time_hm(s: &str) -> Option<(u8, u8)> {
    let t = s.trim();
    if let Some((hh, mm)) = t.split_once(':') {
        let h: u8 = hh.trim().parse().ok()?;
        let m: u8 = mm.trim().parse().ok()?;
        if h <= 23 && m <= 59 {
            return Some((h, m));
        }
        return None;
    }
    let h: u8 = t.parse().ok()?;
    if h <= 23 {
        Some((h, 0))
    } else {
        None
    }
}

pub fn format_time_hm(hour: u8, min: u8) -> String {
    let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
    let ampm = if hour < 12 { "AM" } else { "PM" };
    format!("{:02}:{:02} ({}:{:02} {})", hour, min, h12, min, ampm)
}

pub fn valid_redirect_url(url: &str) -> bool {
    if url == "local://blocked" {
        return true;
    }
    if url.len() < 9 || url.len() > 1000 {
        return false;
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return false;
    }
    for b in url.bytes() {
        if b <= 0x20
            || b >= 0x7f
            || matches!(b, b'"' | b'<' | b'>' | b'\\' | b'`' | b'\'' | b'{' | b'}' | b'|')
        {
            return false;
        }
    }
    !redirect_host(url).is_empty()
}

pub fn redirect_host(url: &str) -> String {
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return String::new();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut auth = &rest[..end];
    if let Some(at) = auth.rfind('@') {
        auth = &auth[at + 1..];
    }
    if auth.starts_with('[') {
        return String::new();
    }
    if let Some(colon) = auth.find(':') {
        auth = &auth[..colon];
    }
    auth.to_ascii_lowercase()
}

impl Config {
    pub fn load(path: &Path) -> (Self, Vec<String>) {
        let mut cfg = Self::default();
        let mut warnings = Vec::new();
        let Ok(text) = fs::read_to_string(path) else {
            warnings.push(format!(
                "cannot read {}: using built-in defaults",
                path.display()
            ));
            return (cfg, warnings);
        };

        for (idx, raw) in text.lines().enumerate() {
            let lineno = idx + 1;
            let without_comment = match raw.find('#') {
                Some(h) => &raw[..h],
                None => raw,
            };
            let line = without_comment.trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                warnings.push(format!("config line {}: expected key = value", lineno));
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            let mut bad = |why: &str| {
                warnings.push(format!("config line {} ({}): {}", lineno, key, why));
            };

            match key.as_str() {
                "listen" => match parse_endpoint(val, 53) {
                    Some(sa) => cfg.listen = sa,
                    None => bad("invalid address"),
                },
                "upstream" => {
                    let mut list = Vec::new();
                    for part in val.split(',') {
                        let p = part.trim();
                        if p.is_empty() {
                            continue;
                        }
                        if let Some(sa) = parse_endpoint(p, 53) {
                            list.push(sa);
                        } else {
                            bad("invalid upstream address");
                        }
                    }
                    if !list.is_empty() {
                        cfg.upstreams = list;
                    }
                }
                "workers" => match val.parse::<usize>() {
                    Ok(n) if (1..=512).contains(&n) => cfg.workers = n,
                    _ => bad("expected 1..512"),
                },
                "upstream_timeout_ms" => match val.parse::<u64>() {
                    Ok(n) if (100..=20000).contains(&n) => cfg.upstream_timeout_ms = n,
                    _ => bad("expected 100..20000"),
                },
                "cache_entries" => match val.parse::<usize>() {
                    Ok(n) if n <= 10_000_000 => cfg.cache_entries = n,
                    _ => bad("expected a number"),
                },
                "cache_max_ttl" => match val.parse::<u32>() {
                    Ok(n) if n <= 86400 => cfg.cache_max_ttl = n,
                    _ => bad("expected 0..86400"),
                },
                "safesearch" => match parse_bool(val) {
                    Some(b) => cfg.safesearch = b,
                    None => bad("expected yes/no"),
                },
                "youtube_restrict" => {
                    if parse_bool(val).is_none() {
                        bad("expected yes/no");
                    }
                }
                "block_doh" => match parse_bool(val) {
                    Some(b) => cfg.block_doh = b,
                    None => bad("expected yes/no"),
                },
                "firewall" => match parse_bool(val) {
                    Some(b) => cfg.firewall = b,
                    None => bad("expected yes/no"),
                },
                "browser_policies" => match parse_bool(val) {
                    Some(b) => cfg.browser_policies = b,
                    None => bad("expected yes/no"),
                },
                "block_instagram_explore" => match parse_bool(val) {
                    Some(b) => cfg.block_instagram_explore = b,
                    None => bad("expected yes/no"),
                },
                "block_reddit_nsfw" => match parse_bool(val) {
                    Some(b) => cfg.block_reddit_nsfw = b,
                    None => bad("expected yes/no"),
                },
                "curfew" => match parse_bool(val) {
                    Some(b) => cfg.curfew = b,
                    None => bad("expected yes/no"),
                },
                "curfew_start" | "curfew_time" => match parse_time_hm(val) {
                    Some((h, m)) => {
                        cfg.curfew_start_hour = h;
                        cfg.curfew_start_min = m;
                    }
                    None => bad("expected HH:MM (00:00..23:59)"),
                },
                "curfew_end" => match parse_time_hm(val) {
                    Some((h, m)) => {
                        cfg.curfew_end_hour = h;
                        cfg.curfew_end_min = m;
                    }
                    None => bad("expected HH:MM (00:00..23:59)"),
                },
                "curfew_start_hour" => match val.parse::<u8>() {
                    Ok(n) if n <= 23 => cfg.curfew_start_hour = n,
                    _ => bad("expected 0..23"),
                },
                "curfew_start_min" => match val.parse::<u8>() {
                    Ok(n) if n <= 59 => cfg.curfew_start_min = n,
                    _ => bad("expected 0..59"),
                },
                "curfew_end_hour" => match val.parse::<u8>() {
                    Ok(n) if n <= 23 => cfg.curfew_end_hour = n,
                    _ => bad("expected 0..23"),
                },
                "curfew_end_min" => match val.parse::<u8>() {
                    Ok(n) if n <= 59 => cfg.curfew_end_min = n,
                    _ => bad("expected 0..59"),
                },
                "curfew_boot_grace_sec" => match val.parse::<u64>() {
                    Ok(n) if (1..=300).contains(&n) => cfg.curfew_boot_grace_sec = n,
                    _ => bad("expected 1..300"),
                },
                "takeover_resolver" => match parse_bool(val) {
                    Some(b) => cfg.takeover_resolver = b,
                    None => bad("expected yes/no"),
                },
                "redirect" => match parse_bool(val) {
                    Some(b) => cfg.redirect = b,
                    None => bad("expected yes/no"),
                },
                "redirect_url" => {
                    if val.contains("youtu.be/") || val.contains("youtube.com/watch") {
                        cfg.redirect_url = "local://blocked".to_string();
                    } else if valid_redirect_url(val) {
                        cfg.redirect_url = val.to_string();
                    } else {
                        bad("expected http(s):// URL or local://blocked");
                    }
                }
                "redirect_port" => match val.parse::<u16>() {
                    Ok(n) if n >= 1 => cfg.redirect_port = n,
                    _ => bad("expected 1..65535"),
                },
                "hide_rules" => match parse_bool(val) {
                    Some(b) => cfg.hide_rules = b,
                    None => bad("expected yes/no"),
                },
                "popup" => match parse_bool(val) {
                    Some(b) => cfg.popup = b,
                    None => bad("expected yes/no"),
                },
                "popup_title" => {
                    if !val.is_empty() && val.len() <= 80 {
                        cfg.popup_title = val.to_string();
                    } else {
                        bad("expected 1..80 characters");
                    }
                }
                "popup_message" => {
                    if !val.is_empty() && val.len() <= 600 {
                        cfg.popup_message = val.to_string();
                    } else {
                        bad("expected 1..600 characters");
                    }
                }
                "popup_seconds" => match val.parse::<u64>() {
                    Ok(n) if (1..=60).contains(&n) => cfg.popup_seconds = n,
                    _ => bad("expected 1..60"),
                },
                "popup_cooldown" => match val.parse::<u64>() {
                    Ok(n) if n <= 3600 => cfg.popup_cooldown = n,
                    _ => bad("expected 0..3600"),
                },
                "popup_helper" => cfg.popup_helper = val.to_string(),
                "log_blocked" => match parse_bool(val) {
                    Some(b) => cfg.log_blocked = b,
                    None => bad("expected yes/no"),
                },
                "log_queries" => match parse_bool(val) {
                    Some(b) => cfg.log_queries = b,
                    None => bad("expected yes/no"),
                },
                "lock_mode" => match LockMode::parse(val) {
                    Some(m) => cfg.lock_mode = m,
                    None => bad("expected password, delay or both"),
                },
                "unlock_delay" => match val.parse::<u64>() {
                    Ok(n) if n <= 365 * 86400 => cfg.unlock_delay = n,
                    _ => bad("expected seconds"),
                },
                "unlock_window" => match val.parse::<u64>() {
                    Ok(n) if (1..=7 * 86400).contains(&n) => cfg.unlock_window = n,
                    _ => bad("expected seconds"),
                },
                "kdf_iterations" => match val.parse::<u32>() {
                    Ok(n) if (1000..=50_000_000).contains(&n) => cfg.kdf_iterations = n,
                    _ => bad("expected 1000..50000000"),
                },
                _ => warnings.push(format!("config line {}: unknown key '{}'", lineno, key)),
            }
        }
        (cfg, warnings)
    }

    pub fn serialize(&self) -> String {
        let yn = |b: bool| if b { "yes" } else { "no" };
        let ups = self
            .upstreams
            .iter()
            .map(|e| {
                if e.port() == 53 {
                    e.ip().to_string()
                } else {
                    e.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(", ");

        format!(
            "# blocker.conf - managed by Blocker\n\
             listen = {listen}\n\
             upstream = {ups}\n\
             workers = {workers}\n\
             upstream_timeout_ms = {timeout}\n\
             cache_entries = {cache_entries}\n\
             cache_max_ttl = {cache_max_ttl}\n\
             safesearch = {safesearch}\n\
             block_doh = {block_doh}\n\
             firewall = {firewall}\n\
             browser_policies = {browser_policies}\n\
             block_instagram_explore = {ig}\n\
             block_reddit_nsfw = {reddit}\n\
             curfew = {curfew}\n\
             curfew_start = {cs_h:02}:{cs_m:02}\n\
             curfew_end = {ce_h:02}:{ce_m:02}\n\
             curfew_boot_grace_sec = {grace}\n\
             takeover_resolver = {takeover}\n\
             redirect = {redirect}\n\
             redirect_url = {redirect_url}\n\
             redirect_port = {redirect_port}\n\
             hide_rules = {hide_rules}\n\
             popup = {popup}\n\
             popup_title = {popup_title}\n\
             popup_message = {popup_message}\n\
             popup_seconds = {popup_seconds}\n\
             popup_cooldown = {popup_cooldown}\n\
             log_blocked = {log_blocked}\n\
             log_queries = {log_queries}\n\
             lock_mode = {lock_mode}\n\
             unlock_delay = {unlock_delay}\n\
             unlock_window = {unlock_window}\n\
             kdf_iterations = {kdf_iterations}\n",
            listen = self.listen,
            ups = ups,
            workers = self.workers,
            timeout = self.upstream_timeout_ms,
            cache_entries = self.cache_entries,
            cache_max_ttl = self.cache_max_ttl,
            safesearch = yn(self.safesearch),
            block_doh = yn(self.block_doh),
            firewall = yn(self.firewall),
            browser_policies = yn(self.browser_policies),
            ig = yn(self.block_instagram_explore),
            reddit = yn(self.block_reddit_nsfw),
            curfew = yn(self.curfew),
            cs_h = self.curfew_start_hour,
            cs_m = self.curfew_start_min,
            ce_h = self.curfew_end_hour,
            ce_m = self.curfew_end_min,
            grace = self.curfew_boot_grace_sec,
            takeover = yn(self.takeover_resolver),
            redirect = yn(self.redirect),
            redirect_url = self.redirect_url,
            redirect_port = self.redirect_port,
            hide_rules = yn(self.hide_rules),
            popup = yn(self.popup),
            popup_title = self.popup_title,
            popup_message = self.popup_message,
            popup_seconds = self.popup_seconds,
            popup_cooldown = self.popup_cooldown,
            log_blocked = yn(self.log_blocked),
            log_queries = yn(self.log_queries),
            lock_mode = self.lock_mode.as_str(),
            unlock_delay = self.unlock_delay,
            unlock_window = self.unlock_window,
            kdf_iterations = self.kdf_iterations,
        )
    }
}

pub fn set_config_value(text: &str, key: &str, val: &str) -> (String, bool) {
    let lower_key = key.trim().to_ascii_lowercase();
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mut found = false;
    for line in &mut lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = t.split_once('=') {
            if k.trim().to_ascii_lowercase() == lower_key {
                *line = format!("{} = {}", key, val);
                found = true;
                break;
            }
        }
    }
    if !found {
        if !lines.is_empty() && !lines.last().unwrap().is_empty() {
            lines.push(String::new());
        }
        lines.push(format!("{} = {}", key, val));
    }
    let mut out = lines.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let changed = out != text;
    (out, changed)
}

pub fn human_duration(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{}d {}h {}m", d, h, m)
    } else if h > 0 {
        format!("{}h {}m", h, m)
    } else if m > 0 {
        format!("{}m {}s", m, s)
    } else {
        format!("{}s", s)
    }
}
