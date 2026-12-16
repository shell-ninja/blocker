//! Vaulted Browser Shield policy model, URL/keyword/short-form matchers, and lock-ratchet diffing.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

use crate::config::Config;
use crate::rules::glob_match;
use crate::{paths, vault};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "url")]
pub enum BlockAction {
    LocalClayPopup,
    CustomRedirect(String),
}

impl Default for BlockAction {
    fn default() -> Self {
        Self::LocalClayPopup
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UserFeedBlockingPrefs {
    pub block_youtube_shorts: bool,
    pub block_facebook_reels: bool,
    pub block_instagram_reels: bool,
    pub block_instagram_explore: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BrowserShieldPolicy {
    pub url_rules: Vec<String>,
    pub keyword_rules: Vec<String>,
    pub whitelist_rules: Vec<String>,
    pub block_youtube_shorts: bool,
    pub block_facebook_reels: bool,
    pub block_instagram_reels: bool,
    pub block_instagram_explore: bool,
    pub per_user_feed_prefs: HashMap<String, UserFeedBlockingPrefs>,
    pub popup_duration_secs: u8,
    pub policy_version: u64,
    pub block_action: BlockAction,
    pub theme_hint: String,
    pub disabled_browsers: Vec<String>,
    pub auto_protect_new_browsers: bool,
}

impl Default for BrowserShieldPolicy {
    fn default() -> Self {
        Self {
            url_rules: Vec::new(),
            keyword_rules: Vec::new(),
            whitelist_rules: Vec::new(),
            block_youtube_shorts: false,
            block_facebook_reels: false,
            block_instagram_reels: false,
            block_instagram_explore: false,
            per_user_feed_prefs: HashMap::new(),
            popup_duration_secs: 5,
            policy_version: 1,
            block_action: BlockAction::LocalClayPopup,
            theme_hint: "auto".to_string(),
            disabled_browsers: Vec::new(),
            auto_protect_new_browsers: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserShieldPatch {
    pub add_url_rules: Option<Vec<String>>,
    pub remove_url_rules: Option<Vec<String>>,
    pub add_keyword_rules: Option<Vec<String>>,
    pub remove_keyword_rules: Option<Vec<String>>,
    pub add_whitelist_rules: Option<Vec<String>>,
    pub remove_whitelist_rules: Option<Vec<String>>,
    pub block_youtube_shorts: Option<bool>,
    pub block_facebook_reels: Option<bool>,
    pub block_instagram_reels: Option<bool>,
    pub block_instagram_explore: Option<bool>,
    pub popup_duration_secs: Option<u8>,
    pub block_action: Option<BlockAction>,
    pub theme_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShieldCategory {
    Allowed,
    YoutubeShorts,
    FacebookReels,
    InstagramReels,
    InstagramExplore,
    UrlRule,
    KeywordRule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldVerdict {
    pub blocked: bool,
    pub category: ShieldCategory,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub safe_exit_url: Option<String>,
}

pub fn normalize_url_rule(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("empty URL rule".to_string());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("URL rule cannot contain whitespace".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('!') {
        if rest.is_empty() {
            return Err("empty whitelist rule".to_string());
        }
        return Ok(format!("!{}", rest));
    }
    Ok(trimmed)
}

pub fn normalize_keyword_rule(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("empty keyword rule".to_string());
    }
    let is_allow = trimmed.starts_with('!');
    let core = trimmed.strip_prefix('!').unwrap_or(&trimmed);
    let kw = core.strip_prefix("kw:").unwrap_or(core).trim();
    if kw.len() < 2 {
        return Err("keyword must be at least 2 characters".to_string());
    }
    if !kw
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == ' ')
    {
        return Err("keyword may only contain a-z, 0-9, -, _, or space".to_string());
    }
    if is_allow {
        Ok(format!("!kw:{}", kw))
    } else {
        Ok(format!("kw:{}", kw))
    }
}

pub fn normalize_whitelist_rule(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("empty whitelist rule".to_string());
    }
    if trimmed.chars().any(char::is_whitespace) && !trimmed.contains("kw:") {
        return Err("whitelist rule cannot contain unexpected whitespace".to_string());
    }
    let clean = trimmed.strip_prefix('!').unwrap_or(&trimmed);
    if clean.is_empty() {
        return Err("empty whitelist rule".to_string());
    }
    Ok(format!("!{}", clean))
}

impl BrowserShieldPolicy {
    pub fn load_from_vault(_cfg: &Config) -> Self {
        let (_kind, raw) = vault::read(&paths::shield_policy());
        if !raw.is_empty() {
            if let Ok(mut p) = serde_json::from_str::<BrowserShieldPolicy>(&raw) {
                if p.popup_duration_secs == 0 {
                    p.popup_duration_secs = 5;
                }
                if p.policy_version == 0 {
                    p.policy_version = 1;
                }
                return p;
            }
        }
        Self::default()
    }

    /// Resolves global adult URL/keyword/whitelist rules + per-user short-form/explore toggles.
    pub fn resolve_shield_policy_for_user(&self, user_key: &str) -> BrowserShieldPolicy {
        let prefs = self
            .per_user_feed_prefs
            .get(user_key)
            .cloned()
            .unwrap_or_default();
        BrowserShieldPolicy {
            url_rules: self.url_rules.clone(),
            keyword_rules: self.keyword_rules.clone(),
            whitelist_rules: self.whitelist_rules.clone(),
            block_youtube_shorts: prefs.block_youtube_shorts,
            block_facebook_reels: prefs.block_facebook_reels,
            block_instagram_reels: prefs.block_instagram_reels,
            block_instagram_explore: prefs.block_instagram_explore,
            per_user_feed_prefs: HashMap::new(),
            popup_duration_secs: self.popup_duration_secs,
            policy_version: self.policy_version,
            block_action: self.block_action.clone(),
            theme_hint: self.theme_hint.clone(),
            disabled_browsers: self.disabled_browsers.clone(),
            auto_protect_new_browsers: self.auto_protect_new_browsers,
        }
    }

    pub fn requires_unlock_for_user(&self, user_key: &str, patch: &BrowserShieldPatch) -> bool {
        let user_prefs = self
            .per_user_feed_prefs
            .get(user_key)
            .cloned()
            .unwrap_or_default();
        let mut global_only = patch.clone();
        global_only.block_youtube_shorts = None;
        global_only.block_facebook_reels = None;
        global_only.block_instagram_reels = None;
        global_only.block_instagram_explore = None;
        if self.requires_unlock(&global_only) {
            return true;
        }
        if patch.block_youtube_shorts == Some(false) && user_prefs.block_youtube_shorts {
            return true;
        }
        if patch.block_facebook_reels == Some(false) && user_prefs.block_facebook_reels {
            return true;
        }
        if patch.block_instagram_reels == Some(false) && user_prefs.block_instagram_reels {
            return true;
        }
        if patch.block_instagram_explore == Some(false) && user_prefs.block_instagram_explore {
            return true;
        }
        false
    }

    pub fn apply_patch_for_user(
        &mut self,
        user_key: &str,
        patch: &BrowserShieldPatch,
    ) -> Result<(), String> {
        let mut global_patch = patch.clone();
        global_patch.block_youtube_shorts = None;
        global_patch.block_facebook_reels = None;
        global_patch.block_instagram_reels = None;
        global_patch.block_instagram_explore = None;
        self.apply_patch(&global_patch)?;

        let entry = self
            .per_user_feed_prefs
            .entry(user_key.to_string())
            .or_default();
        if let Some(v) = patch.block_youtube_shorts {
            entry.block_youtube_shorts = v;
        }
        if let Some(v) = patch.block_facebook_reels {
            entry.block_facebook_reels = v;
        }
        if let Some(v) = patch.block_instagram_reels {
            entry.block_instagram_reels = v;
        }
        if let Some(v) = patch.block_instagram_explore {
            entry.block_instagram_explore = v;
        }
        Ok(())
    }

    pub fn save_to_vault(&self) -> bool {
        if !vault::ensure_key(true) { return false; }
        let Ok(json) = serde_json::to_string(self) else {
            return false;
        };
        vault::write(&paths::shield_policy(), &json, 0o600)
    }

    /// Asymmetric Lock Ratchet: tightening is instant; relaxing requires authorization.
    pub fn requires_unlock(&self, patch: &BrowserShieldPatch) -> bool {
        if let Some(ref rem) = patch.remove_url_rules {
            let cur: BTreeSet<&str> = self.url_rules.iter().map(String::as_str).collect();
            for r in rem {
                if cur.contains(r.trim().to_ascii_lowercase().as_str()) {
                    return true;
                }
            }
        }
        if let Some(ref rem) = patch.remove_keyword_rules {
            let cur: BTreeSet<&str> = self.keyword_rules.iter().map(String::as_str).collect();
            for r in rem {
                if let Ok(norm) = normalize_keyword_rule(r) {
                    if cur.contains(norm.as_str()) || cur.contains(r.trim().to_ascii_lowercase().as_str()) {
                        return true;
                    }
                }
            }
        }
        if let Some(ref wl) = patch.add_whitelist_rules {
            if wl.iter().any(|s| !s.trim().is_empty()) {
                return true;
            }
        }
        if let Some(ref urls) = patch.add_url_rules {
            if urls.iter().any(|s| s.trim().starts_with('!')) {
                return true;
            }
        }
        if let Some(ref kws) = patch.add_keyword_rules {
            if kws.iter().any(|s| s.trim().starts_with('!')) {
                return true;
            }
        }
        if patch.block_youtube_shorts == Some(false) && self.block_youtube_shorts {
            return true;
        }
        if patch.block_facebook_reels == Some(false) && self.block_facebook_reels {
            return true;
        }
        if patch.block_instagram_reels == Some(false) && self.block_instagram_reels {
            return true;
        }
        if patch.block_instagram_explore == Some(false) && self.block_instagram_explore {
            return true;
        }
        if let Some(dur) = patch.popup_duration_secs {
            if dur < self.popup_duration_secs {
                return true;
            }
        }
        if let Some(BlockAction::CustomRedirect(_)) = &patch.block_action {
            if self.block_action == BlockAction::LocalClayPopup {
                return true;
            }
        }
        false
    }

    pub fn apply_patch(&mut self, patch: &BrowserShieldPatch) -> Result<(), String> {
        let mut url_set: BTreeSet<String> = self.url_rules.iter().cloned().collect();
        let mut kw_set: BTreeSet<String> = self.keyword_rules.iter().cloned().collect();
        let mut wl_set: BTreeSet<String> = self.whitelist_rules.iter().cloned().collect();

        if let Some(ref adds) = patch.add_url_rules {
            for raw in adds {
                let norm = normalize_url_rule(raw)?;
                if norm.starts_with('!') {
                    wl_set.insert(norm);
                } else {
                    url_set.insert(norm);
                }
            }
        }
        if let Some(ref rems) = patch.remove_url_rules {
            for raw in rems {
                let norm = raw.trim().to_ascii_lowercase();
                url_set.remove(&norm);
            }
        }

        if let Some(ref adds) = patch.add_keyword_rules {
            for raw in adds {
                let norm = normalize_keyword_rule(raw)?;
                if norm.starts_with('!') {
                    wl_set.insert(norm);
                } else {
                    kw_set.insert(norm);
                }
            }
        }
        if let Some(ref rems) = patch.remove_keyword_rules {
            for raw in rems {
                if let Ok(norm) = normalize_keyword_rule(raw) {
                    kw_set.remove(&norm);
                }
                kw_set.remove(&raw.trim().to_ascii_lowercase());
            }
        }

        if let Some(ref adds) = patch.add_whitelist_rules {
            for raw in adds {
                let norm = normalize_whitelist_rule(raw)?;
                wl_set.insert(norm);
            }
        }
        if let Some(ref rems) = patch.remove_whitelist_rules {
            for raw in rems {
                let clean = raw.trim().to_ascii_lowercase();
                wl_set.remove(&clean);
                if !clean.starts_with('!') {
                    wl_set.remove(&format!("!{}", clean));
                }
            }
        }

        self.url_rules = url_set.into_iter().collect();
        self.keyword_rules = kw_set.into_iter().collect();
        self.whitelist_rules = wl_set.into_iter().collect();

        if let Some(v) = patch.block_youtube_shorts {
            self.block_youtube_shorts = v;
        }
        if let Some(v) = patch.block_facebook_reels {
            self.block_facebook_reels = v;
        }
        if let Some(v) = patch.block_instagram_reels {
            self.block_instagram_reels = v;
        }
        if let Some(v) = patch.block_instagram_explore {
            self.block_instagram_explore = v;
        }
        if let Some(v) = patch.popup_duration_secs {
            if !(1..=60).contains(&v) {
                return Err("popup_duration_secs must be between 1 and 60".to_string());
            }
            self.popup_duration_secs = v;
        }
        if let Some(ref act) = patch.block_action {
            self.block_action = act.clone();
        }
        if let Some(ref th) = patch.theme_hint {
            let clean = th.trim().to_ascii_lowercase();
            if matches!(clean.as_str(), "auto" | "light" | "dark" | "system") {
                self.theme_hint = if clean == "system" { "auto".to_string() } else { clean };
            }
        }
        self.policy_version = self.policy_version.saturating_add(1);
        Ok(())
    }

    pub fn evaluate_url_and_text(
        &self,
        raw_url: &str,
        page_title: Option<&str>,
    ) -> ShieldVerdict {
        let parsed = parse_url_parts(raw_url);
        let search_text = extract_searchable_text(&parsed, page_title);

        // 1. Whitelist overrides always win first
        for wl in &self.whitelist_rules {
            let pat = wl.strip_prefix('!').unwrap_or(wl);
            if pat.starts_with("kw:") {
                let kw = pat.strip_prefix("kw:").unwrap_or("");
                if !kw.is_empty() && whole_word_match(&search_text, kw) {
                    return ShieldVerdict {
                        blocked: false,
                        category: ShieldCategory::Allowed,
                        reason: format!("Whitelisted by {}", wl),
                        matched_rule: Some(wl.clone()),
                        safe_exit_url: None,
                    };
                }
            } else if matches_url_pattern(pat, &parsed) {
                return ShieldVerdict {
                    blocked: false,
                    category: ShieldCategory::Allowed,
                    reason: format!("Whitelisted by {}", wl),
                    matched_rule: Some(wl.clone()),
                    safe_exit_url: None,
                };
            }
        }

        // 2. Short-form and feed blockers (YouTube Shorts, Instagram Reels/Explore, Facebook Reels)
        let host = parsed.host.as_str();
        let path = parsed.path.as_str();

        if self.block_youtube_shorts
            && (host == "youtube.com" || host.ends_with(".youtube.com"))
            && (path == "/shorts" || path.starts_with("/shorts/"))
        {
            return ShieldVerdict {
                blocked: true,
                category: ShieldCategory::YoutubeShorts,
                reason: "YouTube Shorts Blocked".to_string(),
                matched_rule: Some("youtube_shorts".to_string()),
                safe_exit_url: Some("https://www.youtube.com/".to_string()),
            };
        }

        if host == "instagram.com" || host.ends_with(".instagram.com") {
            if self.block_instagram_reels
                && (path == "/reels"
                    || path.starts_with("/reels/")
                    || path == "/reel"
                    || path.starts_with("/reel/"))
            {
                return ShieldVerdict {
                    blocked: true,
                    category: ShieldCategory::InstagramReels,
                    reason: "Instagram Reels Blocked".to_string(),
                    matched_rule: Some("instagram_reels".to_string()),
                    safe_exit_url: Some("https://www.instagram.com/".to_string()),
                };
            }
            if self.block_instagram_explore && (path == "/explore" || path.starts_with("/explore/"))
            {
                return ShieldVerdict {
                    blocked: true,
                    category: ShieldCategory::InstagramExplore,
                    reason: "Instagram Explore Blocked".to_string(),
                    matched_rule: Some("instagram_explore".to_string()),
                    safe_exit_url: Some("https://www.instagram.com/".to_string()),
                };
            }
        }

        if self.block_facebook_reels
            && (host == "facebook.com" || host.ends_with(".facebook.com"))
            && (path == "/reels"
                || path.starts_with("/reels/")
                || path.starts_with("/reel/")
                || path == "/watch/reels"
                || path.starts_with("/watch/reels/"))
        {
            return ShieldVerdict {
                blocked: true,
                category: ShieldCategory::FacebookReels,
                reason: "Facebook Reels Blocked".to_string(),
                matched_rule: Some("facebook_reels".to_string()),
                safe_exit_url: Some("https://www.facebook.com/".to_string()),
            };
        }

        // 3. Explicit URL rules
        for rule in &self.url_rules {
            if matches_url_pattern(rule, &parsed) {
                return ShieldVerdict {
                    blocked: true,
                    category: ShieldCategory::UrlRule,
                    reason: "URL Blocked".to_string(),
                    matched_rule: Some(rule.clone()),
                    safe_exit_url: None,
                };
            }
        }

        // 4. Whole-word keyword rules
        for raw_kw in &self.keyword_rules {
            let kw = raw_kw.strip_prefix("kw:").unwrap_or(raw_kw);
            if !kw.is_empty() && whole_word_match(&search_text, kw) {
                return ShieldVerdict {
                    blocked: true,
                    category: ShieldCategory::KeywordRule,
                    reason: "Keyword Blocked".to_string(),
                    matched_rule: Some(raw_kw.clone()),
                    safe_exit_url: None,
                };
            }
        }

        ShieldVerdict {
            blocked: false,
            category: ShieldCategory::Allowed,
            reason: "allowed".to_string(),
            matched_rule: None,
            safe_exit_url: None,
        }
    }
}

struct ParsedUrl {
    full: String,
    host: String,
    path: String,
    host_and_path: String,
    query: String,
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

fn parse_url_parts(raw: &str) -> ParsedUrl {
    let lower = raw.trim().to_ascii_lowercase();
    let (clean_host, clean_path, clean_query) = {
        let without_frag = lower.split('#').next().unwrap_or(&lower);
        let without_scheme = if let Some(idx) = without_frag.find("://") {
            &without_frag[idx + 3..]
        } else {
            without_frag
        };
        let (before_q, query) = match without_scheme.split_once('?') {
            Some((b, q)) => (b, q),
            None => (without_scheme, ""),
        };
        let (host, path) = match before_q.find('/') {
            Some(idx) => (&before_q[..idx], &before_q[idx..]),
            None => (before_q, "/"),
        };
        let ch = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim_end_matches('.')
            .to_string();
        let cp = if path.is_empty() { "/" } else { path }.to_string();
        (ch, cp, query.to_string())
    };
    let host_and_path = format!("{}{}", clean_host, clean_path);
    ParsedUrl {
        full: lower,
        host: clean_host,
        path: clean_path,
        host_and_path,
        query: clean_query,
    }
}

fn matches_url_pattern(raw_pat: &str, u: &ParsedUrl) -> bool {
    let pat = raw_pat.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Some(exact) = pat.strip_prefix('=') {
        return u.host == exact
            || u.host_and_path.trim_end_matches('/') == exact.trim_end_matches('/');
    }
    if pat.contains("://") || pat.contains('*') || pat.contains('?') {
        if pat.contains("://") {
            return glob_match(&pat, &u.full) || glob_match(&pat, &format!("https://{}", u.host_and_path));
        }
        if !pat.contains('/') {
            return glob_match(&pat, &u.host)
                || (u.host.len() > pat.len()
                    && u.host.ends_with(&pat)
                    && u.host.as_bytes()[u.host.len() - pat.len() - 1] == b'.');
        }
        return glob_match(&pat, &u.host_and_path)
            || u.host_and_path
                .strip_prefix("www.")
                .is_some_and(|stripped| glob_match(&pat, stripped));
    }

    if let Some((pat_host, pat_path)) = pat.split_once('/') {
        let host_ok = u.host == pat_host
            || (u.host.len() > pat_host.len()
                && u.host.ends_with(pat_host)
                && u.host.as_bytes()[u.host.len() - pat_host.len() - 1] == b'.');
        if !host_ok {
            return false;
        }
        let want_path = format!("/{}", pat_path.trim_end_matches('/'));
        let got_path = u.path.trim_end_matches('/');
        return got_path == want_path || u.path.starts_with(&format!("{}/", want_path));
    }

    u.host == pat
        || (u.host.len() > pat.len()
            && u.host.ends_with(&pat)
            && u.host.as_bytes()[u.host.len() - pat.len() - 1] == b'.')
}

const SEARCH_QUERY_KEYS: &[&str] = &[
    "q",
    "oq",
    "p",
    "query",
    "search_query",
    "search",
    "keyword",
    "keywords",
    "kw",
    "k",
    "wd",
    "text",
    "tag",
    "tags",
];

fn extract_searchable_text(u: &ParsedUrl, page_title: Option<&str>) -> String {
    let mut parts = Vec::new();
    parts.push(percent_decode_lossy(&u.path));
    if !u.query.is_empty() {
        for pair in u.query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if SEARCH_QUERY_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                parts.push(percent_decode_lossy(v));
            }
        }
    }
    if let Some(title) = page_title {
        parts.push(title.to_ascii_lowercase());
    }
    parts.join(" ")
}

/// Whole-word boundary check across alphanumeric sequences (and hyphen-normalized phrases).
pub fn whole_word_match(haystack: &str, keyword: &str) -> bool {
    let needle = keyword.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    let hay = haystack.to_ascii_lowercase();
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric();

    let mut start = 0usize;
    while let Some(rel) = hay[start..].find(&needle) {
        let idx = start + rel;
        let left_ok = idx == 0 || !is_word(hb[idx - 1]);
        let right_idx = idx + nb.len();
        let right_ok = right_idx >= hb.len() || !is_word(hb[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}
