use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use blocker_core::config::human_duration;
use blocker_core::ipc::{RuleItem, RulesListResult};
use blocker_core::rules::{
    builtin_bypass_domains, parse_rule_line, parse_text, Rule, RuleKind, RuleSet,
};
use blocker_core::{embedded, paths, vault};

use crate::engine::DnsEngine;

pub const KEYWORDS_BIT: u32 = 1;
pub const WHITELIST_BIT: u32 = 2;

#[derive(Clone, Default, PartialEq, Eq)]
struct FileSig {
    valid: bool,
    len: u64,
    mtime_ns: u128,
}

fn file_sig(path: &PathBuf) -> FileSig {
    let Ok(meta) = fs::metadata(path) else {
        return FileSig::default();
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    FileSig {
        valid: true,
        len: meta.len(),
        mtime_ns,
    }
}

struct RuleSrc {
    path: PathBuf,
    baseline: PathBuf,
    label: &'static str,
    defaults: String,
    allow_only: bool,
    bit: u32,
    authorized: String,
    last_sig: FileSig,
}

pub struct EditResult {
    pub ok: bool,
    pub msg: String,
}

struct RulesMgrInner {
    kw: RuleSrc,
    wl: RuleSrc,
    processed: u32,
    reloaded_at: u64,
    blocks: usize,
    allows: usize,
}

pub struct RulesMgr {
    engine: Arc<DnsEngine>,
    builtin: Vec<String>,
    inner: Mutex<RulesMgrInner>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn kind_label(k: RuleKind) -> &'static str {
    match k {
        RuleKind::Suffix => "domain",
        RuleKind::Exact => "exact",
        RuleKind::Glob => "glob",
        RuleKind::Keyword => "keyword",
        RuleKind::Allow => "allow_domain",
        RuleKind::AllowExact => "allow_exact",
        RuleKind::AllowGlob => "allow_glob",
        RuleKind::AllowKeyword => "allow_keyword",
    }
}

impl RulesMgr {
    pub fn new(engine: Arc<DnsEngine>, block_doh: bool) -> Self {
        let builtin = if block_doh {
            builtin_bypass_domains()
        } else {
            Vec::new()
        };
        Self {
            engine,
            builtin,
            inner: Mutex::new(RulesMgrInner {
                kw: RuleSrc {
                    path: paths::keywords(),
                    baseline: paths::baseline(),
                    label: "rules",
                    defaults: embedded::default_keywords(),
                    allow_only: false,
                    bit: KEYWORDS_BIT,
                    authorized: String::new(),
                    last_sig: FileSig::default(),
                },
                wl: RuleSrc {
                    path: paths::whitelist(),
                    baseline: paths::wl_baseline(),
                    label: "whitelist",
                    defaults: embedded::default_whitelist(),
                    allow_only: true,
                    bit: WHITELIST_BIT,
                    authorized: String::new(),
                    last_sig: FileSig::default(),
                },
                processed: 0,
                reloaded_at: unix_now(),
                blocks: 0,
                allows: 0,
            }),
        }
    }

    fn line_for(s: &RuleSrc, r: &Rule) -> String {
        let c = r.canon();
        if s.allow_only {
            c.strip_prefix('!').unwrap_or(&c).to_string()
        } else {
            c
        }
    }

    fn persist_baseline(s: &RuleSrc) {
        if !vault::write(&s.baseline, &s.authorized, 0o600) {
            eprintln!("[WARN] cannot persist baseline of {}", s.label);
        }
    }

    fn init_src(s: &mut RuleSrc, processed: &mut u32) {
        let (dk, disk) = vault::read(&s.path);
        let (bk, base) = vault::read(&s.baseline);
        let have_disk = matches!(
            dk,
            vault::VaultKind::Decoded | vault::VaultKind::LegacyDecoded | vault::VaultKind::Plain
        );
        let have_base = matches!(
            bk,
            vault::VaultKind::Decoded | vault::VaultKind::LegacyDecoded | vault::VaultKind::Plain
        );

        if dk == vault::VaultKind::Undecodable || bk == vault::VaultKind::Undecodable {
            eprintln!(
                "[WARN] {} store unreadable (key lost or damaged) - restoring",
                s.label
            );
        }

        if have_base {
            s.authorized = base;
            if bk == vault::VaultKind::LegacyDecoded {
                Self::persist_baseline(s);
            }
        } else if have_disk {
            s.authorized = disk.clone();
        } else {
            s.authorized = s.defaults.clone();
            eprintln!("[WARN] {} missing: writing built-in default", s.label);
        }

        if !have_base {
            Self::persist_baseline(s);
        }
        if !have_disk && !have_base {
            vault::write(&s.path, &s.authorized, 0o600);
            s.last_sig = file_sig(&s.path);
        } else if !have_disk
            || disk != s.authorized
            || matches!(
                dk,
                vault::VaultKind::Plain | vault::VaultKind::LegacyDecoded
            )
        {
            s.last_sig = FileSig::default();
            Self::process_src(s, false, processed);
        } else {
            s.last_sig = file_sig(&s.path);
        }
    }

    fn process_src(s: &mut RuleSrc, window_open: bool, processed: &mut u32) {
        let (k, disk) = vault::read(&s.path);
        let have = matches!(
            k,
            vault::VaultKind::Decoded | vault::VaultKind::LegacyDecoded | vault::VaultKind::Plain
        );
        if have && disk == s.authorized {
            if matches!(k, vault::VaultKind::Plain | vault::VaultKind::LegacyDecoded) {
                vault::write(&s.path, &s.authorized, 0o600);
            }
            s.last_sig = file_sig(&s.path);
            *processed |= s.bit;
            return;
        }

        let np = parse_text(if have { &disk } else { "" }, s.allow_only, s.label);
        let bp = parse_text(&s.authorized, s.allow_only, s.label);
        let ns = RuleSet::build(&np.rules, &[]);
        let bs = RuleSet::build(&bp.rules, &[]);

        let removed: Vec<&String> = bs
            .block_canon
            .iter()
            .filter(|c| !ns.block_canon.contains(*c))
            .collect();
        let new_allows: Vec<&String> = ns
            .allow_canon
            .iter()
            .filter(|c| !bs.allow_canon.contains(*c))
            .collect();
        let new_blocks: Vec<&String> = ns
            .block_canon
            .iter()
            .filter(|c| !bs.block_canon.contains(*c))
            .collect();

        if (removed.is_empty() && new_allows.is_empty()) || (window_open && have) {
            s.authorized = if have { disk } else { String::new() };
            Self::persist_baseline(s);
            if !removed.is_empty() || !new_allows.is_empty() {
                eprintln!("[WARN] {} loosened inside an authorised unlock window", s.label);
            }
            if matches!(k, vault::VaultKind::Plain | vault::VaultKind::LegacyDecoded) {
                let _ = vault::write(&s.path, &s.authorized, 0o600);
            }
        } else {
            eprintln!(
                "[WARN] TAMPER: {} changed without authorisation ({} removed, {} allow added) - reverting",
                s.label,
                removed.len(),
                new_allows.len()
            );
            let mut text = s.authorized.clone();
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            for c in new_blocks {
                text.push_str(c);
                text.push('\n');
            }
            s.authorized = text;
            Self::persist_baseline(s);
            let _ = vault::write(&s.path, &s.authorized, 0o600);
        }

        s.last_sig = file_sig(&s.path);
        *processed |= s.bit;
    }

    fn publish_locked(&self, g: &mut RulesMgrInner, log: bool) {
        let kp = parse_text(&g.kw.authorized, false, g.kw.label);
        let wp = parse_text(&g.wl.authorized, true, g.wl.label);
        let mut all = kp.rules;
        all.extend(wp.rules);
        let rs = RuleSet::build(&all, &self.builtin);
        g.blocks = rs.block_rules();
        g.allows = rs.allow_rules();
        g.reloaded_at = unix_now();
        self.engine.set_rules(rs);
        if log {
            eprintln!(
                "[INFO] rules loaded: {} block, {} allow (+{} built-in)",
                g.blocks,
                g.allows,
                self.builtin.len()
            );
        }
    }

    pub fn init(&self) {
        vault::ensure_key(true);
        let moved = vault::migrate_legacy();
        if moved > 0 {
            eprintln!("[INFO] migrated {} legacy rule file(s) into AES-256-GCM vault", moved);
        }
        let mut g = self.inner.lock().unwrap();
        let mut proc_mask = 0u32;
        Self::init_src(&mut g.kw, &mut proc_mask);
        Self::init_src(&mut g.wl, &mut proc_mask);
        g.processed |= proc_mask;
        self.publish_locked(&mut g, true);
    }

    pub fn poll(&self, window_open: bool, force: bool) {
        vault::verify_key();
        let mut g = self.inner.lock().unwrap();
        let mut changed = false;
        let mut proc_mask = 0u32;

        let inner = &mut *g;
        for s in [&mut inner.kw, &mut inner.wl] {
            let sig = file_sig(&s.path);
            if !force && sig == s.last_sig {
                continue;
            }
            Self::process_src(s, window_open, &mut proc_mask);
            changed = true;
        }
        g.processed |= proc_mask;
        if changed {
            self.publish_locked(&mut g, false);
        }
    }

    pub fn take_processed(&self) -> u32 {
        let mut g = self.inner.lock().unwrap();
        let r = g.processed;
        g.processed = 0;
        r
    }

    fn add_to(s: &mut RuleSrc, rules: &[Rule], processed: &mut u32) -> EditResult {
        let cur_parsed = parse_text(&s.authorized, s.allow_only, s.label);
        let cur = RuleSet::build(&cur_parsed.rules, &[]);
        let mut text = s.authorized.clone();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let mut seen = BTreeSet::new();
        let mut added = 0usize;
        let mut dup = 0usize;
        for r0 in rules {
            let r = if s.allow_only {
                r0.as_allow()
            } else {
                r0.clone()
            };
            let c = r.canon();
            let exists = if r.is_allow() {
                cur.allow_canon.contains(&c)
            } else {
                cur.block_canon.contains(&c)
            };
            if exists || !seen.insert(c) {
                dup += 1;
                continue;
            }
            text.push_str(&Self::line_for(s, &r));
            text.push('\n');
            added += 1;
        }
        if added == 0 {
            return EditResult {
                ok: true,
                msg: format!("nothing to add ({} already present)", dup),
            };
        }
        s.authorized = text.clone();
        Self::persist_baseline(s);
        if !vault::write(&s.path, &text, 0o600) {
            return EditResult {
                ok: false,
                msg: format!("cannot write the {} store", s.label),
            };
        }
        s.last_sig = file_sig(&s.path);
        *processed |= s.bit;
        EditResult {
            ok: true,
            msg: if dup > 0 {
                format!("added {} rule(s), {} already present", added, dup)
            } else {
                format!("added {} rule(s)", added)
            },
        }
    }

    fn remove_from(s: &mut RuleSrc, canons: &BTreeSet<String>, processed: &mut u32) -> EditResult {
        let mut out = String::new();
        let mut removed = 0usize;
        let mut found = BTreeSet::new();
        for line in s.authorized.lines() {
            let lr = parse_rule_line(line);
            if let Some(r) = lr.rule {
                let effective = if s.allow_only { r.as_allow() } else { r };
                let c = effective.canon();
                if canons.contains(&c) {
                    removed += 1;
                    found.insert(c);
                    continue;
                }
            }
            out.push_str(line);
            out.push('\n');
        }
        if removed == 0 {
            return EditResult {
                ok: true,
                msg: "no matching rules found".to_string(),
            };
        }
        s.authorized = out.clone();
        Self::persist_baseline(s);
        if !vault::write(&s.path, &out, 0o600) {
            return EditResult {
                ok: false,
                msg: format!("cannot write the {} store", s.label),
            };
        }
        s.last_sig = file_sig(&s.path);
        *processed |= s.bit;
        EditResult {
            ok: true,
            msg: format!("removed {} rule line(s)", removed),
        }
    }

    pub fn add(&self, rules: &[Rule]) -> EditResult {
        let mut g = self.inner.lock().unwrap();
        let mut proc_mask = 0u32;
        let res = Self::add_to(&mut g.kw, rules, &mut proc_mask);
        g.processed |= proc_mask;
        if res.ok {
            self.publish_locked(&mut g, true);
        }
        res
    }

    pub fn remove(&self, canons: &BTreeSet<String>) -> EditResult {
        let mut g = self.inner.lock().unwrap();
        let mut proc_mask = 0u32;
        let res = Self::remove_from(&mut g.kw, canons, &mut proc_mask);
        g.processed |= proc_mask;
        if res.ok {
            self.publish_locked(&mut g, true);
        }
        res
    }

    pub fn allow(&self, rules: &[Rule]) -> EditResult {
        let mut g = self.inner.lock().unwrap();
        let mut proc_mask = 0u32;
        let res = Self::add_to(&mut g.wl, rules, &mut proc_mask);
        g.processed |= proc_mask;
        if res.ok {
            self.publish_locked(&mut g, true);
        }
        res
    }

    pub fn unallow(&self, canons: &BTreeSet<String>) -> EditResult {
        let mut g = self.inner.lock().unwrap();
        let mut proc_mask = 0u32;
        let res = Self::remove_from(&mut g.wl, canons, &mut proc_mask);
        g.processed |= proc_mask;
        if res.ok {
            self.publish_locked(&mut g, true);
        }
        res
    }

    pub fn authorized_text(&self) -> String {
        self.inner.lock().unwrap().kw.authorized.clone()
    }

    pub fn whitelist_text(&self) -> String {
        self.inner.lock().unwrap().wl.authorized.clone()
    }

    /// Extracts custom non-builtin user keywords (`kw:...`) and whitelist exceptions (`!...`)
    /// so the MV3 Browser Shield syncs them without exposing built-in adult lists.
    pub fn custom_browser_terms(&self) -> (Vec<String>, Vec<String>) {
        let g = self.inner.lock().unwrap();
        let default_kw_set: BTreeSet<String> = parse_text(&g.kw.defaults, false, "default_kw")
            .rules
            .into_iter()
            .map(|r| r.canon())
            .collect();

        let kp = parse_text(&g.kw.authorized, false, g.kw.label);
        let wp = parse_text(&g.wl.authorized, true, g.wl.label);

        let mut kw_out = BTreeSet::new();
        let mut wl_out = BTreeSet::new();

        for r in wp.rules {
            wl_out.insert(r.canon());
        }
        for r in kp.rules {
            let c = r.canon();
            if default_kw_set.contains(&c) {
                continue;
            }
            if r.is_allow() {
                wl_out.insert(c);
            } else if r.kind == RuleKind::Keyword {
                kw_out.insert(c);
            }
        }
        (kw_out.into_iter().collect(), wl_out.into_iter().collect())
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let g = self.inner.lock().unwrap();
        (g.blocks, g.allows, self.builtin.len())
    }

    pub fn summary(&self) -> String {
        let g = self.inner.lock().unwrap();
        format!(
            "{} block rules, {} allow rules, +{} built-in; last reload {} ago",
            g.blocks,
            g.allows,
            self.builtin.len(),
            human_duration(unix_now().saturating_sub(g.reloaded_at))
        )
    }

    /// Returns parsed rules for the GUI. When `hide_locked` is true, built-in blocklist terms
    /// are excluded from the returned vector so plaintext adult terms are never exposed.
    pub fn list_structured(&self, include_blocks: bool) -> RulesListResult {
        let g = self.inner.lock().unwrap();
        let mut block_rules = Vec::new();
        let mut allow_rules = Vec::new();

        // Always include non-builtin custom rules if unlocked; if hidden, return empty block_rules
        // and safe whitelist summary.
        let wp = parse_text(&g.wl.authorized, true, g.wl.label);
        let default_wl_set: BTreeSet<String> = parse_text(&g.wl.defaults, true, "default_wl")
            .rules
            .into_iter()
            .map(|r| r.canon())
            .collect();

        for r in wp.rules {
            let canon = r.canon();
            allow_rules.push(RuleItem {
                is_builtin: default_wl_set.contains(&canon),
                canon,
                kind: kind_label(r.kind).to_string(),
                value: r.value,
                is_allow: true,
            });
        }

        if include_blocks {
            let default_kw_set: BTreeSet<String> = parse_text(&g.kw.defaults, false, "default_kw")
                .rules
                .into_iter()
                .map(|r| r.canon())
                .collect();
            let kp = parse_text(&g.kw.authorized, false, g.kw.label);
            // Put user custom rules first, capping built-in list so IPC payload stays responsive
            let mut custom = Vec::new();
            let mut builtin_count = 0usize;
            for r in kp.rules {
                let canon = r.canon();
                let is_b = default_kw_set.contains(&canon);
                if is_b {
                    builtin_count += 1;
                    continue;
                }
                if r.is_allow() {
                    allow_rules.push(RuleItem {
                        canon,
                        kind: kind_label(r.kind).to_string(),
                        value: r.value,
                        is_allow: true,
                        is_builtin: false,
                    });
                } else {
                    custom.push(RuleItem {
                        canon,
                        kind: kind_label(r.kind).to_string(),
                        value: r.value,
                        is_allow: false,
                        is_builtin: false,
                    });
                }
            }
            block_rules = custom;
            return RulesListResult {
                hidden: false,
                block_rules,
                allow_rules,
                total_builtin: builtin_count + self.builtin.len(),
            };
        }

        RulesListResult {
            hidden: true,
            block_rules,
            allow_rules,
            total_builtin: g.blocks + self.builtin.len(),
        }
    }
}
