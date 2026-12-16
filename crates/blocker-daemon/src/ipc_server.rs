use std::collections::BTreeSet;
#[cfg(unix)]
use std::fs;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use blocker_core::analytics::Analytics;
use blocker_core::config::{parse_endpoint, parse_time_hm, valid_redirect_url, Config};
use blocker_core::curfew::Curfew;
use blocker_core::shield::{BrowserShieldPatch, BrowserShieldPolicy};
use blocker_core::ipc::{
    CheckResult, ConfigPatch, DaemonStatus, IpcPayload, IpcRequest, IpcResponse,
};
use blocker_core::lock::{Lock, LockErr, LockResult};
use blocker_core::rules::parse_rule_line;
use blocker_core::{embedded, paths, safesearch_target, vault, VERSION};

use crate::crx_server::{manifest_version, CrxServerState};
use crate::engine::DnsEngine;
use crate::notify::Notifier;
use crate::protect;
use crate::redirect::RedirectorState;
use crate::rulesmgr::RulesMgr;

pub struct DaemonCtx {
    pub engine: Arc<DnsEngine>,
    pub mgr: Arc<RulesMgr>,
    pub lock: Arc<Lock>,
    pub curfew: Arc<Mutex<Curfew>>,
    pub notifier: Arc<Notifier>,
    pub redirect_state: Arc<RedirectorState>,
    pub crx_state: Arc<CrxServerState>,
    pub analytics: Arc<Analytics>,
    pub shield_policy: RwLock<BrowserShieldPolicy>,
    pub started_at: Instant,
    pub shutdown_tx: watch::Sender<Option<i32>>,
}

fn map_lock_err(res: LockResult) -> IpcResponse {
    let code = match res.err {
        LockErr::None => return IpcResponse::ok(res.msg, None),
        LockErr::PasswordRequired | LockErr::WindowClosed => "ERR_LOCKED",
        LockErr::BadPassword => "BAD_PASSWORD",
        LockErr::LockedOut => "LOCKED_OUT",
        LockErr::NotConfigured | LockErr::NotApplicable => "ERROR",
    };
    let msg = if res.msg.is_empty() {
        "Unlock password required".to_string()
    } else {
        res.msg
    };
    IpcResponse::err(code, msg)
}

fn check_host_verdict(ctx: &DaemonCtx, raw_input: &str) -> CheckResult {
    let mut raw = raw_input.trim().to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("https://") {
        raw = rest.to_string();
    } else if let Some(rest) = raw.strip_prefix("http://") {
        raw = rest.to_string();
    }
    let (host_part, path_part) = match raw.find('/') {
        Some(idx) => (&raw[..idx], &raw[idx..]),
        None => (raw.as_str(), ""),
    };
    let host = host_part.trim_end_matches('.').to_string();
    let cfg = ctx.engine.config();

    if cfg.block_instagram_explore && (host == "instagram.com" || host.ends_with(".instagram.com")) {
        if path_part.starts_with("/explore")
            || path_part.starts_with("/api/v1/discover")
            || path_part.starts_with("/api/v1/web/search")
            || path_part.starts_with("/api/v1/fbsearch")
            || path_part.starts_with("/api/v1/tags")
            || path_part.starts_with("/tags")
        {
            return CheckResult {
                host,
                blocked: true,
                safesearch_target: None,
                reason: "Browser Policy: Instagram Explore & Search Shield".to_string(),
                builtin: true,
            };
        }
    }

    if cfg.block_reddit_nsfw && (host == "reddit.com" || host.ends_with(".reddit.com")) {
        let mut is_nsfw_sub = false;
        if let Some(sub_path) = path_part.strip_prefix("/r/") {
            let sub = sub_path.split(['/', '?', '#']).next().unwrap_or("");
            for tok in embedded::reddit_nsfw_subreddits() {
                if sub.starts_with(&tok) {
                    is_nsfw_sub = true;
                    break;
                }
            }
        }
        if is_nsfw_sub
            || path_part.starts_with("/over18")
            || path_part.starts_with("/prefs")
            || path_part.starts_with("/settings/feed")
            || path_part.starts_with("/api/v1/me/prefs")
            || path_part.contains("include_over_18")
            || path_part.contains("nsfw")
        {
            return CheckResult {
                host,
                blocked: true,
                safesearch_target: None,
                reason: "Browser Policy: Reddit NSFW & Adult Content Shield".to_string(),
                builtin: true,
            };
        }
    }

    let v = ctx.engine.rules().check(&host);
    if v.blocked {
        let reason = if cfg.hide_rules && !v.builtin {
            "blocked by filter rule (hidden while locked)".to_string()
        } else {
            v.reason
        };
        return CheckResult {
            host,
            blocked: true,
            safesearch_target: None,
            reason,
            builtin: v.builtin,
        };
    }

    if let Some(target) = safesearch_target(&host, cfg.safesearch) {
        return CheckResult {
            host,
            blocked: false,
            safesearch_target: Some(target.to_string()),
            reason: format!("allowed, rewritten to {} (SafeSearch)", target),
            builtin: false,
        };
    }

    CheckResult {
        host,
        blocked: false,
        safesearch_target: None,
        reason: if v.reason.is_empty() {
            "allowed".to_string()
        } else {
            v.reason
        },
        builtin: false,
    }
}

fn build_status(ctx: &DaemonCtx) -> DaemonStatus {
    build_status_for_user(ctx, "default")
}

fn build_status_for_user(ctx: &DaemonCtx, user_key: &str) -> DaemonStatus {
    let cfg = ctx.engine.config();
    let (blocks, allows, builtin) = ctx.mgr.counts();
    let st = &ctx.engine.stats;
    let crx_active = ctx
        .crx_state
        .active
        .load(std::sync::atomic::Ordering::Relaxed);
    let ext_id = ctx.crx_state.ext_id.read().unwrap().clone();
    let curfew_status = {
        let g = ctx.curfew.lock().unwrap();
        g.status(chrono::Local::now(), ctx.started_at.elapsed().as_millis() as u64)
    };
    let health_matrix = protect::health_matrix(&cfg, crx_active);

    DaemonStatus {
        version: VERSION.to_string(),
        active: !paths::disabled_flag().exists(),
        uptime_secs: ctx.started_at.elapsed().as_secs(),
        listen_addr: cfg.listen.to_string(),
        upstreams: cfg.upstreams.iter().map(|u| u.to_string()).collect(),
        block_rules_count: blocks,
        allow_rules_count: allows,
        builtin_bypass_count: builtin,
        total_queries: st
            .total
            .load(std::sync::atomic::Ordering::Relaxed),
        blocked_queries: st
            .blocked
            .load(std::sync::atomic::Ordering::Relaxed),
        cache_hits: st
            .cached
            .load(std::sync::atomic::Ordering::Relaxed),
        forwarded_queries: st
            .forwarded
            .load(std::sync::atomic::Ordering::Relaxed),
        safesearch_rewrites: st
            .safesearch
            .load(std::sync::atomic::Ordering::Relaxed),
        redirect_enabled: cfg.redirect,
        redirect_url: cfg.redirect_url.clone(),
        redirect_served: ctx
            .redirect_state
            .served
            .load(std::sync::atomic::Ordering::Relaxed),
        safesearch_enabled: cfg.safesearch,
        block_doh_enabled: cfg.block_doh,
        firewall_enabled: cfg.firewall,
        resolver_takeover_enabled: cfg.takeover_resolver,
        browser_policies_enabled: cfg.browser_policies,
        ig_explore_blocked: cfg.block_instagram_explore,
        reddit_nsfw_blocked: cfg.block_reddit_nsfw,
        hide_rules: cfg.hide_rules,
        shield_ext_id: ext_id,
        crx_server_active: crx_active,
        lock: ctx.lock.snapshot(),
        curfew: curfew_status,
        shield_policy: ctx.shield_policy.read().unwrap().resolve_shield_policy_for_user(user_key),
        health_matrix,
        platform: std::env::consts::OS.to_string(),
    }
}

fn patch_requires_unlock(cur: &Config, p: &ConfigPatch) -> bool {
    if p.safesearch == Some(false) && cur.safesearch {
        return true;
    }
    if p.block_doh == Some(false) && cur.block_doh {
        return true;
    }
    if p.firewall == Some(false) && cur.firewall {
        return true;
    }
    if p.browser_policies == Some(false) && cur.browser_policies {
        return true;
    }
    if p.block_instagram_explore == Some(false) && cur.block_instagram_explore {
        return true;
    }
    if p.block_reddit_nsfw == Some(false) && cur.block_reddit_nsfw {
        return true;
    }
    if p.takeover_resolver == Some(false) && cur.takeover_resolver {
        return true;
    }
    if p.redirect == Some(false) && cur.redirect {
        return true;
    }
    if p.hide_rules == Some(false) && cur.hide_rules {
        return true;
    }
    if p.curfew == Some(false) && cur.curfew {
        return true;
    }
    if cur.curfew
        && (p.curfew_start.is_some()
            || p.curfew_end.is_some()
            || p.curfew_boot_grace_sec.is_some())
    {
        return true;
    }
    if p.lock_mode.is_some() && p.lock_mode != Some(cur.lock_mode) {
        return true;
    }
    if p.upstreams.is_some() || p.redirect_url.is_some() {
        return true;
    }
    false
}

fn apply_config_patch(ctx: &DaemonCtx, patch: ConfigPatch, pw: Option<&str>, user_key: &str) -> IpcResponse {
    let mut cfg = ctx.engine.config();
    if patch_requires_unlock(&cfg, &patch) {
        let auth = ctx.lock.authorize_action(pw.unwrap_or(""));
        if !auth.ok() {
            return map_lock_err(auth);
        }
    }

    if let Some(ups) = patch.upstreams {
        let mut parsed = Vec::new();
        for u in ups {
            let Some(sa) = parse_endpoint(&u, 53) else {
                return IpcResponse::err("ERROR", format!("invalid upstream address '{}'", u));
            };
            parsed.push(sa);
        }
        if parsed.is_empty() {
            return IpcResponse::err("ERROR", "at least one upstream resolver is required");
        }
        cfg.upstreams = parsed;
    }
    if let Some(v) = patch.safesearch {
        cfg.safesearch = v;
    }
    if let Some(v) = patch.block_doh {
        cfg.block_doh = v;
    }
    if let Some(v) = patch.firewall {
        cfg.firewall = v;
    }
    if let Some(v) = patch.browser_policies {
        cfg.browser_policies = v;
    }
    if let Some(v) = patch.block_instagram_explore {
        cfg.block_instagram_explore = v;
    }
    if let Some(v) = patch.block_reddit_nsfw {
        cfg.block_reddit_nsfw = v;
    }
    if let Some(v) = patch.takeover_resolver {
        cfg.takeover_resolver = v;
    }
    if let Some(v) = patch.redirect {
        cfg.redirect = v;
    }
    if let Some(url) = patch.redirect_url {
        if !valid_redirect_url(&url) {
            return IpcResponse::err("ERROR", "invalid redirect URL");
        }
        cfg.redirect_url = url.clone();
        ctx.redirect_state.update_url(url);
    }
    if let Some(v) = patch.hide_rules {
        cfg.hide_rules = v;
    }
    if let Some(v) = patch.curfew {
        cfg.curfew = v;
    }
    if let Some(s) = patch.curfew_start {
        let Some((h, m)) = parse_time_hm(&s) else {
            return IpcResponse::err("ERROR", "invalid curfew start time (expected HH:MM)");
        };
        cfg.curfew_start_hour = h;
        cfg.curfew_start_min = m;
    }
    if let Some(e) = patch.curfew_end {
        let Some((h, m)) = parse_time_hm(&e) else {
            return IpcResponse::err("ERROR", "invalid curfew end time (expected HH:MM)");
        };
        cfg.curfew_end_hour = h;
        cfg.curfew_end_min = m;
    }
    if let Some(g) = patch.curfew_boot_grace_sec {
        if !(1..=300).contains(&g) {
            return IpcResponse::err("ERROR", "boot grace must be 1..300 seconds");
        }
        cfg.curfew_boot_grace_sec = g;
    }
    if let Some(v) = patch.popup {
        cfg.popup = v;
    }
    if let Some(m) = patch.lock_mode {
        cfg.lock_mode = m;
    }

    persist_config_file(&cfg);

    ctx.engine.update_config(cfg.clone());
    ctx.lock.update_config(&cfg);
    ctx.notifier.update_config(cfg.clone());
    {
        let mut curf = ctx.curfew.lock().unwrap();
        curf.update_config(cfg.clone());
        let cc = curf.config();
        let _ = cc.save_to_vault();
    }
    if let Some(ig) = patch.block_instagram_explore {
        let mut sp = ctx.shield_policy.write().unwrap();
        sp.block_instagram_explore = ig;
        sp.policy_version = sp.policy_version.saturating_add(1);
        let _ = sp.save_to_vault();
    }
    sync_crx_shield(ctx);
    if protect::active() {
        protect::policies_apply(&cfg);
    }

    IpcResponse::ok(
        "Configuration updated",
        Some(IpcPayload::Status(build_status_for_user(ctx, user_key))),
    )
}

fn persist_config_file(cfg: &Config) {
    let serialized = cfg.serialize();
    #[cfg(unix)]
    {
        if protect::active() {
            let _ = protect::set_immutable(&paths::conf(), false);
            let _ = vault::write_atomic(&paths::conf(), serialized.as_bytes(), 0o600);
            let _ = protect::set_immutable(&paths::conf(), true);
        } else {
            let _ = vault::write_atomic(&paths::conf(), serialized.as_bytes(), 0o600);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = vault::write_atomic(&paths::conf(), serialized.as_bytes(), 0o600);
    }
}

fn sync_crx_shield(ctx: &DaemonCtx) {
    let policy = ctx.shield_policy.read().unwrap().clone();
    ctx.crx_state.sync_shield(&policy, &ctx.mgr);
}

pub fn handle_json_request(ctx: &DaemonCtx, req: IpcRequest) -> (IpcResponse, Option<i32>) {
    handle_json_request_for_user(ctx, req, "default")
}

pub fn handle_json_request_for_user(ctx: &DaemonCtx, req: IpcRequest, user_key: &str) -> (IpcResponse, Option<i32>) {
    match req {
        IpcRequest::Ping => (IpcResponse::ok("pong", None), None),
        IpcRequest::Status => (
            IpcResponse::ok("ok", Some(IpcPayload::Status(build_status_for_user(ctx, user_key)))),
            None,
        ),
        IpcRequest::Analytics => {
            let snap = ctx.analytics.snapshot();
            (
                IpcResponse::ok("ok", Some(IpcPayload::Analytics(snap))),
                None,
            )
        }
        IpcRequest::CheckHost { host } => {
            if host.trim().is_empty() {
                return (IpcResponse::err("ERROR", "hostname required"), None);
            }
            let res = check_host_verdict(ctx, &host);
            (IpcResponse::ok("ok", Some(IpcPayload::Check(res))), None)
        }
        IpcRequest::AddRules { lines, password } => {
            let mut rules = Vec::new();
            let mut warnings = Vec::new();
            let mut any_allow = false;
            for line in &lines {
                let lr = parse_rule_line(line);
                if let Some(err) = lr.error {
                    warnings.push(format!("{}: {}", line.trim(), err));
                } else if let Some(r) = lr.rule {
                    any_allow |= r.is_allow();
                    rules.push(r);
                }
            }
            if rules.is_empty() {
                let msg = if warnings.is_empty() {
                    "no valid rules provided".to_string()
                } else {
                    warnings.join("; ")
                };
                return (IpcResponse::err("ERROR", msg), None);
            }
            if any_allow {
                let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                if !auth.ok() {
                    return (map_lock_err(auth), None);
                }
            }
            let ed = ctx.mgr.add(&rules);
            if ed.ok {
                sync_crx_shield(ctx);
                let msg = if warnings.is_empty() {
                    ed.msg
                } else {
                    format!("{} (skipped: {})", ed.msg, warnings.join("; "))
                };
                (IpcResponse::ok(msg, None), None)
            } else {
                (IpcResponse::err("ERROR", ed.msg), None)
            }
        }
        IpcRequest::RemoveRules { canons, password } => {
            let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
            if !auth.ok() {
                return (map_lock_err(auth), None);
            }
            let set: BTreeSet<String> = canons.into_iter().collect();
            let ed = ctx.mgr.remove(&set);
            if ed.ok {
                sync_crx_shield(ctx);
                (IpcResponse::ok(ed.msg, None), None)
            } else {
                (IpcResponse::err("ERROR", ed.msg), None)
            }
        }
        IpcRequest::AllowRules { lines, password } => {
            let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
            if !auth.ok() {
                return (map_lock_err(auth), None);
            }
            let mut rules = Vec::new();
            let mut warnings = Vec::new();
            for line in &lines {
                let lr = parse_rule_line(line);
                if let Some(err) = lr.error {
                    warnings.push(format!("{}: {}", line.trim(), err));
                } else if let Some(r) = lr.rule {
                    rules.push(r.as_allow());
                }
            }
            if rules.is_empty() {
                return (
                    IpcResponse::err(
                        "ERROR",
                        if warnings.is_empty() {
                            "no valid whitelist entries".to_string()
                        } else {
                            warnings.join("; ")
                        },
                    ),
                    None,
                );
            }
            let ed = ctx.mgr.allow(&rules);
            if ed.ok {
                sync_crx_shield(ctx);
                (IpcResponse::ok(ed.msg, None), None)
            } else {
                (IpcResponse::err("ERROR", ed.msg), None)
            }
        }
        IpcRequest::UnallowRules { canons, .. } => {
            let set: BTreeSet<String> = canons.into_iter().collect();
            let ed = ctx.mgr.unallow(&set);
            if ed.ok {
                sync_crx_shield(ctx);
                (IpcResponse::ok(ed.msg, None), None)
            } else {
                (IpcResponse::err("ERROR", ed.msg), None)
            }
        }
        IpcRequest::ListRules { password } => {
            let cfg = ctx.engine.config();
            let include_blocks = if cfg.hide_rules {
                if let Some(pw) = password.as_deref() {
                    let auth = ctx.lock.authorize_action(pw);
                    if !auth.ok() {
                        return (map_lock_err(auth), None);
                    }
                    true
                } else {
                    false
                }
            } else {
                true
            };
            let list = ctx.mgr.list_structured(include_blocks);
            (
                IpcResponse::ok("ok", Some(IpcPayload::RulesList(list))),
                None,
            )
        }
        IpcRequest::UnblockHost { host, password } => {
            let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
            if !auth.ok() {
                return (map_lock_err(auth), None);
            }
            let target = host.trim().to_ascii_lowercase();
            if target.is_empty() {
                return (IpcResponse::err("ERROR", "target domain required"), None);
            }
            let mut canons = BTreeSet::new();
            for item in [
                target.clone(),
                format!("={}", target),
                format!("kw:{}", target),
                format!("www.{}", target),
                format!("=www.{}", target),
                format!("*.{}", target),
            ] {
                canons.insert(item);
            }
            let er = ctx.mgr.remove(&canons);
            let mut wl = Vec::new();
            if let Some(r) = parse_rule_line(&format!("!{}", target)).rule {
                wl.push(r);
            }
            if let Some(r) = parse_rule_line(&format!("!*.{}", target)).rule {
                wl.push(r);
            }
            let ea = ctx.mgr.allow(&wl);
            sync_crx_shield(ctx);
            (
                IpcResponse::ok(format!("unblocked '{}': {}; {}", target, er.msg, ea.msg), None),
                None,
            )
        }
        IpcRequest::RequestUnlock { password } => {
            let res = ctx.lock.request_unlock(password.as_deref().unwrap_or(""));
            (map_lock_err(res), None)
        }
        IpcRequest::CancelUnlock => {
            ctx.lock.cancel_unlock();
            (
                IpcResponse::ok(
                    "unlock waiting period cancelled",
                    Some(IpcPayload::Status(build_status_for_user(ctx, user_key))),
                ),
                None,
            )
        }
        IpcRequest::StartWait24h => {
            let res = ctx.lock.start_wait_24h();
            (
                IpcResponse::ok(res.msg, Some(IpcPayload::Status(build_status_for_user(ctx, user_key)))),
                None,
            )
        }
        IpcRequest::UnlockWithPassword { password } => {
            let res = ctx.lock.unlock_with_password(&password);
            if res.ok() {
                (
                    IpcResponse::ok(res.msg, Some(IpcPayload::Status(build_status_for_user(ctx, user_key)))),
                    None,
                )
            } else {
                (map_lock_err(res), None)
            }
        }
        IpcRequest::RelockNow => {
            ctx.lock.relock_now();
            (
                IpcResponse::ok(
                    "protection re-locked",
                    Some(IpcPayload::Status(build_status_for_user(ctx, user_key))),
                ),
                None,
            )
        }
        IpcRequest::UpdateConfig { patch, password } => {
            (apply_config_patch(ctx, patch, password.as_deref(), user_key), None)
        }
        IpcRequest::GetShieldPolicy => {
            sync_crx_shield(ctx);
            let policy = ctx
                .shield_policy
                .read()
                .unwrap()
                .resolve_shield_policy_for_user(user_key);
            (
                IpcResponse::ok("ok", Some(IpcPayload::ShieldPolicy(policy))),
                None,
            )
        }
        IpcRequest::UpdateShieldPolicy { patch, password } => {
            let mut next = ctx.shield_policy.read().unwrap().clone();
            if next.requires_unlock_for_user(user_key, &patch) {
                let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                if !auth.ok() {
                    return (map_lock_err(auth), None);
                }
            }
            if let Err(e) = next.apply_patch_for_user(user_key, &patch) {
                return (IpcResponse::err("ERROR", e), None);
            }
            let _ = next.save_to_vault();
            *ctx.shield_policy.write().unwrap() = next.clone();
            sync_crx_shield(ctx);
            (
                IpcResponse::ok(
                    "Browser Shield policy updated",
                    Some(IpcPayload::Status(build_status_for_user(ctx, user_key))),
                ),
                None,
            )
        }
        IpcRequest::UpdateFeedBlockingPrefs { prefs, password } => {
            let patch = BrowserShieldPatch {
                block_youtube_shorts: Some(prefs.block_youtube_shorts),
                block_facebook_reels: Some(prefs.block_facebook_reels),
                block_instagram_reels: Some(prefs.block_instagram_reels),
                block_instagram_explore: Some(prefs.block_instagram_explore),
                ..Default::default()
            };
            let mut next = ctx.shield_policy.read().unwrap().clone();
            if next.requires_unlock_for_user(user_key, &patch) {
                let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                if !auth.ok() {
                    return (map_lock_err(auth), None);
                }
            }
            if let Err(e) = next.apply_patch_for_user(user_key, &patch) {
                return (IpcResponse::err("ERROR", e), None);
            }
            let _ = next.save_to_vault();
            *ctx.shield_policy.write().unwrap() = next;
            sync_crx_shield(ctx);
            (
                IpcResponse::ok(
                    "Per-user feed blocking preferences updated",
                    Some(IpcPayload::Status(build_status_for_user(ctx, user_key))),
                ),
                None,
            )
        }
        IpcRequest::GetCurfewConfig => {
            let cfg = ctx.curfew.lock().unwrap().config();
            (
                IpcResponse::ok("ok", Some(IpcPayload::CurfewConfig(cfg))),
                None,
            )
        }
        IpcRequest::UpdateCurfew { patch, password } => {
            let (next_curfew, next_main_cfg) = {
                let mut cg = ctx.curfew.lock().unwrap();
                let mono = cg.active_mono_secs();
                let mut next = cg.config();
                if next.requires_unlock(&patch, mono) {
                    let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                    if !auth.ok() {
                        return (map_lock_err(auth), None);
                    }
                }
                if let Err(e) = next.apply_patch(&patch, mono) {
                    return (IpcResponse::err("ERROR", e), None);
                }
                let _ = next.save_to_vault();
                cg.update_curfew_config(next.clone(), true);
                let mut mcfg = ctx.engine.config();
                cg.sync_into_legacy(&mut mcfg);
                (next, mcfg)
            };

            persist_config_file(&next_main_cfg);
            ctx.engine.update_config(next_main_cfg);
            if !next_curfew.enabled && !next_curfew.timer_active {
                ctx.engine.set_force_sinkhole(false);
            } else if patch.cancel_timer == Some(true)
                && !next_curfew.is_in_schedule_at(chrono::Local::now())
            {
                ctx.engine.set_force_sinkhole(false);
            }

            (
                IpcResponse::ok(
                    "PC Curfew schedule/timer updated",
                    Some(IpcPayload::Status(build_status_for_user(ctx, user_key))),
                ),
                None,
            )
        }
        IpcRequest::TestAlert => {
            let sent = ctx.notifier.broadcast_alert(
                "Blocker Alert Test",
                "Desktop notifications and night curfew alerts are working properly!",
                10,
                false,
            );
            if sent {
                (
                    IpcResponse::ok("notification sent to active graphical session(s)", None),
                    None,
                )
            } else {
                (
                    IpcResponse::err(
                        "ERROR",
                        "no active OS alert helper found; Tauri desktop notification still available",
                    ),
                    None,
                )
            }
        }
        IpcRequest::RefreshBrowserPolicies => {
            let cfg = ctx.engine.config();
            let disabled = ctx.shield_policy.read().unwrap().disabled_browsers.clone();
            protect::policies_apply_with_disabled(&cfg, &disabled);
            (
                IpcResponse::ok("browser enterprise policies refreshed", None),
                None,
            )
        }
        IpcRequest::GetBrowsers => {
            let sp = ctx.shield_policy.read().unwrap();
            let browsers = protect::detect_browsers(&sp.disabled_browsers);
            (
                IpcResponse::ok(
                    "ok",
                    Some(IpcPayload::Browsers(blocker_core::ipc::BrowserListResult {
                        browsers,
                        auto_protect_new_browsers: sp.auto_protect_new_browsers,
                    })),
                ),
                None,
            )
        }
        IpcRequest::SetBrowserProtected { id, enabled, password } => {
            let cfg = ctx.engine.config();
            let mut next = ctx.shield_policy.read().unwrap().clone();
            let currently_disabled = next.disabled_browsers.iter().any(|d| d == &id);
            if !enabled && !currently_disabled {
                let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                if !auth.ok() {
                    return (map_lock_err(auth), None);
                }
            }
            if enabled {
                next.disabled_browsers.retain(|d| d != &id);
            } else if !currently_disabled {
                next.disabled_browsers.push(id.clone());
            }
            if let Err(e) = protect::apply_browser_policy(&id, enabled, &cfg) {
                return (IpcResponse::err("ERROR", e), None);
            }
            let _ = next.save_to_vault();
            *ctx.shield_policy.write().unwrap() = next.clone();
            sync_crx_shield(ctx);
            let browsers = protect::detect_browsers(&next.disabled_browsers);
            (
                IpcResponse::ok(
                    if enabled {
                        format!("{} protection enabled", id)
                    } else {
                        format!("{} protection disabled", id)
                    },
                    Some(IpcPayload::Browsers(blocker_core::ipc::BrowserListResult {
                        browsers,
                        auto_protect_new_browsers: next.auto_protect_new_browsers,
                    })),
                ),
                None,
            )
        }
        IpcRequest::ProtectAllBrowsers => {
            let cfg = ctx.engine.config();
            let mut next = ctx.shield_policy.read().unwrap().clone();
            next.disabled_browsers.clear();
            protect::policies_apply_with_disabled(&cfg, &next.disabled_browsers);
            let _ = next.save_to_vault();
            *ctx.shield_policy.write().unwrap() = next.clone();
            sync_crx_shield(ctx);
            let browsers = protect::detect_browsers(&next.disabled_browsers);
            (
                IpcResponse::ok(
                    "All detected browsers protected",
                    Some(IpcPayload::Browsers(blocker_core::ipc::BrowserListResult {
                        browsers,
                        auto_protect_new_browsers: next.auto_protect_new_browsers,
                    })),
                ),
                None,
            )
        }
        IpcRequest::SetAutoProtectNewBrowsers { enabled, password } => {
            let mut next = ctx.shield_policy.read().unwrap().clone();
            if !enabled && next.auto_protect_new_browsers {
                let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                if !auth.ok() {
                    return (map_lock_err(auth), None);
                }
            }
            next.auto_protect_new_browsers = enabled;
            let _ = next.save_to_vault();
            *ctx.shield_policy.write().unwrap() = next.clone();
            let browsers = protect::detect_browsers(&next.disabled_browsers);
            (
                IpcResponse::ok(
                    if enabled {
                        "Auto-protect new browsers enabled"
                    } else {
                        "Auto-protect new browsers disabled"
                    },
                    Some(IpcPayload::Browsers(blocker_core::ipc::BrowserListResult {
                        browsers,
                        auto_protect_new_browsers: next.auto_protect_new_browsers,
                    })),
                ),
                None,
            )
        }
        IpcRequest::ClearBrowserExtensionCache => {
            let ext_id = ctx.crx_state.ext_id.read().unwrap().clone();
            let ver = manifest_version(&embedded::extension_assets());
            match protect::clear_stale_browser_extension_cache(&ext_id, &ver) {
                Ok(n) => (
                    IpcResponse::ok(
                        format!("cleared stale extension cache in {} browser profile(s)", n),
                        None,
                    ),
                    None,
                ),
                Err(e) => (IpcResponse::err("ERROR", e), None),
            }
        }
        IpcRequest::StopDaemon { password, upgrade } => {
            if !upgrade {
                let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
                if !auth.ok() {
                    return (map_lock_err(auth), None);
                }
            }
            let cfg = ctx.engine.config();
            protect::disarm(&cfg, false);
            (
                IpcResponse::ok(
                    if upgrade {
                        "blocker stopped for upgrade"
                    } else {
                        "blocker stopped and protections lifted"
                    },
                    None,
                ),
                Some(42),
            )
        }
        IpcRequest::Uninstall { password } => {
            let auth = ctx.lock.authorize_action(password.as_deref().unwrap_or(""));
            if !auth.ok() {
                return (map_lock_err(auth), None);
            }
            let cfg = ctx.engine.config();
            protect::disarm(&cfg, true);
            (
                IpcResponse::ok("blocker uninstalled; restoring DNS and cleaning up", None),
                Some(99),
            )
        }
        IpcRequest::ExportDiagnostics => {
            let status = build_status(ctx);
            let analytics = ctx.analytics.snapshot();
            let diag = serde_json::json!({
                "status": status,
                "analytics": analytics,
            });
            (
                IpcResponse::ok(
                    "ok",
                    Some(IpcPayload::Diagnostics(
                        serde_json::to_string_pretty(&diag).unwrap_or_default(),
                    )),
                ),
                None,
            )
        }
        IpcRequest::RecordBrowserKick { host } => {
            ctx.analytics.record_browser_kick(&host);
            (IpcResponse::ok("recorded", None), None)
        }
    }
}

fn handle_legacy_text(ctx: &DaemonCtx, raw: &str) -> (String, Option<i32>) {
    let (header, body) = match raw.find('\n') {
        Some(idx) => (&raw[..idx], &raw[idx + 1..]),
        None => (raw, ""),
    };
    let mut parts = header.split('\t');
    let cmd = parts.next().unwrap_or("").trim();
    let pw = parts.next().map(|s| s.to_string()).filter(|s| !s.is_empty());

    let req = match cmd {
        "PING" => IpcRequest::Ping,
        "STATUS" => IpcRequest::Status,
        "CHECK" => IpcRequest::CheckHost {
            host: body.to_string(),
        },
        "ADD" => IpcRequest::AddRules {
            lines: body.lines().map(|l| l.to_string()).collect(),
            password: pw,
        },
        "REMOVE" => {
            let mut canons = Vec::new();
            for line in body.lines() {
                if let Some(r) = parse_rule_line(line).rule {
                    canons.push(r.canon());
                }
            }
            IpcRequest::RemoveRules {
                canons,
                password: pw,
            }
        }
        "ALLOW" => IpcRequest::AllowRules {
            lines: body.lines().map(|l| l.to_string()).collect(),
            password: pw,
        },
        "UNALLOW" => {
            let mut canons = Vec::new();
            for line in body.lines() {
                if let Some(r) = parse_rule_line(line).rule {
                    canons.push(r.as_allow().canon());
                }
            }
            IpcRequest::UnallowRules {
                canons,
                password: pw,
            }
        }
        "UNLOCK_REQUEST" => IpcRequest::RequestUnlock { password: pw },
        "UNLOCK_CANCEL" => IpcRequest::CancelUnlock,
        "TEST_ALERT" => IpcRequest::TestAlert,
        "STOP" => IpcRequest::StopDaemon {
            password: pw,
            upgrade: false,
        },
        "UPGRADE" => IpcRequest::StopDaemon {
            password: pw,
            upgrade: true,
        },
        "UNINSTALL" => IpcRequest::Uninstall { password: pw },
        "UNBLOCK" => IpcRequest::UnblockHost {
            host: body.to_string(),
            password: pw,
        },
        "LIST" => {
            let cfg = ctx.engine.config();
            if cfg.hide_rules {
                let auth = ctx.lock.authorize_action(pw.as_deref().unwrap_or(""));
                if !auth.ok() {
                    let r = map_lock_err(auth);
                    return (format!("ERR\n{}\n", r.code), None);
                }
            }
            let out = format!(
                "OK\n# ---- rules ----\n{}\n# ---- whitelist ----\n{}\n",
                ctx.mgr.authorized_text(),
                ctx.mgr.whitelist_text()
            );
            return (out, None);
        }
        other => {
            return (format!("ERR\nunknown command: {}\n", other), None);
        }
    };

    let (resp, exit_code) = handle_json_request(ctx, req);
    let text = match resp.data {
        Some(IpcPayload::Status(st)) => format!(
            "blocker {} up {}s\n  listening  : {}\n  rules      : {}\n  queries    : total {}, blocked {}, cache hits {}, forwarded {}, safesearch {}\n  lock       : {}\n",
            st.version, st.uptime_secs, st.listen_addr, ctx.mgr.summary(),
            st.total_queries, st.blocked_queries, st.cache_hits, st.forwarded_queries, st.safesearch_rewrites,
            st.lock.description
        ),
        Some(IpcPayload::Check(c)) => {
            if c.blocked {
                format!("BLOCKED ({})\n", c.reason)
            } else {
                format!("{}\n", c.reason)
            }
        }
        _ => format!("{}\n", resp.message),
    };
    if resp.ok {
        (format!("OK\n{}", text), exit_code)
    } else if resp.code == "PASSWORD_REQUIRED" {
        ("ERR\nPASSWORD_REQUIRED\n".to_string(), exit_code)
    } else {
        (format!("ERR\n{}", text), exit_code)
    }
}

async fn process_raw_message(ctx: &DaemonCtx, raw: &[u8], user_key: &str) -> (Vec<u8>, Option<i32>) {
    let trimmed = std::str::from_utf8(raw).unwrap_or("").trim();
    if trimmed.starts_with('{') {
        match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => {
                let (resp, exit_code) = handle_json_request_for_user(ctx, req, user_key);
                let mut json = serde_json::to_vec(&resp).unwrap_or_else(|_| {
                    br#"{"ok":false,"code":"ERROR","message":"serialization failure","data":null}"#
                        .to_vec()
                });
                json.push(b'\n');
                (json, exit_code)
            }
            Err(e) => {
                let resp = IpcResponse::err("ERROR", format!("invalid JSON request: {}", e));
                let mut json = serde_json::to_vec(&resp).unwrap();
                json.push(b'\n');
                (json, None)
            }
        }
    } else {
        let (text, exit_code) = handle_legacy_text(ctx, trimmed);
        (text.into_bytes(), exit_code)
    }
}

#[cfg(unix)]
pub async fn start_ipc_server(ctx: Arc<DaemonCtx>) -> Result<(), String> {
    use tokio::net::UnixListener;

    let primary = paths::control_sock();
    if let Some(parent) = primary.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {}", parent.display(), e))?;
    }
    let _ = fs::remove_file(&primary);
    let listener =
        UnixListener::bind(&primary).map_err(|e| format!("bind {}: {}", primary.display(), e))?;
    protect::ensure_control_socket_permissions(&primary);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&primary, fs::Permissions::from_mode(0o666));
    }
    spawn_unix_accept_loop(ctx.clone(), listener);

    // Optional legacy /run/blocker/control.sock when running as root on Linux
    if protect::active() {
        let leg = paths::legacy_run_sock();
        if leg != primary {
            if let Some(p) = leg.parent() {
                let _ = fs::create_dir_all(p);
            }
            let _ = fs::remove_file(&leg);
            if let Ok(leg_l) = UnixListener::bind(&leg) {
                protect::ensure_control_socket_permissions(&leg);
                spawn_unix_accept_loop(ctx, leg_l);
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn spawn_unix_accept_loop(ctx: Arc<DaemonCtx>, listener: tokio::net::UnixListener) {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            };
            let c = ctx.clone();
            tokio::spawn(async move {
                // Verify peer credential UID via SO_PEERCRED
                let Ok(cred) = stream.peer_cred() else {
                    return;
                };
                let my_uid = unsafe { libc::geteuid() };
                let peer_uid = cred.uid();
                if peer_uid != my_uid && peer_uid != 0 && !(1000..65534).contains(&peer_uid) {
                    return;
                }

                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 4096];
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        stream.read(&mut chunk),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.starts_with(b"{") && buf.ends_with(b"\n") {
                                break;
                            }
                            if buf.len() >= (8 << 20) {
                                return;
                            }
                        }
                        _ => return,
                    }
                }
                let user_key = format!("uid:{}", peer_uid);
                let (reply, exit_code) = process_raw_message(&c, &buf, &user_key).await;
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
                if let Some(code) = exit_code {
                    let _ = c.shutdown_tx.send(Some(code));
                }
            });
        }
    });
}

#[cfg(windows)]
pub async fn start_ipc_server(ctx: Arc<DaemonCtx>) -> Result<(), String> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    let pipe_name = paths::control_pipe_name();

    fn create_pipe_instance(name: &str, first: bool) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
        // LocalSystem & Administrators: Full Control; Interactive & Authenticated Users: R/W; Network & Anonymous: Denied.
        let sddl = "D:(D;;GA;;;NU)(D;;GA;;;AN)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)(A;;GRGW;;;AU)";
        let w_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut psd = PSECURITY_DESCRIPTOR::default();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(w_sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut psd,
                None,
            )
            .is_ok()
        };
        if !ok {
            return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
        }
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd.0,
            bInheritHandle: false.into(),
        };
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        let res = unsafe {
            opts.create_with_security_attributes_raw(
                name,
                &mut sa as *mut _ as *mut c_void,
            )
        };
        unsafe {
            if !psd.0.is_null() {
                let _ = LocalFree(Some(HLOCAL(psd.0)));
            }
        }
        res.map_err(|e| format!("create named pipe {}: {}", name, e))
    }

    let first_server = create_pipe_instance(&pipe_name, true)?;
    tokio::spawn(async move {
        let mut server = first_server;
        loop {
            if server.connect().await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
            let next = match create_pipe_instance(&pipe_name, false) {
                Ok(next) => next,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let conn = std::mem::replace(&mut server, next);
            let c = ctx.clone();
            tokio::spawn(async move {
                let mut conn = conn;
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 4096];
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        conn.read(&mut chunk),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.starts_with(b"{") && buf.ends_with(b"\n") {
                                break;
                            }
                            if buf.len() >= (8 << 20) {
                                return;
                            }
                        }
                        _ => return,
                    }
                }
                let (reply, exit_code) = process_raw_message(&c, &buf, "default").await;
                let _ = conn.write_all(&reply).await;
                let _ = conn.flush().await;
                let _ = conn.disconnect();
                if let Some(code) = exit_code {
                    let _ = c.shutdown_tx.send(Some(code));
                }
            });
        }
    });

    Ok(())
}
