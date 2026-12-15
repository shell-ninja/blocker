use blocker_core::config::{format_time_hm, parse_time_hm, valid_redirect_url, Config, LockMode};
use blocker_core::curfew::{Curfew, CurfewAction};
use blocker_core::dns::{
    extract_addrs, make_query, min_ttl, parse_query, parse_query_into, patch_ttls, reply_addrs,
    reply_cname, reply_formerr, reply_sinkhole, reply_truncated, response_matches, Addr,
    ParseStatus, RC_FORMERR, T_A,
};
use blocker_core::embedded;
use blocker_core::lock::{AuthRecord, Lock, LockErr};
use blocker_core::rules::{
    builtin_bypass_domains, glob_match, parse_rule_line, parse_text, RuleKind, RuleSet,
};
use blocker_core::safesearch_target;
use blocker_core::vault::{self, VaultKind};
use chrono::{Local, TimeZone};
use hmac::{Hmac, Mac};
use sha2::Sha256;

#[test]
fn dns_parse_and_reply_roundtrip() {
    let q = make_query("Example.COM", T_A, 0x1234).expect("make_query");
    let parsed = parse_query(&q).expect("parse_query");
    assert_eq!(parsed.id, 0x1234);
    assert_eq!(parsed.name, "example.com");
    assert_eq!(parsed.qtype, T_A);
    assert_eq!(parsed.qclass, 1);

    let mut buf = [0u8; 256];
    let (meta, name) = parse_query_into(&q, &mut buf).expect("zero-alloc parse");
    assert_eq!(name, "example.com");

    let sink = reply_sinkhole(&q, &meta, 60);
    assert!(response_matches(&q, &meta, &sink));
    let addrs = extract_addrs(&sink, T_A);
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].data, vec![0, 0, 0, 0]);
    assert_eq!(min_ttl(&sink), Some(60));

    let mut patched = sink.clone();
    patch_ttls(&mut patched, 25);
    assert_eq!(min_ttl(&patched), Some(35));

    let redir = reply_addrs(&q, &meta, 60, Some(&[127, 0, 0, 1]), None);
    let r_addrs = extract_addrs(&redir, T_A);
    assert_eq!(r_addrs[0].data, vec![127, 0, 0, 1]);

    let cname_reply = reply_cname(
        &q,
        &meta,
        "forcesafesearch.google.com",
        300,
        &[Addr {
            rtype: T_A,
            ttl: 300,
            data: vec![216, 239, 38, 120],
        }],
    );
    assert!(response_matches(&q, &meta, &cname_reply));
    let c_addrs = extract_addrs(&cname_reply, T_A);
    assert_eq!(c_addrs.len(), 1);
    assert_eq!(c_addrs[0].data, vec![216, 239, 38, 120]);

    let trunc = reply_truncated(&cname_reply, meta.qend);
    assert_eq!(trunc.len(), meta.qend);
    assert_ne!(trunc[2] & 0x02, 0);

    // Response packet (QR=1) should be dropped
    assert_eq!(parse_query(&sink), Err(ParseStatus::Drop));

    // Malformed / 0 questions should return FormErr
    let mut bad = q.clone();
    bad[5] = 0;
    assert_eq!(parse_query(&bad), Err(ParseStatus::FormErr));
    let fe = reply_formerr(&bad);
    assert_eq!(fe[3] & 0x0F, RC_FORMERR);
}

#[test]
fn rules_matching_and_false_positive_overrides() {
    let input = "\
# sample rules
bad-domain.example
=exact.example
.badtld
kw:forbidden
_delim_
*substr*
*head?.example
!safe.bad-domain.example
!=exact.example
!kw:unforbidden
!*badminton*
0.0.0.0 hosts-entry.example
0.0.0.0 localhost
";
    let parsed = parse_text(input, false, "test");
    assert!(parsed.warnings.is_empty(), "warnings: {:?}", parsed.warnings);

    let rs = RuleSet::build(&parsed.rules, &builtin_bypass_domains());

    // Exact & suffix
    assert!(rs.check("bad-domain.example").blocked);
    assert!(rs.check("sub.bad-domain.example").blocked);
    assert!(!rs.check("safe.bad-domain.example").blocked);
    assert!(!rs.check("sub.safe.bad-domain.example").blocked);

    // Whitelist !=exact.example wins over =exact.example
    assert!(!rs.check("exact.example").blocked);
    assert!(rs.check("hosts-entry.example").blocked);
    assert!(!rs.check("localhost").blocked);

    // TLD block
    assert!(rs.check("anything.badtld").blocked);

    // Keyword + hyphen stripping + covered() override
    assert!(rs.check("for-bid-den.net").blocked);
    assert!(rs.check("forbidden.net").blocked);
    assert!(!rs.check("unforbidden.org").blocked);
    assert!(rs.check("unforbidden-forbidden.org").blocked);

    // Delimiter boundary keyword
    assert!(rs.check("site-delim-test.org").blocked);
    assert!(!rs.check("nondelimited.org").blocked);

    // Substring glob + allow substring rescue
    assert!(rs.check("my-substr-site.org").blocked);
    assert!(rs.check("head1.example").blocked);
    assert!(!rs.check("badminton.org").blocked);

    // Built-in DoH bypass
    assert!(rs.check("dns.google").blocked);
    assert!(rs.check("dns.google").builtin);
    assert!(rs.check("cloudflare-dns.com").blocked);

    // Glob helper check
    assert!(glob_match("*.example.com", "a.b.example.com"));
    assert!(!glob_match("*.example.com", "example.com"));

    // Invalid rule checks
    assert!(parse_rule_line("https://example.com/path").error.is_some());
    assert!(parse_rule_line("ab").error.is_some());
    assert_eq!(parse_rule_line("kw:word").rule.unwrap().kind, RuleKind::Keyword);
}

#[test]
fn embedded_tables_and_benign_overrides_integrity() {
    let kw_txt = embedded::default_keywords();
    let wl_txt = embedded::default_whitelist();
    let parsed_kw = parse_text(&kw_txt, false, "embedded_kw");
    let parsed_wl = parse_text(&wl_txt, true, "embedded_wl");

    assert!(
        parsed_kw.warnings.is_empty(),
        "embedded default keywords should parse cleanly: {:?}",
        parsed_kw.warnings
    );
    assert!(
        parsed_wl.warnings.is_empty(),
        "embedded default whitelist should parse cleanly: {:?}",
        parsed_wl.warnings
    );

    let mut all_rules = parsed_kw.rules;
    all_rules.extend(parsed_wl.rules);
    let rs = RuleSet::build(&all_rules, &builtin_bypass_domains());

    assert!(rs.block_rules() > 60_000, "expected 60k+ embedded rules, got {}", rs.block_rules());

    // Verify all documented false-positive protected benign domains are allowed
    for benign in [
        "analytics.google.com",
        "bustype.dev",
        "bleachanime.net",
        "unixporn.org",
        "linuxporn.org",
        "deacams.org",
        "sourceforge.net",
        "waydro.id",
        "cambridge.org",
        "essex.ac.uk",
        "peacocktv.com",
    ] {
        let v = rs.check(benign);
        assert!(!v.blocked, "benign domain {} should NOT be blocked (reason: {})", benign, v.reason);
    }

    // Verify policy hosts & reddit subs tables load cleanly
    assert!(!embedded::policy_hosts().is_empty());
    assert!(!embedded::reddit_nsfw_subreddits().is_empty());
    assert!(embedded::extension_assets().len() >= 9);
}

#[test]
fn aes_gcm_vault_roundtrip_and_legacy_migration() {
    let key = [0x42u8; 32];
    let sample = "example.com\nkw:blocked\n";
    let enc = vault::encode_with_key(&key, sample);
    assert!(!enc.windows(11).any(|w| w == b"example.com"));

    let (kind, dec) = vault::decode_with_key(Some(&key), &enc);
    assert_eq!(kind, VaultKind::Decoded);
    assert_eq!(dec, sample);

    // Tampered ciphertext must fail authentication and become Undecodable
    let mut tampered = enc.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let (tkind, _) = vault::decode_with_key(Some(&key), &tampered);
    assert_eq!(tkind, VaultKind::Undecodable);

    // Wrong key must fail authentication
    let wrong_key = [0x99u8; 32];
    let (wkind, _) = vault::decode_with_key(Some(&wrong_key), &enc);
    assert_eq!(wkind, VaultKind::Undecodable);

    // Legacy C++ HMAC-SHA256-XOR vault decode compatibility
    let nonce = [0x11u8; 16];
    let mut ct = Vec::new();
    let mut ks_mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    ks_mac.update(b"blk-ks");
    ks_mac.update(&nonce);
    ks_mac.update(&0u64.to_be_bytes());
    let ks = ks_mac.finalize().into_bytes();
    for (i, b) in sample.as_bytes().iter().enumerate() {
        ct.push(b ^ ks[i]);
    }
    let mut tag_mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    tag_mac.update(b"blk-mac");
    tag_mac.update(&nonce);
    tag_mac.update(&ct);
    let tag = &tag_mac.finalize().into_bytes()[..16];

    let mut legacy_blob = Vec::new();
    legacy_blob.extend_from_slice(&nonce);
    legacy_blob.extend_from_slice(&ct);
    legacy_blob.extend_from_slice(tag);

    let (lkind, ldec) = vault::decode_with_key(Some(&key), &legacy_blob);
    assert_eq!(lkind, VaultKind::LegacyDecoded);
    assert_eq!(ldec, sample);
}

#[test]
fn pbkdf2_and_monotonic_lock_ratchet() {
    let auth = AuthRecord::create("SuperSecret123!", 10_000);
    let ser = auth.serialize();
    assert!(ser.starts_with("pbkdf2-sha256$10000$"));
    let parsed = AuthRecord::parse(&ser).expect("parse AuthRecord");
    assert!(parsed.verify("SuperSecret123!"));
    assert!(!parsed.verify("WrongPassword"));

    let mut cfg = Config::default();
    cfg.lock_mode = LockMode::Both;
    cfg.unlock_delay = 20; // 20s delay
    cfg.unlock_window = 10; // 10s window

    let lock = Lock::new(&cfg);
    lock.set_auth_for_test(parsed);

    // Closed initially
    assert_eq!(lock.authorize("SuperSecret123!").err, LockErr::WindowClosed);

    // Request unlock requires valid password
    assert_eq!(lock.request_unlock("Wrong").err, LockErr::BadPassword);
    assert!(lock.request_unlock("SuperSecret123!").ok());
    assert!(!lock.window_open());

    // Simulate 15 seconds active monotonic time (still locked, capped 10s per step)
    lock.tick_with_delta_ms(10_000);
    lock.tick_with_delta_ms(5_000);
    assert!(!lock.window_open());

    // Even if someone passes a giant 100s jump, single tick is capped at 10s
    lock.tick_with_delta_ms(100_000);
    // Progress is 15s + 10s = 25s -> inside 20..30s window!
    assert!(lock.window_open());
    assert!(lock.authorize("SuperSecret123!").ok());
    assert_eq!(lock.authorize("Wrong").err, LockErr::BadPassword);

    // Advance past 30s -> window expires and re-locks
    lock.tick_with_delta_ms(6_000);
    assert!(!lock.window_open());
    assert_eq!(lock.authorize("SuperSecret123!").err, LockErr::WindowClosed);

    // Test lockout after 3 failures
    cfg.lock_mode = LockMode::Password;
    let pw_lock = Lock::new(&cfg);
    pw_lock.set_auth_for_test(AuthRecord::create("RightPass99", 5_000));
    assert_eq!(pw_lock.authorize("bad1").err, LockErr::BadPassword);
    assert_eq!(pw_lock.authorize("bad2").err, LockErr::BadPassword);
    assert_eq!(pw_lock.authorize("bad3").err, LockErr::BadPassword);
    assert_eq!(pw_lock.authorize("RightPass99").err, LockErr::LockedOut);
    pw_lock.tick_with_delta_ms(10_000);
    pw_lock.tick_with_delta_ms(6_000);
    assert!(pw_lock.authorize("RightPass99").ok());
}

#[test]
fn curfew_midnight_crossing_warnings_and_rollback_detection() {
    let mut cfg = Config::default();
    cfg.curfew = true;
    cfg.curfew_start_hour = 23;
    cfg.curfew_start_min = 30;
    cfg.curfew_end_hour = 5;
    cfg.curfew_end_min = 0;
    cfg.curfew_boot_grace_sec = 15;

    let mut curfew = Curfew::new(cfg.clone());

    let t_2300 = Local.with_ymd_and_hms(2026, 12, 14, 23, 0, 0).unwrap();
    let t_2315 = Local.with_ymd_and_hms(2026, 12, 14, 23, 15, 0).unwrap();
    let t_2325 = Local.with_ymd_and_hms(2026, 12, 14, 23, 25, 0).unwrap();
    let t_2329 = Local.with_ymd_and_hms(2026, 12, 14, 23, 29, 10).unwrap();
    let t_0100 = Local.with_ymd_and_hms(2026, 12, 15, 1, 0, 0).unwrap();
    let t_0500 = Local.with_ymd_and_hms(2026, 12, 15, 5, 0, 0).unwrap();

    assert!(!Curfew::is_in_window_at(&cfg, t_2300));
    assert!(Curfew::is_in_window_at(&cfg, t_0100));
    assert!(!Curfew::is_in_window_at(&cfg, t_0500));

    let a1 = curfew.tick_at(t_2300, t_2300.timestamp(), 1_000, false);
    assert!(a1.iter().any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("Bedtime Reminder"))));

    let a2 = curfew.tick_at(t_2315, t_2315.timestamp(), 901_000, false);
    assert!(a2.iter().any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("Bedtime Warning"))));

    let a3 = curfew.tick_at(t_2325, t_2325.timestamp(), 1_501_000, false);
    assert!(a3.iter().any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("FINAL WARNING"))));

    let a4 = curfew.tick_at(t_2329, t_2329.timestamp(), 1_751_000, false);
    assert!(a4.iter().any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("SHUTDOWN IMMINENT"))));

    // Simulate clock rollback back to 22:00 while monotonic clock advances to curfew deadline (1_801_000 ms)
    let t_rollback = Local.with_ymd_and_hms(2026, 12, 14, 22, 0, 0).unwrap();
    let a_rb = curfew.tick_at(t_rollback, t_rollback.timestamp(), 1_755_000, false);
    assert!(a_rb.iter().any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("Tamper Warning"))));

    let a_shut = curfew.tick_at(t_rollback, t_rollback.timestamp() + 46, 1_801_500, false);
    assert!(a_shut.iter().any(|a| matches!(a, CurfewAction::Poweroff { .. })));

    // Also test boot inside active curfew window (01:00) with 15s grace
    let mut boot_curfew = Curfew::new(cfg);
    let b1 = boot_curfew.tick_at(t_0100, t_0100.timestamp(), 1_000, false);
    assert!(b1.iter().any(|a| matches!(a, CurfewAction::Alert { urgent: true, .. })));
    assert!(!b1.iter().any(|a| matches!(a, CurfewAction::Poweroff { .. })));
    let b2 = boot_curfew.tick_at(t_0100, t_0100.timestamp() + 16, 17_000, false);
    assert!(b2.iter().any(|a| matches!(a, CurfewAction::Poweroff { .. })));
}

#[test]
fn config_and_safesearch_helpers() {
    assert_eq!(safesearch_target("www.google.com", true), Some("forcesafesearch.google.com"));
    assert_eq!(safesearch_target("google.co.uk", true), Some("forcesafesearch.google.com"));
    assert_eq!(safesearch_target("mail.google.com", true), None);
    assert_eq!(safesearch_target("duckduckgo.com", true), Some("safe.duckduckgo.com"));
    assert_eq!(safesearch_target("www.bing.com", true), Some("strict.bing.com"));
    assert!(valid_redirect_url("https://example.org/blocked"));
    assert!(valid_redirect_url("local://blocked"));
    assert!(!valid_redirect_url("javascript:alert(1)"));
    assert_eq!(parse_time_hm("23:45"), Some((23, 45)));
    assert_eq!(format_time_hm(0, 5), "00:05 (12:05 AM)");
}

#[test]
fn analytics_starts_from_first_active_day() {
    use blocker_core::analytics::{Analytics, QueryOutcome};
    let a = Analytics::new();
    // Before any queries or on Day 1, weekly & monthly series start at today (1 point, no Sunday->Monday jump)
    let snap_empty = a.snapshot();
    assert_eq!(snap_empty.weekly_series.len(), 1);
    assert_eq!(snap_empty.monthly_series.len(), 1);

    a.record_query("example.com", 1, QueryOutcome::Forwarded, 120);
    let snap = a.snapshot();
    assert_eq!(snap.weekly_series.len(), 1);
    assert_eq!(snap.weekly_series[0].total, 1);
    assert_eq!(snap.monthly_series.len(), 1);
    assert_eq!(snap.monthly_series[0].total, 1);
}


#[test]
fn browser_shield_policy_matching_vault_and_ratchet() {
    use blocker_core::config::Config;
    use blocker_core::shield::{BrowserShieldPatch, BrowserShieldPolicy, ShieldCategory};
    use blocker_core::vault::VaultKind;

    // Backwards-compatible partial JSON deserialization
    let migrated: BrowserShieldPolicy = serde_json::from_str(r#"{"block_youtube_shorts":true}"#).unwrap();
    assert!(migrated.block_youtube_shorts);
    assert_eq!(migrated.popup_duration_secs, 5);

    let tmp_root = std::env::temp_dir().join(format!("blocker-shield-ct-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();

    let mut policy = BrowserShieldPolicy::default();
    assert_eq!(policy.popup_duration_secs, 5);
    assert!(!policy.block_instagram_explore);
    assert!(!policy.block_youtube_shorts);

    // Tightening: adding URL rules, keyword rules, and enabling short-form blockers is instant
    let tighten = BrowserShieldPatch {
        add_url_rules: Some(vec![
            "reddit.com/r/nsfw".to_string(),
            "*://*.site.com/adult/*".to_string(),
            "=exact.example/locked".to_string(),
        ]),
        add_keyword_rules: Some(vec!["kw:gamble".to_string()]),
        block_youtube_shorts: Some(true),
        block_facebook_reels: Some(true),
        block_instagram_reels: Some(true),
        ..Default::default()
    };
    assert!(!policy.requires_unlock(&tighten));
    policy.apply_patch(&tighten).unwrap();

    // AES-256-GCM ciphertext roundtrip verification (zero plaintext on disk)
    let key = [0x5Au8; 32];
    let plain_json = serde_json::to_string(&policy).unwrap();
    let enc_blob = vault::encode_with_key(&key, &plain_json);
    assert!(enc_blob.starts_with(b"BGCM1"));
    assert!(!enc_blob.windows(6).any(|w| w == b"reddit"));
    let sp_file = tmp_root.join("sp");
    vault::write_atomic(&sp_file, &enc_blob, 0o600).unwrap();
    let disk_raw = std::fs::read(&sp_file).unwrap();
    let (kind, dec_json) = vault::decode_with_key(Some(&key), &disk_raw);
    assert_eq!(kind, VaultKind::Decoded);
    let reloaded: BrowserShieldPolicy = serde_json::from_str(&dec_json).unwrap();
    assert_eq!(reloaded, policy);

    #[cfg(feature = "dev-paths")]
    {
        std::env::set_var("BLOCKER_ROOT", &tmp_root);
        vault::forget_key();
        assert!(policy.save_to_vault());
        assert_eq!(BrowserShieldPolicy::load_from_vault(&Config::default()), policy);
    }
    let _ = Config::default();

    // URL path & wildcard matching
    let v_reddit = reloaded.evaluate_url_and_text("https://www.reddit.com/r/nsfw/top/", None);
    assert!(v_reddit.blocked);
    assert_eq!(v_reddit.category, ShieldCategory::UrlRule);

    let v_wild = reloaded.evaluate_url_and_text("https://sub.site.com/adult/page1", None);
    assert!(v_wild.blocked);

    let v_exact = reloaded.evaluate_url_and_text("https://exact.example/locked", None);
    assert!(v_exact.blocked);
    assert!(!reloaded.evaluate_url_and_text("https://exact.example/safe", None).blocked);

    // Whole-word keyword matching (no substring false positives)
    let v_kw_hit = reloaded.evaluate_url_and_text("https://duckduckgo.com/?q=best+gamble+tips", None);
    assert!(v_kw_hit.blocked);
    assert_eq!(v_kw_hit.category, ShieldCategory::KeywordRule);

    let v_kw_safe = reloaded.evaluate_url_and_text("https://duckduckgo.com/?q=gamblers+anonymous", None);
    assert!(!v_kw_safe.blocked, "substring must not match whole-word keyword");
    let v_title_hit = reloaded.evaluate_url_and_text("https://example.org/post", Some("Sports gamble guide"));
    assert!(v_title_hit.blocked);

    // Short-form toggles & non-false-positives
    let v_shorts = reloaded.evaluate_url_and_text("https://www.youtube.com/shorts/abc123", None);
    assert!(v_shorts.blocked);
    assert_eq!(v_shorts.category, ShieldCategory::YoutubeShorts);
    assert!(!reloaded.evaluate_url_and_text("https://www.youtube.com/watch?v=abc123", None).blocked);

    let v_ig_reel = reloaded.evaluate_url_and_text("https://www.instagram.com/reel/xyz999/", None);
    assert!(v_ig_reel.blocked);
    assert_eq!(v_ig_reel.category, ShieldCategory::InstagramReels);
    assert!(!reloaded.evaluate_url_and_text("https://www.instagram.com/nasa/", None).blocked);

    let v_fb_reel = reloaded.evaluate_url_and_text("https://www.facebook.com/reel/1234567", None);
    assert!(v_fb_reel.blocked);
    assert_eq!(v_fb_reel.category, ShieldCategory::FacebookReels);
    assert!(!reloaded.evaluate_url_and_text("https://www.facebook.com/groups/rust", None).blocked);

    // Loosening checks require Lock Ratchet
    assert!(reloaded.requires_unlock(&BrowserShieldPatch {
        remove_url_rules: Some(vec!["reddit.com/r/nsfw".to_string()]),
        ..Default::default()
    }));
    assert!(reloaded.requires_unlock(&BrowserShieldPatch {
        add_whitelist_rules: Some(vec!["!reddit.com/r/nsfw".to_string()]),
        ..Default::default()
    }));
    assert!(reloaded.requires_unlock(&BrowserShieldPatch {
        block_youtube_shorts: Some(false),
        ..Default::default()
    }));

    // Applying whitelist overrides blocked URL cleanly
    let mut wl_policy = reloaded.clone();
    wl_policy
        .apply_patch(&BrowserShieldPatch {
            add_whitelist_rules: Some(vec!["!reddit.com/r/nsfw".to_string()]),
            ..Default::default()
        })
        .unwrap();
    assert!(!wl_policy
        .evaluate_url_and_text("https://www.reddit.com/r/nsfw/faq", None)
        .blocked);

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn curfew_overnight_days_mask_countdown_timer_and_ratchet() {
    use blocker_core::curfew::{
        Curfew, CurfewAction, CurfewActionMode, CurfewConfig, CurfewEvalState, CurfewPatch,
    };
    use chrono::{Local, TimeZone};

    // 1. Recurring schedule 23:00 -> 06:00 active ONLY on Friday (bit 4)
    let mut ccfg = CurfewConfig::default();
    assert_eq!(ccfg.boot_grace_secs, 45);
    ccfg.enabled = true;
    ccfg.start_minute_of_day = 23 * 60;
    ccfg.end_minute_of_day = 6 * 60;
    ccfg.days_mask = 1 << 4; // Friday only (bit 0=Mon..bit 6=Sun)

    // 2026-12-18 is Friday; 2026-12-19 is Saturday
    let fri_2250 = Local.with_ymd_and_hms(2026, 12, 18, 22, 50, 0).unwrap();
    let fri_2330 = Local.with_ymd_and_hms(2026, 12, 18, 23, 30, 0).unwrap();
    let sat_0200 = Local.with_ymd_and_hms(2026, 12, 19, 2, 0, 0).unwrap();
    let sat_2330 = Local.with_ymd_and_hms(2026, 12, 19, 23, 30, 0).unwrap();

    assert!(!ccfg.is_in_schedule_at(fri_2250));
    assert!(ccfg.is_in_schedule_at(fri_2330));
    assert!(ccfg.is_in_schedule_at(sat_0200), "overnight carry from Friday should match Saturday 02:00");
    assert!(!ccfg.is_in_schedule_at(sat_2330), "Saturday night bit is unset");

    // 2. One-shot countdown timer + warnings + monotonic tamper check + Lock Ratchet
    let mut timer_cfg = CurfewConfig::default();
    timer_cfg.enabled = false;
    timer_cfg.action_mode = CurfewActionMode::LockAndCutNetwork;

    let start_patch = CurfewPatch {
        start_timer_mins: Some(10),
        ..Default::default()
    };
    // Starting countdown timer when inactive is instant
    assert!(!timer_cfg.requires_unlock(&start_patch, 100));
    timer_cfg.apply_patch(&start_patch, 100).unwrap();
    assert!(timer_cfg.timer_active);
    assert_eq!(timer_cfg.timer_remaining_secs(100), 600);

    // Extending or cancelling active timer requires Lock Ratchet
    assert!(timer_cfg.requires_unlock(
        &CurfewPatch {
            start_timer_mins: Some(30),
            ..Default::default()
        },
        100
    ));
    assert!(timer_cfg.requires_unlock(
        &CurfewPatch {
            cancel_timer: Some(true),
            ..Default::default()
        },
        100
    ));
    // Tightening active timer (5m < remaining 10m) is instant
    assert!(!timer_cfg.requires_unlock(
        &CurfewPatch {
            start_timer_mins: Some(5),
            ..Default::default()
        },
        100
    ));

    let mut curfew = Curfew::with_curfew_config(timer_cfg);
    let now_dt = Local.with_ymd_and_hms(2027, 1, 10, 14, 0, 0).unwrap();
    // Advance 320s active uptime -> 280s remaining (enters 5m warning)
    curfew.advance_active_secs(320);
    let acts_5m = curfew.tick_at(now_dt, now_dt.timestamp(), 1_000, false);
    assert!(acts_5m
        .iter()
        .any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("5 min"))));
    assert!(matches!(
        curfew.eval_state(now_dt, 1_000),
        CurfewEvalState::Warning { seconds_remaining, .. } if seconds_remaining == 280
    ));

    // Roll wall clock backward 2 hours — active countdown timer continues unaffected!
    let rolled_back = Local.with_ymd_and_hms(2027, 1, 10, 12, 0, 0).unwrap();
    curfew.advance_active_secs(240); // 40s left -> enters 1m warning
    let acts_1m = curfew.tick_at(rolled_back, rolled_back.timestamp(), 2_000, false);
    assert!(acts_1m
        .iter()
        .any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("Tamper"))));
    assert!(acts_1m
        .iter()
        .any(|a| matches!(a, CurfewAction::Alert { title, .. } if title.contains("1 min"))));

    // Remaining hits 0 -> Enforcing LockAndCutNetwork!
    curfew.advance_active_secs(40);
    let acts_end = curfew.tick_at(rolled_back, rolled_back.timestamp() + 40, 3_000, false);
    assert!(acts_end
        .iter()
        .any(|a| matches!(a, CurfewAction::LockAndCutNetwork { .. })));
    assert!(matches!(
        curfew.eval_state(rolled_back, 3_000),
        CurfewEvalState::Enforcing { .. }
    ));
}


#[test]
fn persistent_24h_wait_reboot_survival_clock_spoof_guard_and_dual_auth() {
    use blocker_core::lock::{AuthRecord, Lock, LockErr, PersistedUnlockState, WAIT_24H_SECS};

    let mut cfg = Config::default();
    cfg.lock_mode = LockMode::Both;
    let lock = Lock::new(&cfg);
    lock.set_auth_for_test(AuthRecord::create("DualAuthPass99!", 5_000));

    let t0 = 1_800_000_000u64;
    // 1. Neither Password nor 24h wait -> rejects with WindowClosed (IPC maps to ERR_LOCKED)
    assert_eq!(lock.authorize_action_at("", t0).err, LockErr::WindowClosed);

    // 2. Start 24-hour waiting period -> pending timer still blocks protected actions
    assert!(lock.start_wait_24h_at(t0).ok());
    let persisted = lock.persisted_wait_state();
    assert!(persisted.pending_24h);
    assert_eq!(persisted.unlock_ready_unix_secs, t0 + WAIT_24H_SECS);
    assert_eq!(lock.authorize_action_at("", t0 + 1000).err, LockErr::WindowClosed);

    // 3. Simulate daemon restart / reboot by restoring persisted Unix timestamps into a fresh Lock instance
    let lock_restarted = Lock::new(&cfg);
    lock_restarted.set_wait_state_for_test(persisted.clone(), t0 + 100, 100);
    let snap_after_reboot = lock_restarted.snapshot_at(t0 + 40_000);
    assert!(snap_after_reboot.wait_pending);
    assert_eq!(snap_after_reboot.wait_remaining_secs, WAIT_24H_SECS - 40_000);
    assert!(!snap_after_reboot.unlocked_for_action);

    // 4. Forward wall-clock jump spoofing (OS clock jumped +50,000s while only 60s monotonic passed)
    let shifted_ready = lock_restarted.check_wall_jump_at(t0 + 50_100, 160);
    // Spoofed delta = 50,000 - 60 = 49,940s pushed onto unlock_ready_unix_secs!
    assert_eq!(shifted_ready, t0 + WAIT_24H_SECS + 49_940);
    assert_eq!(
        lock_restarted.authorize_action_at("", t0 + WAIT_24H_SECS + 100).err,
        LockErr::WindowClosed
    );

    // 5. Startup BIOS SNTP skew check (>180s ahead of NTP) shifts ready time forward too
    let pre_ntp = lock_restarted.persisted_wait_state().unlock_ready_unix_secs;
    lock_restarted.apply_ntp_skew(t0 + 50_100, t0 + 60_100); // 10,000s forward BIOS spoof
    assert_eq!(
        lock_restarted.persisted_wait_state().unlock_ready_unix_secs,
        pre_ntp + 10_000
    );

    // 6. Cleanly completed 24h wait (no spoofing) unlocks Stop/Uninstall!
    let lock_done = Lock::new(&cfg);
    lock_done.set_wait_state_for_test(
        PersistedUnlockState {
            pending_24h: true,
            unlock_started_unix_secs: t0,
            unlock_ready_unix_secs: t0 + WAIT_24H_SECS,
            last_heartbeat_unix_secs: t0 + WAIT_24H_SECS - 15,
            unlock_window_expires_unix_secs: t0 + WAIT_24H_SECS + 900,
            password_unlocked_until_unix_secs: 0,
        },
        t0 + WAIT_24H_SECS,
        WAIT_24H_SECS,
    );
    assert!(lock_done.snapshot_at(t0 + WAIT_24H_SECS).unlocked_for_action);
    assert!(lock_done.authorize_action_at("", t0 + WAIT_24H_SECS).ok());

    // 7. Wrong password rejected; valid Password path unlocks immediately!
    let lock_pw = Lock::new(&cfg);
    lock_pw.set_auth_for_test(AuthRecord::create("DualAuthPass99!", 5_000));
    assert_eq!(
        lock_pw.unlock_with_password_at("WrongPass", t0).err,
        LockErr::BadPassword
    );
    assert!(lock_pw.unlock_with_password_at("DualAuthPass99!", t0).ok());
    assert!(lock_pw.snapshot_at(t0).unlocked_for_action);
    assert!(lock_pw.authorize_action_at("", t0 + 10).ok());
}


#[test]
fn resolve_shield_policy_scopes_shortform_per_uid_while_adult_rules_stay_global() {
    use blocker_core::shield::{BrowserShieldPatch, BrowserShieldPolicy};

    let mut policy = BrowserShieldPolicy::default();
    // Global adult URL + keyword rules apply to ALL users
    policy
        .apply_patch_for_user(
            "uid:1000",
            &BrowserShieldPatch {
                add_url_rules: Some(vec!["reddit.com/r/nsfw".to_string()]),
                add_keyword_rules: Some(vec!["kw:blockedterm".to_string()]),
                block_youtube_shorts: Some(true),
                block_facebook_reels: Some(true),
                block_instagram_reels: Some(true),
                block_instagram_explore: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

    let p1000 = policy.resolve_shield_policy_for_user("uid:1000");
    assert!(p1000.block_youtube_shorts);
    assert!(p1000.block_facebook_reels);
    assert!(p1000.block_instagram_reels);
    assert!(p1000.block_instagram_explore);
    assert_eq!(p1000.url_rules, vec!["reddit.com/r/nsfw"]);
    assert_eq!(p1000.keyword_rules, vec!["kw:blockedterm"]);

    // User 1001 gets ALL global adult URL/keyword rules, but all 4 short-form toggles default to false!
    let p1001 = policy.resolve_shield_policy_for_user("uid:1001");
    assert!(!p1001.block_youtube_shorts);
    assert!(!p1001.block_facebook_reels);
    assert!(!p1001.block_instagram_reels);
    assert!(!p1001.block_instagram_explore);
    assert_eq!(p1001.url_rules, vec!["reddit.com/r/nsfw"]);
    assert_eq!(p1001.keyword_rules, vec!["kw:blockedterm"]);

    // Lock ratchet is ALSO per-user: turning OFF for uid:1000 requires unlock, enabling for uid:1001 does not
    assert!(policy.requires_unlock_for_user(
        "uid:1000",
        &BrowserShieldPatch {
            block_youtube_shorts: Some(false),
            ..Default::default()
        }
    ));
    assert!(!policy.requires_unlock_for_user(
        "uid:1001",
        &BrowserShieldPatch {
            block_youtube_shorts: Some(true),
            ..Default::default()
        }
    ));
}
