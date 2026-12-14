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
    assert!(valid_redirect_url("https://youtu.be/z7f0ADlstfo?autoplay=1"));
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
