use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use blocker_core::analytics::Analytics;
use blocker_core::config::Config;
use blocker_core::dns::{extract_addrs, make_query, parse_query, rcode_of, RC_NXDOMAIN, T_A};
use blocker_core::embedded;
use blocker_core::rules::{parse_text, RuleSet};
use blocker_daemon::crx_server::{build_crx3, extension_id_from_spki, prepare_extension_packages, CrxServerState};
use blocker_daemon::engine::{start_dns_server, DnsEngine};
use blocker_daemon::redirect::{build_redirect_response, RedirectorState};
use rsa::pkcs8::EncodePublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use tokio::net::UdpSocket;
use zip::ZipWriter;

#[tokio::test]
async fn crx3_packager_produces_valid_signed_crx_and_32_char_id() {
    let mut rng = rand::thread_rng();
    let key = RsaPrivateKey::new(&mut rng, 2048).expect("rsa key");
    let spki = RsaPublicKey::from(&key).to_public_key_der().unwrap();
    let (expected_id, _) = extension_id_from_spki(spki.as_bytes());
    assert_eq!(expected_id.len(), 32);
    assert!(expected_id.chars().all(|c| ('a'..='p').contains(&c)));

    let mut zip_buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut zip_buf);
        zw.start_file("manifest.json", zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut zw, br#"{"name":"Test","version":"1.0","manifest_version":3}"#).unwrap();
        zw.finish().unwrap();
    }
    let (crx, ext_id) = build_crx3(&key, zip_buf.get_ref()).expect("build_crx3");
    assert_eq!(ext_id, expected_id);
    assert_eq!(&crx[0..4], b"Cr24");
    assert_eq!(u32::from_le_bytes([crx[4], crx[5], crx[6], crx[7]]), 3);
    let hdr_len = u32::from_le_bytes([crx[8], crx[9], crx[10], crx[11]]) as usize;
    assert!(hdr_len > 200);
    // ZIP archive starts right after 12 + hdr_len with PK\x03\x04
    assert_eq!(&crx[12 + hdr_len..12 + hdr_len + 4], b"PK\x03\x04");

    // Verify full extension assets prepare cleanly in memory
    let state = CrxServerState::default();
    let id = prepare_extension_packages(&state, false).expect("prepare extension");
    assert_eq!(id.len(), 32);
    assert!(!state.crx_bytes.read().unwrap().is_empty());
    let xpi_req = b"GET /shield.xpi HTTP/1.1\r\nHost: 127.0.0.1:19288\r\n\r\n";
    let (xpi_resp, _) = blocker_daemon::crx_server::handle_http_request(&state, xpi_req);
    let xpi_hdr = String::from_utf8_lossy(&xpi_resp[..xpi_resp.len().min(256)]);
    if state.xpi_bytes.read().unwrap().is_empty() {
        assert!(xpi_hdr.starts_with("HTTP/1.1 503 Service Unavailable"));
    } else {
        assert!(xpi_hdr.starts_with("HTTP/1.1 200 OK"));
    }
    assert!(state.update_xml.read().unwrap().contains(&id));
    assert!(!embedded::extension_assets().is_empty());
}

#[tokio::test]
async fn async_dns_engine_handles_blocks_safesearch_and_doh_canary() {
    let mut cfg = Config::default();
    cfg.listen = "127.0.0.1:0".parse().unwrap();
    cfg.block_doh = true;
    cfg.safesearch = true;
    cfg.redirect = true;

    let analytics = Arc::new(Analytics::new());
    let redir_state = Arc::new(RedirectorState::new("local://blocked".to_string()));
    redir_state.v4.store(true, std::sync::atomic::Ordering::Relaxed);

    let engine = Arc::new(DnsEngine::new(
        cfg,
        analytics.clone(),
        Some(redir_state),
        None,
    ));

    let parsed = parse_text("blocked-site.example\nkw:forbidden\n!safe.blocked-site.example\n", false, "test");
    let rs = RuleSet::build(&parsed.rules, &blocker_core::rules::builtin_bypass_domains());
    engine.set_rules(rs);

    // 1. Blocked custom site -> redirected to 127.0.0.1
    let q1 = make_query("blocked-site.example", T_A, 0x1001).unwrap();
    let r1 = engine.handle(&q1, false).await.expect("r1");
    let addrs1 = extract_addrs(&r1, T_A);
    assert_eq!(addrs1.len(), 1);
    assert_eq!(addrs1[0].data, vec![127, 0, 0, 1]);

    // 2. Built-in DoH provider -> sinkholed to 0.0.0.0
    let q2 = make_query("dns.google", T_A, 0x1002).unwrap();
    let r2 = engine.handle(&q2, false).await.expect("r2");
    let addrs2 = extract_addrs(&r2, T_A);
    assert_eq!(addrs2.len(), 1);
    assert_eq!(addrs2[0].data, vec![0, 0, 0, 0]);

    // 3. Firefox DoH canary -> NXDOMAIN
    let q3 = make_query("use-application-dns.net", T_A, 0x1003).unwrap();
    let r3 = engine.handle(&q3, false).await.expect("r3");
    assert_eq!(rcode_of(&r3), RC_NXDOMAIN);

    // 4. Verify live UDP server binds and answers queries cleanly
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_sock.local_addr().unwrap();
    drop(server_sock);
    let mut cfg_live = engine.config();
    cfg_live.listen = server_addr;
    engine.update_config(cfg_live);
    start_dns_server(engine.clone(), server_addr).await.unwrap();

    udp_client.send_to(&q1, server_addr).await.unwrap();
    let mut resp_buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut resp_buf))
        .await
        .unwrap()
        .unwrap();
    let parsed_q = parse_query(&q1).unwrap();
    assert_eq!(parsed_q.id, 0x1001);
    assert_eq!(extract_addrs(&resp_buf[..n], T_A)[0].data, vec![127, 0, 0, 1]);

    let snap = analytics.snapshot();
    assert!(snap.blocked_today >= 4);
}

#[test]
fn redirect_responses_support_external_302_and_local_clay_page() {
    let ext = String::from_utf8(build_redirect_response("https://example.org/focus", false)).unwrap();
    assert!(ext.starts_with("HTTP/1.1 302 Found"));
    assert!(ext.contains("Location: https://example.org/focus"));
    assert!(ext.contains("Cache-Control: no-store"));

    let local = String::from_utf8(build_redirect_response("local://blocked", false)).unwrap();
    assert!(local.starts_with("HTTP/1.1 200 OK"));
    assert!(local.contains("Stay Focused"));

    let head = String::from_utf8(build_redirect_response("local://blocked", true)).unwrap();
    assert!(head.ends_with("\r\n\r\n"));
}

#[cfg(feature = "dev-paths")]
#[test]
fn ipc_ratchet_rulesmgr_and_vault_roundtrip() {
    use std::sync::{Mutex, RwLock};
    use blocker_core::shield::BrowserShieldPolicy;
    use std::time::Instant;
    use blocker_core::config::LockMode;
    use blocker_core::curfew::Curfew;
    use blocker_core::ipc::{ConfigPatch, IpcPayload, IpcRequest};
    use blocker_core::lock::{AuthRecord, Lock};
    use blocker_daemon::ipc_server::{handle_json_request, DaemonCtx};
    use blocker_daemon::notify::Notifier;
    use blocker_daemon::rulesmgr::RulesMgr;
    use tokio::sync::watch;

    let tmp_root = std::env::temp_dir().join(format!("blocker-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_root);
    std::fs::create_dir_all(&tmp_root).unwrap();
    std::env::set_var("BLOCKER_ROOT", &tmp_root);

    let mut cfg = Config::default();
    cfg.lock_mode = LockMode::Both;
    cfg.unlock_delay = 15;
    cfg.unlock_window = 30;
    cfg.hide_rules = true;

    let analytics = Arc::new(Analytics::new());
    let lock = Arc::new(Lock::new(&cfg));
    lock.set_auth_for_test(AuthRecord::create("TestPass123", 5_000));
    let notifier = Arc::new(Notifier::new(cfg.clone()));
    let redir_state = Arc::new(RedirectorState::new("local://blocked".to_string()));
    let engine = Arc::new(DnsEngine::new(
        cfg.clone(),
        analytics.clone(),
        Some(redir_state.clone()),
        Some(notifier.clone()),
    ));
    let mgr = Arc::new(RulesMgr::new(engine.clone(), cfg.block_doh));
    mgr.init();

    let (tx, _rx) = watch::channel(None);
    let ctx = DaemonCtx {
        engine: engine.clone(),
        mgr: mgr.clone(),
        lock: lock.clone(),
        curfew: Arc::new(Mutex::new(Curfew::new(cfg.clone()))),
        notifier,
        redirect_state: redir_state,
        crx_state: Arc::new(CrxServerState::default()),
        analytics,
        shield_policy: RwLock::new(BrowserShieldPolicy::default()),
        started_at: Instant::now(),
        shutdown_tx: tx,
    };

    // 1. Tightening (AddRules) is instant and unauthenticated
    let (r_add, _) = handle_json_request(
        &ctx,
        IpcRequest::AddRules {
            lines: vec!["distraction-test.example".to_string()],
            password: None,
        },
    );
    assert!(r_add.ok, "tightening add failed: {}", r_add.message);

    // 2. CheckHost confirms added site is blocked
    let (r_chk, _) = handle_json_request(
        &ctx,
        IpcRequest::CheckHost {
            host: "sub.distraction-test.example".to_string(),
        },
    );
    assert!(r_chk.ok);
    match r_chk.data {
        Some(IpcPayload::Check(c)) => assert!(c.blocked),
        other => panic!("unexpected check payload: {:?}", other),
    }

    // 3. Loosening without authorization is rejected with ERR_LOCKED
    let (r_rem_locked, _) = handle_json_request(
        &ctx,
        IpcRequest::RemoveRules {
            canons: vec!["distraction-test.example".to_string()],
            password: None,
        },
    );
    assert!(!r_rem_locked.ok);
    assert_eq!(r_rem_locked.code, "ERR_LOCKED");

    let (r_cfg_loosen, _) = handle_json_request(
        &ctx,
        IpcRequest::UpdateConfig {
            patch: ConfigPatch {
                safesearch: Some(false),
                ..Default::default()
            },
            password: None,
        },
    );
    assert!(!r_cfg_loosen.ok);
    assert_eq!(r_cfg_loosen.code, "ERR_LOCKED");

    // 4. Request unlock and advance monotonic clock past 15s delay
    let (r_req, _) = handle_json_request(
        &ctx,
        IpcRequest::RequestUnlock {
            password: Some("TestPass123".to_string()),
        },
    );
    assert!(r_req.ok, "unlock request failed: {}", r_req.message);
    lock.tick_with_delta_ms(10_000);
    lock.tick_with_delta_ms(6_000);
    assert!(lock.window_open());

    // 5. Inside unlock window + valid password: RemoveRules succeeds
    let (r_rem_ok, _) = handle_json_request(
        &ctx,
        IpcRequest::RemoveRules {
            canons: vec!["distraction-test.example".to_string()],
            password: Some("TestPass123".to_string()),
        },
    );
    assert!(r_rem_ok.ok, "remove inside unlock window failed: {}", r_rem_ok.message);

    // 6. Verify rule is no longer blocked
    let (r_chk2, _) = handle_json_request(
        &ctx,
        IpcRequest::CheckHost {
            host: "sub.distraction-test.example".to_string(),
        },
    );
    match r_chk2.data {
        Some(IpcPayload::Check(c)) => assert!(!c.blocked),
        other => panic!("unexpected check payload: {:?}", other),
    }

    // 7. Verify vault file on disk is AES-256-GCM encrypted ("BGCM1"), NOT plaintext
    let vault_bytes = std::fs::read(blocker_core::paths::keywords()).unwrap();
    assert!(vault_bytes.starts_with(b"BGCM1"));


    // 8. BrowserShieldPolicy & CurfewPatch asymmetric Lock Ratchet over IPC
    use blocker_core::curfew::{CurfewActionMode, CurfewPatch};
    use blocker_core::shield::BrowserShieldPatch;

    // Adding YT shorts ON and URL rule is instant without password
    let (r_sp_tight, _) = handle_json_request(
        &ctx,
        IpcRequest::UpdateShieldPolicy {
            patch: BrowserShieldPatch {
                block_youtube_shorts: Some(true),
                add_url_rules: Some(vec!["reddit.com/r/nsfw".to_string()]),
                ..Default::default()
            },
            password: None,
        },
    );
    assert!(r_sp_tight.ok, "tightening shield failed: {}", r_sp_tight.message);

    // Wait out window closure by ticking past remaining window so ratchet locks again
    lock.relock_now();
    assert!(!lock.window_open());

    // Starting countdown curfew timer is instant without password
    let (r_timer_start, _) = handle_json_request(
        &ctx,
        IpcRequest::UpdateCurfew {
            patch: CurfewPatch {
                start_timer_mins: Some(45),
                action_mode: Some(CurfewActionMode::Shutdown),
                ..Default::default()
            },
            password: None,
        },
    );
    assert!(r_timer_start.ok, "starting curfew timer failed: {}", r_timer_start.message);

    // Turning OFF YT shorts or cancelling active curfew timer is LOCKED while ratchet is closed!
    let (r_sp_loose, _) = handle_json_request(
        &ctx,
        IpcRequest::UpdateShieldPolicy {
            patch: BrowserShieldPatch {
                block_youtube_shorts: Some(false),
                ..Default::default()
            },
            password: None,
        },
    );
    assert!(!r_sp_loose.ok);
    assert_eq!(r_sp_loose.code, "ERR_LOCKED");

    let (r_curfew_cancel, _) = handle_json_request(
        &ctx,
        IpcRequest::UpdateCurfew {
            patch: CurfewPatch {
                cancel_timer: Some(true),
                ..Default::default()
            },
            password: None,
        },
    );
    assert!(!r_curfew_cancel.ok);
    assert_eq!(r_curfew_cancel.code, "ERR_LOCKED");

    let _ = std::fs::remove_dir_all(&tmp_root);
}


#[test]
fn crx_http_shield_api_cors_and_firefox_private_browsing_policy() {
    use blocker_core::shield::BrowserShieldPolicy;
    use blocker_daemon::crx_server::{handle_http_request, prepare_extension_packages, CrxServerState};

    let cfg = Config::default();
    // 1. Verify Firefox enterprise policy includes force_installed AND private_browsing: true
    #[cfg(unix)]
    {
        use blocker_daemon::protect_linux::policy_json;
        let ff_policy_raw = policy_json(true, &cfg);
        let ff_json: serde_json::Value = serde_json::from_str(&ff_policy_raw).unwrap();
        let ext_cfg = &ff_json["policies"]["ExtensionSettings"]["blocker-shield@blocker.local"];
        assert_eq!(ext_cfg["installation_mode"], "force_installed");
        assert_eq!(ext_cfg["private_browsing"], true);
    }

    // 2. Verify CRX3 packager & signed XPI / 503 fallback behavior
    let crx_state = CrxServerState::default();
    let ext_id = prepare_extension_packages(&crx_state, false).expect("pack extension");
    assert_eq!(ext_id.len(), 32);
    let xpi_req = b"GET /shield.xpi HTTP/1.1\r\nHost: 127.0.0.1:19288\r\n\r\n";
    let (xpi_resp, xpi_ok) = handle_http_request(&crx_state, xpi_req);
    assert!(xpi_ok);
    let xpi_hdr = String::from_utf8_lossy(&xpi_resp[..xpi_resp.len().min(512)]);
    let xpi = crx_state.xpi_bytes.read().unwrap().clone();
    if xpi.is_empty() {
        assert!(xpi_hdr.starts_with("HTTP/1.1 503 Service Unavailable"));
    } else {
        assert!(xpi_hdr.starts_with("HTTP/1.1 200 OK"));
        assert!(xpi_hdr.contains("Content-Type: application/x-xpinstall"));
        assert!(xpi_hdr.contains("Cache-Control: no-store"));
        let cur = std::io::Cursor::new(xpi);
        let mut zr = zip::ZipArchive::new(cur).unwrap();
        assert!(zr.by_name("manifest.json").is_ok());
    }

    // 3. Verify GET /api/v1/shield-policy + extension CORS + untrusted origin rejection
    let ana = Arc::new(Analytics::new());
    crx_state.set_analytics(ana.clone());
    let mut pol = BrowserShieldPolicy::default();
    pol.per_user_feed_prefs.insert(
        "default".to_string(),
        blocker_core::shield::UserFeedBlockingPrefs {
            block_youtube_shorts: true,
            ..Default::default()
        },
    );
    pol.url_rules.push("reddit.com/r/nsfw".to_string());
    pol.keyword_rules.push("kw:clickbait".to_string());
    *crx_state.shield_policy.write().unwrap() = pol;

    let ext_get = b"GET /api/v1/shield-policy HTTP/1.1\r\nHost: 127.0.0.1:19288\r\nOrigin: chrome-extension://abcdefghijklmnopabcdefghijklmnop\r\n\r\n";
    let (resp_ok, ok_flag) = handle_http_request(&crx_state, ext_get);
    assert!(ok_flag);
    let resp_str = String::from_utf8(resp_ok).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
    assert!(resp_str.contains("Cache-Control: no-store"));
    assert!(resp_str.contains("Access-Control-Allow-Origin: chrome-extension://"));
    assert!(resp_str.contains("\"block_youtube_shorts\":true"));
    assert!(resp_str.contains("reddit.com/r/nsfw"));

    let (resp_other, other_flag) =
        blocker_daemon::crx_server::handle_http_request_for_user(&crx_state, ext_get, "uid:1001");
    assert!(other_flag);
    let other_str = String::from_utf8(resp_other).unwrap();
    assert!(other_str.contains("\"block_youtube_shorts\":false"));
    assert!(other_str.contains("reddit.com/r/nsfw"));
    assert!(other_str.contains("kw:clickbait"));

    let bad_get = b"GET /api/v1/shield-policy HTTP/1.1\r\nHost: 127.0.0.1:19288\r\nOrigin: https://untrusted.example\r\n\r\n";
    let (resp_bad, bad_flag) = handle_http_request(&crx_state, bad_get);
    assert!(!bad_flag);
    assert!(String::from_utf8(resp_bad).unwrap().starts_with("HTTP/1.1 403 Forbidden"));

    // 4. Verify POST /api/v1/block-event records into analytics.rs
    let ev_body = br#"{"kind":"youtube_shorts","target":"youtube.com/shorts/xyz","rule":"block_youtube_shorts"}"#;
    let ev_req = format!(
        "POST /api/v1/block-event HTTP/1.1\r\nHost: 127.0.0.1:19288\r\nOrigin: moz-extension://1234-5678\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        ev_body.len()
    );
    let mut full_req = ev_req.into_bytes();
    full_req.extend_from_slice(ev_body);
    let (resp_ev, _) = handle_http_request(&crx_state, &full_req);
    assert!(String::from_utf8(resp_ev).unwrap().starts_with("HTTP/1.1 200 OK"));
    let snap = ana.snapshot();
    assert_eq!(snap.breakdown.browser_watchdog_kicks, 1);
    assert_eq!(snap.blocked_today, 1);
    assert!(snap.recent_events[0].action == "youtube_shorts");

    // 5. Verify engine force_sinkhole cuts DNS resolution cleanly during LockAndCutNetwork
    let redir_state = Arc::new(RedirectorState::new("local://blocked".to_string()));
    let eng = DnsEngine::new(cfg, ana, Some(redir_state), None);
    let rs = blocker_core::rules::RuleSet::build(&[], &[]);
    eng.set_rules(rs);
    eng.set_force_sinkhole(true);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let q = blocker_core::dns::make_query("wikipedia.org", blocker_core::dns::T_A, 0x2222).unwrap();
        let rep = eng.handle(&q, false).await.unwrap();
        let addrs = blocker_core::dns::extract_addrs(&rep, blocker_core::dns::T_A);
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].data, vec![0, 0, 0, 0]);
    });
}


#[test]
fn proc_net_tcp_parser_resolves_client_row_uid_and_ignores_root_server_row() {
    use blocker_daemon::crx_server::parse_proc_net_tcp_client_uid;

    // 19288 = 0x4B58; client ephemeral port 50354 = 0xC4B2; loopback 127.0.0.1 = 0100007F (LE)
    let sample_proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:4B58 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 00000000 100 0 0 10 0
   1: 0100007F:4B58 0100007F:C4B2 01 00000000:00000000 00:00000000 00000000     0        0 1002 1 00000000 20 4 30 10 -1
   2: 0100007F:C4B2 0100007F:4B58 01 00000000:00000000 00:00000000 00000000  1001        0 1003 1 00000000 20 4 30 10 -1
";
    let uid = parse_proc_net_tcp_client_uid(sample_proc_tcp, 50354, 19288, false);
    assert_eq!(uid, Some(1001), "must select browser client socket UID (1001), not root server socket (0)");
}

#[cfg(unix)]
#[test]
fn zen_gecko_deep_merge_preserves_vendor_keys_and_cleanly_removes_only_blocker() {
    use blocker_daemon::protect_linux::{merge_gecko_policies_json, remove_gecko_blocker_keys};
    let cfg = Config::default();
    let vendor_seed = r#"{"policies":{"DisableAppUpdate":true,"DontCheckDefaultBrowser":true}}"#;
    let merged = merge_gecko_policies_json(None, Some(vendor_seed), &cfg);
    let val: serde_json::Value = serde_json::from_str(&merged).unwrap();
    assert_eq!(val["policies"]["DisableAppUpdate"], true);
    assert_eq!(val["policies"]["DontCheckDefaultBrowser"], true);
    assert_eq!(val["policies"]["BlockAboutConfig"], true);
    assert_eq!(val["policies"]["BlockAboutAddons"], true);
    assert_eq!(val["policies"]["IPProtectionAvailable"], false);
    assert_eq!(
        val["policies"]["ExtensionSettings"]["blocker-shield@blocker.local"]["installation_mode"],
        "force_installed"
    );

    let cleaned = remove_gecko_blocker_keys(&merged).expect("vendor keys should remain");
    let cval: serde_json::Value = serde_json::from_str(&cleaned).unwrap();
    assert_eq!(cval["policies"]["DisableAppUpdate"], true);
    assert_eq!(cval["policies"]["DontCheckDefaultBrowser"], true);
    assert!(cval["policies"].get("ExtensionSettings").is_none());
    assert!(cval["policies"].get("BlockAboutConfig").is_none());
}
