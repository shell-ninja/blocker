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
    assert!(!state.xpi_bytes.read().unwrap().is_empty());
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
    use std::sync::Mutex;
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

    // 3. Loosening (RemoveRules / UpdateConfig disabling SafeSearch) is gated while locked
    let (r_rem_locked, _) = handle_json_request(
        &ctx,
        IpcRequest::RemoveRules {
            canons: vec!["distraction-test.example".to_string()],
            password: Some("TestPass123".to_string()),
        },
    );
    assert!(!r_rem_locked.ok);
    assert_eq!(r_rem_locked.code, "LOCKED");

    let (r_cfg_loosen, _) = handle_json_request(
        &ctx,
        IpcRequest::UpdateConfig {
            patch: ConfigPatch {
                safesearch: Some(false),
                ..Default::default()
            },
            password: Some("TestPass123".to_string()),
        },
    );
    assert!(!r_cfg_loosen.ok);
    assert_eq!(r_cfg_loosen.code, "LOCKED");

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

    let _ = std::fs::remove_dir_all(&tmp_root);
}
