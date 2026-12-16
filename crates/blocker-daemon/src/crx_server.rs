//! Pure-Rust CRX3 / XPI packager and embedded local HTTP server (`127.0.0.1:19288`).

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use blocker_core::analytics::Analytics;
use blocker_core::shield::BrowserShieldPolicy;
use blocker_core::{embedded, paths, vault};

use crate::redirect::CLAY_BLOCK_HTML;
use crate::rulesmgr::RulesMgr;

mod embedded_xpi {
    include!(concat!(env!("OUT_DIR"), "/embedded_xpi.rs"));
}

#[derive(Default)]
pub struct CrxServerState {
    pub active: AtomicBool,
    pub ext_id: RwLock<String>,
    pub crx_bytes: RwLock<Vec<u8>>,
    pub xpi_bytes: RwLock<Vec<u8>>,
    pub update_xml: RwLock<String>,
    pub shield_policy: RwLock<BrowserShieldPolicy>,
    pub extra_keywords: RwLock<Vec<String>>,
    pub extra_whitelist: RwLock<Vec<String>>,
    pub analytics: RwLock<Option<Arc<Analytics>>>,
}

impl CrxServerState {
    pub fn set_analytics(&self, analytics: Arc<Analytics>) {
        *self.analytics.write().unwrap() = Some(analytics);
    }

    pub fn sync_shield(&self, policy: &BrowserShieldPolicy, mgr: &RulesMgr) {
        let (kws, wls) = mgr.custom_browser_terms();
        *self.shield_policy.write().unwrap() = policy.clone();
        *self.extra_keywords.write().unwrap() = kws;
        *self.extra_whitelist.write().unwrap() = wls;
    }

    pub fn effective_policy(&self) -> BrowserShieldPolicy {
        self.effective_policy_for_user("default")
    }

    pub fn effective_policy_for_user(&self, user_key: &str) -> BrowserShieldPolicy {
        let guard = self.shield_policy.read().unwrap();
        let effective_key = if user_key == "uid:0"
            && !guard.per_user_feed_prefs.contains_key("uid:0")
            && guard.per_user_feed_prefs.contains_key("default")
        {
            "default"
        } else {
            user_key
        };
        let mut policy = guard.resolve_shield_policy_for_user(effective_key);
        drop(guard);
        let extra_kws = self.extra_keywords.read().unwrap().clone();
        let extra_wls = self.extra_whitelist.read().unwrap().clone();

        let mut kws: BTreeSet<String> = policy.keyword_rules.iter().cloned().collect();
        for k in extra_kws {
            kws.insert(k);
        }
        let mut wls: BTreeSet<String> = policy.whitelist_rules.iter().cloned().collect();
        for w in extra_wls {
            wls.insert(w);
        }
        policy.keyword_rules = kws.into_iter().collect();
        policy.whitelist_rules = wls.into_iter().collect();
        policy
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShieldPolicyWire {
    #[serde(flatten)]
    policy: BrowserShieldPolicy,
    theme: String,
    blocked_page_url: String,
}

#[derive(Debug, Clone, Deserialize)]
struct BlockEventPayload {
    kind: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    rule: Option<String>,
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn encode_pb_bytes(field_num: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_varint((u64::from(field_num) << 3) | 2, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

pub fn extension_id_from_spki(spki_der: &[u8]) -> (String, [u8; 16]) {
    let digest = Sha256::digest(spki_der);
    let mut crx_id = [0u8; 16];
    crx_id.copy_from_slice(&digest[..16]);
    let mut ext_id = String::with_capacity(32);
    for &byte in &crx_id {
        let hi = (byte >> 4) & 0x0F;
        let lo = byte & 0x0F;
        ext_id.push((b'a' + hi) as char);
        ext_id.push((b'a' + lo) as char);
    }
    (ext_id, crx_id)
}

fn load_or_generate_key(write_to_disk: bool) -> Result<RsaPrivateKey, String> {
    let pem_path = paths::shield_pem_file();
    if let Ok(pem_str) = fs::read_to_string(&pem_path) {
        if let Ok(k) = RsaPrivateKey::from_pkcs8_pem(&pem_str) {
            return Ok(k);
        }
        if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(&pem_str) {
            return Ok(k);
        }
    }
    let mut rng = rand::thread_rng();
    let priv_key =
        RsaPrivateKey::new(&mut rng, 2048).map_err(|e| format!("RSA keygen failed: {}", e))?;
    let pem = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("PEM encode failed: {}", e))?;
    if write_to_disk {
        let _ = fs::create_dir_all(paths::shield_dir());
        vault::write_atomic(&pem_path, pem.as_bytes(), 0o600)
            .map_err(|e| format!("cannot write {}: {}", pem_path.display(), e))?;
    }
    Ok(priv_key)
}

fn build_extension_zip(assets: &[(&str, Vec<u8>)], firefox_manifest: bool) -> Result<Vec<u8>, String> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in assets {
            zw.start_file(*name, opts)
                .map_err(|e| format!("zip start_file {}: {}", name, e))?;
            if firefox_manifest && *name == "manifest.json" {
                let mut val: serde_json::Value = serde_json::from_slice(data)
                    .map_err(|e| format!("manifest json parse: {}", e))?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "background".to_string(),
                        serde_json::json!({ "scripts": ["background.js"] }),
                    );
                    obj.insert(
                        "browser_specific_settings".to_string(),
                        serde_json::json!({
                            "gecko": {
                                "id": "blocker-shield@blocker.local",
                                "strict_min_version": "109.0"
                            }
                        }),
                    );
                }
                let patched = serde_json::to_vec_pretty(&val)
                    .map_err(|e| format!("manifest serialize: {}", e))?;
                zw.write_all(&patched).map_err(|e| e.to_string())?;
            } else {
                zw.write_all(data).map_err(|e| e.to_string())?;
            }
        }
        zw.finish().map_err(|e| format!("zip finish: {}", e))?;
    }
    Ok(buf.into_inner())
}

pub fn build_crx3(priv_key: &RsaPrivateKey, zip_bytes: &[u8]) -> Result<(Vec<u8>, String), String> {
    let pub_key = RsaPublicKey::from(priv_key);
    let spki = pub_key
        .to_public_key_der()
        .map_err(|e| format!("SPKI encode: {}", e))?;
    let spki_bytes = spki.as_bytes();
    let (ext_id, crx_id) = extension_id_from_spki(spki_bytes);

    let mut signed_header_data = Vec::new();
    encode_pb_bytes(1, &crx_id, &mut signed_header_data);

    let mut to_sign = Vec::with_capacity(16 + 4 + signed_header_data.len() + zip_bytes.len());
    to_sign.extend_from_slice(b"CRX3 SignedData\0");
    to_sign.extend_from_slice(&(signed_header_data.len() as u32).to_le_bytes());
    to_sign.extend_from_slice(&signed_header_data);
    to_sign.extend_from_slice(zip_bytes);

    let signing_key = SigningKey::<Sha256>::new(priv_key.clone());
    let signature = signing_key.sign(&to_sign);
    let sig_bytes = signature.to_bytes();

    let mut key_proof = Vec::new();
    encode_pb_bytes(1, spki_bytes, &mut key_proof);
    encode_pb_bytes(2, &sig_bytes, &mut key_proof);

    let mut crx_header = Vec::new();
    encode_pb_bytes(2, &key_proof, &mut crx_header);
    encode_pb_bytes(10000, &signed_header_data, &mut crx_header);

    let mut out = Vec::with_capacity(12 + crx_header.len() + zip_bytes.len());
    out.extend_from_slice(b"Cr24");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(crx_header.len() as u32).to_le_bytes());
    out.extend_from_slice(&crx_header);
    out.extend_from_slice(zip_bytes);

    Ok((out, ext_id))
}

pub fn manifest_version(assets: &[(&str, Vec<u8>)]) -> String {
    for (name, data) in assets {
        if *name == "manifest.json" {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(data) {
                if let Some(v) = val.get("version").and_then(|s| s.as_str()) {
                    return v.to_string();
                }
            }
        }
    }
    "2.10".to_string()
}

pub fn prepare_extension_packages(state: &CrxServerState, write_to_disk: bool) -> Result<String, String> {
    let assets = embedded::extension_assets();
    let version = manifest_version(&assets);
    let zip_bytes = build_extension_zip(&assets, false)?;
    let xpi_bytes: Vec<u8> = if let Some(signed) = embedded_xpi::EMBEDDED_SIGNED_XPI {
        signed.to_vec()
    } else if let Some(adj) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("shield.xpi")))
        .and_then(|p| fs::read(p).ok())
        .filter(|b| !b.is_empty())
    {
        adj
    } else if let Ok(disk) = fs::read(paths::shield_xpi_file()) {
        disk
    } else {
        Vec::new()
    };
    let priv_key = load_or_generate_key(write_to_disk)?;
    let (crx_bytes, ext_id) = build_crx3(&priv_key, &zip_bytes)?;

    let update_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <gupdate xmlns=\"http://www.google.com/update2/response\" protocol=\"2.0\">\n\
           <app appid=\"{}\">\n\
             <updatecheck codebase=\"http://127.0.0.1:19288/shield.crx\" version=\"{}\" />\n\
           </app>\n\
         </gupdate>\n",
        ext_id, version
    );

    if write_to_disk {
        let dir = paths::shield_dir();
        let _ = fs::create_dir_all(&dir);
        let _ = vault::write_atomic(&paths::shield_crx_file(), &crx_bytes, 0o644);
        if !xpi_bytes.is_empty() {
            let _ = vault::write_atomic(&paths::shield_xpi_file(), &xpi_bytes, 0o644);
        }
        let _ = vault::write_atomic(
            &paths::shield_ext_id_file(),
            format!("{}\n", ext_id).as_bytes(),
            0o644,
        );
        let _ = vault::write_atomic(
            &paths::shield_update_xml_file(),
            update_xml.as_bytes(),
            0o644,
        );

        for sub in ["extension", "shield"] {
            let ext_out = dir.join(sub);
            let _ = fs::create_dir_all(&ext_out);
            for (name, data) in &assets {
                let target = ext_out.join(name);
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = vault::write_atomic(&target, data, 0o644);
            }
        }
    }

    *state.ext_id.write().unwrap() = ext_id.clone();
    *state.crx_bytes.write().unwrap() = crx_bytes;
    *state.xpi_bytes.write().unwrap() = xpi_bytes;
    *state.update_xml.write().unwrap() = update_xml;

    Ok(ext_id)
}

fn is_allowed_extension_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o.starts_with("chrome-extension://")
        || o.starts_with("moz-extension://")
        || o.starts_with("extension://")
        || o.starts_with("http://127.0.0.1")
        || o.starts_with("http://localhost")
}

fn split_headers_body(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((&raw[..pos], &raw[pos + 4..]));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((&raw[..pos], &raw[pos + 2..]));
    }
    None
}

fn sanitize_event_target(kind: &str, target: &str) -> String {
    let t = target.trim();
    if kind == "keyword_rule" {
        // Never persist search query terms into analytics history
        if let Some(host_only) = t.split(['/', '?', '#']).next() {
            if !host_only.is_empty() {
                return format!("{} (keyword)", host_only.chars().take(64).collect::<String>());
            }
        }
        return "search_keyword".to_string();
    }
    t.chars().take(120).collect()
}


fn is_loopback_proc_ip(ip_hex: &str, ipv6: bool) -> bool {
    if !ipv6 {
        if let Ok(val) = u32::from_str_radix(ip_hex, 16) {
            return Ipv4Addr::from(val.to_ne_bytes()).is_loopback();
        }
        return false;
    }
    if ip_hex.len() != 32 {
        return false;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let Ok(w) = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16) else {
            return false;
        };
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_ne_bytes());
    }
    let addr = Ipv6Addr::from(bytes);
    addr.is_loopback() || addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
}

fn parse_proc_addr_port(tok: &str) -> Option<(&str, u16)> {
    let (ip_hex, port_hex) = tok.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((ip_hex, port))
}

/// Parses `/proc/net/tcp` or `/proc/net/tcp6` and returns ONLY the client-side socket's `uid`
/// (where `local_addr` is loopback:client_port and `rem_addr` is loopback:server_port).
pub fn parse_proc_net_tcp_client_uid(
    proc_tcp_content: &str,
    client_port: u16,
    server_port: u16,
    ipv6: bool,
) -> Option<u32> {
    for line in proc_tcp_content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_proc_addr_port(cols[1]) else {
            continue;
        };
        let Some((rem_ip, rem_port)) = parse_proc_addr_port(cols[2]) else {
            continue;
        };
        if local_port == client_port
            && rem_port == server_port
            && is_loopback_proc_ip(local_ip, ipv6)
            && is_loopback_proc_ip(rem_ip, ipv6)
        {
            if let Ok(uid) = cols[7].parse::<u32>() {
                return Some(uid);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn lookup_loopback_peer_uid(peer_addr: SocketAddr, server_port: u16) -> Option<u32> {
    if !peer_addr.ip().is_loopback() {
        return None;
    }
    let path = if peer_addr.is_ipv6() {
        "/proc/net/tcp6"
    } else {
        "/proc/net/tcp"
    };
    let text = fs::read_to_string(path).ok()?;
    parse_proc_net_tcp_client_uid(&text, peer_addr.port(), server_port, peer_addr.is_ipv6())
}

#[cfg(not(target_os = "linux"))]
pub fn lookup_loopback_peer_uid(_peer_addr: SocketAddr, _server_port: u16) -> Option<u32> {
    None
}

fn user_key_for_peer(peer_addr: Option<SocketAddr>) -> String {
    match peer_addr.and_then(|addr| lookup_loopback_peer_uid(addr, 19288)) {
        Some(uid) => format!("uid:{}", uid),
        None => "default".to_string(),
    }
}

pub fn handle_http_request(st: &CrxServerState, raw_req: &[u8]) -> (Vec<u8>, bool) {
    handle_http_request_for_user(st, raw_req, "default")
}

pub fn handle_http_request_for_user(st: &CrxServerState, raw_req: &[u8], user_key: &str) -> (Vec<u8>, bool) {
    let Some((hdr_bytes, body_bytes)) = split_headers_body(raw_req) else {
        return (
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nBad Request"
                .to_vec(),
            false,
        );
    };

    let hdr_str = String::from_utf8_lossy(hdr_bytes);
    let mut lines = hdr_str.lines();
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    let mut origin: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Origin") {
                origin = Some(v.trim().to_string());
            }
        }
    }

    let is_api = path.starts_with("/api/v1/");
    let mut cors_header = String::new();
    if is_api {
        if let Some(ref orig) = origin {
            if !is_allowed_extension_origin(orig) {
                let msg = b"Forbidden origin\n";
                let head = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    msg.len()
                );
                let mut out = head.into_bytes();
                out.extend_from_slice(msg);
                return (out, false);
            }
            cors_header = format!(
                "Access-Control-Allow-Origin: {}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nVary: Origin\r\n",
                orig
            );
        } else {
            cors_header = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nVary: Origin\r\n".to_string();
        }
        if method == "OPTIONS" {
            let head = format!(
                "HTTP/1.1 204 No Content\r\n{}Content-Length: 0\r\nConnection: close\r\n\r\n",
                cors_header
            );
            return (head.into_bytes(), true);
        }
    }

    let (status, content_type, body): (&str, &str, Vec<u8>) = match (method.as_str(), path) {
        ("GET" | "HEAD", "/shield.crx") => (
            "200 OK",
            "application/x-chrome-extension",
            st.crx_bytes.read().unwrap().clone(),
        ),
        ("GET" | "HEAD", "/shield.xpi") => {
            let xpi = st.xpi_bytes.read().unwrap().clone();
            if xpi.is_empty() {
                (
                    "503 Service Unavailable",
                    "text/plain; charset=utf-8",
                    b"Signed shield.xpi not bundled\n".to_vec(),
                )
            } else {
                ("200 OK", "application/x-xpinstall", xpi)
            }
        }
        ("GET" | "HEAD", "/shield_update.xml") => (
            "200 OK",
            "application/xml; charset=utf-8",
            st.update_xml.read().unwrap().as_bytes().to_vec(),
        ),
        ("GET" | "HEAD", "/blocked") => (
            "200 OK",
            "text/html; charset=utf-8",
            CLAY_BLOCK_HTML.as_bytes().to_vec(),
        ),
        ("GET" | "HEAD", "/ping") => ("200 OK", "text/plain", b"ok\n".to_vec()),
        ("GET" | "HEAD", "/api/v1/shield-policy") => {
            let eff = st.effective_policy_for_user(user_key);
            let theme = eff.theme_hint.clone();
            let wire = ShieldPolicyWire {
                policy: eff,
                theme,
                blocked_page_url: "http://127.0.0.1:19288/blocked".to_string(),
            };
            let json = serde_json::to_vec(&wire).unwrap_or_else(|_| b"{}".to_vec());
            ("200 OK", "application/json; charset=utf-8", json)
        }
        ("POST", "/api/v1/block-event") => {
            if body_bytes.len() > 8192 {
                (
                    "413 Payload Too Large",
                    "application/json; charset=utf-8",
                    br#"{"ok":false,"error":"payload too large"}"#.to_vec(),
                )
            } else if let Ok(ev) = serde_json::from_slice::<BlockEventPayload>(body_bytes) {
                let target = sanitize_event_target(&ev.kind, &ev.target);
                let _ = ev.rule;
                if let Some(ref ana) = *st.analytics.read().unwrap() {
                    ana.record_browser_block_event(&ev.kind, &target);
                }
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    br#"{"ok":true}"#.to_vec(),
                )
            } else {
                (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    br#"{"ok":false,"error":"invalid json"}"#.to_vec(),
                )
            }
        }
        _ => ("404 Not Found", "text/plain", b"Not Found\n".to_vec()),
    };

    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{}Connection: close\r\n\r\n",
        status,
        content_type,
        body.len(),
        cors_header
    );
    let mut out = head.into_bytes();
    if method != "HEAD" {
        out.extend_from_slice(&body);
    }
    (out, true)
}

fn parse_content_length(hdr_bytes: &[u8]) -> usize {
    let hdr = String::from_utf8_lossy(hdr_bytes);
    for line in hdr.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Content-Length") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    return n.min(16384);
                }
            }
        }
    }
    0
}

pub async fn start_crx_server(state: Arc<CrxServerState>) -> Result<(), String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19288);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind CRX HTTP server {}: {}", addr, e))?;
    state.active.store(true, Ordering::Relaxed);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, peer_addr)) = listener.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            };
            let st = state.clone();
            let user_key = user_key_for_peer(Some(peer_addr));
            tokio::spawn(async move {
                let mut raw = Vec::with_capacity(2048);
                let mut chunk = [0u8; 2048];
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                let mut expected_total: Option<usize> = None;

                while raw.len() < 24576 {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    match tokio::time::timeout(deadline - now, stream.read(&mut chunk)).await {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            raw.extend_from_slice(&chunk[..n]);
                            if expected_total.is_none() {
                                if let Some((hdr, body)) = split_headers_body(&raw) {
                                    let cl = parse_content_length(hdr);
                                    let hdr_len = raw.len() - body.len();
                                    expected_total = Some(hdr_len + cl);
                                }
                            }
                            if let Some(need) = expected_total {
                                if raw.len() >= need {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
                if raw.is_empty() {
                    return;
                }
                let (resp, _) = handle_http_request_for_user(&st, &raw, &user_key);
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    Ok(())
}

#[allow(dead_code)]
fn _check_zip_readable(bytes: &[u8]) -> bool {
    let cur = Cursor::new(bytes);
    if let Ok(mut zr) = zip::ZipArchive::new(cur) {
        if let Ok(mut f) = zr.by_name("manifest.json") {
            let mut s = String::new();
            return f.read_to_string(&mut s).is_ok();
        }
    }
    false
}
