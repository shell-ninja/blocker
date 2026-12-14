//! Pure-Rust CRX3 / XPI packager and embedded local HTTP server (`127.0.0.1:19288`).

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use blocker_core::{embedded, paths, vault};

#[derive(Default)]
pub struct CrxServerState {
    pub active: AtomicBool,
    pub ext_id: RwLock<String>,
    pub crx_bytes: RwLock<Vec<u8>>,
    pub xpi_bytes: RwLock<Vec<u8>>,
    pub update_xml: RwLock<String>,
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
    "2.5".to_string()
}

pub fn prepare_extension_packages(state: &CrxServerState, write_to_disk: bool) -> Result<String, String> {
    let assets = embedded::extension_assets();
    let version = manifest_version(&assets);
    let zip_bytes = build_extension_zip(&assets, false)?;
    let xpi_bytes = build_extension_zip(&assets, true)?;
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
        let _ = vault::write_atomic(&paths::shield_xpi_file(), &xpi_bytes, 0o644);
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
                let _ = vault::write_atomic(&ext_out.join(name), data, 0o644);
            }
        }
    }

    *state.ext_id.write().unwrap() = ext_id.clone();
    *state.crx_bytes.write().unwrap() = crx_bytes;
    *state.xpi_bytes.write().unwrap() = xpi_bytes;
    *state.update_xml.write().unwrap() = update_xml;

    Ok(ext_id)
}

pub async fn start_crx_server(state: Arc<CrxServerState>) -> Result<(), String> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19288);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("cannot bind CRX HTTP server {}: {}", addr, e))?;
    state.active.store(true, Ordering::Relaxed);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            };
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    stream.read(&mut buf),
                )
                .await
                else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let (status, content_type, body): (&str, &str, Vec<u8>) = match path {
                    "/shield.crx" => (
                        "200 OK",
                        "application/x-chrome-extension",
                        st.crx_bytes.read().unwrap().clone(),
                    ),
                    "/shield.xpi" => (
                        "200 OK",
                        "application/x-xpinstall",
                        st.xpi_bytes.read().unwrap().clone(),
                    ),
                    "/shield_update.xml" => (
                        "200 OK",
                        "application/xml; charset=utf-8",
                        st.update_xml.read().unwrap().as_bytes().to_vec(),
                    ),
                    "/ping" => ("200 OK", "text/plain", b"ok\n".to_vec()),
                    _ => ("404 Not Found", "text/plain", b"Not Found\n".to_vec()),
                };

                let head = format!(
                    "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    status,
                    content_type,
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                if !first_line.starts_with("HEAD ") {
                    let _ = stream.write_all(&body).await;
                }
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
