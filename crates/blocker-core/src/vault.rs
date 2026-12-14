//! AES-256-GCM encrypted rule vault (with seamless migration from legacy C++ HMAC-XOR vault or plaintext).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroize;

use crate::paths;

type HmacSha256 = Hmac<Sha256>;

const MAGIC_GCM: &[u8; 5] = b"BGCM1";
const GCM_NONCE_LEN: usize = 12;
const LEGACY_NONCE_LEN: usize = 16;
const LEGACY_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultKind {
    Missing,
    Decoded,
    LegacyDecoded,
    Plain,
    Undecodable,
}

static KEY_STORE: Mutex<Option<[u8; 32]>> = Mutex::new(None);

fn current_key() -> Option<[u8; 32]> {
    *KEY_STORE.lock().unwrap()
}

pub fn set_key_for_test(key: [u8; 32]) {
    *KEY_STORE.lock().unwrap() = Some(key);
}

pub fn forget_key() {
    let mut guard = KEY_STORE.lock().unwrap();
    if let Some(ref mut k) = *guard {
        k.zeroize();
    }
    *guard = None;
}

pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let mut rnd = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rnd);
    let tmp = path.with_extension(format!("tmp.{}.{:02x}{:02x}", pid, rnd[0], rnd[1]));

    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub fn ensure_key(create: bool) -> bool {
    let mut guard = KEY_STORE.lock().unwrap();
    if guard.is_some() {
        return true;
    }
    let key_path = paths::vault_key();
    if let Ok(raw) = fs::read(&key_path) {
        if raw.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&raw);
            *guard = Some(k);
            return true;
        }
    }
    if !create {
        return false;
    }
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    let _ = fs::create_dir_all(paths::vault_dir());
    if write_atomic(&key_path, &k, 0o600).is_err() {
        k.zeroize();
        return false;
    }
    *guard = Some(k);
    true
}

pub fn verify_key() -> bool {
    let Some(key) = current_key() else {
        return false;
    };
    let key_path = paths::vault_key();
    if let Ok(raw) = fs::read(&key_path) {
        if raw.as_slice() == key {
            return false;
        }
    }
    let _ = write_atomic(&key_path, &key, 0o600);
    true
}

fn looks_like_text(raw: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(raw) else {
        return false;
    };
    for b in s.bytes() {
        if b == 0 || (b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7f {
            return false;
        }
    }
    true
}

fn decode_legacy(key: &[u8; 32], raw: &[u8]) -> Option<String> {
    if raw.len() < LEGACY_NONCE_LEN + LEGACY_TAG_LEN {
        return None;
    }
    let nonce = &raw[..LEGACY_NONCE_LEN];
    let ct = &raw[LEGACY_NONCE_LEN..raw.len() - LEGACY_TAG_LEN];
    let tag = &raw[raw.len() - LEGACY_TAG_LEN..];

    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).ok()?;
    mac.update(b"blk-mac");
    mac.update(nonce);
    mac.update(ct);
    let want = mac.finalize().into_bytes();

    let mut diff = 0u8;
    for i in 0..LEGACY_TAG_LEN {
        diff |= tag[i] ^ want[i];
    }
    if diff != 0 {
        return None;
    }

    let mut plain = Vec::with_capacity(ct.len());
    let mut blk: u64 = 0;
    while plain.len() < ct.len() {
        let mut ks_mac = <HmacSha256 as Mac>::new_from_slice(key).ok()?;
        ks_mac.update(b"blk-ks");
        ks_mac.update(nonce);
        ks_mac.update(&blk.to_be_bytes());
        let block = ks_mac.finalize().into_bytes();
        let take = (ct.len() - plain.len()).min(32);
        for i in 0..take {
            plain.push(ct[plain.len()] ^ block[i]);
        }
        blk += 1;
    }
    String::from_utf8(plain).ok()
}

pub fn encode_with_key(key: &[u8; 32], plain: &str) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES-256 key");
    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plain.as_bytes())
        .expect("AES-256-GCM encrypt");

    let mut out = Vec::with_capacity(MAGIC_GCM.len() + GCM_NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC_GCM);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    out
}

pub fn encode(plain: &str) -> Option<Vec<u8>> {
    let key = current_key()?;
    Some(encode_with_key(&key, plain))
}

pub fn decode_with_key(key: Option<&[u8; 32]>, raw: &[u8]) -> (VaultKind, String) {
    if let Some(k) = key {
        if raw.starts_with(MAGIC_GCM) && raw.len() >= MAGIC_GCM.len() + GCM_NONCE_LEN + 16 {
            let cipher = Aes256Gcm::new_from_slice(k).expect("AES-256 key");
            let nonce = Nonce::from_slice(&raw[MAGIC_GCM.len()..MAGIC_GCM.len() + GCM_NONCE_LEN]);
            if let Ok(pt) = cipher.decrypt(nonce, &raw[MAGIC_GCM.len() + GCM_NONCE_LEN..]) {
                if let Ok(s) = String::from_utf8(pt) {
                    return (VaultKind::Decoded, s);
                }
            }
        }
        // Fallback: check legacy C++ HMAC-SHA256-XOR vault format for upgrades
        if let Some(s) = decode_legacy(k, raw) {
            return (VaultKind::LegacyDecoded, s);
        }
    }
    if looks_like_text(raw) {
        return (
            VaultKind::Plain,
            String::from_utf8_lossy(raw).into_owned(),
        );
    }
    (VaultKind::Undecodable, String::new())
}

pub fn decode(raw: &[u8]) -> (VaultKind, String) {
    let key = current_key();
    decode_with_key(key.as_ref(), raw)
}

pub fn read(path: &Path) -> (VaultKind, String) {
    match fs::read(path) {
        Ok(raw) => decode(&raw),
        Err(_) => (VaultKind::Missing, String::new()),
    }
}

pub fn write(path: &Path, plain: &str, mode: u32) -> bool {
    let Some(enc) = encode(plain) else {
        return false;
    };
    write_atomic(path, &enc, mode).is_ok()
}

pub fn migrate_legacy() -> usize {
    let jobs = [
        (
            paths::legacy_keywords(),
            paths::legacy_baseline(),
            paths::keywords(),
            paths::baseline(),
        ),
        (
            paths::legacy_whitelist(),
            paths::legacy_wl_baseline(),
            paths::whitelist(),
            paths::wl_baseline(),
        ),
    ];

    let mut moved = 0usize;
    for (leg_f, leg_b, new_f, new_b) in jobs {
        let has_legacy = leg_f.exists() || leg_b.exists();
        if !has_legacy {
            continue;
        }
        if !new_f.exists() && !new_b.exists() {
            let f_txt = fs::read_to_string(&leg_f).ok();
            let b_txt = fs::read_to_string(&leg_b).ok();
            let (f_val, b_val) = match (f_txt, b_txt) {
                (Some(f), Some(b)) => (f, b),
                (Some(f), None) => (f.clone(), f),
                (None, Some(b)) => (b.clone(), b),
                (None, None) => continue,
            };
            if !ensure_key(true) || !write(&new_f, &f_val, 0o600) || !write(&new_b, &b_val, 0o600) {
                continue;
            }
            moved += 1;
        }
        let _ = fs::remove_file(&leg_f);
        let _ = fs::remove_file(&leg_b);
    }
    moved
}
