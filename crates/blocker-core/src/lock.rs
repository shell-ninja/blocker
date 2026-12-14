//! PBKDF2-HMAC-SHA256 password verification + strictly monotonic unlock ratchet.

use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::sync::Mutex;
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{human_duration, Config, LockMode};
use crate::{paths, vault};

#[derive(Debug, Clone)]
pub struct AuthRecord {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub hash: Vec<u8>,
}

impl Drop for AuthRecord {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.hash.zeroize();
    }
}

fn ct_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl AuthRecord {
    pub fn create(password: &str, iterations: u32) -> Self {
        let mut salt = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let mut hash = vec![0u8; 32];
        let pw = Zeroizing::new(password.as_bytes().to_vec());
        pbkdf2::<Hmac<Sha256>>(&pw, &salt, iterations, &mut hash)
            .expect("pbkdf2 sha256");
        Self {
            iterations,
            salt,
            hash,
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.trim().split('$').collect();
        if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
            return None;
        }
        let iterations: u32 = parts[1].parse().ok()?;
        if !(1000..=100_000_000).contains(&iterations) {
            return None;
        }
        let salt = hex::decode(parts[2]).ok()?;
        let hash = hex::decode(parts[3]).ok()?;
        if salt.is_empty() || hash.len() != 32 {
            return None;
        }
        Some(Self {
            iterations,
            salt,
            hash,
        })
    }

    pub fn serialize(&self) -> String {
        format!(
            "pbkdf2-sha256${}${}${}\n",
            self.iterations,
            hex::encode(&self.salt),
            hex::encode(&self.hash)
        )
    }

    pub fn verify(&self, password: &str) -> bool {
        if self.hash.len() != 32 {
            return false;
        }
        let mut derived = Zeroizing::new([0u8; 32]);
        let pw = Zeroizing::new(password.as_bytes().to_vec());
        if pbkdf2::<Hmac<Sha256>>(&pw, &self.salt, self.iterations, &mut *derived).is_err() {
            return false;
        }
        ct_equal(&*derived, &self.hash)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockErr {
    None,
    PasswordRequired,
    BadPassword,
    LockedOut,
    WindowClosed,
    NotConfigured,
    NotApplicable,
}

#[derive(Debug, Clone)]
pub struct LockResult {
    pub err: LockErr,
    pub msg: String,
}

impl LockResult {
    pub fn ok(&self) -> bool {
        self.err == LockErr::None
    }

    pub fn success(msg: impl Into<String>) -> Self {
        Self {
            err: LockErr::None,
            msg: msg.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockSnapshot {
    pub mode: LockMode,
    pub have_auth: bool,
    pub pending: bool,
    pub window_open: bool,
    pub progress_secs: u64,
    pub delay_secs: u64,
    pub window_secs: u64,
    pub remaining_delay_secs: u64,
    pub remaining_window_secs: u64,
    pub locked_out_secs: u64,
    pub fail_count: u32,
    pub description: String,
}

struct LockInner {
    mode: LockMode,
    delay_ms: u64,
    window_ms: u64,
    auth: Option<AuthRecord>,
    pending: bool,
    progress_ms: u64,
    last_tick: Instant,
    last_save_ms: u64,
    mono_elapsed_ms: u64,
    fail_count: u32,
    locked_until_ms: u64,
}

pub struct Lock {
    inner: Mutex<LockInner>,
}

impl Lock {
    pub fn new(cfg: &Config) -> Self {
        Self {
            inner: Mutex::new(LockInner {
                mode: cfg.lock_mode,
                delay_ms: cfg.unlock_delay.saturating_mul(1000),
                window_ms: cfg.unlock_window.saturating_mul(1000),
                auth: None,
                pending: false,
                progress_ms: 0,
                last_tick: Instant::now(),
                last_save_ms: 0,
                mono_elapsed_ms: 0,
                fail_count: 0,
                locked_until_ms: 0,
            }),
        }
    }

    pub fn update_config(&self, cfg: &Config) {
        let mut g = self.inner.lock().unwrap();
        g.mode = cfg.lock_mode;
        g.delay_ms = cfg.unlock_delay.saturating_mul(1000);
        g.window_ms = cfg.unlock_window.saturating_mul(1000);
    }

    fn needs_password(mode: LockMode) -> bool {
        mode != LockMode::Delay
    }

    fn needs_delay(mode: LockMode) -> bool {
        mode != LockMode::Password
    }

    pub fn load(&self) {
        let mut g = self.inner.lock().unwrap();
        if let Ok(auth_txt) = fs::read_to_string(paths::auth()) {
            if let Some(rec) = AuthRecord::parse(&auth_txt) {
                g.auth = Some(rec);
            }
        }
        if let Ok(st_txt) = fs::read_to_string(paths::state()) {
            let mut pending = false;
            let mut progress_ms = 0u64;
            for line in st_txt.lines() {
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                let k = k.trim();
                let v = v.trim();
                match k {
                    "fail_count" => {
                        if let Ok(n) = v.parse::<u32>() {
                            g.fail_count = n;
                        }
                    }
                    "pending" => {
                        pending = v == "1" || v == "true";
                    }
                    "progress_ms" => {
                        if let Ok(n) = v.parse::<u64>() {
                            progress_ms = n;
                        }
                    }
                    _ => {}
                }
            }
            if pending {
                let cap = g.delay_ms.saturating_add(g.window_ms);
                if progress_ms < cap {
                    g.pending = true;
                    g.progress_ms = progress_ms;
                }
            }
        }
        g.last_tick = Instant::now();
    }

    fn save_locked(g: &mut LockInner) {
        let mut out = format!("fail_count={}\n", g.fail_count);
        if g.pending {
            out.push_str("pending=1\n");
            out.push_str(&format!("progress_ms={}\n", g.progress_ms));
        }
        let _ = vault::write_atomic(&paths::state(), out.as_bytes(), 0o600);
        g.last_save_ms = g.mono_elapsed_ms;
    }

    pub fn tick(&self) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let delta_ms = (now.saturating_duration_since(g.last_tick).as_millis() as u64).min(10_000);
        g.last_tick = now;
        Self::advance_locked(&mut g, delta_ms);
    }

    /// Deterministic monotonic advance helper (primarily for testing).
    pub fn tick_with_delta_ms(&self, delta_ms: u64) {
        let mut g = self.inner.lock().unwrap();
        let capped = delta_ms.min(10_000);
        Self::advance_locked(&mut g, capped);
    }

    fn advance_locked(g: &mut LockInner, delta_ms: u64) {
        g.mono_elapsed_ms = g.mono_elapsed_ms.saturating_add(delta_ms);
        if !g.pending {
            return;
        }
        g.progress_ms = g.progress_ms.saturating_add(delta_ms);
        if g.progress_ms >= g.delay_ms.saturating_add(g.window_ms) {
            g.pending = false;
            g.progress_ms = 0;
            Self::save_locked(g);
        } else if g.mono_elapsed_ms.saturating_sub(g.last_save_ms) >= 30_000 {
            Self::save_locked(g);
        }
    }

    fn window_open_locked(g: &LockInner) -> bool {
        g.pending
            && g.progress_ms >= g.delay_ms
            && g.progress_ms < g.delay_ms.saturating_add(g.window_ms)
    }

    pub fn window_open(&self) -> bool {
        let g = self.inner.lock().unwrap();
        Self::window_open_locked(&g)
    }

    fn check_password_locked(g: &mut LockInner, pw: &str) -> LockResult {
        let Some(ref auth) = g.auth else {
            return LockResult {
                err: LockErr::NotConfigured,
                msg: format!("no password is configured ({} missing)", paths::auth().display()),
            };
        };
        if g.locked_until_ms > g.mono_elapsed_ms {
            let rem_secs = (g.locked_until_ms - g.mono_elapsed_ms + 999) / 1000;
            return LockResult {
                err: LockErr::LockedOut,
                msg: format!(
                    "too many wrong passwords; try again in {}",
                    human_duration(rem_secs)
                ),
            };
        }
        if pw.is_empty() {
            return LockResult {
                err: LockErr::PasswordRequired,
                msg: String::new(),
            };
        }
        if auth.verify(pw) {
            if g.fail_count > 0 {
                g.fail_count = 0;
                Self::save_locked(g);
            }
            return LockResult::success("");
        }
        g.fail_count = g.fail_count.saturating_add(1);
        Self::save_locked(g);
        let mut msg = format!("wrong password (failed attempts: {})", g.fail_count);
        if g.fail_count >= 3 {
            let shift = (g.fail_count - 3).min(8);
            let secs = (15u64 << shift).min(3600);
            g.locked_until_ms = g.mono_elapsed_ms.saturating_add(secs * 1000);
            msg.push_str(&format!("; locked out for {}", human_duration(secs)));
        }
        LockResult {
            err: LockErr::BadPassword,
            msg,
        }
    }

    pub fn authorize(&self, pw: &str) -> LockResult {
        let mut g = self.inner.lock().unwrap();
        if Self::needs_delay(g.mode) && !Self::window_open_locked(&g) {
            if !g.pending {
                return LockResult {
                    err: LockErr::WindowClosed,
                    msg: format!(
                        "locked: request an unlock first; window opens after {} and stays open for {}",
                        human_duration(g.delay_ms / 1000),
                        human_duration(g.window_ms / 1000)
                    ),
                };
            }
            if g.progress_ms < g.delay_ms {
                let rem = (g.delay_ms - g.progress_ms + 999) / 1000;
                return LockResult {
                    err: LockErr::WindowClosed,
                    msg: format!("locked: the unlock window opens in {}", human_duration(rem)),
                };
            }
            return LockResult {
                err: LockErr::WindowClosed,
                msg: "locked: the unlock window has closed".to_string(),
            };
        }
        if Self::needs_password(g.mode) {
            return Self::check_password_locked(&mut g, pw);
        }
        LockResult::success("")
    }

    pub fn request_unlock(&self, pw: &str) -> LockResult {
        let mut g = self.inner.lock().unwrap();
        if !Self::needs_delay(g.mode) {
            return LockResult {
                err: LockErr::NotApplicable,
                msg: "lock_mode is 'password': no delay is configured, supply your password directly".to_string(),
            };
        }
        if g.pending {
            return LockResult::success("an unlock request is already pending");
        }
        if Self::needs_password(g.mode) {
            let r = Self::check_password_locked(&mut g, pw);
            if !r.ok() {
                return r;
            }
        }
        g.pending = true;
        g.progress_ms = 0;
        g.last_tick = Instant::now();
        Self::save_locked(&mut g);
        LockResult::success(format!(
            "unlock requested: window opens in {} of active daemon monotonic runtime and stays open for {}",
            human_duration(g.delay_ms / 1000),
            human_duration(g.window_ms / 1000)
        ))
    }

    pub fn cancel_unlock(&self) {
        let mut g = self.inner.lock().unwrap();
        if !g.pending {
            return;
        }
        g.pending = false;
        g.progress_ms = 0;
        Self::save_locked(&mut g);
    }

    pub fn snapshot(&self) -> LockSnapshot {
        let g = self.inner.lock().unwrap();
        let delay_secs = g.delay_ms / 1000;
        let window_secs = g.window_ms / 1000;
        let progress_secs = g.progress_ms / 1000;
        let window_open = Self::window_open_locked(&g);
        let remaining_delay_secs = if g.pending && g.progress_ms < g.delay_ms {
            (g.delay_ms - g.progress_ms + 999) / 1000
        } else {
            0
        };
        let remaining_window_secs = if window_open {
            (g.delay_ms + g.window_ms - g.progress_ms + 999) / 1000
        } else {
            0
        };
        let locked_out_secs = if g.locked_until_ms > g.mono_elapsed_ms {
            (g.locked_until_ms - g.mono_elapsed_ms + 999) / 1000
        } else {
            0
        };

        let description = if !Self::needs_delay(g.mode) {
            format!("mode={} (password required for every privileged action)", g.mode.as_str())
        } else if !g.pending {
            format!("mode={}, locked (no unlock requested)", g.mode.as_str())
        } else if g.progress_ms < g.delay_ms {
            format!(
                "mode={}, unlock pending: window opens in {}",
                g.mode.as_str(),
                human_duration(remaining_delay_secs)
            )
        } else {
            format!(
                "mode={}, UNLOCK WINDOW OPEN: closes in {}",
                g.mode.as_str(),
                human_duration(remaining_window_secs)
            )
        };

        LockSnapshot {
            mode: g.mode,
            have_auth: g.auth.is_some(),
            pending: g.pending,
            window_open,
            progress_secs,
            delay_secs,
            window_secs,
            remaining_delay_secs,
            remaining_window_secs,
            locked_out_secs,
            fail_count: g.fail_count,
            description,
        }
    }

    pub fn describe(&self) -> String {
        self.snapshot().description
    }

    pub fn set_auth_for_test(&self, auth: AuthRecord) {
        self.inner.lock().unwrap().auth = Some(auth);
    }
}
