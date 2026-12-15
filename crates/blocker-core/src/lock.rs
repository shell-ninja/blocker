//! PBKDF2-HMAC-SHA256 password verification + persistent 24-hour wait timer with anti-clock-spoofing.

use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{human_duration, Config, LockMode};
use crate::{paths, vault};

pub const WAIT_24H_SECS: u64 = 86_400;
pub const UNLOCK_WINDOW_SECS: u64 = 900; // 15 minutes once unlocked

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

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PersistedUnlockState {
    pub pending_24h: bool,
    pub unlock_started_unix_secs: u64,
    pub unlock_ready_unix_secs: u64,
    pub last_heartbeat_unix_secs: u64,
    pub unlock_window_expires_unix_secs: u64,
    pub password_unlocked_until_unix_secs: u64,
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
    #[serde(default)]
    pub wait_pending: bool,
    #[serde(default)]
    pub wait_ready_unix_secs: u64,
    #[serde(default)]
    pub wait_remaining_secs: u64,
    #[serde(default)]
    pub wait_progress_pct: u8,
    #[serde(default)]
    pub unlocked_for_action: bool,
    #[serde(default)]
    pub unlock_window_remaining_secs: u64,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
    // Persistent 24h waiting period & immediate password-unlock session state
    wait_state: PersistedUnlockState,
    last_wall_check_unix: u64,
    last_wall_check_mono_secs: u64,
}

pub struct Lock {
    inner: Mutex<LockInner>,
}

impl Lock {
    pub fn new(cfg: &Config) -> Self {
        let now_u = unix_now_secs();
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
                wait_state: PersistedUnlockState::default(),
                last_wall_check_unix: now_u,
                last_wall_check_mono_secs: 0,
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

    fn load_wait_vault() -> PersistedUnlockState {
        let (_k, raw) = vault::read(&paths::unlock_timer_vault());
        if !raw.is_empty() {
            if let Ok(st) = serde_json::from_str::<PersistedUnlockState>(&raw) {
                return st;
            }
        }
        PersistedUnlockState::default()
    }

    fn save_wait_vault_state(st: &PersistedUnlockState) {
        if !vault::ensure_key(true) {
            return;
        }
        if let Ok(json) = serde_json::to_string(st) {
            let _ = vault::write(&paths::unlock_timer_vault(), &json, 0o600);
        }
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
        g.wait_state = Self::load_wait_vault();
        let now_u = unix_now_secs();
        g.last_wall_check_unix = now_u;
        g.last_wall_check_mono_secs = 0;
        g.last_tick = Instant::now();
    }

    fn save_locked(g: &mut LockInner) {
        let mut out = format!("fail_count={}\n", g.fail_count);
        if g.pending {
            out.push_str("pending=1\n");
            out.push_str(&format!("progress_ms={}\n", g.progress_ms));
        }
        let _ = vault::write_atomic(&paths::state(), out.as_bytes(), 0o600);
        Self::save_wait_vault_state(&g.wait_state);
        g.last_save_ms = g.mono_elapsed_ms;
    }

    pub fn tick(&self) {
        let now_u = unix_now_secs();
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let delta_ms = (now.saturating_duration_since(g.last_tick).as_millis() as u64).min(10_000);
        g.last_tick = now;
        Self::advance_locked(&mut g, delta_ms, now_u);
    }

    /// Deterministic monotonic advance helper (primarily for testing).
    pub fn tick_with_delta_ms(&self, delta_ms: u64) {
        let now_u = unix_now_secs();
        let mut g = self.inner.lock().unwrap();
        let capped = delta_ms.min(10_000);
        Self::advance_locked(&mut g, capped, now_u);
    }

    fn advance_locked(g: &mut LockInner, delta_ms: u64, now_u: u64) {
        g.mono_elapsed_ms = g.mono_elapsed_ms.saturating_add(delta_ms);

        // Legacy monotonic delay ratchet
        if g.pending {
            g.progress_ms = g.progress_ms.saturating_add(delta_ms);
            if g.progress_ms >= g.delay_ms.saturating_add(g.window_ms) {
                g.pending = false;
                g.progress_ms = 0;
                Self::save_locked(g);
            } else if g.mono_elapsed_ms.saturating_sub(g.last_save_ms) >= 30_000 {
                Self::save_locked(g);
            }
        }

        // Anti-clock-spoofing & 15s heartbeat on persisted 24h wait timer
        let now_mono_secs = g.mono_elapsed_ms / 1000;
        if now_mono_secs >= g.last_wall_check_mono_secs + 15 {
            Self::check_wall_jump_locked(g, now_u, now_mono_secs);
        }
    }

    fn check_wall_jump_locked(g: &mut LockInner, now_u: u64, now_mono_secs: u64) {
        let prev_u = g.last_wall_check_unix;
        let prev_m = g.last_wall_check_mono_secs;
        let delta_mono = now_mono_secs.saturating_sub(prev_m);

        let mut dirty = false;
        if g.wait_state.pending_24h {
            if prev_u > 0 && now_u > prev_u {
                let delta_wall = now_u - prev_u;
                if delta_wall > delta_mono + 120 {
                    let spoofed = delta_wall - delta_mono;
                    g.wait_state.unlock_ready_unix_secs =
                        g.wait_state.unlock_ready_unix_secs.saturating_add(spoofed);
                    g.wait_state.unlock_window_expires_unix_secs =
                        g.wait_state.unlock_window_expires_unix_secs.saturating_add(spoofed);
                    dirty = true;
                }
            }
            if g.wait_state.unlock_window_expires_unix_secs > 0
                && now_u >= g.wait_state.unlock_window_expires_unix_secs
            {
                // 24h unlock window expired cleanly
                g.wait_state.pending_24h = false;
                g.wait_state.unlock_started_unix_secs = 0;
                g.wait_state.unlock_ready_unix_secs = 0;
                g.wait_state.unlock_window_expires_unix_secs = 0;
                dirty = true;
            } else if now_u >= g.wait_state.last_heartbeat_unix_secs.saturating_add(15) {
                g.wait_state.last_heartbeat_unix_secs = now_u;
                dirty = true;
            }
        }

        g.last_wall_check_unix = now_u;
        g.last_wall_check_mono_secs = now_mono_secs;
        if dirty {
            Self::save_wait_vault_state(&g.wait_state);
        }
    }

    /// Exposed for deterministic unit testing of anti-clock-spoofing jumps.
    pub fn check_wall_jump_at(&self, now_unix: u64, now_mono_secs: u64) -> u64 {
        let mut g = self.inner.lock().unwrap();
        Self::check_wall_jump_locked(&mut g, now_unix, now_mono_secs);
        g.wait_state.unlock_ready_unix_secs
    }

    /// Startup SNTP guard: if BIOS/UEFI clock jumped ahead of trusted NTP by >180s while offline/rebooted,
    /// shift unlock_ready_unix_secs forward so the 24h countdown cannot be bypassed via BIOS clock manipulation.
    pub fn apply_ntp_skew(&self, ntp_unix: u64, local_unix: u64) {
        let mut g = self.inner.lock().unwrap();
        if !g.wait_state.pending_24h {
            return;
        }
        if local_unix > ntp_unix.saturating_add(180) {
            let forward_spoof = local_unix - ntp_unix;
            g.wait_state.unlock_ready_unix_secs =
                g.wait_state.unlock_ready_unix_secs.saturating_add(forward_spoof);
            g.wait_state.unlock_window_expires_unix_secs =
                g.wait_state.unlock_window_expires_unix_secs.saturating_add(forward_spoof);
            g.wait_state.last_heartbeat_unix_secs = local_unix;
            Self::save_wait_vault_state(&g.wait_state);
        }
    }

    pub fn persisted_wait_state(&self) -> PersistedUnlockState {
        self.inner.lock().unwrap().wait_state.clone()
    }

    pub fn set_wait_state_for_test(&self, st: PersistedUnlockState, last_unix: u64, last_mono: u64) {
        let mut g = self.inner.lock().unwrap();
        g.wait_state = st;
        g.last_wall_check_unix = last_unix;
        g.last_wall_check_mono_secs = last_mono;
    }

    fn window_open_locked(g: &LockInner) -> bool {
        g.pending
            && g.progress_ms >= g.delay_ms
            && g.progress_ms < g.delay_ms.saturating_add(g.window_ms)
    }

    fn unlocked_for_action_locked(g: &LockInner, now_u: u64) -> bool {
        if Self::window_open_locked(g) {
            return true;
        }
        if g.wait_state.password_unlocked_until_unix_secs > now_u {
            return true;
        }
        g.wait_state.pending_24h
            && g.wait_state.unlock_ready_unix_secs > 0
            && now_u >= g.wait_state.unlock_ready_unix_secs
            && now_u < g.wait_state.unlock_window_expires_unix_secs
    }

    pub fn window_open(&self) -> bool {
        let g = self.inner.lock().unwrap();
        Self::window_open_locked(&g)
    }

    pub fn is_unlocked_for_action(&self) -> bool {
        let now_u = unix_now_secs();
        let g = self.inner.lock().unwrap();
        Self::unlocked_for_action_locked(&g, now_u)
    }

    pub fn mono_elapsed_ms(&self) -> u64 {
        self.inner.lock().unwrap().mono_elapsed_ms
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

    /// Dual authorization check: succeeds if EITHER:
    /// (A) valid password supplied / immediate password unlock session active, OR
    /// (B) persistent 24-hour waiting period has completed.
    pub fn authorize_action(&self, pw: &str) -> LockResult {
        self.authorize_action_at(pw, unix_now_secs())
    }

    pub fn authorize_action_at(&self, pw: &str, now_u: u64) -> LockResult {
        let mut g = self.inner.lock().unwrap();
        if Self::unlocked_for_action_locked(&g, now_u) {
            return LockResult::success("authorized");
        }
        if !pw.is_empty() {
            let r = Self::check_password_locked(&mut g, pw);
            if r.ok() {
                g.wait_state.password_unlocked_until_unix_secs = now_u.saturating_add(UNLOCK_WINDOW_SECS);
                Self::save_wait_vault_state(&g.wait_state);
                return LockResult::success("password authorized");
            }
            return r;
        }
        if g.wait_state.pending_24h && now_u < g.wait_state.unlock_ready_unix_secs {
            let rem = g.wait_state.unlock_ready_unix_secs - now_u;
            return LockResult {
                err: LockErr::WindowClosed,
                msg: format!(
                    "locked: 24h waiting period completes in {}",
                    human_duration(rem)
                ),
            };
        }
        LockResult {
            err: LockErr::WindowClosed,
            msg: "locked: unlock with password or start the 24-hour waiting period".to_string(),
        }
    }

    pub fn start_wait_24h(&self) -> LockResult {
        self.start_wait_24h_at(unix_now_secs())
    }

    pub fn start_wait_24h_at(&self, now_u: u64) -> LockResult {
        let mut g = self.inner.lock().unwrap();
        if g.wait_state.pending_24h && g.wait_state.unlock_ready_unix_secs > now_u {
            let rem = g.wait_state.unlock_ready_unix_secs - now_u;
            return LockResult::success(format!(
                "24-hour waiting period already running ({} remaining)",
                human_duration(rem)
            ));
        }
        g.wait_state.pending_24h = true;
        g.wait_state.unlock_started_unix_secs = now_u;
        g.wait_state.unlock_ready_unix_secs = now_u.saturating_add(WAIT_24H_SECS);
        g.wait_state.last_heartbeat_unix_secs = now_u;
        g.wait_state.unlock_window_expires_unix_secs =
            g.wait_state.unlock_ready_unix_secs.saturating_add(UNLOCK_WINDOW_SECS);
        g.last_wall_check_unix = now_u;
        g.last_wall_check_mono_secs = g.mono_elapsed_ms / 1000;
        Self::save_wait_vault_state(&g.wait_state);
        LockResult::success("24-hour waiting period started (persists across reboot/shutdown)")
    }

    pub fn unlock_with_password(&self, pw: &str) -> LockResult {
        self.unlock_with_password_at(pw, unix_now_secs())
    }

    pub fn unlock_with_password_at(&self, pw: &str, now_u: u64) -> LockResult {
        let mut g = self.inner.lock().unwrap();
        let res = Self::check_password_locked(&mut g, pw);
        if res.ok() {
            g.wait_state.password_unlocked_until_unix_secs = now_u.saturating_add(UNLOCK_WINDOW_SECS);
            Self::save_wait_vault_state(&g.wait_state);
            return LockResult::success("Protection unlocked via password (15m session)");
        }
        res
    }

    pub fn relock_now(&self) {
        let mut g = self.inner.lock().unwrap();
        g.pending = false;
        g.progress_ms = 0;
        g.wait_state = PersistedUnlockState::default();
        Self::save_locked(&mut g);
    }

    pub fn authorize(&self, pw: &str) -> LockResult {
        let now_u = unix_now_secs();
        let mut g = self.inner.lock().unwrap();
        if Self::unlocked_for_action_locked(&g, now_u) && !g.pending {
            return LockResult::success("");
        }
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
        let was_active = g.pending || g.wait_state.pending_24h;
        g.pending = false;
        g.progress_ms = 0;
        g.wait_state.pending_24h = false;
        g.wait_state.unlock_started_unix_secs = 0;
        g.wait_state.unlock_ready_unix_secs = 0;
        g.wait_state.unlock_window_expires_unix_secs = 0;
        if was_active {
            Self::save_locked(&mut g);
        }
    }

    pub fn snapshot(&self) -> LockSnapshot {
        self.snapshot_at(unix_now_secs())
    }

    pub fn snapshot_at(&self, now_u: u64) -> LockSnapshot {
        let g = self.inner.lock().unwrap();
        let delay_secs = g.delay_ms / 1000;
        let window_secs = g.window_ms / 1000;
        let progress_secs = g.progress_ms / 1000;
        let window_open = Self::window_open_locked(&g);
        let unlocked_for_action = Self::unlocked_for_action_locked(&g, now_u);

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

        let wait_pending = g.wait_state.pending_24h
            && g.wait_state.unlock_ready_unix_secs > now_u;
        let wait_remaining_secs = if wait_pending {
            g.wait_state.unlock_ready_unix_secs - now_u
        } else {
            0
        };
        let wait_progress_pct = if wait_pending {
            let elapsed = WAIT_24H_SECS.saturating_sub(wait_remaining_secs);
            ((elapsed * 100) / WAIT_24H_SECS).min(100) as u8
        } else if unlocked_for_action {
            100
        } else {
            0
        };

        let mut unlock_window_remaining_secs = remaining_window_secs;
        if g.wait_state.password_unlocked_until_unix_secs > now_u {
            unlock_window_remaining_secs = unlock_window_remaining_secs
                .max(g.wait_state.password_unlocked_until_unix_secs - now_u);
        }
        if g.wait_state.pending_24h
            && now_u >= g.wait_state.unlock_ready_unix_secs
            && now_u < g.wait_state.unlock_window_expires_unix_secs
        {
            unlock_window_remaining_secs = unlock_window_remaining_secs
                .max(g.wait_state.unlock_window_expires_unix_secs - now_u);
        }

        let description = if unlocked_for_action {
            format!(
                "UNLOCKED FOR ACTION (closes in {})",
                human_duration(unlock_window_remaining_secs)
            )
        } else if wait_pending {
            format!(
                "24-hour waiting period active ({} remaining)",
                human_duration(wait_remaining_secs)
            )
        } else if !Self::needs_delay(g.mode) {
            format!("mode={} (password or 24h wait required)", g.mode.as_str())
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
            wait_pending,
            wait_ready_unix_secs: g.wait_state.unlock_ready_unix_secs,
            wait_remaining_secs,
            wait_progress_pct,
            unlocked_for_action,
            unlock_window_remaining_secs,
        }
    }

    pub fn describe(&self) -> String {
        self.snapshot().description
    }

    pub fn set_auth_for_test(&self, auth: AuthRecord) {
        self.inner.lock().unwrap().auth = Some(auth);
    }
}
