//! Night Curfew enforcement: recurring overnight schedules (with weekday mask),
//! monotonic active-uptime one-shot countdown timer, warnings, boot grace, and anti-rollback.

use chrono::{DateTime, Datelike, Duration as ChronoDuration, Local, Timelike};
use serde::{Deserialize, Serialize};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{format_time_hm, Config};
use crate::{paths, vault};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurfewActionMode {
    Shutdown,
    LockAndCutNetwork,
}

impl Default for CurfewActionMode {
    fn default() -> Self {
        Self::Shutdown
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CurfewConfig {
    pub enabled: bool,
    pub start_minute_of_day: u16,
    pub end_minute_of_day: u16,
    pub days_mask: u8,
    pub boot_grace_secs: u64,
    pub timer_active: bool,
    pub timer_target_monotonic_secs: u64,
    pub timer_duration_mins: u32,
    pub timer_lock_until_monotonic_secs: u64,
    pub action_mode: CurfewActionMode,
    pub warn_offsets_mins: Vec<u16>,
    pub active_monotonic_secs: u64,
}

impl Default for CurfewConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            start_minute_of_day: 60, // 01:00
            end_minute_of_day: 240,  // 04:00
            days_mask: 0x7F,         // Mon..Sun (bits 0..=6)
            boot_grace_secs: 45,
            timer_active: false,
            timer_target_monotonic_secs: 0,
            timer_duration_mins: 0,
            timer_lock_until_monotonic_secs: 0,
            action_mode: CurfewActionMode::Shutdown,
            warn_offsets_mins: vec![30, 15, 5, 1],
            active_monotonic_secs: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CurfewPatch {
    pub enabled: Option<bool>,
    pub start_minute_of_day: Option<u16>,
    pub end_minute_of_day: Option<u16>,
    pub days_mask: Option<u8>,
    pub boot_grace_secs: Option<u64>,
    pub action_mode: Option<CurfewActionMode>,
    pub start_timer_mins: Option<u32>,
    pub cancel_timer: Option<bool>,
}

impl CurfewConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            enabled: cfg.curfew,
            start_minute_of_day: u16::from(cfg.curfew_start_hour) * 60 + u16::from(cfg.curfew_start_min),
            end_minute_of_day: u16::from(cfg.curfew_end_hour) * 60 + u16::from(cfg.curfew_end_min),
            days_mask: 0x7F,
            boot_grace_secs: if cfg.curfew_boot_grace_sec > 0 {
                cfg.curfew_boot_grace_sec
            } else {
                45
            },
            timer_active: false,
            timer_target_monotonic_secs: 0,
            timer_duration_mins: 0,
            timer_lock_until_monotonic_secs: 0,
            action_mode: CurfewActionMode::Shutdown,
            warn_offsets_mins: vec![30, 15, 5, 1],
            active_monotonic_secs: 0,
        }
    }

    pub fn load_from_vault(cfg: &Config) -> Self {
        let (_kind, raw) = vault::read(&paths::curfew_config());
        if !raw.is_empty() {
            if let Ok(mut parsed) = serde_json::from_str::<CurfewConfig>(&raw) {
                if parsed.boot_grace_secs == 0 {
                    parsed.boot_grace_secs = 45;
                }
                if parsed.warn_offsets_mins.is_empty() {
                    parsed.warn_offsets_mins = vec![30, 15, 5, 1];
                }
                return parsed;
            }
        }
        Self::from_config(cfg)
    }

    pub fn save_to_vault(&self) -> bool {
        if !vault::ensure_key(true) { return false; }
        let Ok(json) = serde_json::to_string(self) else {
            return false;
        };
        vault::write(&paths::curfew_config(), &json, 0o600)
    }

    pub fn is_in_schedule_at(&self, local_now: DateTime<Local>) -> bool {
        if !self.enabled || self.days_mask == 0 || self.start_minute_of_day == self.end_minute_of_day {
            return false;
        }
        let now_m = (local_now.hour() * 60 + local_now.minute()) as u16;
        let today_bit = 1u8 << (local_now.weekday().num_days_from_monday() as u8);
        let yest_bit = 1u8 << (((local_now.weekday().num_days_from_monday() + 6) % 7) as u8);

        if self.start_minute_of_day < self.end_minute_of_day {
            (self.days_mask & today_bit) != 0
                && now_m >= self.start_minute_of_day
                && now_m < self.end_minute_of_day
        } else {
            if now_m >= self.start_minute_of_day {
                (self.days_mask & today_bit) != 0
            } else if now_m < self.end_minute_of_day {
                (self.days_mask & yest_bit) != 0
            } else {
                false
            }
        }
    }

    pub fn secs_until_schedule_start_at(&self, local_now: DateTime<Local>) -> u64 {
        if self.days_mask == 0 {
            return 0;
        }
        let now_s = u64::from(local_now.hour()) * 3600
            + u64::from(local_now.minute()) * 60
            + u64::from(local_now.second());
        let start_s = u64::from(self.start_minute_of_day) * 60;
        let base_wd = local_now.weekday().num_days_from_monday();

        for offset in 0..=7u64 {
            let wd = ((base_wd + offset as u32) % 7) as u8;
            if (self.days_mask & (1u8 << wd)) == 0 {
                continue;
            }
            if offset == 0 {
                if start_s > now_s {
                    return start_s - now_s;
                }
            } else {
                return offset * 86400 + start_s - now_s;
            }
        }
        0
    }

    /// Asymmetric Lock Ratchet check for PC Curfew updates.
    pub fn requires_unlock(&self, patch: &CurfewPatch, current_mono_secs: u64) -> bool {
        if patch.enabled == Some(false) && self.enabled {
            return true;
        }
        if self.enabled {
            if patch.start_minute_of_day.is_some_and(|v| v != self.start_minute_of_day)
                || patch.end_minute_of_day.is_some_and(|v| v != self.end_minute_of_day)
                || patch.boot_grace_secs.is_some_and(|v| v != self.boot_grace_secs)
            {
                return true;
            }
            if let Some(new_mask) = patch.days_mask {
                // Loosening if any previously active day was unchecked
                if (self.days_mask & !new_mask) != 0 {
                    return true;
                }
            }
        }
        if let Some(new_mode) = patch.action_mode {
            if (self.enabled || self.timer_active)
                && self.action_mode == CurfewActionMode::Shutdown
                && new_mode == CurfewActionMode::LockAndCutNetwork
            {
                return true;
            }
        }
        if patch.cancel_timer == Some(true) && self.timer_active {
            return true;
        }
        if let Some(mins) = patch.start_timer_mins {
            if self.timer_active {
                let rem_secs = self
                    .timer_target_monotonic_secs
                    .saturating_sub(current_mono_secs);
                let new_secs = u64::from(mins) * 60;
                // Extending or delaying an already-active timer is a relaxation
                if new_secs > rem_secs {
                    return true;
                }
            }
        }
        false
    }

    pub fn apply_patch(
        &mut self,
        patch: &CurfewPatch,
        current_mono_secs: u64,
    ) -> Result<(), String> {
        if let Some(s) = patch.start_minute_of_day {
            if s >= 1440 {
                return Err("start_minute_of_day must be < 1440".to_string());
            }
            self.start_minute_of_day = s;
        }
        if let Some(e) = patch.end_minute_of_day {
            if e >= 1440 {
                return Err("end_minute_of_day must be < 1440".to_string());
            }
            self.end_minute_of_day = e;
        }
        if let Some(mask) = patch.days_mask {
            let clean = mask & 0x7F;
            if clean == 0 && patch.enabled.unwrap_or(self.enabled) {
                return Err("select at least one active curfew day".to_string());
            }
            self.days_mask = clean;
        }
        if let Some(grace) = patch.boot_grace_secs {
            if !(1..=300).contains(&grace) {
                return Err("boot_grace_secs must be 1..300".to_string());
            }
            self.boot_grace_secs = grace;
        }
        if let Some(mode) = patch.action_mode {
            self.action_mode = mode;
        }
        if let Some(enabled) = patch.enabled {
            self.enabled = enabled;
        }
        if patch.cancel_timer == Some(true) {
            self.timer_active = false;
            self.timer_target_monotonic_secs = 0;
            self.timer_duration_mins = 0;
            self.timer_lock_until_monotonic_secs = 0;
        }
        if let Some(mins) = patch.start_timer_mins {
            if mins == 0 || mins > 24 * 60 {
                return Err("timer duration must be between 1 and 1440 minutes".to_string());
            }
            let target = current_mono_secs.saturating_add(u64::from(mins) * 60);
            self.timer_active = true;
            self.timer_duration_mins = mins;
            self.timer_target_monotonic_secs = target;
            self.timer_lock_until_monotonic_secs = target;
        }
        self.active_monotonic_secs = current_mono_secs;
        Ok(())
    }

    pub fn timer_remaining_secs(&self, current_mono_secs: u64) -> u64 {
        if !self.timer_active {
            return 0;
        }
        self.timer_target_monotonic_secs
            .saturating_sub(current_mono_secs)
    }

    /// Pure structured evaluation helper.
    pub fn evaluate_state(&self, local_now: DateTime<Local>, current_mono_secs: u64) -> CurfewEvalState {
        if self.timer_active {
            let rem = self.timer_remaining_secs(current_mono_secs);
            if rem == 0 {
                return CurfewEvalState::Enforcing {
                    reason: format!("Curfew countdown timer ({}m) expired", self.timer_duration_mins),
                    remaining_secs: 0,
                };
            }
            if rem <= 5 * 60 {
                return CurfewEvalState::Warning {
                    seconds_remaining: rem,
                    source: "countdown_timer".to_string(),
                };
            }
        }

        if self.is_in_schedule_at(local_now) {
            return CurfewEvalState::Enforcing {
                reason: "Recurring PC Curfew window active".to_string(),
                remaining_secs: self.boot_grace_secs,
            };
        }

        if self.enabled {
            let secs = self.secs_until_schedule_start_at(local_now);
            if secs > 0 && secs <= 5 * 60 {
                return CurfewEvalState::Warning {
                    seconds_remaining: secs,
                    source: "recurring_schedule".to_string(),
                };
            }
        }

        CurfewEvalState::Inactive
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "data")]
pub enum CurfewEvalState {
    Inactive,
    Warning {
        seconds_remaining: u64,
        source: String,
    },
    Enforcing {
        reason: String,
        remaining_secs: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurfewWarningEvent {
    pub seq: u64,
    pub title: String,
    pub message: String,
    pub seconds_remaining: u64,
    pub urgent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurfewAction {
    Alert {
        title: String,
        message: String,
        expire_secs: u64,
        urgent: bool,
    },
    Poweroff {
        reason: String,
    },
    LockAndCutNetwork {
        reason: String,
    },
    ClearCutNetwork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurfewStatus {
    pub enabled: bool,
    pub start_hm: String,
    pub end_hm: String,
    pub boot_grace_sec: u64,
    pub in_window: bool,
    pub mins_until_start: u32,
    pub rollback_detected: bool,
    pub shutdown_pending_secs: Option<u64>,
    #[serde(default = "default_days_mask")]
    pub days_mask: u8,
    #[serde(default)]
    pub action_mode: CurfewActionMode,
    #[serde(default)]
    pub timer_active: bool,
    #[serde(default)]
    pub timer_duration_mins: u32,
    #[serde(default)]
    pub timer_remaining_secs: u64,
    #[serde(default = "default_eval_state")]
    pub eval_state: CurfewEvalState,
    #[serde(default)]
    pub last_warning: Option<CurfewWarningEvent>,
}

fn default_days_mask() -> u8 {
    0x7F
}

fn default_eval_state() -> CurfewEvalState {
    CurfewEvalState::Inactive
}

pub struct Curfew {
    cfg: CurfewConfig,
    warned_30m: bool,
    warned_15m: bool,
    warned_5m: bool,
    warned_1m: bool,
    timer_warned_5m: bool,
    timer_warned_1m: bool,
    timer_enforced: bool,
    shutdown_initiated: bool,
    poweroff_at_ms: Option<u64>,
    last_wall_sec: i64,
    last_saved_sec: i64,
    target_curfew_mono_ms: Option<u64>,
    rollback_detected: bool,
    active_mono_ms: u64,
    last_tick_mono_ms: Option<u64>,
    last_saved_mono_secs: u64,
    cut_network_active: bool,
    warning_seq: u64,
    last_warning: Option<CurfewWarningEvent>,
}

impl Curfew {
    pub fn new(cfg: Config) -> Self {
        let curfew_cfg = CurfewConfig::from_config(&cfg);
        Self::with_curfew_config(curfew_cfg)
    }

    pub fn with_curfew_config(curfew_cfg: CurfewConfig) -> Self {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut rollback = false;
        let mut initial_wall = 0i64;
        if let Ok(saved) = fs::read_to_string(paths::last_seen_time_file()) {
            if let Ok(t_saved) = saved.trim().parse::<i64>() {
                if t_saved > 0 {
                    initial_wall = t_saved;
                    if now_sec + 5 < t_saved {
                        rollback = true;
                    }
                }
            }
        }
        let mono_secs = curfew_cfg.active_monotonic_secs;
        Self {
            cfg: curfew_cfg,
            warned_30m: false,
            warned_15m: false,
            warned_5m: false,
            warned_1m: false,
            timer_warned_5m: false,
            timer_warned_1m: false,
            timer_enforced: false,
            shutdown_initiated: false,
            poweroff_at_ms: None,
            last_wall_sec: initial_wall,
            last_saved_sec: 0,
            target_curfew_mono_ms: None,
            rollback_detected: rollback,
            active_mono_ms: mono_secs.saturating_mul(1000),
            last_tick_mono_ms: None,
            last_saved_mono_secs: mono_secs,
            cut_network_active: false,
            warning_seq: 0,
            last_warning: None,
        }
    }

    pub fn config(&self) -> CurfewConfig {
        let mut c = self.cfg.clone();
        c.active_monotonic_secs = self.active_mono_ms / 1000;
        c
    }

    pub fn active_mono_secs(&self) -> u64 {
        self.active_mono_ms / 1000
    }

    pub fn update_config(&mut self, cfg: Config) {
        self.cfg.enabled = cfg.curfew;
        self.cfg.start_minute_of_day =
            u16::from(cfg.curfew_start_hour) * 60 + u16::from(cfg.curfew_start_min);
        self.cfg.end_minute_of_day =
            u16::from(cfg.curfew_end_hour) * 60 + u16::from(cfg.curfew_end_min);
        if cfg.curfew_boot_grace_sec > 0 {
            self.cfg.boot_grace_secs = cfg.curfew_boot_grace_sec;
        }
    }

    pub fn update_curfew_config(&mut self, next: CurfewConfig, reset_warnings: bool) {
        if reset_warnings {
            self.timer_warned_5m = false;
            self.timer_warned_1m = false;
            self.timer_enforced = false;
            self.warned_30m = false;
            self.warned_15m = false;
            self.warned_5m = false;
            self.warned_1m = false;
            if !next.timer_active && !next.enabled {
                self.shutdown_initiated = false;
                self.poweroff_at_ms = None;
                self.target_curfew_mono_ms = None;
            }
        }
        self.cfg = next;
    }

    pub fn sync_into_legacy(&self, cfg: &mut Config) {
        cfg.curfew = self.cfg.enabled;
        cfg.curfew_start_hour = (self.cfg.start_minute_of_day / 60) as u8;
        cfg.curfew_start_min = (self.cfg.start_minute_of_day % 60) as u8;
        cfg.curfew_end_hour = (self.cfg.end_minute_of_day / 60) as u8;
        cfg.curfew_end_min = (self.cfg.end_minute_of_day % 60) as u8;
        cfg.curfew_boot_grace_sec = self.cfg.boot_grace_secs;
    }

    pub fn is_in_window_at(cfg: &Config, local_now: DateTime<Local>) -> bool {
        CurfewConfig::from_config(cfg).is_in_schedule_at(local_now)
    }

    pub fn mins_until_start_at(cfg: &Config, local_now: DateTime<Local>) -> u32 {
        let secs = Self::secs_until_start_at(cfg, local_now);
        ((secs + 59) / 60) as u32
    }

    pub fn secs_until_start_at(cfg: &Config, local_now: DateTime<Local>) -> u64 {
        CurfewConfig::from_config(cfg).secs_until_schedule_start_at(local_now)
    }

    pub fn eval_state(&self, local_now: DateTime<Local>, mono_ms: u64) -> CurfewEvalState {
        let mut st = self.cfg.evaluate_state(local_now, self.active_mono_secs());
        if let CurfewEvalState::Enforcing { reason, .. } = &st {
            if self.cfg.is_in_schedule_at(local_now) {
                let pending = self.poweroff_at_ms.map(|target| {
                    if target > mono_ms {
                        (target - mono_ms + 999) / 1000
                    } else {
                        0
                    }
                });
                if let Some(rem) = pending {
                    st = CurfewEvalState::Enforcing {
                        reason: reason.clone(),
                        remaining_secs: rem,
                    };
                }
            }
        }
        st
    }

    pub fn status(&self, local_now: DateTime<Local>, mono_ms: u64) -> CurfewStatus {
        let shutdown_pending_secs = self.poweroff_at_ms.map(|target| {
            if target > mono_ms {
                (target - mono_ms + 999) / 1000
            } else {
                0
            }
        });
        let secs_until = self.cfg.secs_until_schedule_start_at(local_now);
        let mins_until_start = ((secs_until + 59) / 60) as u32;
        CurfewStatus {
            enabled: self.cfg.enabled,
            start_hm: format!(
                "{:02}:{:02}",
                self.cfg.start_minute_of_day / 60,
                self.cfg.start_minute_of_day % 60
            ),
            end_hm: format!(
                "{:02}:{:02}",
                self.cfg.end_minute_of_day / 60,
                self.cfg.end_minute_of_day % 60
            ),
            boot_grace_sec: self.cfg.boot_grace_secs,
            in_window: self.cfg.is_in_schedule_at(local_now),
            mins_until_start,
            rollback_detected: self.rollback_detected,
            shutdown_pending_secs,
            days_mask: self.cfg.days_mask,
            action_mode: self.cfg.action_mode,
            timer_active: self.cfg.timer_active,
            timer_duration_mins: self.cfg.timer_duration_mins,
            timer_remaining_secs: self.cfg.timer_remaining_secs(self.active_mono_secs()),
            eval_state: self.eval_state(local_now, mono_ms),
            last_warning: self.last_warning.clone(),
        }
    }

    /// Deterministic active monotonic uptime advance (primarily for testing).
    pub fn advance_active_secs(&mut self, secs: u64) {
        self.active_mono_ms = self.active_mono_ms.saturating_add(secs.saturating_mul(1000));
        self.cfg.active_monotonic_secs = self.active_mono_ms / 1000;
    }

    fn emit_warning(
        &mut self,
        actions: &mut Vec<CurfewAction>,
        title: String,
        message: String,
        expire_secs: u64,
        seconds_remaining: u64,
        urgent: bool,
    ) {
        self.warning_seq = self.warning_seq.saturating_add(1);
        self.last_warning = Some(CurfewWarningEvent {
            seq: self.warning_seq,
            title: title.clone(),
            message: message.clone(),
            seconds_remaining,
            urgent,
        });
        actions.push(CurfewAction::Alert {
            title,
            message,
            expire_secs,
            urgent,
        });
    }

    fn enforce_action(&mut self, actions: &mut Vec<CurfewAction>, reason: String, is_oneshot: bool, persist: bool) {
        match self.cfg.action_mode {
            CurfewActionMode::Shutdown => {
                if is_oneshot {
                    // Clear one-shot timer before powering off so next boot does not loop
                    self.cfg.timer_active = false;
                    self.cfg.timer_target_monotonic_secs = 0;
                    self.cfg.timer_duration_mins = 0;
                    self.cfg.timer_lock_until_monotonic_secs = 0;
                    if persist {
                        let _ = self.config().save_to_vault();
                    }
                }
                actions.push(CurfewAction::Poweroff { reason });
            }
            CurfewActionMode::LockAndCutNetwork => {
                self.cut_network_active = true;
                actions.push(CurfewAction::LockAndCutNetwork { reason });
            }
        }
    }

    pub fn tick(&mut self, mono_ms: u64) -> Vec<CurfewAction> {
        let local_now = Local::now();
        let now_utc_sec = local_now.timestamp();
        self.tick_at(local_now, now_utc_sec, mono_ms, true)
    }

    pub fn tick_at(
        &mut self,
        local_now: DateTime<Local>,
        now_utc_sec: i64,
        mono_ms: u64,
        persist: bool,
    ) -> Vec<CurfewAction> {
        let mut actions = Vec::new();

        // Advance active monotonic counter safely using monotonic tick deltas
        if let Some(prev) = self.last_tick_mono_ms {
            let delta = mono_ms.saturating_sub(prev).min(15_000);
            self.active_mono_ms = self.active_mono_ms.saturating_add(delta);
        }
        self.last_tick_mono_ms = Some(mono_ms);
        self.cfg.active_monotonic_secs = self.active_mono_secs();

        if persist && self.active_mono_secs() >= self.last_saved_mono_secs + 15 {
            self.last_saved_mono_secs = self.active_mono_secs();
            if self.cfg.timer_active {
                let _ = self.config().save_to_vault();
            }
        }

        if !self.cfg.enabled && !self.cfg.timer_active {
            if self.cut_network_active {
                self.cut_network_active = false;
                actions.push(CurfewAction::ClearCutNetwork);
            }
            return actions;
        }

        // Clock rollback tamper check
        if self.last_wall_sec > 0 && now_utc_sec + 3 < self.last_wall_sec && !self.rollback_detected {
            self.rollback_detected = true;
            self.emit_warning(
                &mut actions,
                "Blocker: Tamper Warning".to_string(),
                "Clock rollback detected! System clock changes will not delay PC Curfew enforcement."
                    .to_string(),
                15,
                0,
                true,
            );
        }
        self.last_wall_sec = now_utc_sec;

        if persist && now_utc_sec >= self.last_saved_sec + 15 {
            self.last_saved_sec = now_utc_sec;
            let _ = vault::write_atomic(
                &paths::last_seen_time_file(),
                format!("{}\n", now_utc_sec).as_bytes(),
                0o600,
            );
        }

        // 1. Evaluate one-shot monotonic countdown timer
        if self.cfg.timer_active {
            let rem = self.cfg.timer_remaining_secs(self.active_mono_secs());
            if rem == 0 {
                if !self.timer_enforced {
                    self.timer_enforced = true;
                    let dur = self.cfg.timer_duration_mins;
                    let msg = match self.cfg.action_mode {
                        CurfewActionMode::Shutdown => {
                            "Curfew countdown finished: Shutting down PC now...".to_string()
                        }
                        CurfewActionMode::LockAndCutNetwork => {
                            "Curfew countdown finished: Locking session and cutting network...".to_string()
                        }
                    };
                    self.emit_warning(
                        &mut actions,
                        "Blocker: PC Curfew".to_string(),
                        msg,
                        10,
                        0,
                        true,
                    );
                    self.enforce_action(
                        &mut actions,
                        format!("curfew countdown timer ({}m) expired", dur),
                        true,
                        persist,
                    );
                    return actions;
                }
            } else if rem <= 300 && rem > 60 && !self.timer_warned_5m {
                self.timer_warned_5m = true;
                self.emit_warning(
                    &mut actions,
                    "Blocker: Curfew Warning (5 min)".to_string(),
                    format!(
                        "PC Curfew countdown expires in {}m {}s. Save your work.",
                        rem / 60,
                        rem % 60
                    ),
                    20,
                    rem,
                    true,
                );
            } else if rem <= 60 && rem > 0 && !self.timer_warned_1m {
                self.timer_warned_1m = true;
                self.emit_warning(
                    &mut actions,
                    "Blocker: Curfew Imminent (1 min)".to_string(),
                    format!("CRITICAL: PC Curfew triggers in {} seconds!", rem),
                    30,
                    rem,
                    true,
                );
            }
        }

        if !self.cfg.enabled {
            if self.cut_network_active && !self.cfg.timer_active {
                self.cut_network_active = false;
                actions.push(CurfewAction::ClearCutNetwork);
            }
            return actions;
        }

        // 2. Armed monotonic deadline fallback against wall-clock rollback
        if let Some(deadline) = self.target_curfew_mono_ms {
            if mono_ms >= deadline {
                self.target_curfew_mono_ms = None;
                self.emit_warning(
                    &mut actions,
                    "Blocker: Night Curfew".to_string(),
                    "Night Curfew deadline reached via monotonic guardian.".to_string(),
                    10,
                    0,
                    true,
                );
                self.enforce_action(
                    &mut actions,
                    "scheduled curfew deadline reached (monotonic guardian)".to_string(),
                    false,
                    persist,
                );
                return actions;
            }
        }

        // 3. Active recurring curfew schedule window (with 45s default boot grace)
        if self.cfg.is_in_schedule_at(local_now) {
            self.target_curfew_mono_ms = None;
            if !self.shutdown_initiated {
                self.shutdown_initiated = true;
                let grace = if self.cfg.boot_grace_secs > 0 {
                    self.cfg.boot_grace_secs
                } else {
                    45
                };
                self.poweroff_at_ms = Some(mono_ms.saturating_add(grace * 1000));
                let range = format!(
                    "{:02}:{:02} - {:02}:{:02}",
                    self.cfg.start_minute_of_day / 60,
                    self.cfg.start_minute_of_day % 60,
                    self.cfg.end_minute_of_day / 60,
                    self.cfg.end_minute_of_day % 60,
                );
                let action_desc = match self.cfg.action_mode {
                    CurfewActionMode::Shutdown => "shut down",
                    CurfewActionMode::LockAndCutNetwork => "lock sessions & sinkhole network",
                };
                self.emit_warning(
                    &mut actions,
                    "Blocker: Night Curfew Active".to_string(),
                    format!(
                        "Night Curfew is active ({}). System will {} in {} seconds.",
                        range, action_desc, grace
                    ),
                    grace,
                    grace,
                    true,
                );
            }
            if let Some(target_ms) = self.poweroff_at_ms {
                if mono_ms >= target_ms {
                    self.poweroff_at_ms = None;
                    self.emit_warning(
                        &mut actions,
                        "Blocker: Night Curfew".to_string(),
                        "Night Curfew enforcement active now.".to_string(),
                        10,
                        0,
                        true,
                    );
                    self.enforce_action(&mut actions, "curfew window active".to_string(), false, persist);
                }
            }
            return actions;
        }

        // Out of window: clear window state & release network sinkhole if no timer enforced
        self.shutdown_initiated = false;
        self.poweroff_at_ms = None;
        if self.cut_network_active && !(self.cfg.timer_active && self.timer_enforced) {
            self.cut_network_active = false;
            actions.push(CurfewAction::ClearCutNetwork);
        }

        let secs_until = self.cfg.secs_until_schedule_start_at(local_now);
        let mins_until = ((secs_until + 59) / 60) as u32;

        if secs_until <= 30 * 60 && secs_until > 0 {
            if self.target_curfew_mono_ms.is_none() || !self.rollback_detected {
                self.target_curfew_mono_ms = Some(mono_ms.saturating_add(secs_until * 1000));
            }
        } else if !self.rollback_detected {
            self.target_curfew_mono_ms = None;
            self.warned_30m = false;
            self.warned_15m = false;
            self.warned_5m = false;
            self.warned_1m = false;
            return actions;
        }

        let target_time = format_time_hm(
            (self.cfg.start_minute_of_day / 60) as u8,
            (self.cfg.start_minute_of_day % 60) as u8,
        );

        if mins_until <= 30 && mins_until > 15 && !self.warned_30m {
            self.warned_30m = true;
            self.emit_warning(
                &mut actions,
                "Blocker: Bedtime Reminder".to_string(),
                format!(
                    "Night Curfew begins in {} minutes (at {}). Please start wrapping up.",
                    mins_until, target_time
                ),
                15,
                secs_until,
                false,
            );
        } else if mins_until <= 15 && mins_until > 5 && !self.warned_15m {
            self.warned_15m = true;
            self.emit_warning(
                &mut actions,
                "Blocker: Bedtime Warning".to_string(),
                format!(
                    "Night Curfew begins in {} minutes (at {}). Please wrap up your work.",
                    mins_until, target_time
                ),
                15,
                secs_until,
                false,
            );
        } else if mins_until <= 5 && mins_until > 1 && !self.warned_5m {
            self.warned_5m = true;
            self.emit_warning(
                &mut actions,
                "Blocker: FINAL WARNING".to_string(),
                format!(
                    "FINAL WARNING: PC Curfew triggers in {} minutes at {}! Save your work immediately.",
                    mins_until, target_time
                ),
                30,
                secs_until,
                true,
            );
        } else if mins_until <= 1 && mins_until > 0 && !self.warned_1m {
            self.warned_1m = true;
            self.emit_warning(
                &mut actions,
                "Blocker: SHUTDOWN IMMINENT".to_string(),
                format!(
                    "CRITICAL: PC Curfew activates in 1 minute (at {})! Save all open files NOW.",
                    target_time
                ),
                30,
                secs_until,
                true,
            );
        }

        actions
    }
}

/// Format an instant for logging / test diagnostics cleanly.
pub fn next_occurrence_preview(local_now: DateTime<Local>, start_minute: u16) -> DateTime<Local> {
    let cur_m = (local_now.hour() * 60 + local_now.minute()) as i64;
    let diff = i64::from(start_minute) - cur_m;
    local_now + ChronoDuration::minutes(if diff > 0 { diff } else { diff + 1440 })
}
