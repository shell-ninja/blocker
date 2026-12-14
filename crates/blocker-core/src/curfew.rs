//! Night Curfew enforcement, staged warnings, boot grace timer, and clock-rollback detection.

use chrono::{DateTime, Local, Timelike};
use serde::{Deserialize, Serialize};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{format_time_hm, Config};
use crate::{paths, vault};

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
}

pub struct Curfew {
    cfg: Config,
    warned_30m: bool,
    warned_15m: bool,
    warned_5m: bool,
    warned_1m: bool,
    shutdown_initiated: bool,
    poweroff_at_ms: Option<u64>,
    last_wall_sec: i64,
    last_saved_sec: i64,
    target_curfew_mono_ms: Option<u64>,
    rollback_detected: bool,
}

impl Curfew {
    pub fn new(cfg: Config) -> Self {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut rollback = false;
        if let Ok(saved) = fs::read_to_string(paths::last_seen_time_file()) {
            if let Ok(t_saved) = saved.trim().parse::<i64>() {
                if t_saved > 0 && now_sec + 5 < t_saved {
                    rollback = true;
                }
            }
        }
        Self {
            cfg,
            warned_30m: false,
            warned_15m: false,
            warned_5m: false,
            warned_1m: false,
            shutdown_initiated: false,
            poweroff_at_ms: None,
            last_wall_sec: now_sec,
            last_saved_sec: 0,
            target_curfew_mono_ms: None,
            rollback_detected: rollback,
        }
    }

    pub fn update_config(&mut self, cfg: Config) {
        self.cfg = cfg;
    }

    pub fn is_in_window_at(cfg: &Config, local_now: DateTime<Local>) -> bool {
        if !cfg.curfew {
            return false;
        }
        let now_m = local_now.hour() * 60 + local_now.minute();
        let start_m = u32::from(cfg.curfew_start_hour) * 60 + u32::from(cfg.curfew_start_min);
        let end_m = u32::from(cfg.curfew_end_hour) * 60 + u32::from(cfg.curfew_end_min);
        if start_m <= end_m {
            now_m >= start_m && now_m < end_m
        } else {
            now_m >= start_m || now_m < end_m
        }
    }

    pub fn mins_until_start_at(cfg: &Config, local_now: DateTime<Local>) -> u32 {
        let now_m = local_now.hour() * 60 + local_now.minute();
        let start_m = u32::from(cfg.curfew_start_hour) * 60 + u32::from(cfg.curfew_start_min);
        (start_m + 1440 - now_m) % 1440
    }

    pub fn secs_until_start_at(cfg: &Config, local_now: DateTime<Local>) -> u64 {
        let now_s = u64::from(local_now.hour()) * 3600
            + u64::from(local_now.minute()) * 60
            + u64::from(local_now.second());
        let start_s = u64::from(cfg.curfew_start_hour) * 3600
            + u64::from(cfg.curfew_start_min) * 60;
        (start_s + 86400 - now_s) % 86400
    }

    pub fn status(&self, local_now: DateTime<Local>, mono_ms: u64) -> CurfewStatus {
        let shutdown_pending_secs = self.poweroff_at_ms.map(|target| {
            if target > mono_ms {
                (target - mono_ms + 999) / 1000
            } else {
                0
            }
        });
        CurfewStatus {
            enabled: self.cfg.curfew,
            start_hm: format!("{:02}:{:02}", self.cfg.curfew_start_hour, self.cfg.curfew_start_min),
            end_hm: format!("{:02}:{:02}", self.cfg.curfew_end_hour, self.cfg.curfew_end_min),
            boot_grace_sec: self.cfg.curfew_boot_grace_sec,
            in_window: Self::is_in_window_at(&self.cfg, local_now),
            mins_until_start: Self::mins_until_start_at(&self.cfg, local_now),
            rollback_detected: self.rollback_detected,
            shutdown_pending_secs,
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
        persist_time: bool,
    ) -> Vec<CurfewAction> {
        let mut actions = Vec::new();
        if !self.cfg.curfew {
            return actions;
        }

        // Clock rollback check
        if self.last_wall_sec > 0 && now_utc_sec + 3 < self.last_wall_sec {
            if !self.rollback_detected {
                self.rollback_detected = true;
                actions.push(CurfewAction::Alert {
                    title: "Blocker: Tamper Warning".to_string(),
                    message: "Clock rollback detected! System clock changes will not delay Night Curfew auto-shutdown.".to_string(),
                    expire_secs: 15,
                    urgent: true,
                });
            }
        }
        self.last_wall_sec = now_utc_sec;

        if persist_time && now_utc_sec >= self.last_saved_sec + 15 {
            self.last_saved_sec = now_utc_sec;
            let _ = vault::write_atomic(
                &paths::last_seen_time_file(),
                format!("{}\n", now_utc_sec).as_bytes(),
                0o600,
            );
        }

        // Check armed monotonic deadline
        if let Some(deadline) = self.target_curfew_mono_ms {
            if mono_ms >= deadline {
                self.target_curfew_mono_ms = None;
                actions.push(CurfewAction::Alert {
                    title: "Blocker: Night Curfew".to_string(),
                    message: "Night Curfew: Shutting down PC now...".to_string(),
                    expire_secs: 5,
                    urgent: true,
                });
                actions.push(CurfewAction::Poweroff {
                    reason: "scheduled curfew deadline reached (monotonic guardian)".to_string(),
                });
                return actions;
            }
        }

        if Self::is_in_window_at(&self.cfg, local_now) {
            self.target_curfew_mono_ms = None;
            if !self.shutdown_initiated {
                self.shutdown_initiated = true;
                let grace = if self.cfg.curfew_boot_grace_sec > 0 {
                    self.cfg.curfew_boot_grace_sec
                } else {
                    15
                };
                self.poweroff_at_ms = Some(mono_ms.saturating_add(grace * 1000));
                let range = format!(
                    "{:02}:{:02} - {:02}:{:02}",
                    self.cfg.curfew_start_hour,
                    self.cfg.curfew_start_min,
                    self.cfg.curfew_end_hour,
                    self.cfg.curfew_end_min
                );
                actions.push(CurfewAction::Alert {
                    title: "Blocker: Night Curfew Active".to_string(),
                    message: format!(
                        "Night Curfew is active ({}).\nThe PC is locked and will shut down in {} seconds.",
                        range, grace
                    ),
                    expire_secs: grace,
                    urgent: true,
                });
            }
            if let Some(target_ms) = self.poweroff_at_ms {
                if mono_ms >= target_ms {
                    self.poweroff_at_ms = None;
                    actions.push(CurfewAction::Alert {
                        title: "Blocker: Night Curfew".to_string(),
                        message: "Night Curfew: Shutting down PC now...".to_string(),
                        expire_secs: 5,
                        urgent: true,
                    });
                    actions.push(CurfewAction::Poweroff {
                        reason: "curfew window active".to_string(),
                    });
                }
            }
            return actions;
        }

        self.shutdown_initiated = false;
        self.poweroff_at_ms = None;

        let secs_until = Self::secs_until_start_at(&self.cfg, local_now);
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

        let target_time = format_time_hm(self.cfg.curfew_start_hour, self.cfg.curfew_start_min);

        if mins_until <= 30 && mins_until > 15 && !self.warned_30m {
            self.warned_30m = true;
            actions.push(CurfewAction::Alert {
                title: "Blocker: Bedtime Reminder".to_string(),
                message: format!(
                    "Night Curfew begins in {} minutes (at {}).\nPlease start wrapping up your activities.",
                    mins_until, target_time
                ),
                expire_secs: 15,
                urgent: false,
            });
        } else if mins_until <= 15 && mins_until > 5 && !self.warned_15m {
            self.warned_15m = true;
            actions.push(CurfewAction::Alert {
                title: "Blocker: Bedtime Warning".to_string(),
                message: format!(
                    "Night Curfew begins in {} minutes (at {}).\nPlease wrap up and close your applications.",
                    mins_until, target_time
                ),
                expire_secs: 15,
                urgent: false,
            });
        } else if mins_until <= 5 && mins_until > 1 && !self.warned_5m {
            self.warned_5m = true;
            actions.push(CurfewAction::Alert {
                title: "Blocker: FINAL WARNING".to_string(),
                message: format!(
                    "FINAL WARNING: PC will automatically shut down in {} minutes at {}!\nSave all your work and open projects immediately.",
                    mins_until, target_time
                ),
                expire_secs: 30,
                urgent: true,
            });
        } else if mins_until <= 1 && mins_until > 0 && !self.warned_1m {
            self.warned_1m = true;
            actions.push(CurfewAction::Alert {
                title: "Blocker: SHUTDOWN IMMINENT".to_string(),
                message: format!(
                    "CRITICAL: PC is shutting down in 1 minute (at {})!\nSave all work and close open files NOW.",
                    target_time
                ),
                expire_secs: 30,
                urgent: true,
            });
        }

        actions
    }
}
