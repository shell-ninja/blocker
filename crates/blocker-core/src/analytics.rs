//! Time-series query analytics, latency tracking, and recent activity feed.

use chrono::{DateTime, Datelike, Duration, Local, Timelike};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::sync::Mutex;

use crate::{paths, vault};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimePoint {
    pub label: String,
    pub total: u64,
    pub blocked: u64,
    pub safesearch: u64,
    pub doh_blocked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakdownCounts {
    pub dns_blocks: u64,
    pub safesearch_rewrites: u64,
    pub browser_watchdog_kicks: u64,
    pub doh_blocked: u64,
    pub cache_hits: u64,
    pub forwarded: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub timestamp_unix: i64,
    pub time_label: String,
    pub host: String,
    pub action: String, // "blocked", "doh_blocked", "safesearch", "redirected", "browser_shield"
    pub qtype: String,
    pub latency_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSnapshot {
    pub total_today: u64,
    pub blocked_today: u64,
    pub avg_latency_ms: f64,
    pub cache_hit_rate_pct: f64,
    pub today_series: Vec<TimePoint>,
    pub weekly_series: Vec<TimePoint>,
    pub monthly_series: Vec<TimePoint>,
    pub breakdown: BreakdownCounts,
    pub recent_events: Vec<ActivityEvent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Bucket {
    total: u64,
    blocked: u64,
    safesearch: u64,
    doh_blocked: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedAnalytics {
    #[serde(default)]
    started_day: Option<String>,     // key: YYYY-MM-DD (first active day)
    hourly: HashMap<String, Bucket>, // key: YYYY-MM-DD-HH
    daily: HashMap<String, Bucket>,  // key: YYYY-MM-DD
    breakdown: PersistedBreakdown,
    latency_sum_us: u64,
    latency_samples: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PersistedBreakdown {
    dns_blocks: u64,
    safesearch_rewrites: u64,
    browser_watchdog_kicks: u64,
    doh_blocked: u64,
    cache_hits: u64,
    forwarded: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryOutcome {
    Blocked { builtin_doh: bool, redirected: bool },
    SafeSearch,
    CacheHit,
    Forwarded,
    Failed,
}

pub struct Analytics {
    inner: Mutex<AnalyticsInner>,
}

struct AnalyticsInner {
    data: PersistedAnalytics,
    recent: VecDeque<ActivityEvent>,
    dirty: bool,
}

impl Default for Analytics {
    fn default() -> Self {
        Self::new()
    }
}

impl Analytics {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(AnalyticsInner {
                data: PersistedAnalytics::default(),
                recent: VecDeque::with_capacity(64),
                dirty: false,
            }),
        }
    }

    pub fn load(&self) {
        let Ok(raw) = fs::read_to_string(paths::analytics_file()) else {
            return;
        };
        if let Ok(mut parsed) = serde_json::from_str::<PersistedAnalytics>(&raw) {
            if parsed.started_day.is_none() {
                parsed.started_day = parsed.daily.keys().min().cloned();
            }
            let mut g = self.inner.lock().unwrap();
            g.data = parsed;
        }
    }

    pub fn save_if_dirty(&self) {
        let serialized = {
            let mut g = self.inner.lock().unwrap();
            if !g.dirty {
                return;
            }
            // Prune old buckets (> 35 days)
            let now = Local::now();
            let cutoff_day = (now - Duration::days(35)).format("%Y-%m-%d").to_string();
            let cutoff_hr = (now - Duration::days(3)).format("%Y-%m-%d-%H").to_string();
            g.data.daily.retain(|k, _| k.as_str() >= cutoff_day.as_str());
            g.data.hourly.retain(|k, _| k.as_str() >= cutoff_hr.as_str());

            g.dirty = false;
            serde_json::to_string(&g.data).ok()
        };
        if let Some(json) = serialized {
            let _ = vault::write_atomic(&paths::analytics_file(), json.as_bytes(), 0o600);
        }
    }

    pub fn record_query(
        &self,
        host: &str,
        qtype: u16,
        outcome: QueryOutcome,
        latency_us: u64,
    ) {
        let now: DateTime<Local> = Local::now();
        let day_key = now.format("%Y-%m-%d").to_string();
        let hour_key = now.format("%Y-%m-%d-%H").to_string();
        let time_label = now.format("%H:%M:%S").to_string();

        let mut g = self.inner.lock().unwrap();
        if g.data.started_day.is_none() {
            g.data.started_day = Some(day_key.clone());
        }
        g.dirty = true;
        g.data.latency_sum_us = g.data.latency_sum_us.saturating_add(latency_us);
        g.data.latency_samples = g.data.latency_samples.saturating_add(1);

        let hb = g.data.hourly.entry(hour_key).or_default();
        hb.total += 1;
        match outcome {
            QueryOutcome::Blocked { builtin_doh, .. } => {
                hb.blocked += 1;
                if builtin_doh {
                    hb.doh_blocked += 1;
                }
            }
            QueryOutcome::SafeSearch => hb.safesearch += 1,
            _ => {}
        }

        let db = g.data.daily.entry(day_key).or_default();
        db.total += 1;
        match outcome {
            QueryOutcome::Blocked { builtin_doh, redirected } => {
                db.blocked += 1;
                if builtin_doh {
                    db.doh_blocked += 1;
                    g.data.breakdown.doh_blocked += 1;
                } else {
                    g.data.breakdown.dns_blocks += 1;
                }
                let action = if builtin_doh {
                    "doh_blocked"
                } else if redirected {
                    "redirected"
                } else {
                    "blocked"
                };
                if !host.is_empty() {
                    if g.recent.len() >= 64 {
                        g.recent.pop_back();
                    }
                    g.recent.push_front(ActivityEvent {
                        timestamp_unix: now.timestamp(),
                        time_label,
                        host: host.to_string(),
                        action: action.to_string(),
                        qtype: qtype_name(qtype),
                        latency_us,
                    });
                }
            }
            QueryOutcome::SafeSearch => {
                db.safesearch += 1;
                g.data.breakdown.safesearch_rewrites += 1;
            }
            QueryOutcome::CacheHit => {
                g.data.breakdown.cache_hits += 1;
            }
            QueryOutcome::Forwarded => {
                g.data.breakdown.forwarded += 1;
            }
            QueryOutcome::Failed => {}
        }
    }

    pub fn record_browser_block_event(&self, kind: &str, target: &str) {
        let now = Local::now();
        let day_key = now.format("%Y-%m-%d").to_string();
        let hour_key = now.format("%Y-%m-%d-%H").to_string();
        let clean_kind = match kind.trim() {
            "youtube_shorts" | "facebook_reels" | "instagram_reels" | "instagram_explore"
            | "url_rule" | "keyword_rule" => kind.trim(),
            _ => "browser_shield",
        };
        let clean_host = target.trim();
        let display_target = if clean_host.is_empty() {
            clean_kind
        } else {
            clean_host
        };

        let mut g = self.inner.lock().unwrap();
        if g.data.started_day.is_none() {
            g.data.started_day = Some(day_key.clone());
        }
        g.dirty = true;
        g.data.breakdown.browser_watchdog_kicks += 1;

        let hb = g.data.hourly.entry(hour_key).or_default();
        hb.total += 1;
        hb.blocked += 1;

        let db = g.data.daily.entry(day_key).or_default();
        db.total += 1;
        db.blocked += 1;

        if g.recent.len() >= 64 {
            g.recent.pop_back();
        }
        g.recent.push_front(ActivityEvent {
            timestamp_unix: now.timestamp(),
            time_label: now.format("%H:%M:%S").to_string(),
            host: display_target.chars().take(120).collect(),
            action: clean_kind.to_string(),
            qtype: "SHIELD".to_string(),
            latency_us: 0,
        });
    }

    pub fn record_browser_kick(&self, host: &str) {
        self.record_browser_block_event("browser_shield", host);
    }

    pub fn snapshot(&self) -> AnalyticsSnapshot {
        let now = Local::now();
        let g = self.inner.lock().unwrap();

        let today_key = now.format("%Y-%m-%d").to_string();
        let today_b = g.data.daily.get(&today_key).cloned().unwrap_or_default();

        // Today: last 24 hours ending at current hour (or 00..23 today)
        let mut today_series = Vec::with_capacity(24);
        for h in 0..=now.hour() {
            let k = format!("{}-{:02}", today_key, h);
            let b = g.data.hourly.get(&k).cloned().unwrap_or_default();
            today_series.push(TimePoint {
                label: format!("{:02}:00", h),
                total: b.total,
                blocked: b.blocked,
                safesearch: b.safesearch,
                doh_blocked: b.doh_blocked,
            });
        }

        let today_date = now.date_naive();
        let start_date = g
            .data
            .started_day
            .as_deref()
            .and_then(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
            .or_else(|| {
                g.data
                    .daily
                    .keys()
                    .filter_map(|k| chrono::NaiveDate::parse_from_str(k, "%Y-%m-%d").ok())
                    .min()
            })
            .unwrap_or(today_date);
        let days_active = (today_date - start_date).num_days().max(0);

        // Weekly: start from the first day Blocker was active (up to 7 days)
        let weekly_span = days_active.min(6);
        let mut weekly_series = Vec::with_capacity((weekly_span + 1) as usize);
        for d in (0..=weekly_span).rev() {
            let dt = now - Duration::days(d);
            let k = dt.format("%Y-%m-%d").to_string();
            let b = g.data.daily.get(&k).cloned().unwrap_or_default();
            weekly_series.push(TimePoint {
                label: dt.format("%a").to_string(),
                total: b.total,
                blocked: b.blocked,
                safesearch: b.safesearch,
                doh_blocked: b.doh_blocked,
            });
        }

        // Monthly: start from the first day Blocker was active (up to 30 days)
        let monthly_span = days_active.min(29);
        let mut monthly_series = Vec::with_capacity((monthly_span + 1) as usize);
        for d in (0..=monthly_span).rev() {
            let dt = now - Duration::days(d);
            let k = dt.format("%Y-%m-%d").to_string();
            let b = g.data.daily.get(&k).cloned().unwrap_or_default();
            monthly_series.push(TimePoint {
                label: format!("{}/{}", dt.month(), dt.day()),
                total: b.total,
                blocked: b.blocked,
                safesearch: b.safesearch,
                doh_blocked: b.doh_blocked,
            });
        }

        let avg_latency_ms = if g.data.latency_samples > 0 {
            (g.data.latency_sum_us as f64 / g.data.latency_samples as f64) / 1000.0
        } else {
            0.0
        };

        let non_blocked = g.data.breakdown.cache_hits + g.data.breakdown.forwarded;
        let cache_hit_rate_pct = if non_blocked > 0 {
            (g.data.breakdown.cache_hits as f64 / non_blocked as f64) * 100.0
        } else {
            0.0
        };

        AnalyticsSnapshot {
            total_today: today_b.total,
            blocked_today: today_b.blocked,
            avg_latency_ms: (avg_latency_ms * 100.0).round() / 100.0,
            cache_hit_rate_pct: (cache_hit_rate_pct * 10.0).round() / 10.0,
            today_series,
            weekly_series,
            monthly_series,
            breakdown: BreakdownCounts {
                dns_blocks: g.data.breakdown.dns_blocks,
                safesearch_rewrites: g.data.breakdown.safesearch_rewrites,
                browser_watchdog_kicks: g.data.breakdown.browser_watchdog_kicks,
                doh_blocked: g.data.breakdown.doh_blocked,
                cache_hits: g.data.breakdown.cache_hits,
                forwarded: g.data.breakdown.forwarded,
            },
            recent_events: g.recent.iter().cloned().collect(),
        }
    }
}

fn qtype_name(qt: u16) -> String {
    match qt {
        1 => "A".to_string(),
        5 => "CNAME".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        other => format!("TYPE{}", other),
    }
}
