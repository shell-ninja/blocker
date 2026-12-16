//! Shared JSON IPC protocol between `blocker-daemon` and `blocker-gui` / CLI.

use serde::{Deserialize, Serialize};

use crate::analytics::AnalyticsSnapshot;
use crate::config::LockMode;
use crate::curfew::{CurfewConfig, CurfewPatch, CurfewStatus};
use crate::lock::LockSnapshot;
use crate::shield::{BrowserShieldPatch, BrowserShieldPolicy, UserFeedBlockingPrefs};

pub const PROTOCOL_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload")]
pub enum IpcRequest {
    Ping,
    Status,
    Analytics,
    CheckHost { host: String },
    AddRules { lines: Vec<String>, password: Option<String> },
    RemoveRules { canons: Vec<String>, password: Option<String> },
    AllowRules { lines: Vec<String>, password: Option<String> },
    UnallowRules { canons: Vec<String>, password: Option<String> },
    ListRules { password: Option<String> },
    UnblockHost { host: String, password: Option<String> },
    RequestUnlock { password: Option<String> },
    CancelUnlock,
    StartWait24h,
    UnlockWithPassword { password: String },
    RelockNow,
    UpdateConfig { patch: ConfigPatch, password: Option<String> },
    GetShieldPolicy,
    UpdateShieldPolicy { patch: BrowserShieldPatch, password: Option<String> },
    UpdateFeedBlockingPrefs { prefs: UserFeedBlockingPrefs, password: Option<String> },
    GetCurfewConfig,
    UpdateCurfew { patch: CurfewPatch, password: Option<String> },
    TestAlert,
    RefreshBrowserPolicies,
    ClearBrowserExtensionCache,
    GetBrowsers,
    SetBrowserProtected { id: String, enabled: bool, password: Option<String> },
    ProtectAllBrowsers,
    SetAutoProtectNewBrowsers { enabled: bool, password: Option<String> },
    StopDaemon { password: Option<String>, upgrade: bool },
    Uninstall { password: Option<String> },
    ExportDiagnostics,
    RecordBrowserKick { host: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigPatch {
    pub upstreams: Option<Vec<String>>,
    pub safesearch: Option<bool>,
    pub block_doh: Option<bool>,
    pub firewall: Option<bool>,
    pub browser_policies: Option<bool>,
    pub block_instagram_explore: Option<bool>,
    pub block_reddit_nsfw: Option<bool>,
    pub takeover_resolver: Option<bool>,
    pub redirect: Option<bool>,
    pub redirect_url: Option<String>,
    pub hide_rules: Option<bool>,
    pub curfew: Option<bool>,
    pub curfew_start: Option<String>,
    pub curfew_end: Option<String>,
    pub curfew_boot_grace_sec: Option<u64>,
    pub popup: Option<bool>,
    pub lock_mode: Option<LockMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub code: String, // "OK", "PASSWORD_REQUIRED", "LOCKED", "BAD_PASSWORD", "LOCKED_OUT", "ERROR"
    pub message: String,
    pub data: Option<IpcPayload>,
}

impl IpcResponse {
    pub fn ok(msg: impl Into<String>, data: Option<IpcPayload>) -> Self {
        Self {
            ok: true,
            code: "OK".to_string(),
            message: msg.into(),
            data,
        }
    }

    pub fn err(code: impl Into<String>, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: code.into(),
            message: msg.into(),
            data: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value")]
pub enum IpcPayload {
    Status(DaemonStatus),
    Analytics(AnalyticsSnapshot),
    Check(CheckResult),
    RulesList(RulesListResult),
    ShieldPolicy(BrowserShieldPolicy),
    CurfewConfig(CurfewConfig),
    Browsers(BrowserListResult),
    Diagnostics(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedBrowser {
    pub id: String,
    pub name: String,
    pub family: String,
    pub installed: bool,
    pub protected: bool,
    pub running: bool,
    pub policy_path: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserListResult {
    pub browsers: Vec<DetectedBrowser>,
    pub auto_protect_new_browsers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckItem {
    pub id: String,
    pub label: String,
    pub detail: String,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub active: bool,
    pub uptime_secs: u64,
    pub listen_addr: String,
    pub upstreams: Vec<String>,
    pub block_rules_count: usize,
    pub allow_rules_count: usize,
    pub builtin_bypass_count: usize,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cache_hits: u64,
    pub forwarded_queries: u64,
    pub safesearch_rewrites: u64,
    pub redirect_enabled: bool,
    pub redirect_url: String,
    pub redirect_served: u64,
    pub safesearch_enabled: bool,
    pub block_doh_enabled: bool,
    pub firewall_enabled: bool,
    pub resolver_takeover_enabled: bool,
    pub browser_policies_enabled: bool,
    pub ig_explore_blocked: bool,
    pub reddit_nsfw_blocked: bool,
    pub hide_rules: bool,
    pub shield_ext_id: String,
    pub crx_server_active: bool,
    pub lock: LockSnapshot,
    pub curfew: CurfewStatus,
    #[serde(default)]
    pub shield_policy: BrowserShieldPolicy,
    pub health_matrix: Vec<HealthCheckItem>,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub host: String,
    pub blocked: bool,
    pub safesearch_target: Option<String>,
    pub reason: String,
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleItem {
    pub canon: String,
    pub kind: String,
    pub value: String,
    pub is_allow: bool,
    pub is_builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesListResult {
    pub hidden: bool,
    pub block_rules: Vec<RuleItem>,
    pub allow_rules: Vec<RuleItem>,
    pub total_builtin: usize,
}
