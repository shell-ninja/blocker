export type NavPage = "overview" | "analytics" | "rules" | "curfew" | "settings";
export type ThemeMode = "light" | "dark" | "system";
export type LockMode = "password" | "delay" | "both";
export type ChartRange = "today" | "weekly" | "monthly";
export type CurfewActionMode = "Shutdown" | "LockAndCutNetwork";

export interface HealthCheckItem {
  id: string;
  label: string;
  detail: string;
  healthy: boolean;
}

export interface LockSnapshot {
  mode: LockMode;
  have_auth: boolean;
  pending: boolean;
  window_open: boolean;
  progress_secs: number;
  delay_secs: number;
  window_secs: number;
  remaining_delay_secs: number;
  remaining_window_secs: number;
  locked_out_secs: number;
  fail_count: number;
  description: string;
  wait_pending: boolean;
  wait_ready_unix_secs: number;
  wait_remaining_secs: number;
  wait_progress_pct: number;
  unlocked_for_action: boolean;
  unlock_window_remaining_secs: number;
}

export type BlockAction =
  | { kind: "LocalClayPopup" }
  | { kind: "CustomRedirect"; url: string };

export interface BrowserShieldPolicy {
  url_rules: string[];
  keyword_rules: string[];
  whitelist_rules: string[];
  block_youtube_shorts: boolean;
  block_facebook_reels: boolean;
  block_instagram_reels: boolean;
  block_instagram_explore: boolean;
  popup_duration_secs: number;
  policy_version: number;
  block_action: BlockAction;
  theme_hint: string;
}

export interface BrowserShieldPatch {
  add_url_rules?: string[];
  remove_url_rules?: string[];
  add_keyword_rules?: string[];
  remove_keyword_rules?: string[];
  add_whitelist_rules?: string[];
  remove_whitelist_rules?: string[];
  block_youtube_shorts?: boolean;
  block_facebook_reels?: boolean;
  block_instagram_reels?: boolean;
  block_instagram_explore?: boolean;
  popup_duration_secs?: number;
  block_action?: BlockAction;
  theme_hint?: string;
}

export interface CurfewWarningEvent {
  seq: number;
  title: string;
  message: string;
  seconds_remaining: number;
  urgent: boolean;
}

export type CurfewEvalState =
  | { state: "Inactive" }
  | { state: "Warning"; data: { seconds_remaining: number; source: string } }
  | { state: "Enforcing"; data: { reason: string; remaining_secs: number } };

export interface CurfewStatus {
  enabled: boolean;
  start_hm: string;
  end_hm: string;
  boot_grace_sec: number;
  in_window: boolean;
  mins_until_start: number;
  rollback_detected: boolean;
  shutdown_pending_secs: number | null;
  days_mask: number;
  action_mode: CurfewActionMode;
  timer_active: boolean;
  timer_duration_mins: number;
  timer_remaining_secs: number;
  eval_state: CurfewEvalState;
  last_warning: CurfewWarningEvent | null;
}

export interface CurfewConfig {
  enabled: boolean;
  start_minute_of_day: number;
  end_minute_of_day: number;
  days_mask: number;
  boot_grace_secs: number;
  timer_active: boolean;
  timer_target_monotonic_secs: number;
  timer_duration_mins: number;
  timer_lock_until_monotonic_secs: number;
  action_mode: CurfewActionMode;
  warn_offsets_mins: number[];
  active_monotonic_secs: number;
}

export interface CurfewPatch {
  enabled?: boolean;
  start_minute_of_day?: number;
  end_minute_of_day?: number;
  days_mask?: number;
  boot_grace_secs?: number;
  action_mode?: CurfewActionMode;
  start_timer_mins?: number;
  cancel_timer?: boolean;
}

export interface DaemonStatus {
  version: string;
  active: boolean;
  uptime_secs: number;
  listen_addr: string;
  upstreams: string[];
  block_rules_count: number;
  allow_rules_count: number;
  builtin_bypass_count: number;
  total_queries: number;
  blocked_queries: number;
  cache_hits: number;
  forwarded_queries: number;
  safesearch_rewrites: number;
  redirect_enabled: boolean;
  redirect_url: string;
  redirect_served: number;
  safesearch_enabled: boolean;
  block_doh_enabled: boolean;
  firewall_enabled: boolean;
  resolver_takeover_enabled: boolean;
  browser_policies_enabled: boolean;
  ig_explore_blocked: boolean;
  reddit_nsfw_blocked: boolean;
  hide_rules: boolean;
  shield_ext_id: string;
  crx_server_active: boolean;
  lock: LockSnapshot;
  curfew: CurfewStatus;
  shield_policy: BrowserShieldPolicy;
  health_matrix: HealthCheckItem[];
  platform: string;
}

export interface TimePoint {
  label: string;
  total: number;
  blocked: number;
  safesearch: number;
  doh_blocked: number;
}

export interface BreakdownCounts {
  dns_blocks: number;
  safesearch_rewrites: number;
  browser_watchdog_kicks: number;
  doh_blocked: number;
  cache_hits: number;
  forwarded: number;
}

export interface ActivityEvent {
  timestamp_unix: number;
  time_label: string;
  host: string;
  action: string;
  qtype: string;
  latency_us: number;
}

export interface AnalyticsSnapshot {
  total_today: number;
  blocked_today: number;
  avg_latency_ms: number;
  cache_hit_rate_pct: number;
  today_series: TimePoint[];
  weekly_series: TimePoint[];
  monthly_series: TimePoint[];
  breakdown: BreakdownCounts;
  recent_events: ActivityEvent[];
}

export interface CheckResult {
  host: string;
  blocked: boolean;
  safesearch_target: string | null;
  reason: string;
  builtin: boolean;
}

export interface RuleItem {
  canon: string;
  kind: string;
  value: string;
  is_allow: boolean;
  is_builtin: boolean;
}

export interface RulesListResult {
  hidden: boolean;
  block_rules: RuleItem[];
  allow_rules: RuleItem[];
  total_builtin: number;
}

export interface IpcResponse<T = unknown> {
  ok: boolean;
  code: string;
  message: string;
  data: { kind: string; value: T } | null;
}

export interface ConfigPatch {
  upstreams?: string[];
  safesearch?: boolean;
  block_doh?: boolean;
  firewall?: boolean;
  browser_policies?: boolean;
  block_instagram_explore?: boolean;
  block_reddit_nsfw?: boolean;
  takeover_resolver?: boolean;
  redirect?: boolean;
  redirect_url?: string;
  hide_rules?: boolean;
  curfew?: boolean;
  curfew_start?: string;
  curfew_end?: string;
  curfew_boot_grace_sec?: number;
  popup?: boolean;
  lock_mode?: LockMode;
}

export interface InstallState {
  configured: boolean;
  daemon_running: boolean;
  has_auth: boolean;
  platform: string;
  daemon_bin_found: boolean;
}

export interface InstallServiceArgs {
  upgrade: boolean;
  mode: string;
  delay_hours: number;
  window_minutes: number;
  password?: string;
  random_password: boolean;
  curfew_start: string;
  curfew_end: string;
  enable_curfew: boolean;
  enable_firewall: boolean;
  enable_policies: boolean;
  enable_resolver: boolean;
  enable_autostart: boolean;
  upstream?: string;
  redirect_url?: string;
}

export interface DetectedBrowser {
  id: string;
  name: string;
  family: "gecko" | "chromium" | string;
  installed: boolean;
  protected: boolean;
  running: boolean;
  policy_path: string;
  note: string | null;
}

export interface BrowserListResult {
  browsers: DetectedBrowser[];
  auto_protect_new_browsers: boolean;
}
