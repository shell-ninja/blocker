import { invoke } from "@tauri-apps/api/core";
import type {
  AnalyticsSnapshot,
  BrowserShieldPatch,
  BrowserShieldPolicy,
  InstallServiceArgs,
  InstallState,
  CheckResult,
  ConfigPatch,
  CurfewConfig,
  CurfewPatch,
  BrowserListResult,
  DaemonStatus,
  IpcResponse,
  RulesListResult,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriEnv(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

const previewPolicy: BrowserShieldPolicy = {
  url_rules: ["reddit.com/r/nsfw", "*://*.distraction.example/adult/*"],
  keyword_rules: ["kw:clickbait"],
  whitelist_rules: ["!kw:analytics", "!sourceforge.net"],
  block_youtube_shorts: false,
  block_facebook_reels: false,
  block_instagram_reels: false,
  block_instagram_explore: true,
  popup_duration_secs: 5,
  policy_version: 1,
  block_action: { kind: "LocalClayPopup" },
  theme_hint: "auto",
};

const previewCurfewConfig: CurfewConfig = {
  enabled: true,
  start_minute_of_day: 60,
  end_minute_of_day: 240,
  days_mask: 0x7f,
  boot_grace_secs: 45,
  timer_active: false,
  timer_target_monotonic_secs: 0,
  timer_duration_mins: 0,
  timer_lock_until_monotonic_secs: 0,
  action_mode: "Shutdown",
  warn_offsets_mins: [30, 15, 5, 1],
  active_monotonic_secs: 0,
};

// Standalone browser preview fallback (never contains adult terms)
const previewStatus: DaemonStatus = {
  version: "2.0.0",
  active: true,
  uptime_secs: 42180,
  listen_addr: "127.0.0.1:53",
  upstreams: ["1.1.1.3:53", "1.0.0.3:53"],
  block_rules_count: 67332,
  allow_rules_count: 42,
  builtin_bypass_count: 33,
  total_queries: 18420,
  blocked_queries: 912,
  cache_hits: 13210,
  forwarded_queries: 4298,
  safesearch_rewrites: 284,
  redirect_enabled: true,
  redirect_url: "local://blocked",
  redirect_served: 39,
  safesearch_enabled: true,
  block_doh_enabled: true,
  firewall_enabled: true,
  resolver_takeover_enabled: true,
  browser_policies_enabled: true,
  ig_explore_blocked: true,
  reddit_nsfw_blocked: true,
  hide_rules: true,
  shield_ext_id: "blockerpebhidfgjklmnopqrstuvwxyz",
  crx_server_active: true,
  lock: {
    mode: "both",
    have_auth: true,
    pending: false,
    window_open: false,
    progress_secs: 0,
    delay_secs: 86400,
    window_secs: 1800,
    remaining_delay_secs: 0,
    remaining_window_secs: 0,
    locked_out_secs: 0,
    fail_count: 0,
    description: "mode=both, locked (no unlock requested)",
    wait_pending: false,
    wait_ready_unix_secs: 0,
    wait_remaining_secs: 0,
    wait_progress_pct: 0,
    unlocked_for_action: false,
    unlock_window_remaining_secs: 0,
  },
  curfew: {
    enabled: true,
    start_hm: "01:00",
    end_hm: "04:00",
    boot_grace_sec: 45,
    in_window: false,
    mins_until_start: 185,
    rollback_detected: false,
    shutdown_pending_secs: null,
    days_mask: 0x7f,
    action_mode: "Shutdown",
    timer_active: false,
    timer_duration_mins: 0,
    timer_remaining_secs: 0,
    eval_state: { state: "Inactive" },
    last_warning: null,
  },
  shield_policy: previewPolicy,
  health_matrix: [
    { id: "dns", label: "DNS Proxy", detail: "127.0.0.1:53 (UDP+TCP)", healthy: true },
    { id: "firewall", label: "Firewall / WFP", detail: "Ports 53 & 853 outbound locked", healthy: true },
    { id: "resolver", label: "Resolver Lock", detail: "Pinned 127.0.0.1 (immutable)", healthy: true },
    { id: "browser", label: "Browser Shield", detail: "MV3 CRX/XPI active on :19288", healthy: true },
    { id: "timeguard", label: "Time Guard", detail: "Monotonic + rollback protection", healthy: true },
    { id: "watchdog", label: "Watchdog & Locks", detail: "Service self-healing armed", healthy: true },
  ],
  platform: "linux",
};

const previewAnalytics: AnalyticsSnapshot = {
  total_today: 4820,
  blocked_today: 218,
  avg_latency_ms: 1.84,
  cache_hit_rate_pct: 76.4,
  today_series: [
    { label: "00:00", total: 120, blocked: 8, safesearch: 4, doh_blocked: 2 },
    { label: "03:00", total: 64, blocked: 3, safesearch: 1, doh_blocked: 1 },
    { label: "06:00", total: 210, blocked: 12, safesearch: 9, doh_blocked: 4 },
    { label: "09:00", total: 780, blocked: 38, safesearch: 24, doh_blocked: 9 },
    { label: "12:00", total: 1090, blocked: 64, safesearch: 31, doh_blocked: 14 },
    { label: "15:00", total: 920, blocked: 41, safesearch: 19, doh_blocked: 8 },
    { label: "18:00", total: 980, blocked: 34, safesearch: 15, doh_blocked: 6 },
    { label: "21:00", total: 656, blocked: 18, safesearch: 11, doh_blocked: 3 },
  ],
  weekly_series: [
    { label: "Mon", total: 3920, blocked: 144, safesearch: 62, doh_blocked: 22 },
    { label: "Tue", total: 4310, blocked: 178, safesearch: 74, doh_blocked: 29 },
    { label: "Wed", total: 4050, blocked: 152, safesearch: 59, doh_blocked: 19 },
    { label: "Thu", total: 4680, blocked: 234, safesearch: 88, doh_blocked: 34 },
    { label: "Fri", total: 5120, blocked: 196, safesearch: 81, doh_blocked: 31 },
    { label: "Sat", total: 3890, blocked: 129, safesearch: 54, doh_blocked: 18 },
    { label: "Sun", total: 4820, blocked: 218, safesearch: 114, doh_blocked: 47 },
  ],
  monthly_series: Array.from({ length: 14 }, (_, i) => ({
    label: `12/${i + 1}`,
    total: 3200 + ((i * 517) % 2400),
    blocked: 95 + ((i * 47) % 160),
    safesearch: 40 + ((i * 23) % 70),
    doh_blocked: 12 + ((i * 11) % 35),
  })),
  breakdown: {
    dns_blocks: 748,
    safesearch_rewrites: 284,
    browser_watchdog_kicks: 46,
    doh_blocked: 164,
    cache_hits: 13210,
    forwarded: 4298,
  },
  recent_events: [
    { timestamp_unix: 1734157000, time_label: "12:14:08", host: "dns.google", action: "doh_blocked", qtype: "A", latency_us: 140 },
    { timestamp_unix: 1734156910, time_label: "12:12:30", host: "tracker.example.net", action: "redirected", qtype: "A", latency_us: 190 },
    { timestamp_unix: 1734156780, time_label: "12:09:45", host: "cloudflare-dns.com", action: "doh_blocked", qtype: "AAAA", latency_us: 115 },
    { timestamp_unix: 1734156600, time_label: "12:04:12", host: "ad-network.example", action: "blocked", qtype: "HTTPS", latency_us: 160 },
  ],
};

let previewCustomRules = [
  { canon: "distraction-news.example", kind: "domain", value: "distraction-news.example", is_allow: false, is_builtin: false },
  { canon: "kw:clickbait", kind: "keyword", value: "clickbait", is_allow: false, is_builtin: false },
];
let previewAllowRules = [
  { canon: "!analytics", kind: "allow_keyword", value: "analytics", is_allow: true, is_builtin: true },
  { canon: "!sourceforge.net", kind: "allow_domain", value: "sourceforge.net", is_allow: true, is_builtin: true },
  { canon: "!waydro.id", kind: "allow_domain", value: "waydro.id", is_allow: true, is_builtin: true },
];

function previewShieldNeedsLock(p: BrowserShieldPatch): boolean {
  if (p.remove_url_rules?.length || p.remove_keyword_rules?.length || p.add_whitelist_rules?.length) return true;
  if (p.add_url_rules?.some((r) => r.trim().startsWith("!"))) return true;
  if (p.add_keyword_rules?.some((r) => r.trim().startsWith("!"))) return true;
  if (p.block_youtube_shorts === false && previewPolicy.block_youtube_shorts) return true;
  if (p.block_facebook_reels === false && previewPolicy.block_facebook_reels) return true;
  if (p.block_instagram_reels === false && previewPolicy.block_instagram_reels) return true;
  if (p.block_instagram_explore === false && previewPolicy.block_instagram_explore) return true;
  return false;
}

function previewCurfewNeedsLock(p: CurfewPatch): boolean {
  if (p.enabled === false && previewCurfewConfig.enabled) return true;
  if (previewCurfewConfig.enabled) {
    if (
      (p.start_minute_of_day !== undefined && p.start_minute_of_day !== previewCurfewConfig.start_minute_of_day) ||
      (p.end_minute_of_day !== undefined && p.end_minute_of_day !== previewCurfewConfig.end_minute_of_day) ||
      (p.boot_grace_secs !== undefined && p.boot_grace_secs !== previewCurfewConfig.boot_grace_secs)
    ) {
      return true;
    }
    if (p.days_mask !== undefined && (previewCurfewConfig.days_mask & ~p.days_mask) !== 0) {
      return true;
    }
  }
  if (p.cancel_timer && previewCurfewConfig.timer_active) return true;
  if (p.start_timer_mins !== undefined && previewCurfewConfig.timer_active) {
    if (p.start_timer_mins * 60 > previewStatus.curfew.timer_remaining_secs) return true;
  }
  if (
    p.action_mode === "LockAndCutNetwork" &&
    previewCurfewConfig.action_mode === "Shutdown" &&
    (previewCurfewConfig.enabled || previewCurfewConfig.timer_active)
  ) {
    return true;
  }
  return false;
}

async function safeInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<IpcResponse<T>> {
  if (isTauriEnv()) {
    return await invoke<IpcResponse<T>>(cmd, args);
  }
  switch (cmd) {
    case "get_daemon_status":
      return { ok: true, code: "OK", message: "ok", data: { kind: "Status", value: { ...previewStatus, shield_policy: { ...previewPolicy } } as unknown as T } };
    case "get_analytics":
      return { ok: true, code: "OK", message: "ok", data: { kind: "Analytics", value: previewAnalytics as unknown as T } };
    case "get_shield_policy":
      return { ok: true, code: "OK", message: "ok", data: { kind: "ShieldPolicy", value: { ...previewPolicy } as unknown as T } };
    case "update_shield_policy": {
      const patch = (args?.patch as BrowserShieldPatch) || {};
      if (previewShieldNeedsLock(patch) && !args?.password) {
        return { ok: false, code: "PASSWORD_REQUIRED", message: "Unlock password required", data: null };
      }
      if (patch.add_url_rules) {
        for (const r of patch.add_url_rules) {
          const clean = r.trim().toLowerCase();
          if (clean && !previewPolicy.url_rules.includes(clean)) previewPolicy.url_rules.push(clean);
        }
      }
      if (patch.remove_url_rules) {
        const rem = new Set(patch.remove_url_rules);
        previewPolicy.url_rules = previewPolicy.url_rules.filter((u) => !rem.has(u));
      }
      if (patch.add_keyword_rules) {
        for (const r of patch.add_keyword_rules) {
          const kw = r.trim().toLowerCase();
          const norm = kw.startsWith("kw:") ? kw : `kw:${kw}`;
          if (!previewPolicy.keyword_rules.includes(norm)) previewPolicy.keyword_rules.push(norm);
        }
      }
      if (patch.remove_keyword_rules) {
        const rem = new Set(patch.remove_keyword_rules);
        previewPolicy.keyword_rules = previewPolicy.keyword_rules.filter((k) => !rem.has(k));
      }
      if (patch.add_whitelist_rules) {
        for (const r of patch.add_whitelist_rules) {
          const clean = r.trim().toLowerCase();
          const norm = clean.startsWith("!") ? clean : `!${clean}`;
          if (!previewPolicy.whitelist_rules.includes(norm)) previewPolicy.whitelist_rules.push(norm);
        }
      }
      if (patch.remove_whitelist_rules) {
        const rem = new Set(patch.remove_whitelist_rules);
        previewPolicy.whitelist_rules = previewPolicy.whitelist_rules.filter((w) => !rem.has(w));
      }
      if (patch.block_youtube_shorts !== undefined) previewPolicy.block_youtube_shorts = patch.block_youtube_shorts;
      if (patch.block_facebook_reels !== undefined) previewPolicy.block_facebook_reels = patch.block_facebook_reels;
      if (patch.block_instagram_reels !== undefined) previewPolicy.block_instagram_reels = patch.block_instagram_reels;
      if (patch.block_instagram_explore !== undefined) {
        previewPolicy.block_instagram_explore = patch.block_instagram_explore;
        previewStatus.ig_explore_blocked = patch.block_instagram_explore;
      }
      if (patch.theme_hint) previewPolicy.theme_hint = patch.theme_hint;
      previewPolicy.policy_version += 1;
      previewStatus.shield_policy = { ...previewPolicy };
      return { ok: true, code: "OK", message: "Browser Shield policy updated", data: { kind: "Status", value: previewStatus as unknown as T } };
    }
    case "get_curfew_config":
      return { ok: true, code: "OK", message: "ok", data: { kind: "CurfewConfig", value: { ...previewCurfewConfig } as unknown as T } };
    case "update_curfew": {
      const patch = (args?.patch as CurfewPatch) || {};
      if (previewCurfewNeedsLock(patch) && !args?.password) {
        return { ok: false, code: "PASSWORD_REQUIRED", message: "Unlock password required", data: null };
      }
      if (patch.enabled !== undefined) {
        previewCurfewConfig.enabled = patch.enabled;
        previewStatus.curfew.enabled = patch.enabled;
      }
      if (patch.start_minute_of_day !== undefined) {
        previewCurfewConfig.start_minute_of_day = patch.start_minute_of_day;
        const hh = String(Math.floor(patch.start_minute_of_day / 60)).padStart(2, "0");
        const mm = String(patch.start_minute_of_day % 60).padStart(2, "0");
        previewStatus.curfew.start_hm = `${hh}:${mm}`;
      }
      if (patch.end_minute_of_day !== undefined) {
        previewCurfewConfig.end_minute_of_day = patch.end_minute_of_day;
        const hh = String(Math.floor(patch.end_minute_of_day / 60)).padStart(2, "0");
        const mm = String(patch.end_minute_of_day % 60).padStart(2, "0");
        previewStatus.curfew.end_hm = `${hh}:${mm}`;
      }
      if (patch.days_mask !== undefined) {
        previewCurfewConfig.days_mask = patch.days_mask;
        previewStatus.curfew.days_mask = patch.days_mask;
      }
      if (patch.boot_grace_secs !== undefined) {
        previewCurfewConfig.boot_grace_secs = patch.boot_grace_secs;
        previewStatus.curfew.boot_grace_sec = patch.boot_grace_secs;
      }
      if (patch.action_mode !== undefined) {
        previewCurfewConfig.action_mode = patch.action_mode;
        previewStatus.curfew.action_mode = patch.action_mode;
      }
      if (patch.cancel_timer) {
        previewCurfewConfig.timer_active = false;
        previewCurfewConfig.timer_duration_mins = 0;
        previewStatus.curfew.timer_active = false;
        previewStatus.curfew.timer_duration_mins = 0;
        previewStatus.curfew.timer_remaining_secs = 0;
      }
      if (patch.start_timer_mins !== undefined) {
        previewCurfewConfig.timer_active = true;
        previewCurfewConfig.timer_duration_mins = patch.start_timer_mins;
        previewStatus.curfew.timer_active = true;
        previewStatus.curfew.timer_duration_mins = patch.start_timer_mins;
        previewStatus.curfew.timer_remaining_secs = patch.start_timer_mins * 60;
      }
      return { ok: true, code: "OK", message: "PC Curfew schedule/timer updated", data: { kind: "Status", value: previewStatus as unknown as T } };
    }
    case "check_host": {
      const host = String(args?.host || "").trim().toLowerCase();
      const isBlocked = host.includes("blocked") || host === "dns.google";
      const result: CheckResult = {
        host,
        blocked: isBlocked,
        safesearch_target: host.includes("google.") ? "forcesafesearch.google.com" : null,
        reason: isBlocked
          ? "blocked by filter rule (hidden while locked)"
          : host.includes("google.")
          ? "allowed, rewritten to forcesafesearch.google.com (SafeSearch)"
          : "allowed",
        builtin: host === "dns.google",
      };
      return { ok: true, code: "OK", message: "ok", data: { kind: "Check", value: result as unknown as T } };
    }
    case "list_rules": {
      const res: RulesListResult = {
        hidden: previewStatus.hide_rules && !args?.password,
        block_rules: previewStatus.hide_rules && !args?.password ? [] : previewCustomRules,
        allow_rules: previewAllowRules,
        total_builtin: 67365,
      };
      return { ok: true, code: "OK", message: "ok", data: { kind: "RulesList", value: res as unknown as T } };
    }
    case "add_rules": {
      const lines = (args?.lines as string[]) || [];
      for (const l of lines) {
        const v = l.trim().toLowerCase();
        if (v && !previewCustomRules.some((r) => r.canon === v)) {
          previewCustomRules = [{ canon: v, kind: v.startsWith("kw:") ? "keyword" : "domain", value: v.replace(/^kw:/, ""), is_allow: false, is_builtin: false }, ...previewCustomRules];
        }
      }
      return { ok: true, code: "OK", message: `added ${lines.length} rule(s)`, data: null };
    }
    case "remove_rules":
    case "allow_rules":
    case "stop_daemon":
      if (!args?.password) {
        return { ok: false, code: "PASSWORD_REQUIRED", message: "Unlock password required", data: null };
      }
      if (cmd === "remove_rules") {
        const canons = new Set((args?.canons as string[]) || []);
        previewCustomRules = previewCustomRules.filter((r) => !canons.has(r.canon));
      }
      if (cmd === "allow_rules") {
        const lines = (args?.lines as string[]) || [];
        for (const l of lines) {
          const clean = l.trim().replace(/^!/, "");
          previewAllowRules = [{ canon: `!${clean}`, kind: "allow_domain", value: clean, is_allow: true, is_builtin: false }, ...previewAllowRules];
        }
      }
      return { ok: true, code: "OK", message: "Action completed", data: null };
    case "unallow_rules": {
      const canons = new Set((args?.canons as string[]) || []);
      previewAllowRules = previewAllowRules.filter((r) => !canons.has(r.canon));
      return { ok: true, code: "OK", message: "Removed whitelist entry", data: null };
    }
    case "request_unlock":
      if (!args?.password) return { ok: false, code: "PASSWORD_REQUIRED", message: "Unlock password required", data: null };
      previewStatus.lock.pending = true;
      previewStatus.lock.remaining_delay_secs = previewStatus.lock.delay_secs;
      return { ok: true, code: "OK", message: "Unlock countdown started", data: null };
    case "cancel_unlock":
      previewStatus.lock.pending = false;
      previewStatus.lock.remaining_delay_secs = 0;
      previewStatus.lock.wait_pending = false;
      previewStatus.lock.wait_ready_unix_secs = 0;
      previewStatus.lock.wait_remaining_secs = 0;
      previewStatus.lock.wait_progress_pct = 0;
      return { ok: true, code: "OK", message: "Unlock waiting period cancelled", data: { kind: "Status", value: previewStatus as unknown as T } };
    case "start_wait_24h": {
      const nowS = Math.floor(Date.now() / 1000);
      previewStatus.lock.wait_pending = true;
      previewStatus.lock.wait_ready_unix_secs = nowS + 86400;
      previewStatus.lock.wait_remaining_secs = 86400;
      previewStatus.lock.wait_progress_pct = 0;
      previewStatus.lock.description = "24-hour waiting period active (24h remaining)";
      return { ok: true, code: "OK", message: "24-hour waiting period started (persists across shutdown)", data: { kind: "Status", value: previewStatus as unknown as T } };
    }
    case "unlock_with_password": {
      const pw = String(args?.password || "");
      if (!pw) return { ok: false, code: "ERR_LOCKED", message: "Unlock password required", data: null };
      previewStatus.lock.unlocked_for_action = true;
      previewStatus.lock.window_open = true;
      previewStatus.lock.unlock_window_remaining_secs = 900;
      previewStatus.lock.description = "UNLOCKED FOR ACTION (closes in 15m 0s)";
      return { ok: true, code: "OK", message: "Protection unlocked via password (15m session)", data: { kind: "Status", value: previewStatus as unknown as T } };
    }
    case "relock_now":
      previewStatus.lock.wait_pending = false;
      previewStatus.lock.wait_remaining_secs = 0;
      previewStatus.lock.unlocked_for_action = false;
      previewStatus.lock.window_open = false;
      previewStatus.lock.unlock_window_remaining_secs = 0;
      previewStatus.lock.description = "mode=both, locked";
      return { ok: true, code: "OK", message: "Protection re-locked", data: { kind: "Status", value: previewStatus as unknown as T } };
    case "uninstall_blocker":
      if (!previewStatus.lock.unlocked_for_action && !args?.password) {
        return { ok: false, code: "ERR_LOCKED", message: "Locked: unlock via password or 24h wait first", data: null };
      }
      return { ok: true, code: "OK", message: "Blocker completely uninstalled", data: null };
    case "test_alert":
      return { ok: true, code: "OK", message: "Desktop alert sent", data: null };
    case "update_config":
      Object.assign(previewStatus, args?.patch || {});
      return { ok: true, code: "OK", message: "Configuration updated", data: { kind: "Status", value: previewStatus as unknown as T } };
    case "export_diagnostics":
      return { ok: true, code: "OK", message: "ok", data: { kind: "Diagnostics", value: JSON.stringify({ status: previewStatus, analytics: previewAnalytics }, null, 2) as unknown as T } };
    case "install_or_upgrade_service":
      if (typeof window !== "undefined") {
        sessionStorage.setItem("blocker_preview_configured", "1");
      }
      return { ok: true, code: "OK", message: "Permissions granted and service activated", data: null };
    default:
      return { ok: true, code: "OK", message: "Done", data: null };
  }
}

export const api = {
  getStatus: () => safeInvoke<DaemonStatus>("get_daemon_status"),
  getAnalytics: () => safeInvoke<AnalyticsSnapshot>("get_analytics"),
  getShieldPolicy: () => safeInvoke<BrowserShieldPolicy>("get_shield_policy"),
  updateShieldPolicy: (patch: BrowserShieldPatch, password?: string) =>
    safeInvoke<DaemonStatus>("update_shield_policy", { patch, password: password ?? null }),
  getCurfewConfig: () => safeInvoke<CurfewConfig>("get_curfew_config"),
  updateCurfew: (patch: CurfewPatch, password?: string) =>
    safeInvoke<DaemonStatus>("update_curfew", { patch, password: password ?? null }),
  notifyCurfewWarning: async (title: string, body: string) => {
    if (isTauriEnv()) {
      await invoke("notify_curfew_warning", { title, body }).catch(() => {});
    }
  },
  checkHost: (host: string) => safeInvoke<CheckResult>("check_host", { host }),
  addRules: (lines: string[], password?: string) =>
    safeInvoke<void>("add_rules", { lines, password: password ?? null }),
  removeRules: (canons: string[], password?: string) =>
    safeInvoke<void>("remove_rules", { canons, password: password ?? null }),
  allowRules: (lines: string[], password?: string) =>
    safeInvoke<void>("allow_rules", { lines, password: password ?? null }),
  unallowRules: (canons: string[], password?: string) =>
    safeInvoke<void>("unallow_rules", { canons, password: password ?? null }),
  listRules: (password?: string) =>
    safeInvoke<RulesListResult>("list_rules", { password: password ?? null }),
  unblockHost: (host: string, password?: string) =>
    safeInvoke<void>("unblock_host", { host, password: password ?? null }),
  requestUnlock: (password?: string) =>
    safeInvoke<void>("request_unlock", { password: password ?? null }),
  cancelUnlock: () => safeInvoke<DaemonStatus>("cancel_unlock"),
  startWait24h: () => safeInvoke<DaemonStatus>("start_wait_24h"),
  unlockWithPassword: (password: string) =>
    safeInvoke<DaemonStatus>("unlock_with_password", { password }),
  relockNow: () => safeInvoke<DaemonStatus>("relock_now"),
  uninstallBlocker: (password?: string) =>
    safeInvoke<void>("uninstall_blocker", { password: password ?? null }),
  updateConfig: (patch: ConfigPatch, password?: string) =>
    safeInvoke<DaemonStatus>("update_config", { patch, password: password ?? null }),
  testAlert: () => safeInvoke<void>("test_alert"),
  refreshPolicies: () => safeInvoke<void>("refresh_browser_policies"),
  getBrowsers: async (): Promise<IpcResponse<BrowserListResult>> => {
    if (isTauriEnv()) {
      return await safeInvoke<BrowserListResult>("get_browsers");
    }
    return {
      ok: true,
      code: "OK",
      message: "preview",
      data: {
        kind: "Browsers",
        value: {
          auto_protect_new_browsers: true,
          browsers: [
            { id: "firefox", name: "Mozilla Firefox", family: "gecko", installed: true, protected: true, running: true, policy_path: "/etc/firefox/policies/policies.json", note: null },
            { id: "zen", name: "Zen Browser", family: "gecko", installed: true, protected: false, running: false, policy_path: "/etc/zen/policies/policies.json", note: null },
            { id: "brave", name: "Brave Browser", family: "chromium", installed: true, protected: true, running: false, policy_path: "/etc/brave/policies/managed/blocker.json", note: null },
          ],
        },
      },
    };
  },
  setBrowserProtected: (id: string, enabled: boolean, password?: string) =>
    safeInvoke<BrowserListResult>("set_browser_protected", { id, enabled, password: password ?? null }),
  protectAllBrowsers: () => safeInvoke<BrowserListResult>("protect_all_browsers"),
  setAutoProtectNewBrowsers: (enabled: boolean, password?: string) =>
    safeInvoke<BrowserListResult>("set_auto_protect_new_browsers", { enabled, password: password ?? null }),
  clearBrowserCache: () => safeInvoke<void>("clear_browser_cache"),
  stopDaemon: (password?: string, upgrade = false) =>
    safeInvoke<void>("stop_daemon", { password: password ?? null, upgrade }),
  exportDiagnostics: () => safeInvoke<string>("export_diagnostics"),
  getInstallState: async (): Promise<InstallState> => {
    if (isTauriEnv()) {
      return await invoke<InstallState>("get_install_state");
    }
    const setupDone =
      typeof window !== "undefined" &&
      (new URLSearchParams(window.location.search).get("setup") !== "1" ||
        sessionStorage.getItem("blocker_preview_configured") === "1");
    return {
      configured: setupDone,
      daemon_running: setupDone,
      has_auth: setupDone,
      platform: "linux",
      daemon_bin_found: true,
    };
  },
  installService: (args: InstallServiceArgs) =>
    safeInvoke<void>("install_or_upgrade_service", { args }),
  openExternalUrl: async (url: string) => {
    if (isTauriEnv()) {
      await invoke("open_external_url", { url });
    } else if (typeof window !== "undefined") {
      window.open(url, "_blank", "noopener,noreferrer");
    }
  },
};
