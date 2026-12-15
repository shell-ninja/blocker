import React, { useCallback, useEffect, useRef, useState } from "react";
import type {
  AnalyticsSnapshot,
  DaemonStatus,
  InstallState,
  NavPage,
  RulesListResult,
  ThemeMode,
} from "./types";
import { api } from "./api";
import { SidebarDock } from "./components/SidebarDock";
import { Header } from "./components/Header";
import { AppFooter } from "./components/AppFooter";
import { SetupView } from "./views/SetupView";
import { LockModal } from "./components/LockModal";
import { ShieldCheckIcon, TimerClayIcon } from "./icons/ClayIcons";
import { InstallModal } from "./components/InstallModal";
import { OverviewView } from "./views/OverviewView";
import { AnalyticsView } from "./views/AnalyticsView";
import { RulesView } from "./views/RulesView";
import { CurfewLockView } from "./views/CurfewLockView";
import { SettingsView } from "./views/SettingsView";

interface PendingLockAction {
  label: string;
  run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>;
}

const DEFAULT_LOCK: DaemonStatus["lock"] = {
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
  description: "Locked",
  wait_pending: false,
  wait_ready_unix_secs: 0,
  wait_remaining_secs: 0,
  wait_progress_pct: 0,
  unlocked_for_action: false,
  unlock_window_remaining_secs: 0,
};

function fmtHms(totalSecs: number): string {
  const s = Math.max(0, Math.floor(totalSecs));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
}

export const App: React.FC = () => {
  const [page, setPage] = useState<NavPage>("overview");
  const [theme, setTheme] = useState<ThemeMode>(() => {
    return (localStorage.getItem("blocker_theme") as ThemeMode) || "light";
  });

  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsSnapshot | null>(null);
  const [rulesData, setRulesData] = useState<RulesListResult | null>(null);
  const [daemonOnline, setDaemonOnline] = useState(true);
  const [installState, setInstallState] = useState<InstallState | null>(null);

  const [lockAction, setLockAction] = useState<PendingLockAction | null>(null);
  const [lockError, setLockError] = useState<string | null>(null);
  const [lockBusy, setLockBusy] = useState(false);

  const [installOpen, setInstallOpen] = useState(false);
  const [toast, setToast] = useState<{ msg: string; ok: boolean } | null>(null);
  const lastCurfewWarnSeq = useRef<number>(0);

  const showToast = useCallback((msg: string, ok = true) => {
    setToast({ msg, ok });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(t);
  }, [toast]);

  // Apply theme attribute cleanly
  useEffect(() => {
    localStorage.setItem("blocker_theme", theme);
    const apply = () => {
      const resolved =
        theme === "system"
          ? window.matchMedia("(prefers-color-scheme: dark)").matches
            ? "dark"
            : "light"
          : theme;
      document.documentElement.setAttribute("data-theme", resolved);
      if (daemonOnline && installState?.configured) {
        api.updateShieldPolicy({ theme_hint: theme === "system" ? "auto" : resolved }).catch(() => {});
      }
    };
    apply();
    if (theme === "system") {
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      mq.addEventListener("change", apply);
      return () => mq.removeEventListener("change", apply);
    }
  }, [theme]);

  const refreshAll = useCallback(async (revealPassword?: string) => {
    try {
      const ins = await api.getInstallState();
      setInstallState(ins);
      if (!ins.configured && !ins.daemon_running) {
        setDaemonOnline(false);
        return;
      }
    } catch {
      setInstallState({
        configured: false,
        daemon_running: false,
        has_auth: false,
        platform: "linux",
        daemon_bin_found: true,
      });
      setDaemonOnline(false);
      return;
    }

    try {
      const [stResp, anResp, rlResp] = await Promise.all([
        api.getStatus(),
        api.getAnalytics(),
        api.listRules(revealPassword),
      ]);
      if (stResp.ok && stResp.data?.kind === "Status") {
        const st = stResp.data.value;
        setStatus(st);
        setDaemonOnline(true);
        const warn = st.curfew?.last_warning;
        if (warn && warn.seq > lastCurfewWarnSeq.current) {
          lastCurfewWarnSeq.current = warn.seq;
          showToast(`${warn.title}: ${warn.message}`, !warn.urgent);
          api.notifyCurfewWarning(warn.title, warn.message);
        }
      } else {
        setDaemonOnline(false);
      }
      if (anResp.ok && anResp.data?.kind === "Analytics") {
        setAnalytics(anResp.data.value);
      }
      if (rlResp.ok && rlResp.data?.kind === "RulesList") {
        setRulesData(rlResp.data.value);
      }
    } catch {
      setDaemonOnline(false);
    }
  }, []);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  const lockActivePoll = Boolean(status?.lock.wait_pending || status?.lock.unlocked_for_action);
  useEffect(() => {
    if (installState && !installState.configured && !installState.daemon_running) {
      return;
    }
    const timer = setInterval(() => {
      refreshAll();
    }, lockActivePoll ? 1000 : 3000);
    return () => clearInterval(timer);
  }, [installState?.configured, installState?.daemon_running, lockActivePoll, refreshAll]);

  function handleRequireLock(
    label: string,
    run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>
  ) {
    setLockError(null);
    setLockAction({ label, run });
  }

  async function handleSubmitPassword(pw: string) {
    if (!lockAction) return;
    setLockBusy(true);
    setLockError(null);
    try {
      const res = await lockAction.run(pw);
      if (res.ok) {
        setLockAction(null);
        showToast(res.message || "Authorized", true);
        await refreshAll();
      } else {
        setLockError(res.message || "Authorization rejected");
      }
    } finally {
      setLockBusy(false);
    }
  }

  async function handleRequestUnlock(pw: string) {
    setLockBusy(true);
    setLockError(null);
    try {
      const res = await api.requestUnlock(pw);
      if (res.ok) {
        showToast(res.message, true);
        await refreshAll();
      } else {
        setLockError(res.message || "Could not start unlock countdown");
      }
    } finally {
      setLockBusy(false);
    }
  }

  if (installState === null) {
    return (
      <div className="setup-shell" style={{ justifyContent: "center", alignItems: "center" }}>
        <div className="clay-card" style={{ textAlign: "center", minWidth: 260 }}>
          <div style={{ fontWeight: 800, fontSize: 16 }}>Starting Blocker...</div>
          <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 6 }}>
            Checking system protection state
          </div>
        </div>
      </div>
    );
  }

  if (!installState.configured && !installState.daemon_running) {
    return (
      <SetupView
        installState={installState}
        theme={theme}
        onThemeChange={setTheme}
        onComplete={async () => {
          await refreshAll();
          showToast("Permissions granted — Blocker is active!", true);
        }}
      />
    );
  }

  return (
    <div className="app-shell">
      <SidebarDock page={page} onSelect={setPage} status={status} />

      <div className="main-col">
        {status?.lock.wait_pending && !status.lock.unlocked_for_action && (
          <div className="top-wait-bar" data-testid="top-wait-bar">
            <div className="top-wait-row">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <TimerClayIcon size={24} />
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                    <strong style={{ fontSize: 13.5 }}>Unlock Waiting Period</strong>
                    <span
                      className="tabular"
                      data-testid="top-wait-countdown"
                      style={{ fontSize: 15, fontWeight: 800, color: "#F59E0B" }}
                    >
                      {fmtHms(status.lock.wait_remaining_secs)}
                    </span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                    Persists across app close &amp; shutdown ({status.lock.wait_progress_pct}% complete)
                  </div>
                </div>
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                {status.lock.have_auth && (
                  <button
                    type="button"
                    className="clay-btn clay-btn-soft"
                    style={{ padding: "6px 12px", fontSize: 11.5 }}
                    onClick={() => setPage("settings")}
                  >
                    Use Password
                  </button>
                )}
                <button
                  type="button"
                  className="clay-btn clay-btn-danger"
                  style={{ padding: "6px 12px", fontSize: 11.5 }}
                  data-testid="top-wait-cancel"
                  onClick={async () => {
                    const r = await api.cancelUnlock();
                    showToast(r.message, r.ok);
                    await refreshAll();
                  }}
                >
                  Cancel
                </button>
              </div>
            </div>
            <div className="top-wait-track">
              <div
                className="top-wait-fill"
                style={{ width: `${Math.max(2, status.lock.wait_progress_pct)}%` }}
              />
            </div>
          </div>
        )}

        {status?.lock.unlocked_for_action && (
          <div className="top-wait-bar unlocked" data-testid="top-unlocked-bar">
            <div className="top-wait-row">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <ShieldCheckIcon size={24} />
                <div>
                  <div style={{ fontSize: 13.5, fontWeight: 800, color: "#10B981" }}>
                    Protection Unlocked — Settings &amp; Uninstall Available
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }} className="tabular">
                    Window closes in {fmtHms(status.lock.unlock_window_remaining_secs)}
                  </div>
                </div>
              </div>

              <button
                type="button"
                className="clay-btn clay-btn-primary"
                style={{ padding: "7px 14px", fontSize: 12 }}
                data-testid="top-relock-now"
                onClick={async () => {
                  const r = await api.relockNow();
                  showToast(r.message, r.ok);
                  await refreshAll();
                }}
              >
                Re-Lock Now
              </button>
            </div>
          </div>
        )}

        <Header
          page={page}
          status={status}
          daemonOnline={daemonOnline}
          theme={theme}
          onThemeChange={setTheme}
          onTestAlert={async () => {
            const r = await api.testAlert();
            showToast(r.message, r.ok);
          }}
        />

        <main className="scroll-body">
          {page === "overview" && (
            <OverviewView
              status={status}
              analytics={analytics}
              daemonOnline={daemonOnline}
              onQuickAddRule={() => setPage("rules")}
              onInstallPrompt={() => setInstallOpen(true)}
            />
          )}
          {page === "analytics" && <AnalyticsView analytics={analytics} />}
          {page === "rules" && (
            <RulesView
              status={status}
              rulesData={rulesData}
              onRefresh={refreshAll}
              onRequireLock={handleRequireLock}
              onToast={showToast}
            />
          )}
          {page === "curfew" && (
            <CurfewLockView
              status={status}
              onRefresh={refreshAll}
              onRequireLock={handleRequireLock}
              onToast={showToast}
            />
          )}
          {page === "settings" && (
            <SettingsView
              status={status}
              theme={theme}
              onThemeChange={setTheme}
              onRefresh={refreshAll}
              onRequireLock={handleRequireLock}
              onToast={showToast}
              onOpenInstallModal={() => setInstallOpen(true)}
            />
          )}

          <AppFooter version={status?.version ?? "2.0.0"} />
        </main>
      </div>

      {page === "overview" && (
        <button
          type="button"
          className="clay-btn clay-btn-danger fab-btn"
          onClick={() => setPage("rules")}
        >
          + Quick Block Rule
        </button>
      )}

      {toast && (
        <div
          role="status"
          style={{
            position: "fixed",
            left: "50%",
            bottom: 24,
            transform: "translateX(-50%)",
            zIndex: 120,
            padding: "11px 20px",
            borderRadius: 999,
            background: toast.ok ? "var(--grad-primary)" : "var(--grad-danger)",
            color: "#FFFFFF",
            fontSize: 13,
            fontWeight: 700,
            boxShadow: "var(--card-shadow)",
          }}
        >
          {toast.msg}
        </div>
      )}

      <LockModal
        open={Boolean(lockAction)}
        actionLabel={lockAction?.label ?? ""}
        lock={status?.lock ?? DEFAULT_LOCK}
        errorMsg={lockError}
        busy={lockBusy}
        onClose={() => setLockAction(null)}
        onSubmitPassword={handleSubmitPassword}
        onRequestUnlock={handleRequestUnlock}
      />

      <InstallModal
        open={installOpen}
        onClose={() => setInstallOpen(false)}
        onDone={(msg, ok) => {
          showToast(msg, ok);
          refreshAll();
        }}
      />
    </div>
  );
};
