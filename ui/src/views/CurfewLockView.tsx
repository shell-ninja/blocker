import React, { useEffect, useState } from "react";
import type { CurfewActionMode, CurfewPatch, DaemonStatus } from "../types";
import { api } from "../api";
import { CurfewMoonIcon, PadlockIcon, TimerClayIcon } from "../icons/ClayIcons";
import { ClaySelect } from "../components/ClaySelect";

interface CurfewLockViewProps {
  status: DaemonStatus | null;
  onRefresh: () => Promise<void>;
  onRequireLock: (
    label: string,
    run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>
  ) => void;
  onToast: (msg: string, ok?: boolean) => void;
}

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

function fmtSec(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

function fmtClockHms(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")}`;
}

function hmToMinutes(hm: string): number {
  const [hh, mm] = hm.split(":").map((x) => parseInt(x, 10));
  if (Number.isNaN(hh) || Number.isNaN(mm)) return 0;
  return Math.max(0, Math.min(23, hh)) * 60 + Math.max(0, Math.min(59, mm));
}

export const CurfewLockView: React.FC<CurfewLockViewProps> = ({
  status,
  onRefresh,
  onRequireLock,
  onToast,
}) => {
  const curfew = status?.curfew;
  const lock = status?.lock;

  // Countdown timer local controls + 1-second display ticker
  const [customHours, setCustomHours] = useState<number>(1);
  const [customMins, setCustomMins] = useState<number>(0);
  const [timerMode, setTimerMode] = useState<CurfewActionMode>(curfew?.action_mode ?? "Shutdown");
  const [liveRemainingSecs, setLiveRemainingSecs] = useState<number>(curfew?.timer_remaining_secs ?? 0);

  // Recurring daily schedule controls
  const [startHm, setStartHm] = useState(curfew?.start_hm ?? "01:00");
  const [endHm, setEndHm] = useState(curfew?.end_hm ?? "04:00");
  const [grace, setGrace] = useState(curfew?.boot_grace_sec ?? 45);
  const [daysMask, setDaysMask] = useState(curfew?.days_mask ?? 0x7f);
  const [schedMode, setSchedMode] = useState<CurfewActionMode>(curfew?.action_mode ?? "Shutdown");

  useEffect(() => {
    if (curfew) {
      setStartHm(curfew.start_hm);
      setEndHm(curfew.end_hm);
      setGrace(curfew.boot_grace_sec);
      setDaysMask(curfew.days_mask ?? 0x7f);
      setTimerMode(curfew.action_mode ?? "Shutdown");
      setSchedMode(curfew.action_mode ?? "Shutdown");
      setLiveRemainingSecs(curfew.timer_remaining_secs ?? 0);
    }
  }, [
    curfew?.start_hm,
    curfew?.end_hm,
    curfew?.boot_grace_sec,
    curfew?.days_mask,
    curfew?.action_mode,
    curfew?.timer_remaining_secs,
    curfew?.timer_active,
  ]);

  useEffect(() => {
    if (!curfew?.timer_active) return;
    const t = setInterval(() => {
      setLiveRemainingSecs((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(t);
  }, [curfew?.timer_active]);

  function scheduleNeedsLock(patch: CurfewPatch): boolean {
    if (patch.enabled === false && curfew?.enabled) return true;
    if (curfew?.enabled) {
      if (
        (patch.start_minute_of_day !== undefined &&
          patch.start_minute_of_day !== hmToMinutes(curfew.start_hm)) ||
        (patch.end_minute_of_day !== undefined &&
          patch.end_minute_of_day !== hmToMinutes(curfew.end_hm)) ||
        (patch.boot_grace_secs !== undefined && patch.boot_grace_secs !== curfew.boot_grace_sec)
      ) {
        return true;
      }
      if (patch.days_mask !== undefined && ((curfew.days_mask ?? 0x7f) & ~patch.days_mask) !== 0) {
        return true;
      }
      if (patch.action_mode === "LockAndCutNetwork" && curfew.action_mode === "Shutdown") {
        return true;
      }
    }
    return false;
  }

  function applyCurfewPatch(patch: CurfewPatch, requiresLock: boolean, label: string) {
    if (!requiresLock) {
      api.updateCurfew(patch).then(async (res) => {
        onToast(res.message, res.ok);
        if (res.ok) await onRefresh();
      });
      return;
    }
    onRequireLock(label, async (pw) => {
      const res = await api.updateCurfew(patch, pw);
      if (res.ok) await onRefresh();
      return res;
    });
  }

  function handleStartTimer(totalMins: number) {
    if (totalMins < 1) {
      onToast("Duration must be at least 1 minute", false);
      return;
    }
    const newSecs = totalMins * 60;
    const extendingActive = Boolean(curfew?.timer_active) && newSecs > (curfew?.timer_remaining_secs ?? 0);
    const looseningMode =
      Boolean(curfew?.timer_active || curfew?.enabled) &&
      curfew?.action_mode === "Shutdown" &&
      timerMode === "LockAndCutNetwork";

    applyCurfewPatch(
      { start_timer_mins: totalMins, action_mode: timerMode },
      extendingActive || looseningMode,
      extendingActive ? `Extend Curfew Timer to ${totalMins}m` : "Loosen Enforcement Mode"
    );
  }

  function toggleWeekday(dayIdx: number) {
    const bit = 1 << dayIdx;
    const next = (daysMask & bit) !== 0 ? daysMask & ~bit : daysMask | bit;
    if (next === 0) {
      onToast("At least one active day must remain selected", false);
      return;
    }
    setDaysMask(next);
  }

  const overnightWrap = hmToMinutes(endHm) <= hmToMinutes(startHm);
  const lockMode = lock?.mode ?? "both";
  const isPasswordOnly = lockMode === "password";
  const isUnlockWindowOpen = Boolean(lock?.window_open || lock?.unlocked_for_action);
  const isTimerPending = Boolean(!isPasswordOnly && (lock?.pending || lock?.wait_pending) && !isUnlockWindowOpen);
  const delayPct =
    lock && lock.delay_secs > 0
      ? Math.min(100, Math.round((lock.progress_secs / lock.delay_secs) * 100))
      : 0;
  const effectiveDelayPct = lock?.pending ? delayPct : lock?.wait_pending ? lock.wait_progress_pct : 0;
  const effectiveRemainingDelaySecs = lock?.pending
    ? lock.remaining_delay_secs
    : lock?.wait_remaining_secs ?? 0;
  const effectiveRemainingWindowSecs = lock?.window_open
    ? lock.remaining_window_secs
    : lock?.unlock_window_remaining_secs ?? 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, paddingBottom: 40 }}>
      {/* Quick Countdown Curfew Timer Card */}
      <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="squircle-badge" style={{ width: 48, height: 48, borderRadius: 16 }}>
              <TimerClayIcon size={28} />
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>PC Curfew Countdown Timer</h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Monotonic anti-tamper countdown with warnings at 5m &amp; 1m before trigger
              </div>
            </div>
          </div>

          <span className={`status-pill ${curfew?.timer_active ? "offline" : "active"}`}>
            <span className="status-dot" />
            {curfew?.timer_active ? "TIMER ARMED" : "STANDBY"}
          </span>
        </div>

        {curfew?.timer_active && (
          <div
            className="clay-inset"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 12,
              padding: "16px 18px",
            }}
          >
            <div>
              <div style={{ fontSize: 11.5, fontWeight: 700, color: "var(--text-secondary)" }}>
                TIME REMAINING ({curfew.action_mode === "Shutdown" ? "SHUTDOWN PC" : "LOCK & BLOCK NETWORK"})
              </div>
              <div
                className="tabular"
                data-testid="curfew-timer-remaining"
                style={{ fontSize: 28, fontWeight: 800, color: liveRemainingSecs <= 300 ? "#F43F5E" : "var(--text-primary)", marginTop: 2 }}
              >
                {fmtClockHms(liveRemainingSecs)}
              </div>
            </div>

            <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
              <button
                type="button"
                className="clay-btn clay-btn-danger"
                data-testid="cancel-curfew-timer"
                onClick={() =>
                  applyCurfewPatch(
                    { cancel_timer: true },
                    true,
                    "Cancel Active PC Curfew Countdown"
                  )
                }
              >
                Cancel Timer (Locked)
              </button>
            </div>
          </div>
        )}

        <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "flex-end" }}>
          <div>
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6 }}>Quick Presets</div>
            <div className="preset-pill-row">
              {[
                { label: "30m", mins: 30 },
                { label: "1h", mins: 60 },
                { label: "2h", mins: 120 },
              ].map((p) => (
                <button
                  key={p.mins}
                  type="button"
                  className="clay-btn clay-btn-soft"
                  style={{ padding: "8px 14px", fontSize: 12.5 }}
                  data-testid={`preset-${p.label}`}
                  onClick={() => {
                    setCustomHours(Math.floor(p.mins / 60));
                    setCustomMins(p.mins % 60);
                    handleStartTimer(p.mins);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: "flex", gap: 10 }}>
            <div style={{ width: 92 }}>
              <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>Hours</label>
              <input
                type="number"
                min={0}
                max={24}
                className="clay-input tabular"
                value={customHours}
                onChange={(e) => setCustomHours(Math.max(0, Math.min(24, Number(e.target.value) || 0)))}
              />
            </div>
            <div style={{ width: 92 }}>
              <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>Minutes</label>
              <input
                type="number"
                min={0}
                max={59}
                className="clay-input tabular"
                value={customMins}
                onChange={(e) => setCustomMins(Math.max(0, Math.min(59, Number(e.target.value) || 0)))}
              />
            </div>
          </div>

          <div style={{ minWidth: 210, flex: 1 }}>
            <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Curfew Trigger Action
            </label>
            <ClaySelect
              value={timerMode}
              ariaLabel="Curfew trigger action"
              testId="curfew-action-mode"
              options={[
                { value: "Shutdown", label: "Shutdown PC" },
                { value: "LockAndCutNetwork", label: "Lock & Block Network" },
              ]}
              onChange={(v) => setTimerMode(v as CurfewActionMode)}
            />
          </div>

          <button
            type="button"
            className="clay-btn clay-btn-primary"
            data-testid="start-curfew-timer"
            onClick={() => handleStartTimer(customHours * 60 + customMins)}
          >
            {curfew?.timer_active ? "Update / Tighten Timer" : "Start Curfew Timer"}
          </button>
        </div>
      </section>

      <div className="grid-2">
        {/* Recurring Daily Curfew Schedule Card */}
        <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
              <div className="squircle-badge" style={{ width: 48, height: 48, borderRadius: 16 }}>
                <CurfewMoonIcon size={30} />
              </div>
              <div>
                <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>Recurring Daily Schedule</h2>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  Staged desktop alerts at 30m, 15m, 5m &amp; 1m
                </div>
              </div>
            </div>

            <button
              type="button"
              className={`clay-switch ${curfew?.enabled ? "on" : ""}`}
              aria-label="Toggle Recurring PC Curfew"
              data-testid="toggle-recurring-curfew"
              onClick={() => {
                const nextEnabled = !curfew?.enabled;
                applyCurfewPatch(
                  { enabled: nextEnabled },
                  !nextEnabled,
                  nextEnabled ? "Enable Recurring PC Curfew" : "Disable Recurring PC Curfew"
                );
              }}
            >
              <span className="clay-switch-thumb" />
            </button>
          </div>

          <div className="clay-inset" style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
            <span>Schedule Status</span>
            <strong style={{ color: curfew?.in_window ? "#F43F5E" : "#10B981" }} className="tabular">
              {curfew?.in_window
                ? `ACTIVE CURFEW WINDOW${
                    curfew.shutdown_pending_secs !== null ? ` (${curfew.shutdown_pending_secs}s)` : ""
                  }`
                : curfew?.enabled
                ? `Starts in ${fmtSec((curfew?.mins_until_start ?? 0) * 60)}`
                : "Schedule disabled"}
            </strong>
          </div>

          {curfew?.rollback_detected && (
            <div
              style={{
                padding: "10px 14px",
                borderRadius: 16,
                background: "rgba(244, 63, 94, 0.14)",
                color: "#FB7185",
                fontSize: 12.5,
                fontWeight: 700,
              }}
            >
              Tamper Alert: System clock rollback was detected. Monotonic curfew deadline remains locked.
            </div>
          )}

          <div className="grid-2">
            <div>
              <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
                Curfew Start (24h)
              </label>
              <input
                type="time"
                className="clay-input tabular"
                value={startHm}
                onChange={(e) => setStartHm(e.target.value)}
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
                Curfew End (24h){overnightWrap ? " · Overnight" : ""}
              </label>
              <input
                type="time"
                className="clay-input tabular"
                value={endHm}
                onChange={(e) => setEndHm(e.target.value)}
              />
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 8 }}>Active Days</div>
            <div className="day-pill-row">
              {WEEKDAYS.map((day, idx) => {
                const active = (daysMask & (1 << idx)) !== 0;
                return (
                  <button
                    key={day}
                    type="button"
                    className={`day-pill ${active ? "active" : ""}`}
                    onClick={() => toggleWeekday(idx)}
                  >
                    {day}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Schedule Action Mode
            </label>
            <ClaySelect
              value={schedMode}
              ariaLabel="Recurring curfew action mode"
              options={[
                { value: "Shutdown", label: "Shutdown PC" },
                { value: "LockAndCutNetwork", label: "Lock & Block Network" },
              ]}
              onChange={(v) => setSchedMode(v as CurfewActionMode)}
            />
          </div>

          <div>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              <span>Boot-During-Curfew Grace Window</span>
              <span className="tabular">{grace}s</span>
            </div>
            <input
              type="range"
              min={5}
              max={120}
              value={grace}
              onChange={(e) => setGrace(Number(e.target.value))}
              style={{ width: "100%", accentColor: "#7C5CFA" }}
            />
          </div>

          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: "auto" }}>
            <button
              type="button"
              className="clay-btn clay-btn-primary"
              onClick={() => {
                const patch: CurfewPatch = {
                  start_minute_of_day: hmToMinutes(startHm),
                  end_minute_of_day: hmToMinutes(endHm),
                  days_mask: daysMask,
                  boot_grace_secs: grace,
                  action_mode: schedMode,
                };
                applyCurfewPatch(
                  patch,
                  scheduleNeedsLock(patch),
                  "Update Recurring PC Curfew Schedule"
                );
              }}
            >
              Save Curfew Schedule
            </button>
            <button
              type="button"
              className="clay-btn clay-btn-soft"
              onClick={async () => {
                const r = await api.testAlert();
                onToast(r.message, r.ok);
              }}
            >
              Test Desktop Alert
            </button>
          </div>
        </section>

        {/* Security Lock Ratchet Card */}
        <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="squircle-badge" style={{ width: 48, height: 48, borderRadius: 16 }}>
              <PadlockIcon size={30} />
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>Security Lock Ratchet</h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Monotonic active-uptime countdown + PBKDF2-HMAC-SHA256
              </div>
            </div>
          </div>

          <div className="clay-inset" style={{ fontSize: 12.5, lineHeight: 1.55 }}>
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
              <span style={{ color: "var(--text-secondary)" }}>Lock Mode</span>
              <strong style={{ textTransform: "uppercase" }}>{lock?.mode ?? "BOTH"}</strong>
            </div>
            {!isPasswordOnly && (
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                <span style={{ color: "var(--text-secondary)" }}>Delay / Window</span>
                <strong className="tabular">
                  {fmtSec(lock?.delay_secs ?? 86400)} / {fmtSec(lock?.window_secs ?? 1800)}
                </strong>
              </div>
            )}
            <div style={{ color: "var(--text-secondary)" }}>{lock?.description}</div>
          </div>

          {!isPasswordOnly && (isTimerPending || isUnlockWindowOpen) && (
            <div className="clay-inset">
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5, fontWeight: 700 }}>
                <span>{isUnlockWindowOpen ? "Unlock Window Active" : "Unlock Countdown Progress"}</span>
                <span className="tabular">
                  {isUnlockWindowOpen
                    ? `Closes in ${fmtSec(effectiveRemainingWindowSecs)}`
                    : `${effectiveDelayPct}% · ${fmtSec(effectiveRemainingDelaySecs)} left`}
                </span>
              </div>
              <div
                style={{
                  marginTop: 8,
                  height: 10,
                  borderRadius: 999,
                  background: "var(--card-bg)",
                  overflow: "hidden",
                }}
              >
                <div
                  style={{
                    width: `${isUnlockWindowOpen ? 100 : effectiveDelayPct}%`,
                    height: "100%",
                    borderRadius: 999,
                    background: isUnlockWindowOpen ? "var(--grad-success)" : "var(--grad-warning)",
                  }}
                />
              </div>
            </div>
          )}

          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: "auto" }}>
            {!isPasswordOnly && !isTimerPending && !isUnlockWindowOpen && (
              <button
                type="button"
                className="clay-btn clay-btn-primary"
                onClick={() =>
                  onRequireLock("Request Delayed Unlock", async (pw) => {
                    const r = await api.requestUnlock(pw);
                    if (r.ok) await onRefresh();
                    return r;
                  })
                }
              >
                Request Unlock
              </button>
            )}

            {!isPasswordOnly && isTimerPending && (
              <button
                type="button"
                className="clay-btn clay-btn-soft"
                onClick={async () => {
                  const r = await api.cancelUnlock();
                  onToast(r.message, r.ok);
                  await onRefresh();
                }}
              >
                Cancel Unlock
              </button>
            )}

            {(isPasswordOnly || isUnlockWindowOpen) && (
              <button
                type="button"
                className="clay-btn clay-btn-danger"
                onClick={() =>
                  onRequireLock("Stop Protection Daemon", async (pw) => {
                    const r = await api.stopDaemon(pw, false);
                    if (r.ok) await onRefresh();
                    return r;
                  })
                }
              >
                Stop Daemon
              </button>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
