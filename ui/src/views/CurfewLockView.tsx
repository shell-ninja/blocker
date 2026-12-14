import React, { useEffect, useState } from "react";
import type { ConfigPatch, DaemonStatus } from "../types";
import { api } from "../api";
import { CurfewMoonIcon, PadlockIcon } from "../icons/ClayIcons";

interface CurfewLockViewProps {
  status: DaemonStatus | null;
  onRefresh: () => Promise<void>;
  onRequireLock: (
    label: string,
    run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>
  ) => void;
  onToast: (msg: string, ok?: boolean) => void;
}

function fmtSec(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}h ${m}m ${rem}s`;
  if (m > 0) return `${m}m ${rem}s`;
  return `${rem}s`;
}

export const CurfewLockView: React.FC<CurfewLockViewProps> = ({
  status,
  onRefresh,
  onRequireLock,
  onToast,
}) => {
  const curfew = status?.curfew;
  const lock = status?.lock;

  const [startHm, setStartHm] = useState(curfew?.start_hm ?? "01:00");
  const [endHm, setEndHm] = useState(curfew?.end_hm ?? "04:00");
  const [grace, setGrace] = useState(curfew?.boot_grace_sec ?? 15);

  useEffect(() => {
    if (curfew) {
      setStartHm(curfew.start_hm);
      setEndHm(curfew.end_hm);
      setGrace(curfew.boot_grace_sec);
    }
  }, [curfew?.start_hm, curfew?.end_hm, curfew?.boot_grace_sec]);

  function applyCurfewPatch(patch: ConfigPatch, label: string) {
    // Tightening protection: enabling & configuring curfew while OFF is instant; changing/disabling while ON requires Lock Ratchet
    const enablingFromOff = !curfew?.enabled && patch.curfew !== false;
    if (enablingFromOff) {
      api.updateConfig(patch).then(async (res) => {
        onToast(res.message, res.ok);
        if (res.ok) await onRefresh();
      });
      return;
    }
    onRequireLock(label, async (pw) => {
      const res = await api.updateConfig(patch, pw);
      if (res.ok) await onRefresh();
      return res;
    });
  }

  const delayPct =
    lock && lock.delay_secs > 0
      ? Math.min(100, Math.round((lock.progress_secs / lock.delay_secs) * 100))
      : 0;

  return (
    <div className="grid-2" style={{ paddingBottom: 40 }}>
      {/* Night Curfew Card */}
      <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="squircle-badge" style={{ width: 48, height: 48, borderRadius: 16 }}>
              <CurfewMoonIcon size={30} />
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>Night Curfew Auto-Shutdown</h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Staged desktop alerts at 30m, 15m, 5m &amp; 1m
              </div>
            </div>
          </div>

          <button
            type="button"
            className={`clay-switch ${curfew?.enabled ? "on" : ""}`}
            aria-label="Toggle Night Curfew"
            onClick={() =>
              applyCurfewPatch(
                { curfew: !curfew?.enabled },
                curfew?.enabled ? "Disable Night Curfew" : "Enable Night Curfew"
              )
            }
          >
            <span className="clay-switch-thumb" />
          </button>
        </div>

        <div className="clay-inset" style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
          <span>Window Status</span>
          <strong style={{ color: curfew?.in_window ? "#F43F5E" : "#10B981" }}>
            {curfew?.in_window
              ? "ACTIVE CURFEW WINDOW"
              : `Starts in ${fmtSec((curfew?.mins_until_start ?? 0) * 60)}`}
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
            Tamper Alert: System clock rollback was detected. Monotonic shutdown deadline remains locked.
          </div>
        )}

        <div className="grid-2">
          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Curfew Start (24h)
            </label>
            <input
              type="time"
              className="clay-input"
              value={startHm}
              onChange={(e) => setStartHm(e.target.value)}
            />
          </div>
          <div>
            <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Curfew End (24h)
            </label>
            <input
              type="time"
              className="clay-input"
              value={endHm}
              onChange={(e) => setEndHm(e.target.value)}
            />
          </div>
        </div>

        <div>
          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
            <span>Boot Grace Timer inside Curfew</span>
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
            onClick={() =>
              applyCurfewPatch(
                { curfew_start: startHm, curfew_end: endHm, curfew_boot_grace_sec: grace },
                "Update Night Curfew Schedule"
              )
            }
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
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
            <span style={{ color: "var(--text-secondary)" }}>Delay / Window</span>
            <strong className="tabular">
              {fmtSec(lock?.delay_secs ?? 86400)} / {fmtSec(lock?.window_secs ?? 1800)}
            </strong>
          </div>
          <div style={{ color: "var(--text-secondary)" }}>{lock?.description}</div>
        </div>

        {lock?.pending && (
          <div className="clay-inset">
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5, fontWeight: 700 }}>
              <span>{lock.window_open ? "Unlock Window Active" : "Unlock Countdown Progress"}</span>
              <span className="tabular">
                {lock.window_open
                  ? `Closes in ${fmtSec(lock.remaining_window_secs)}`
                  : `${delayPct}% · ${fmtSec(lock.remaining_delay_secs)} left`}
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
                  width: `${lock.window_open ? 100 : delayPct}%`,
                  height: "100%",
                  borderRadius: 999,
                  background: lock.window_open ? "var(--grad-success)" : "var(--grad-warning)",
                }}
              />
            </div>
          </div>
        )}

        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: "auto" }}>
          {!lock?.pending ? (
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
          ) : (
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
        </div>
      </section>
    </div>
  );
};
