import React, { useEffect, useState } from "react";
import type { LockSnapshot } from "../types";
import { PadlockIcon } from "../icons/ClayIcons";

interface LockModalProps {
  open: boolean;
  actionLabel: string;
  lock: LockSnapshot;
  errorMsg: string | null;
  busy: boolean;
  onClose: () => void;
  onSubmitPassword: (pw: string) => void;
  onRequestUnlock: (pw: string) => void;
}

function fmtSeconds(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
}

export const LockModal: React.FC<LockModalProps> = ({
  open,
  actionLabel,
  lock,
  errorMsg,
  busy,
  onClose,
  onSubmitPassword,
  onRequestUnlock,
}) => {
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);

  useEffect(() => {
    if (!open) {
      setPassword("");
      setShowPw(false);
    }
  }, [open]);

  if (!open) return null;

  const needsDelay = lock.mode !== "password";
  const needsPw = lock.mode !== "delay";
  const isWindowOpen = Boolean(lock.window_open || lock.unlocked_for_action);
  const isTimerPending = Boolean((lock.pending || lock.wait_pending) && !isWindowOpen);
  const canAuthorizeProceed = !needsDelay || isWindowOpen;
  const canStartCountdown = needsDelay && !isWindowOpen && !isTimerPending;

  const delayPct =
    lock.pending && lock.delay_secs > 0
      ? Math.min(100, Math.round((lock.progress_secs / lock.delay_secs) * 100))
      : lock.wait_pending
      ? lock.wait_progress_pct
      : lock.delay_secs === 0
      ? 100
      : 0;
  const remainingDelaySecs = lock.pending ? lock.remaining_delay_secs : lock.wait_remaining_secs;
  const remainingWindowSecs = lock.window_open
    ? lock.remaining_window_secs
    : lock.unlock_window_remaining_secs;
  const radius = 34;
  const circ = 2 * Math.PI * radius;
  const dashOffset = circ - (circ * delayPct) / 100;

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (busy || (needsPw && !password)) return;
    if (canAuthorizeProceed) {
      onSubmitPassword(password);
    } else if (canStartCountdown) {
      onRequestUnlock(password);
    }
  }

  return (
    <div className="modal-overlay" role="dialog" aria-modal="true">
      <div className="modal-card">
        <div style={{ display: "flex", alignItems: "center", gap: 14, marginBottom: 14 }}>
          <div className="squircle-badge" style={{ width: 52, height: 52, borderRadius: 18 }}>
            <PadlockIcon size={32} />
          </div>
          <div>
            <h3 style={{ margin: 0, fontSize: 18, fontWeight: 800 }}>Lock Ratchet Authorization</h3>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
              Action: <strong>{actionLabel}</strong>
            </div>
          </div>
        </div>

        <div className="clay-inset" style={{ marginBottom: 16, fontSize: 12.5, lineHeight: 1.5 }}>
          <div style={{ fontWeight: 700, marginBottom: 4 }}>
            Lock Mode: <span style={{ textTransform: "capitalize" }}>{lock.mode}</span>
          </div>
          <div style={{ color: "var(--text-secondary)" }}>{lock.description}</div>
        </div>

        {needsDelay && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 16,
              padding: "12px 14px",
              borderRadius: 20,
              background: "var(--card-surface)",
              boxShadow: "var(--tile-shadow)",
              marginBottom: 16,
            }}
          >
            <svg width="82" height="82" viewBox="0 0 82 82">
              <circle cx="41" cy="41" r={radius} fill="none" stroke="var(--inset-bg)" strokeWidth="7" />
              <circle
                cx="41"
                cy="41"
                r={radius}
                fill="none"
                stroke={isWindowOpen ? "#10B981" : "#F59E0B"}
                strokeWidth="7"
                strokeLinecap="round"
                strokeDasharray={circ}
                strokeDashoffset={isWindowOpen ? 0 : dashOffset}
                transform="rotate(-90 41 41)"
              />
              <text
                x="41"
                y="45"
                textAnchor="middle"
                fontSize="13"
                fontWeight="800"
                fill="var(--text-primary)"
              >
                {isWindowOpen ? "OPEN" : `${delayPct}%`}
              </text>
            </svg>
            <div style={{ flex: 1, fontSize: 12.5 }}>
              {isWindowOpen ? (
                <>
                  <div style={{ fontWeight: 700, color: "#10B981" }}>Unlock Window Active</div>
                  <div style={{ color: "var(--text-secondary)", marginTop: 3 }} className="tabular">
                    Closes in {fmtSeconds(remainingWindowSecs)}
                  </div>
                </>
              ) : isTimerPending ? (
                <>
                  <div style={{ fontWeight: 700, color: "#F59E0B" }}>Monotonic Countdown Running</div>
                  <div style={{ color: "var(--text-secondary)", marginTop: 3 }} className="tabular">
                    Opens in {fmtSeconds(remainingDelaySecs)} (persists across shutdown)
                  </div>
                </>
              ) : (
                <>
                  <div style={{ fontWeight: 700 }}>Delay Period Required</div>
                  <div style={{ color: "var(--text-secondary)", marginTop: 3 }}>
                    Start the {fmtSeconds(lock.delay_secs)} countdown before loosening protection.
                  </div>
                </>
              )}
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          {needsPw && (
            <div style={{ marginBottom: 14 }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: 6,
                }}
              >
                <label style={{ fontSize: 12, fontWeight: 700 }}>Unlock Password</label>
                <button
                  type="button"
                  className="clay-btn clay-btn-soft"
                  style={{ padding: "4px 10px", fontSize: 11 }}
                  onClick={() => setShowPw((v) => !v)}
                >
                  {showPw ? "Hide" : "Show"}
                </button>
              </div>
              <input
                type={showPw ? "text" : "password"}
                className="clay-input"
                placeholder="Enter unlock password..."
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoFocus
              />
            </div>
          )}

          {errorMsg && (
            <div
              style={{
                marginBottom: 14,
                padding: "10px 14px",
                borderRadius: 14,
                background: "rgba(244, 63, 94, 0.14)",
                color: "#FB7185",
                fontSize: 12.5,
                fontWeight: 600,
              }}
            >
              {errorMsg}
            </div>
          )}

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, flexWrap: "wrap" }}>
            <button type="button" className="clay-btn clay-btn-soft" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            {canStartCountdown && (
              <button
                type="submit"
                className="clay-btn clay-btn-primary"
                disabled={busy || (needsPw && !password)}
              >
                Start Unlock Countdown
              </button>
            )}
            {canAuthorizeProceed && (
              <button
                type="submit"
                className="clay-btn clay-btn-danger"
                disabled={busy || (needsPw && !password)}
              >
                Authorize &amp; Proceed
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
};
