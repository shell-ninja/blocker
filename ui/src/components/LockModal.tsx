import React, { useState } from "react";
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
  if (!open) return null;

  const needsDelay = lock.mode !== "password";
  const needsPw = lock.mode !== "delay";
  const delayPct =
    lock.delay_secs > 0 ? Math.min(100, Math.round((lock.progress_secs / lock.delay_secs) * 100)) : 100;
  const radius = 34;
  const circ = 2 * Math.PI * radius;
  const dashOffset = circ - (circ * delayPct) / 100;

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
                stroke={lock.window_open ? "#10B981" : "#F59E0B"}
                strokeWidth="7"
                strokeLinecap="round"
                strokeDasharray={circ}
                strokeDashoffset={lock.window_open ? 0 : dashOffset}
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
                {lock.window_open ? "OPEN" : `${delayPct}%`}
              </text>
            </svg>
            <div style={{ flex: 1, fontSize: 12.5 }}>
              {lock.window_open ? (
                <>
                  <div style={{ fontWeight: 700, color: "#10B981" }}>Unlock Window Active</div>
                  <div style={{ color: "var(--text-secondary)", marginTop: 3 }} className="tabular">
                    Closes in {fmtSeconds(lock.remaining_window_secs)}
                  </div>
                </>
              ) : lock.pending ? (
                <>
                  <div style={{ fontWeight: 700, color: "#F59E0B" }}>Monotonic Countdown Running</div>
                  <div style={{ color: "var(--text-secondary)", marginTop: 3 }} className="tabular">
                    Opens in {fmtSeconds(lock.remaining_delay_secs)} (active daemon uptime only)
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

        {needsPw && (
          <div style={{ marginBottom: 14 }}>
            <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Unlock Password
            </label>
            <input
              type="password"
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
          {needsDelay && !lock.window_open && !lock.pending && (
            <button
              type="button"
              className="clay-btn clay-btn-primary"
              disabled={busy || (needsPw && password.length === 0)}
              onClick={() => onRequestUnlock(password)}
            >
              Start Unlock Countdown
            </button>
          )}
          {(!needsDelay || lock.window_open) && (
            <button
              type="button"
              className="clay-btn clay-btn-danger"
              disabled={busy || (needsPw && password.length === 0)}
              onClick={() => onSubmitPassword(password)}
            >
              Authorize &amp; Proceed
            </button>
          )}
        </div>
      </div>
    </div>
  );
};
