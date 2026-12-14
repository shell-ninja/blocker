import React, { useState } from "react";
import { api } from "../api";
import { ClaySelect } from "./ClaySelect";
import { ShieldCheckIcon } from "../icons/ClayIcons";

interface InstallModalProps {
  open: boolean;
  onClose: () => void;
  onDone: (msg: string, ok: boolean) => void;
}

export const InstallModal: React.FC<InstallModalProps> = ({ open, onClose, onDone }) => {
  const [upgrade, setUpgrade] = useState(false);
  const [mode, setMode] = useState("both");
  const [delayHours, setDelayHours] = useState(24);
  const [randomPw, setRandomPw] = useState(false);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const resp = await api.installService({
        upgrade,
        mode,
        delay_hours: delayHours,
        window_minutes: 30,
        password: randomPw || upgrade ? undefined : password,
        random_password: randomPw,
        curfew_start: "01:00",
        curfew_end: "04:00",
        enable_curfew: false,
        enable_firewall: true,
        enable_policies: true,
        enable_resolver: true,
        enable_autostart: true,
      });
      onDone(resp.message, resp.ok);
      if (resp.ok) onClose();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-overlay" role="dialog" aria-modal="true">
      <form className="modal-card" onSubmit={handleSubmit}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 14 }}>
          <div className="squircle-badge" style={{ width: 48, height: 48, borderRadius: 16 }}>
            <ShieldCheckIcon size={30} />
          </div>
          <div>
            <h3 style={{ margin: 0, fontSize: 18, fontWeight: 800 }}>Install / Repair System Service</h3>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Prompts OS elevation (pkexec / UAC) once to arm system protection
            </div>
          </div>
        </div>

        <div className="seg-pill" style={{ marginBottom: 14 }}>
          <button
            type="button"
            className={`seg-btn ${!upgrade ? "active" : ""}`}
            onClick={() => setUpgrade(false)}
          >
            Fresh Install
          </button>
          <button
            type="button"
            className={`seg-btn ${upgrade ? "active" : ""}`}
            onClick={() => setUpgrade(true)}
          >
            Upgrade / Repair
          </button>
        </div>

        {!upgrade && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12, marginBottom: 14 }}>
            <div className="grid-2">
              <div>
                <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                  Lock Mode
                </label>
                <ClaySelect
                  value={mode}
                  onChange={setMode}
                  ariaLabel="Lock Mode"
                  options={[
                    { value: "both", label: "Both (Password + Delay)" },
                    { value: "password", label: "Password Only" },
                    { value: "delay", label: "Delay Only" },
                  ]}
                />
              </div>
              <div>
                <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                  Delay (hours)
                </label>
                <input
                  type="number"
                  min={1}
                  max={720}
                  className="clay-input"
                  value={delayHours}
                  onChange={(e) => setDelayHours(Number(e.target.value))}
                />
              </div>
            </div>

            {mode !== "delay" && (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                  <label style={{ fontSize: 12, fontWeight: 700 }}>Unlock Password (min 8 chars)</label>
                  <label style={{ fontSize: 11.5, display: "flex", alignItems: "center", gap: 5 }}>
                    <input
                      type="checkbox"
                      checked={randomPw}
                      onChange={(e) => setRandomPw(e.target.checked)}
                    />
                    Generate Random
                  </label>
                </div>
                {!randomPw && (
                  <input
                    type="password"
                    className="clay-input"
                    minLength={8}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Choose strong unlock password..."
                  />
                )}
              </div>
            )}


          </div>
        )}

        <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
          <button type="button" className="clay-btn clay-btn-soft" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="clay-btn clay-btn-primary" disabled={busy}>
            {busy ? "Installing..." : upgrade ? "Upgrade & Arm" : "Install & Arm"}
          </button>
        </div>
      </form>
    </div>
  );
};
