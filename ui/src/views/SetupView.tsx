import React, { useMemo, useState } from "react";
import { api } from "../api";
import type { InstallState, ThemeMode } from "../types";
import { AppFooter } from "../components/AppFooter";
import { ClaySelect } from "../components/ClaySelect";
import {
  BrowserShieldIcon,
  DnsGlobeIcon,
  FirewallFlameIcon,
  MoonClayIcon,
  PadlockIcon,
  ShieldCheckIcon,
  SunClayIcon,
} from "../icons/ClayIcons";

interface SetupViewProps {
  installState: InstallState;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onComplete: () => Promise<void>;
}

const UPSTREAM_PRESETS = [
  { label: "Cloudflare for Families (1.1.1.3)", value: "1.1.1.3,1.0.0.3" },
  { label: "CleanBrowsing Adult Filter (185.228.168.10)", value: "185.228.168.10,185.228.169.11" },
  { label: "OpenDNS FamilyShield (208.67.222.123)", value: "208.67.222.123,208.67.220.123" },
  { label: "Custom", value: "custom" },
];

function generateReadablePassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export const SetupView: React.FC<SetupViewProps> = ({
  installState,
  theme,
  onThemeChange,
  onComplete,
}) => {
  // Explicit user permissions (required vs optional)
  const [permService, setPermService] = useState(true);
  const [permDns, setPermDns] = useState(true);
  const [permFirewall, setPermFirewall] = useState(true);
  const [permBrowser, setPermBrowser] = useState(true);
  const [permAutostart, setPermAutostart] = useState(true);

  // Lock Ratchet & Schedule (replaces terminal input)
  const [mode, setMode] = useState<"both" | "password" | "delay">("both");
  const [delayHours, setDelayHours] = useState(24);
  const [windowMinutes, setWindowMinutes] = useState(30);
  const [password, setPassword] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [generatedKey, setGeneratedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // Filtering & Curfew
  const [upstreamPreset, setUpstreamPreset] = useState(UPSTREAM_PRESETS[0].value);
  const [customUpstream, setCustomUpstream] = useState("1.1.1.3,1.0.0.3");
  const [redirectUrl, setRedirectUrl] = useState("local://blocked");

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const needsPassword = mode !== "delay";
  const needsDelay = mode !== "password";
  const requiredPermsGranted = permService && permDns && permFirewall;

  const passwordValid = useMemo(() => {
    if (!needsPassword) return true;
    if (password.length < 8) return false;
    if (/[\t\r\n]/.test(password)) return false;
    return password === confirmPw;
  }, [needsPassword, password, confirmPw]);

  const canSubmit = requiredPermsGranted && passwordValid && !busy;

  function handleGenerateKey() {
    const key = generateReadablePassword();
    setPassword(key);
    setConfirmPw(key);
    setShowPw(true);
    setGeneratedKey(key);
    setCopied(false);
  }

  async function handleCopyKey() {
    if (!generatedKey) return;
    try {
      await navigator.clipboard.writeText(generatedKey);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* ignore clipboard deny in headless preview */
    }
  }

  async function handleGrantAndInstall(e: React.FormEvent) {
    e.preventDefault();
    if (!requiredPermsGranted) {
      setErrorMsg("Please grant all required system permissions above to activate Blocker.");
      return;
    }
    if (!passwordValid) {
      setErrorMsg("Unlock password must be at least 8 characters and match confirmation.");
      return;
    }

    setBusy(true);
    setErrorMsg(null);
    try {
      const upstream = upstreamPreset === "custom" ? customUpstream : upstreamPreset;
      const resp = await api.installService({
        upgrade: false,
        mode,
        delay_hours: Math.max(1, delayHours),
        window_minutes: Math.max(1, windowMinutes),
        password: needsPassword ? password : undefined,
        random_password: false,
        curfew_start: "01:00",
        curfew_end: "04:00",
        enable_curfew: false,
        enable_firewall: permFirewall,
        enable_policies: permBrowser,
        enable_resolver: permDns,
        enable_autostart: permAutostart,
        upstream,
        redirect_url: redirectUrl,
      });

      if (!resp.ok) {
        setErrorMsg(resp.message || "Permission grant or service installation failed.");
        return;
      }
      await onComplete();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const platformLabel =
    installState.platform === "windows"
      ? "Windows (UAC + LocalSystem)"
      : installState.platform === "macos"
      ? "macOS"
      : "Linux (Polkit / systemd)";

  return (
    <div className="setup-shell" data-testid="setup-page">
      <header className="clay-header">
        <div className="header-left">
          <div className="squircle-badge" style={{ width: 42, height: 42, borderRadius: 14, padding: 4 }}>
            <img src="/blocker-icon.png" alt="Blocker" className="brand-logo" />
          </div>
          <div>
            <h1 className="header-title">Blocker First-Run Setup</h1>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", fontWeight: 600 }}>
              Review permissions and configure protection ({platformLabel})
            </div>
          </div>
        </div>

        <div className="header-actions">
          <span className="status-pill paused" data-testid="setup-badge">
            <span className="status-dot" />
            SETUP REQUIRED
          </span>
          <div className="theme-pill" role="group" aria-label="Theme switcher">
            <button
              type="button"
              className={`theme-opt ${theme === "light" ? "active" : ""}`}
              onClick={() => onThemeChange("light")}
              data-testid="theme-light"
            >
              <SunClayIcon size={15} />
              Light
            </button>
            <button
              type="button"
              className={`theme-opt ${theme === "dark" ? "active" : ""}`}
              onClick={() => onThemeChange("dark")}
              data-testid="theme-dark"
            >
              <MoonClayIcon size={15} />
              Dark
            </button>
          </div>
        </div>
      </header>

      <main className="scroll-body" style={{ paddingBottom: 24 }}>
        <form onSubmit={handleGrantAndInstall} style={{ display: "flex", flexDirection: "column", gap: 18 }}>
          {/* Step 1: Explicit System Permissions */}
          <section className="clay-card">
            <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 14 }}>
              <ShieldCheckIcon size={32} />
              <div>
                <h2 style={{ margin: 0, fontSize: 17, fontWeight: 800 }}>
                  1. Grant System Permissions
                </h2>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  Blocker operates silently in the background once authorized. Grant required permissions below to continue.
                </div>
              </div>
            </div>

            <div className="perm-list">
              <div className="perm-row clay-inset">
                <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 220px" }}>
                  <ShieldCheckIcon size={24} />
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                      Background System Service{" "}
                      <span className="req-tag">Required</span>
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      Prompts OS elevation ({installState.platform === "windows" ? "Windows UAC" : "pkexec"}) once to install the background protection service.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={permService}
                  className={`clay-switch ${permService ? "on" : ""}`}
                  onClick={() => setPermService((v) => !v)}
                  data-testid="perm-service"
                >
                  <span className="clay-switch-thumb" />
                </button>
              </div>

              <div className="perm-row clay-inset">
                <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 220px" }}>
                  <DnsGlobeIcon size={24} />
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                      Local DNS Proxy &amp; Resolver Pin (127.0.0.1:53){" "}
                      <span className="req-tag">Required</span>
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      Routes system DNS queries through Blocker's encrypted rule engine, SafeSearch rewriter, and DoH blocker.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={permDns}
                  className={`clay-switch ${permDns ? "on" : ""}`}
                  onClick={() => setPermDns((v) => !v)}
                  data-testid="perm-dns"
                >
                  <span className="clay-switch-thumb" />
                </button>
              </div>

              <div className="perm-row clay-inset">
                <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 220px" }}>
                  <FirewallFlameIcon size={24} />
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                      Outbound DNS Bypass Firewall{" "}
                      <span className="req-tag">Required</span>
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      Blocks outbound UDP/TCP port 53 &amp; 853 leaks via {installState.platform === "windows" ? "Windows Filtering Platform (WFP)" : "nftables"}.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={permFirewall}
                  className={`clay-switch ${permFirewall ? "on" : ""}`}
                  onClick={() => setPermFirewall((v) => !v)}
                  data-testid="perm-firewall"
                >
                  <span className="clay-switch-thumb" />
                </button>
              </div>

              <div className="perm-row clay-inset">
                <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 220px" }}>
                  <BrowserShieldIcon size={24} />
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                      Browser Enterprise Policies &amp; MV3 Shield
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      Disables browser DoH bypass and installs the MV3 Shield extension across Brave, Chrome, Edge, Chromium, and Firefox.
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={permBrowser}
                  className={`clay-switch ${permBrowser ? "on" : ""}`}
                  onClick={() => setPermBrowser((v) => !v)}
                >
                  <span className="clay-switch-thumb" />
                </button>
              </div>

              {installState.platform === "windows" && (
                <div className="perm-row clay-inset">
                  <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0, flex: "1 1 220px" }}>
                    <ShieldCheckIcon size={24} />
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 13.5 }}>
                        Start Control Center &amp; Tray at Sign-In
                      </div>
                      <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        Keeps tray badge and desktop alerts active after login.
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={permAutostart}
                    className={`clay-switch ${permAutostart ? "on" : ""}`}
                    onClick={() => setPermAutostart((v) => !v)}
                  >
                    <span className="clay-switch-thumb" />
                  </button>
                </div>
              )}
            </div>
          </section>

          {/* Step 2 & 3 side-by-side on wide screens */}
          <div className="grid-2">
            <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <PadlockIcon size={26} />
                <div>
                  <h2 style={{ margin: 0, fontSize: 16, fontWeight: 800 }}>
                    2. Lock Ratchet &amp; Key
                  </h2>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    Gates rule removal, whitelisting, and uninstallation
                  </div>
                </div>
              </div>

              <div className={needsDelay ? "grid-2" : undefined}>
                <div>
                  <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                    Lock Mode
                  </label>
                  <ClaySelect
                    value={mode}
                    onChange={(v) => setMode(v as "both" | "password" | "delay")}
                    testId="setup-mode"
                    ariaLabel="Lock Mode"
                    options={[
                      { value: "both", label: "Both (Password + Delay)" },
                      { value: "password", label: "Password Only" },
                      { value: "delay", label: "Delay Only" },
                    ]}
                  />
                </div>

                {needsDelay && (
                  <div>
                    <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                      Unlock Delay (hours)
                    </label>
                    <input
                      type="number"
                      min={1}
                      max={720}
                      className="clay-input"
                      value={delayHours}
                      onChange={(e) => setDelayHours(Number(e.target.value))}
                      data-testid="setup-delay-hours"
                    />
                  </div>
                )}
              </div>

              {needsDelay && (
                <div>
                  <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                    Unlock Window (minutes)
                  </label>
                  <input
                    type="number"
                    min={5}
                    max={240}
                    className="clay-input"
                    value={windowMinutes}
                    onChange={(e) => setWindowMinutes(Number(e.target.value))}
                    data-testid="setup-window-minutes"
                  />
                </div>
              )}

              {needsPassword && (
                <>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                    <label style={{ fontSize: 12, fontWeight: 700 }}>
                      Unlock Password (min 8 chars)
                    </label>
                    <div style={{ display: "flex", gap: 8 }}>
                      <button
                        type="button"
                        className="clay-btn clay-btn-soft"
                        style={{ padding: "5px 10px", fontSize: 11.5 }}
                        onClick={() => setShowPw((s) => !s)}
                      >
                        {showPw ? "Hide" : "Show"}
                      </button>
                      <button
                        type="button"
                        className="clay-btn clay-btn-soft"
                        style={{ padding: "5px 10px", fontSize: 11.5 }}
                        onClick={handleGenerateKey}
                        data-testid="setup-gen-key"
                      >
                        Generate Strong Key
                      </button>
                    </div>
                  </div>

                  <input
                    type={showPw ? "text" : "password"}
                    className="clay-input"
                    minLength={8}
                    required={needsPassword}
                    value={password}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setGeneratedKey(null);
                    }}
                    placeholder="Choose unlock password..."
                    data-testid="setup-password"
                  />

                  <input
                    type={showPw ? "text" : "password"}
                    className="clay-input"
                    minLength={8}
                    required={needsPassword}
                    value={confirmPw}
                    onChange={(e) => setConfirmPw(e.target.value)}
                    placeholder="Confirm unlock password..."
                    data-testid="setup-confirm-password"
                  />

                  {generatedKey && (
                    <div className="clay-inset" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                      <span style={{ fontSize: 12, fontWeight: 700, wordBreak: "break-all" }}>
                        Save key: <code>{generatedKey}</code>
                      </span>
                      <button
                        type="button"
                        className="clay-btn clay-btn-soft"
                        style={{ padding: "5px 10px", fontSize: 11.5, flexShrink: 0 }}
                        onClick={handleCopyKey}
                      >
                        {copied ? "Copied" : "Copy"}
                      </button>
                    </div>
                  )}

                  {password.length > 0 && !passwordValid && (
                    <div style={{ fontSize: 12, color: "#F43F5E", fontWeight: 700 }}>
                      {password.length < 8
                        ? "Password must be at least 8 characters."
                        : "Passwords do not match."}
                    </div>
                  )}
                </>
              )}
            </section>

            <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <DnsGlobeIcon size={26} />
                <div>
                  <h2 style={{ margin: 0, fontSize: 16, fontWeight: 800 }}>
                    3. DNS Filtering &amp; Redirect
                  </h2>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    Configure upstream family DNS (Night Curfew is available in its own section after setup)
                  </div>
                </div>
              </div>

              <div>
                <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                  Filtering Upstream DNS
                </label>
                <ClaySelect
                  value={upstreamPreset}
                  onChange={setUpstreamPreset}
                  testId="setup-upstream"
                  ariaLabel="Filtering Upstream DNS"
                  options={UPSTREAM_PRESETS}
                />
              </div>

              {upstreamPreset === "custom" && (
                <div>
                  <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                    Custom Upstreams (comma-separated)
                  </label>
                  <input
                    type="text"
                    className="clay-input"
                    value={customUpstream}
                    onChange={(e) => setCustomUpstream(e.target.value)}
                    placeholder="1.1.1.3,1.0.0.3"
                  />
                </div>
              )}

              <div>
                <label style={{ display: "block", fontSize: 12, fontWeight: 700, marginBottom: 4 }}>
                  Blocked Hit Redirect Target
                </label>
                <input
                  type="text"
                  className="clay-input"
                  value={redirectUrl}
                  onChange={(e) => setRedirectUrl(e.target.value)}
                  placeholder="local://blocked or https://..."
                />
              </div>

              <div className="clay-inset" style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.5 }}>
                You can enable and configure <strong>Night Curfew Auto-Shutdown</strong> anytime in the dedicated <strong>Curfew &amp; Lock</strong> section after entering the app.
              </div>
            </section>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="clay-card"
              style={{
                borderColor: "rgba(244, 63, 94, 0.45)",
                color: "#F43F5E",
                fontWeight: 700,
                fontSize: 13,
              }}
            >
              {errorMsg}
            </div>
          )}

          <div className="clay-card" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", fontWeight: 600 }}>
              {!requiredPermsGranted
                ? "Enable all three Required permissions to continue."
                : !passwordValid
                ? "Enter and confirm an unlock password (at least 8 characters)."
                : "Ready — click to elevate once and enter Blocker Control Center."}
            </div>
            <button
              type="submit"
              className="clay-btn clay-btn-primary"
              disabled={!canSubmit}
              data-testid="setup-submit"
              style={{ opacity: canSubmit ? 1 : 0.6 }}
            >
              {busy ? "Requesting Permission & Activating..." : "Grant Permissions & Activate Blocker"}
            </button>
          </div>
        </form>

        <AppFooter />
      </main>
    </div>
  );
};
