import React, { useState } from "react";
import type { ConfigPatch, DaemonStatus, ThemeMode } from "../types";
import { api } from "../api";
import { BrowserShieldIcon, DnsGlobeIcon, SettingsGearIcon } from "../icons/ClayIcons";

interface SettingsViewProps {
  status: DaemonStatus | null;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onRefresh: () => Promise<void>;
  onRequireLock: (
    label: string,
    run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>
  ) => void;
  onToast: (msg: string, ok?: boolean) => void;
  onOpenInstallModal: () => void;
}

const UPSTREAM_PRESETS = [
  { label: "Cloudflare Families", ips: ["1.1.1.3", "1.0.0.3"] },
  { label: "CleanBrowsing Adult", ips: ["185.228.168.10", "185.228.169.11"] },
  { label: "OpenDNS FamilyShield", ips: ["208.67.222.123", "208.67.220.123"] },
];

export const SettingsView: React.FC<SettingsViewProps> = ({
  status,
  theme,
  onThemeChange,
  onRefresh,
  onRequireLock,
  onToast,
  onOpenInstallModal,
}) => {
  const [customUpstream, setCustomUpstream] = useState(
    status?.upstreams.map((u) => u.replace(":53", "")).join(", ") ?? "1.1.1.3, 1.0.0.3"
  );
  const [redirectUrl, setRedirectUrl] = useState(status?.redirect_url ?? "local://blocked");
  const [diagText, setDiagText] = useState<string | null>(null);

  function applySetting(patch: ConfigPatch, isLoosening: boolean, label: string) {
    if (!isLoosening) {
      api.updateConfig(patch).then(async (r) => {
        onToast(r.message, r.ok);
        if (r.ok) await onRefresh();
      });
      return;
    }
    onRequireLock(label, async (pw) => {
      const r = await api.updateConfig(patch, pw);
      if (r.ok) await onRefresh();
      return r;
    });
  }

  const shields: {
    key: keyof ConfigPatch;
    label: string;
    desc: string;
    val: boolean;
  }[] = [
    {
      key: "safesearch",
      label: "SafeSearch Enforcement",
      desc: "Rewrite Google, Bing, DuckDuckGo, and Pixabay to strict VIPs",
      val: Boolean(status?.safesearch_enabled),
    },
    {
      key: "block_doh",
      label: "Block DoH / DoT Bypass",
      desc: "Sinkhole encrypted DNS providers and Firefox DoH canary",
      val: Boolean(status?.block_doh_enabled),
    },
    {
      key: "firewall",
      label: "OS DNS Firewall / WFP",
      desc: "Drop non-daemon outbound ports 53 & 853 across all interfaces",
      val: Boolean(status?.firewall_enabled),
    },
    {
      key: "takeover_resolver",
      label: "Resolver Pinning",
      desc: "Lock system resolver (/etc/resolv.conf / Adapter DNS) to 127.0.0.1",
      val: Boolean(status?.resolver_takeover_enabled),
    },
    {
      key: "browser_policies",
      label: "Enterprise Browser Policies",
      desc: "Force-install WebExtension & lock Incognito/DoH settings",
      val: Boolean(status?.browser_policies_enabled),
    },
    {
      key: "block_instagram_explore",
      label: "Instagram Explore Shield",
      desc: "Block Explore & search discovery while preserving feed & DMs",
      val: Boolean(status?.ig_explore_blocked),
    },
    {
      key: "block_reddit_nsfw",
      label: "Reddit Mature Content Guard",
      desc: "Lock over18 preferences OFF and strip adult search results",
      val: Boolean(status?.reddit_nsfw_blocked),
    },
    {
      key: "hide_rules",
      label: "Hide Rules While Locked",
      desc: "Require Lock Ratchet authorization before viewing block rules",
      val: Boolean(status?.hide_rules),
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, paddingBottom: 40 }}>
      <div className="grid-2">
        {/* Appearance & Upstream DNS */}
        <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="squircle-badge">
              <DnsGlobeIcon size={26} />
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 16, fontWeight: 800 }}>DNS Upstreams &amp; Theme</h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                Choose filtering DNS upstream &amp; Claymorphism surface theme
              </div>
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6 }}>Appearance Mode</div>
            <div className="seg-pill">
              {(["light", "dark", "system"] as ThemeMode[]).map((m) => (
                <button
                  key={m}
                  type="button"
                  className={`seg-btn ${theme === m ? "active" : ""}`}
                  onClick={() => onThemeChange(m)}
                >
                  {m.charAt(0).toUpperCase() + m.slice(1)}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6 }}>Upstream Presets</div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 10 }}>
              {UPSTREAM_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  className="clay-btn clay-btn-soft"
                  style={{ fontSize: 12, padding: "7px 12px" }}
                  onClick={() => setCustomUpstream(p.ips.join(", "))}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <input
                className="clay-input"
                value={customUpstream}
                onChange={(e) => setCustomUpstream(e.target.value)}
                placeholder="1.1.1.3, 1.0.0.3"
              />
              <button
                type="button"
                className="clay-btn clay-btn-primary"
                onClick={() => {
                  const list = customUpstream
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean);
                  applySetting({ upstreams: list }, true, "Change Upstream DNS Resolvers");
                }}
              >
                Save
              </button>
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12, fontWeight: 700, marginBottom: 6 }}>
              Blocked Landing Redirect URL (use <code>local://blocked</code> for built-in Clay page)
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <input
                className="clay-input"
                value={redirectUrl}
                onChange={(e) => setRedirectUrl(e.target.value)}
              />
              <button
                type="button"
                className="clay-btn clay-btn-primary"
                onClick={() =>
                  applySetting({ redirect_url: redirectUrl.trim() }, true, "Change Redirect URL")
                }
              >
                Save
              </button>
            </div>
          </div>
        </section>

        {/* Browser Policy & Service Integration */}
        <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="squircle-badge">
              <BrowserShieldIcon size={26} />
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 16, fontWeight: 800 }}>Browser Shield &amp; Service</h2>
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                MV3 Extension CRX/XPI &amp; System Service Maintenance
              </div>
            </div>
          </div>

          <div className="clay-inset" style={{ fontSize: 12.5, lineHeight: 1.6 }}>
            <div>
              <strong>Extension ID:</strong>{" "}
              <code style={{ fontSize: 11.5 }}>{status?.shield_ext_id || "Pending pack"}</code>
            </div>
            <div>
              <strong>Local CRX Server:</strong>{" "}
              {status?.crx_server_active ? "Active on 127.0.0.1:19288" : "Inactive"}
            </div>
          </div>

          <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
            <button
              type="button"
              className="clay-btn clay-btn-soft"
              onClick={async () => {
                const r = await api.refreshPolicies();
                onToast(r.message, r.ok);
              }}
            >
              Sync Browser Policies
            </button>
            <button
              type="button"
              className="clay-btn clay-btn-soft"
              onClick={async () => {
                const r = await api.clearBrowserCache();
                onToast(r.message, r.ok);
              }}
            >
              Refresh Browser CRX Cache
            </button>
            <button
              type="button"
              className="clay-btn clay-btn-primary"
              onClick={onOpenInstallModal}
            >
              Install / Repair System Service
            </button>
            <button
              type="button"
              className="clay-btn clay-btn-soft"
              onClick={async () => {
                const r = await api.exportDiagnostics();
                if (r.ok && r.data?.kind === "Diagnostics") {
                  setDiagText(r.data.value);
                  onToast("Diagnostics snapshot generated", true);
                } else {
                  onToast(r.message, false);
                }
              }}
            >
              Export Diagnostics
            </button>
          </div>

          {diagText && (
            <textarea
              className="clay-input"
              rows={5}
              readOnly
              value={diagText}
              style={{ fontSize: 11, fontFamily: "monospace" }}
            />
          )}
        </section>
      </div>

      {/* Shield Toggles Grid */}
      <section className="clay-card">
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
          <SettingsGearIcon size={22} />
          <h3 style={{ margin: 0, fontSize: 15.5, fontWeight: 800 }}>Protection Shields</h3>
        </div>
        <div className="matrix-grid">
          {shields.map((s) => (
            <div key={String(s.key)} className="matrix-row" style={{ justifyContent: "space-between" }}>
              <div>
                <div style={{ fontSize: 13.5, fontWeight: 700 }}>{s.label}</div>
                <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginTop: 2 }}>{s.desc}</div>
              </div>
              <button
                type="button"
                className={`clay-switch ${s.val ? "on" : ""}`}
                onClick={() =>
                  applySetting(
                    { [s.key]: !s.val } as ConfigPatch,
                    s.val, // Turning OFF a shield loosens protection -> gated by Lock Ratchet
                    `${s.val ? "Disable" : "Enable"} ${s.label}`
                  )
                }
                aria-label={s.label}
              >
                <span className="clay-switch-thumb" />
              </button>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
