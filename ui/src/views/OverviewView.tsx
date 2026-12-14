import React, { useState } from "react";
import type { AnalyticsSnapshot, ChartRange, CheckResult, DaemonStatus } from "../types";
import { api } from "../api";
import { SplineChart } from "../components/SplineChart";
import {
  BrowserShieldIcon,
  CurfewMoonIcon,
  DnsGlobeIcon,
  FirewallFlameIcon,
  PadlockIcon,
  ShieldCheckIcon,
} from "../icons/ClayIcons";

interface OverviewViewProps {
  status: DaemonStatus | null;
  analytics: AnalyticsSnapshot | null;
  daemonOnline: boolean;
  onQuickAddRule: () => void;
  onInstallPrompt: () => void;
}

function formatUptime(secs: number): string {
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${secs % 60}s`;
}

function matrixIcon(id: string): React.ReactNode {
  switch (id) {
    case "dns":
      return <DnsGlobeIcon size={24} />;
    case "firewall":
      return <FirewallFlameIcon size={24} />;
    case "resolver":
      return <ShieldCheckIcon size={24} />;
    case "browser":
      return <BrowserShieldIcon size={24} />;
    case "timeguard":
      return <CurfewMoonIcon size={24} />;
    default:
      return <PadlockIcon size={24} />;
  }
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  status,
  analytics,
  daemonOnline,
  onQuickAddRule,
  onInstallPrompt,
}) => {
  const [range, setRange] = useState<ChartRange>("today");
  const [hostInput, setHostInput] = useState("");
  const [checkResult, setCheckResult] = useState<CheckResult | null>(null);
  const [checking, setChecking] = useState(false);

  const series =
    range === "today"
      ? analytics?.today_series ?? []
      : range === "weekly"
      ? analytics?.weekly_series ?? []
      : analytics?.monthly_series ?? [];

  async function handleCheck(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = hostInput.trim();
    if (!trimmed) return;
    setChecking(true);
    try {
      const resp = await api.checkHost(trimmed);
      if (resp.ok && resp.data?.kind === "Check") {
        setCheckResult(resp.data.value);
      }
    } finally {
      setChecking(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, paddingBottom: 70 }}>
      {!daemonOnline && (
        <div
          className="clay-card"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 16,
            borderColor: "rgba(244, 63, 94, 0.35)",
          }}
        >
          <div>
            <div style={{ fontWeight: 800, fontSize: 15 }}>System Service Not Reachable</div>
            <div style={{ fontSize: 13, color: "var(--text-secondary)", marginTop: 4 }}>
              Install or start <code>blocker-daemon</code> with elevated privileges to arm system-wide DNS and browser shields.
            </div>
          </div>
          <button type="button" className="clay-btn clay-btn-primary" onClick={onInstallPrompt}>
            Install / Start Service
          </button>
        </div>
      )}

      {/* Hero Status + Quick DNS Check */}
      <section className="clay-card">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 14,
            marginBottom: 16,
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
            <div className="squircle-badge" style={{ width: 54, height: 54, borderRadius: 18 }}>
              <ShieldCheckIcon size={34} />
            </div>
            <div>
              <div style={{ fontSize: 18, fontWeight: 800, letterSpacing: "-0.02em" }}>
                {status?.active ? "System Shield Protected" : "Protection Paused"}
              </div>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 3 }} className="tabular">
                Uptime {formatUptime(status?.uptime_secs ?? 0)} · {(status?.block_rules_count ?? 0).toLocaleString()} block rules ·{" "}
                {status?.allow_rules_count ?? 0} overrides
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: 10 }}>
            <button
              type="button"
              className="clay-btn clay-btn-danger"
              onClick={onQuickAddRule}
              data-testid="quick-block-btn"
            >
              + Quick Block Rule
            </button>
          </div>
        </div>

        <form onSubmit={handleCheck} style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
          <input
            className="clay-input"
            style={{ flex: "1 1 220px", minWidth: 0 }}
            placeholder="Quick DNS Check: test any domain (e.g. example.com, google.com)..."
            value={hostInput}
            onChange={(e) => setHostInput(e.target.value)}
            data-testid="dns-check-input"
          />
          <button
            type="submit"
            className="clay-btn clay-btn-primary"
            disabled={checking || !hostInput.trim()}
            style={{ flexShrink: 0 }}
            data-testid="dns-check-submit"
          >
            {checking ? "Checking..." : "DNS Check"}
          </button>
        </form>

        {checkResult && (
          <div
            className="clay-inset"
            data-testid="dns-check-result"
            style={{
              marginTop: 12,
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 12,
            }}
          >
            <div>
              <strong style={{ fontSize: 13.5 }}>{checkResult.host}</strong>
              <span style={{ fontSize: 12.5, color: "var(--text-secondary)", marginLeft: 10 }}>
                {checkResult.reason}
              </span>
            </div>
            <span
              className={`status-pill ${checkResult.blocked ? "offline" : "active"}`}
              style={{ flexShrink: 0 }}
            >
              {checkResult.blocked ? "BLOCKED" : "ALLOWED"}
            </span>
          </div>
        )}
      </section>

      {/* Traffic & Blocked Queries Spline Chart */}
      <section className="clay-card">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 12,
            marginBottom: 14,
          }}
        >
          <div>
            <h2 style={{ margin: 0, fontSize: 16, fontWeight: 800 }}>Traffic &amp; Blocked Queries</h2>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
              Hover points for peak blocked vs total resolution telemetry
            </div>
          </div>

          <div className="seg-pill" role="tablist" aria-label="Chart range">
            {(["today", "weekly", "monthly"] as ChartRange[]).map((r) => (
              <button
                key={r}
                type="button"
                className={`seg-btn ${range === r ? "active" : ""}`}
                onClick={() => setRange(r)}
              >
                {r === "today" ? "Today" : r === "weekly" ? "Weekly" : "Monthly"}
              </button>
            ))}
          </div>
        </div>

        <SplineChart data={series} height={205} showTotal />
      </section>

      {/* Protection Summary Pill */}
      <div className="summary-pill-bar tabular" data-testid="summary-pill">
        <span>
          <strong>{(analytics?.total_today ?? 0).toLocaleString()}</strong> queries today
        </span>
        <span>·</span>
        <span>
          <strong style={{ color: "#F43F5E" }}>{(analytics?.blocked_today ?? 0).toLocaleString()}</strong> blocked
        </span>
        <span>·</span>
        <span>
          <strong style={{ color: "#10B981" }}>{(analytics?.avg_latency_ms ?? 0).toFixed(2)}ms</strong> avg latency
        </span>
        <span>·</span>
        <span>
          <strong style={{ color: "#7C5CFA" }}>{(analytics?.cache_hit_rate_pct ?? 0).toFixed(1)}%</strong> cache hit
        </span>
      </div>

      {/* Tamper Matrix & System Health */}
      <section className="clay-card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
          <h2 style={{ margin: 0, fontSize: 16, fontWeight: 800 }}>System Tamper Matrix</h2>
          <span style={{ fontSize: 12, color: "var(--text-secondary)", fontWeight: 600 }}>
            Platform: {status?.platform?.toUpperCase() ?? "LINUX"}
          </span>
        </div>

        <div className="matrix-grid">
          {(status?.health_matrix ?? []).map((item) => (
            <div key={item.id} className="matrix-row">
              <div className="squircle-badge">{matrixIcon(item.id)}</div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 13.5, fontWeight: 700 }}>{item.label}</div>
                <div
                  style={{
                    fontSize: 11.5,
                    color: "var(--text-secondary)",
                    whiteSpace: "nowrap",
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                  }}
                >
                  {item.detail}
                </div>
              </div>
              <span
                style={{
                  width: 10,
                  height: 10,
                  borderRadius: "50%",
                  background: item.healthy ? "#10B981" : "#F43F5E",
                  boxShadow: item.healthy ? "0 0 10px rgba(16,185,129,0.6)" : "0 0 10px rgba(244,63,94,0.6)",
                  flexShrink: 0,
                }}
                title={item.healthy ? "Healthy" : "Attention needed"}
              />
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
