import React, { useState } from "react";
import type { AnalyticsSnapshot, ChartRange } from "../types";
import { SplineChart } from "../components/SplineChart";
import {
  BrowserShieldIcon,
  DnsGlobeIcon,
  FirewallFlameIcon,
  ShieldCheckIcon,
} from "../icons/ClayIcons";

interface AnalyticsViewProps {
  analytics: AnalyticsSnapshot | null;
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({ analytics }) => {
  const [range, setRange] = useState<ChartRange>("weekly");
  const series =
    range === "today"
      ? analytics?.today_series ?? []
      : range === "weekly"
      ? analytics?.weekly_series ?? []
      : analytics?.monthly_series ?? [];

  const bd = analytics?.breakdown ?? {
    dns_blocks: 0,
    safesearch_rewrites: 0,
    browser_watchdog_kicks: 0,
    doh_blocked: 0,
    cache_hits: 0,
    forwarded: 0,
  };

  const totalActions = Math.max(
    1,
    bd.dns_blocks + bd.safesearch_rewrites + bd.browser_watchdog_kicks + bd.doh_blocked
  );

  const rows = [
    {
      label: "DNS Blocks",
      count: bd.dns_blocks,
      pct: Math.round((bd.dns_blocks / totalActions) * 100),
      color: "#F43F5E",
      icon: <ShieldCheckIcon size={24} />,
    },
    {
      label: "SafeSearch Rewrites",
      count: bd.safesearch_rewrites,
      pct: Math.round((bd.safesearch_rewrites / totalActions) * 100),
      color: "#38BDF8",
      icon: <DnsGlobeIcon size={24} />,
    },
    {
      label: "Browser Watchdog Kicks",
      count: bd.browser_watchdog_kicks,
      pct: Math.round((bd.browser_watchdog_kicks / totalActions) * 100),
      color: "#7C5CFA",
      icon: <BrowserShieldIcon size={24} />,
    },
    {
      label: "DoH / DoT Bypass Blocked",
      count: bd.doh_blocked,
      pct: Math.round((bd.doh_blocked / totalActions) * 100),
      color: "#F59E0B",
      icon: <FirewallFlameIcon size={24} />,
    },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, paddingBottom: 40 }}>
      <section className="clay-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 12,
            marginBottom: 14,
          }}
        >
          <div>
            <h2 style={{ margin: 0, fontSize: 17, fontWeight: 800 }}>Filter Activity Spline</h2>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
              Combined query resolution &amp; content-shield telemetry
            </div>
          </div>

          <div className="seg-pill">
            {(["today", "weekly", "monthly"] as ChartRange[]).map((r) => (
              <button
                key={r}
                type="button"
                className={`seg-btn ${range === r ? "active" : ""}`}
                onClick={() => setRange(r)}
              >
                {r === "today" ? "Daily" : r === "weekly" ? "Weekly" : "Monthly"}
              </button>
            ))}
          </div>
        </div>

        <SplineChart data={series} height={240} showTotal />
      </section>

      <div className="grid-2">
        <section className="clay-card">
          <h3 style={{ margin: "0 0 14px", fontSize: 15.5, fontWeight: 800 }}>Enforcement Breakdown</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {rows.map((r) => (
              <div key={r.label} className="clay-inset" style={{ display: "flex", alignItems: "center", gap: 12 }}>
                <div className="squircle-badge">{r.icon}</div>
                <div style={{ flex: 1 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 13, fontWeight: 700 }}>
                    <span>{r.label}</span>
                    <span className="tabular">
                      {r.count.toLocaleString()} ({r.pct}%)
                    </span>
                  </div>
                  <div
                    style={{
                      marginTop: 7,
                      height: 7,
                      borderRadius: 999,
                      background: "var(--card-bg)",
                      overflow: "hidden",
                    }}
                  >
                    <div
                      style={{
                        width: `${Math.max(r.pct, r.count > 0 ? 4 : 0)}%`,
                        height: "100%",
                        borderRadius: 999,
                        background: r.color,
                      }}
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="clay-card">
          <h3 style={{ margin: "0 0 14px", fontSize: 15.5, fontWeight: 800 }}>Recent Blocked Events</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {(analytics?.recent_events ?? []).length === 0 ? (
              <div className="clay-inset" style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                No blocked hits recorded yet in this session.
              </div>
            ) : (
              (analytics?.recent_events ?? []).slice(0, 8).map((ev, i) => (
                <div
                  key={`${ev.timestamp_unix}-${i}`}
                  className="clay-inset"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontSize: 13,
                        fontWeight: 700,
                        whiteSpace: "nowrap",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                      }}
                    >
                      {ev.host}
                    </div>
                    <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }} className="tabular">
                      {ev.time_label} · {ev.qtype} · {(ev.latency_us / 1000).toFixed(2)}ms
                    </div>
                  </div>
                  <span
                    className="status-pill offline"
                    style={{ fontSize: 10.5, padding: "4px 10px", textTransform: "uppercase" }}
                  >
                    {ev.action.replace("_", " ")}
                  </span>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
