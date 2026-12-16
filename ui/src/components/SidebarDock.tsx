import React from "react";
import type { DaemonStatus, NavPage } from "../types";
import {
  AnalyticsChartIcon,
  CurfewMoonIcon,
  CustomIcon,
  PadlockIcon,
  SettingsGearIcon,
  ShieldCheckIcon,
} from "../icons/ClayIcons";

interface SidebarDockProps {
  page: NavPage;
  onSelect: (p: NavPage) => void;
  status: DaemonStatus | null;
}

const ITEMS: { id: NavPage; label: string; renderIcon: (size: number) => React.ReactNode }[] = [
  { id: "overview", label: "Overview", renderIcon: (s) => <ShieldCheckIcon size={s} /> },
  { id: "analytics", label: "Analytics", renderIcon: (s) => <AnalyticsChartIcon size={s} /> },
  { id: "rules", label: "Rules & Shield", renderIcon: (s) => <CustomIcon size={s} /> },
  { id: "curfew", label: "Curfew & Lock", renderIcon: (s) => <CurfewMoonIcon size={s} /> },
  { id: "settings", label: "Settings", renderIcon: (s) => <SettingsGearIcon size={s} /> },
];

export const SidebarDock: React.FC<SidebarDockProps> = ({ page, onSelect, status }) => {
  return (
    <aside className="clay-sidebar">
      <div className="sidebar-top">
        <div className="brand-row">
          <div className="squircle-badge" style={{ width: 46, height: 46, borderRadius: 16, padding: 4 }}>
            <img src="/blocker-icon.png" alt="Blocker" className="brand-logo" />
          </div>
          <div>
            <div className="brand-title">Blocker</div>
            <div className="brand-sub">v{status?.version ?? "2.0.0"} · Rust Shield</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Primary Navigation">
          {ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${page === item.id ? "active" : ""}`}
              onClick={() => onSelect(item.id)}
              data-testid={`nav-${item.id}`}
            >
              {item.renderIcon(22)}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>
      </div>

      <div className="sidebar-footer">
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <PadlockIcon size={20} />
          <span style={{ fontSize: 12, fontWeight: 700 }}>
            Lock: {status?.lock.mode?.toUpperCase() ?? "BOTH"}
          </span>
        </div>
        <div style={{ fontSize: 11.5, color: "var(--text-secondary)", lineHeight: 1.4 }}>
          {status?.lock.window_open
            ? "Unlock window open"
            : status?.lock.pending
            ? "Unlock countdown running"
            : "Tamper ratchet locked"}
        </div>
      </div>
    </aside>
  );
};
