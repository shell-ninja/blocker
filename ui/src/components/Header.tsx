import React from "react";
import type { DaemonStatus, NavPage, ThemeMode } from "../types";
import { AlertBellIcon, MoonClayIcon, SunClayIcon } from "../icons/ClayIcons";

interface HeaderProps {
  page: NavPage;
  status: DaemonStatus | null;
  daemonOnline: boolean;
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onTestAlert: () => void;
}

const TITLES: Record<NavPage, string> = {
  overview: "Protection Overview",
  analytics: "Traffic & Shield Analytics",
  rules: "Rules & Shield Builder",
  curfew: "Night Curfew & Lock Ratchet",
  settings: "Settings & System Integration",
};

export const Header: React.FC<HeaderProps> = ({
  page,
  status,
  daemonOnline,
  theme,
  onThemeChange,
  onTestAlert,
}) => {
  const pillClass = !daemonOnline
    ? "offline"
    : status?.active
    ? "active"
    : "paused";
  const pillText = !daemonOnline
    ? "OFFLINE"
    : status?.active
    ? "ACTIVE"
    : "PAUSED";

  return (
    <header className="clay-header">
      <div className="header-left">
        <h1 className="header-title">{TITLES[page]}</h1>
        <span className={`status-pill ${pillClass}`} data-testid="protection-pill">
          <span className="status-dot" />
          {pillText}
        </span>
      </div>

      <div className="header-actions">
        <button
          type="button"
          className="icon-btn"
          title="Test Desktop Alert Notification"
          onClick={onTestAlert}
          aria-label="Test Desktop Alert"
        >
          <AlertBellIcon size={22} />
        </button>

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
          <button
            type="button"
            className={`theme-opt ${theme === "system" ? "active" : ""}`}
            onClick={() => onThemeChange("system")}
            data-testid="theme-system"
          >
            System
          </button>
        </div>
      </div>
    </header>
  );
};
