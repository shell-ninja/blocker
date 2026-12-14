import React from "react";
import { api } from "../api";

interface AppFooterProps {
  version?: string;
}

export const AppFooter: React.FC<AppFooterProps> = ({ version = "2.0.0" }) => {
  return (
    <footer className="app-footer" data-testid="app-footer">
      <span>
        Blocker v{version} · Built by{" "}
        <a
          className="app-footer-link"
          href="https://github.com/shell-ninja"
          target="_blank"
          rel="noopener noreferrer"
          onClick={(e) => {
            e.preventDefault();
            void api.openExternalUrl("https://github.com/shell-ninja");
          }}
        >
          Shell Ninja
        </a>
      </span>
      <div className="app-footer-links">
        <a
          className="app-footer-link"
          href="https://github.com/shell-ninja"
          target="_blank"
          rel="noopener noreferrer"
          onClick={(e) => {
            e.preventDefault();
            void api.openExternalUrl("https://github.com/shell-ninja");
          }}
        >
          github.com/shell-ninja
        </a>
        <span aria-hidden="true">·</span>
        <a
          className="app-footer-link"
          href="https://github.com/shell-ninja/blocker"
          target="_blank"
          rel="noopener noreferrer"
          onClick={(e) => {
            e.preventDefault();
            void api.openExternalUrl("https://github.com/shell-ninja/blocker");
          }}
        >
          Source Code (github.com/shell-ninja/blocker)
        </a>
      </div>
    </footer>
  );
};
