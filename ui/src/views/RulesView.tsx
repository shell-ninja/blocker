import React, { useEffect, useMemo, useState } from "react";
import type { BrowserShieldPolicy, DaemonStatus, DetectedBrowser, RuleItem, RulesListResult } from "../types";
import { api } from "../api";
import {
  AddNewIcon,
  BrowserShieldIcon,
  CustomIcon,
  GamingIcon,
  SearchIcon,
  SocialIcon,
  StreamingIcon,
  VideoIcon,
  WhitelistHeartIcon,
} from "../icons/ClayIcons";
import { ClaySelect } from "../components/ClaySelect";

interface RulesViewProps {
  status: DaemonStatus | null;
  rulesData: RulesListResult | null;
  onRefresh: (password?: string) => Promise<void>;
  onRequireLock: (label: string, run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>) => void;
  onToast: (msg: string, ok?: boolean) => void;
}

type CategoryKey = "social" | "search" | "video" | "streaming" | "gaming" | "custom" | "whitelist" | "import";
type BrowserRuleKind = "url" | "keyword" | "whitelist";

const CATEGORIES: { key: CategoryKey; label: string; icon: React.ReactNode; prefix: string }[] = [
  { key: "social", label: "Social", icon: <SocialIcon size={28} />, prefix: "" },
  { key: "search", label: "Search Kw", icon: <SearchIcon size={28} />, prefix: "kw:" },
  { key: "video", label: "Video", icon: <VideoIcon size={28} />, prefix: "" },
  { key: "streaming", label: "Streaming", icon: <StreamingIcon size={28} />, prefix: "" },
  { key: "gaming", label: "Gaming", icon: <GamingIcon size={28} />, prefix: "" },
  { key: "custom", label: "Custom", icon: <CustomIcon size={28} />, prefix: "" },
  { key: "whitelist", label: "Whitelist", icon: <WhitelistHeartIcon size={28} />, prefix: "!" },
  { key: "import", label: "Import List", icon: <AddNewIcon size={28} />, prefix: "" },
];

const CLAY_COLORS = ["#7C5CFA", "#F43F5E", "#10B981", "#38BDF8", "#F59E0B", "#EC4899"];

const SHORTFORM_CONTROLS: {
  key: keyof Pick<
    BrowserShieldPolicy,
    "block_youtube_shorts" | "block_facebook_reels" | "block_instagram_reels" | "block_instagram_explore"
  >;
  label: string;
  desc: string;
  icon: React.ReactNode;
  testId: string;
}[] = [
  {
    key: "block_youtube_shorts",
    label: "YouTube Shorts",
    desc: "Intercept /shorts routes & hide Shorts shelves while keeping normal videos intact",
    icon: <VideoIcon size={26} />,
    testId: "toggle-yt-shorts",
  },
  {
    key: "block_facebook_reels",
    label: "Facebook Reels",
    desc: "Block /reel & /reels SPA routes and hide in-feed Reels shelves without breaking Messenger",
    icon: <SocialIcon size={26} />,
    testId: "toggle-fb-reels",
  },
  {
    key: "block_instagram_reels",
    label: "Instagram Reels",
    desc: "Block /reels & /reel routes and trigger the 5-second Claymorphism overlay",
    icon: <VideoIcon size={26} />,
    testId: "toggle-ig-reels",
  },
  {
    key: "block_instagram_explore",
    label: "Instagram Explore",
    desc: "Hide Explore tab & block /explore while keeping DMs, Home feed, and profiles",
    icon: <SearchIcon size={26} />,
    testId: "toggle-ig-explore",
  },
];

export const RulesView: React.FC<RulesViewProps> = ({
  status,
  rulesData,
  onRefresh,
  onRequireLock,
  onToast,
}) => {
  const policy = status?.shield_policy;

  const [browserRuleKind, setBrowserRuleKind] = useState<BrowserRuleKind>("url");
  const [browserInput, setBrowserInput] = useState("");
  const [browserBusy, setBrowserBusy] = useState(false);

  const [selectedCat, setSelectedCat] = useState<CategoryKey>("custom");
  const [selectedColor, setSelectedColor] = useState<string>(CLAY_COLORS[0]);
  const [ruleInput, setRuleInput] = useState("");
  const [batchText, setBatchText] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [busy, setBusy] = useState(false);

  const filteredBlocks = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = rulesData?.block_rules ?? [];
    if (!q) return list;
    return list.filter((r) => r.canon.includes(q) || r.value.includes(q));
  }, [rulesData, searchQuery]);

  const filteredAllows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = rulesData?.allow_rules ?? [];
    if (!q) return list;
    return list.filter((r) => r.canon.includes(q) || r.value.includes(q));
  }, [rulesData, searchQuery]);

  async function toggleShortForm(
    key: "block_youtube_shorts" | "block_facebook_reels" | "block_instagram_reels" | "block_instagram_explore",
    label: string,
    currentlyEnabled: boolean
  ) {
    if (!currentlyEnabled) {
      setBrowserBusy(true);
      try {
        const res = await api.updateShieldPolicy({ [key]: true });
        onToast(res.message, res.ok);
        if (res.ok) await onRefresh();
      } finally {
        setBrowserBusy(false);
      }
      return;
    }
    onRequireLock(`Disable ${label} Blocker`, async (pw) => {
      const res = await api.updateShieldPolicy({ [key]: false }, pw);
      if (res.ok) await onRefresh();
      return res;
    });
  }

  async function handleAddBrowserRule(e: React.FormEvent) {
    e.preventDefault();
    const raw = browserInput.trim();
    if (!raw) return;

    if (browserRuleKind === "whitelist" || raw.startsWith("!")) {
      const clean = raw.startsWith("!") ? raw : `!${raw}`;
      onRequireLock(`Add Browser Whitelist Override "${clean}"`, async (pw) => {
        const res = await api.updateShieldPolicy({ add_whitelist_rules: [clean] }, pw);
        if (res.ok) {
          setBrowserInput("");
          await onRefresh();
        }
        return res;
      });
      return;
    }

    setBrowserBusy(true);
    try {
      const patch =
        browserRuleKind === "keyword"
          ? { add_keyword_rules: [raw.startsWith("kw:") ? raw : `kw:${raw}`] }
          : { add_url_rules: [raw] };
      const res = await api.updateShieldPolicy(patch);
      onToast(res.message, res.ok);
      if (res.ok) {
        setBrowserInput("");
        await onRefresh();
      }
    } finally {
      setBrowserBusy(false);
    }
  }

  function handleRemoveBrowserUrl(rule: string) {
    onRequireLock(`Remove Browser URL Rule "${rule}"`, async (pw) => {
      const res = await api.updateShieldPolicy({ remove_url_rules: [rule] }, pw);
      if (res.ok) await onRefresh();
      return res;
    });
  }

  function handleRemoveBrowserKeyword(kw: string) {
    onRequireLock(`Remove Browser Keyword Rule "${kw}"`, async (pw) => {
      const res = await api.updateShieldPolicy({ remove_keyword_rules: [kw] }, pw);
      if (res.ok) await onRefresh();
      return res;
    });
  }

  async function handleRemoveBrowserWhitelist(wl: string) {
    setBrowserBusy(true);
    try {
      const res = await api.updateShieldPolicy({ remove_whitelist_rules: [wl] });
      onToast(res.message, res.ok);
      if (res.ok) await onRefresh();
    } finally {
      setBrowserBusy(false);
    }
  }

  async function handleAddRule(e: React.FormEvent) {
    e.preventDefault();
    if (selectedCat === "import") {
      const lines = batchText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (lines.length === 0) return;
      const hasAllow = lines.some((l) => l.startsWith("!"));
      if (hasAllow) {
        onRequireLock(`Import ${lines.length} rule(s) with allow overrides`, async (pw) => {
          const res = await api.addRules(lines, pw);
          if (res.ok) {
            setBatchText("");
            await onRefresh(pw);
          }
          return res;
        });
        return;
      }
      setBusy(true);
      try {
        const res = await api.addRules(lines);
        onToast(res.message, res.ok);
        if (res.ok) {
          setBatchText("");
          await onRefresh();
        }
      } finally {
        setBusy(false);
      }
      return;
    }

    const raw = ruleInput.trim();
    if (!raw) return;

    if (selectedCat === "whitelist" || raw.startsWith("!")) {
      const clean = raw.startsWith("!") ? raw : `!${raw}`;
      onRequireLock(`Add whitelist exception "${clean}"`, async (pw) => {
        const res = await api.allowRules([clean], pw);
        if (res.ok) {
          setRuleInput("");
          await onRefresh(pw);
        }
        return res;
      });
      return;
    }

    const effective =
      selectedCat === "search" && !raw.startsWith("kw:") && !raw.includes(".")
        ? `kw:${raw}`
        : raw;

    setBusy(true);
    try {
      const res = await api.addRules([effective]);
      onToast(res.message, res.ok);
      if (res.ok) {
        setRuleInput("");
        await onRefresh();
      }
    } finally {
      setBusy(false);
    }
  }

  function handleRemoveBlock(item: RuleItem) {
    onRequireLock(`Remove block rule "${item.canon}"`, async (pw) => {
      const res = await api.removeRules([item.canon], pw);
      if (res.ok) await onRefresh(pw);
      return res;
    });
  }

  async function handleRemoveAllow(item: RuleItem) {
    setBusy(true);
    try {
      const res = await api.unallowRules([item.canon]);
      onToast(res.message, res.ok);
      if (res.ok) await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  const [browsers, setBrowsers] = useState<DetectedBrowser[]>([]);
  const [autoProtectNew, setAutoProtectNew] = useState(true);
  const [browsersBusy, setBrowsersBusy] = useState(false);

  async function loadBrowsers() {
    const res = await api.getBrowsers();
    if (res.ok && res.data?.value) {
      setBrowsers(res.data.value.browsers);
      setAutoProtectNew(res.data.value.auto_protect_new_browsers);
    }
  }

  useEffect(() => {
    loadBrowsers();
  }, []);

  async function handleToggleBrowser(b: DetectedBrowser) {
    if (!b.protected) {
      setBrowsersBusy(true);
      try {
        const res = await api.setBrowserProtected(b.id, true);
        onToast(res.message, res.ok);
        if (res.ok && res.data?.value) {
          setBrowsers(res.data.value.browsers);
          setAutoProtectNew(res.data.value.auto_protect_new_browsers);
        }
      } finally {
        setBrowsersBusy(false);
      }
      return;
    }
    onRequireLock(`Disable Browser Shield for ${b.name}`, async (pw) => {
      const res = await api.setBrowserProtected(b.id, false, pw);
      if (res.ok && res.data?.value) {
        setBrowsers(res.data.value.browsers);
        setAutoProtectNew(res.data.value.auto_protect_new_browsers);
      }
      return res;
    });
  }

  async function handleProtectAll() {
    setBrowsersBusy(true);
    try {
      const res = await api.protectAllBrowsers();
      onToast(res.message, res.ok);
      if (res.ok && res.data?.value) {
        setBrowsers(res.data.value.browsers);
        setAutoProtectNew(res.data.value.auto_protect_new_browsers);
      }
    } finally {
      setBrowsersBusy(false);
    }
  }

  async function handleToggleAutoProtect() {
    if (!autoProtectNew) {
      setBrowsersBusy(true);
      try {
        const res = await api.setAutoProtectNewBrowsers(true);
        onToast(res.message, res.ok);
        if (res.ok && res.data?.value) {
          setBrowsers(res.data.value.browsers);
          setAutoProtectNew(res.data.value.auto_protect_new_browsers);
        }
      } finally {
        setBrowsersBusy(false);
      }
      return;
    }
    onRequireLock("Disable auto-protect for newly installed browsers", async (pw) => {
      const res = await api.setAutoProtectNewBrowsers(false, pw);
      if (res.ok && res.data?.value) {
        setBrowsers(res.data.value.browsers);
        setAutoProtectNew(res.data.value.auto_protect_new_browsers);
      }
      return res;
    });
  }

  const installedBrowsers = browsers.filter((b) => b.installed);
  const browserUrls = policy?.url_rules ?? [];
  const browserKeywords = policy?.keyword_rules ?? [];
  const browserWhitelist = policy?.whitelist_rules ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, paddingBottom: 40 }}>
      {/* Short-Form & Feed Blockers Card */}
      <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="squircle-badge" style={{ width: 46, height: 46, borderRadius: 16 }}>
              <BrowserShieldIcon size={26} />
            </div>
            <div>
              <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>Browser Shield: Short-Form &amp; Feed Blockers</h2>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
                Applies only to your account — adult content blocking stays active for all users.
              </div>
            </div>
          </div>

          <span className="status-pill active" style={{ fontSize: 11 }}>
            <span className="status-dot" />
            <span className="tabular">{policy?.popup_duration_secs ?? 5}s Clay Overlay</span>
          </span>
        </div>

        <div className="grid-2">
          {SHORTFORM_CONTROLS.map((ctl) => {
            const on = Boolean(policy?.[ctl.key]);
            return (
              <div
                key={ctl.key}
                className="clay-inset"
                style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0 }}>
                  <div className="squircle-badge" style={{ width: 42, height: 42, borderRadius: 14 }}>
                    {ctl.icon}
                  </div>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: 13.5, fontWeight: 800 }}>{ctl.label}</div>
                    <div style={{ fontSize: 11.5, color: "var(--text-secondary)", lineHeight: 1.4, marginTop: 2 }}>
                      {ctl.desc}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  className={`clay-switch ${on ? "on" : ""}`}
                  aria-label={`Toggle ${ctl.label}`}
                  disabled={browserBusy}
                  data-testid={ctl.testId}
                  onClick={() => toggleShortForm(ctl.key, ctl.label, on)}
                >
                  <span className="clay-switch-thumb" />
                </button>
              </div>
            );
          })}
        </div>
      </section>

      {/* Installed Browsers Manager Card */}
      <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 14 }} data-testid="installed-browsers-card">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <BrowserShieldIcon size={26} />
            <div>
              <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>Installed Browsers</h2>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
                Enforce Blocker Web Shield across Gecko &amp; Chromium browsers. Enabling is instant; disabling requires Lock Ratchet.
              </div>
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, fontWeight: 700, cursor: "pointer" }}>
              <span style={{ color: "var(--text-secondary)" }}>Auto-protect new browsers</span>
              <button
                type="button"
                role="switch"
                aria-checked={autoProtectNew}
                className={`clay-switch ${autoProtectNew ? "on" : ""}`}
                disabled={browsersBusy}
                onClick={handleToggleAutoProtect}
                data-testid="toggle-auto-protect-browsers"
              >
                <span className="clay-switch-thumb" />
              </button>
            </label>
            <button
              type="button"
              className="clay-btn clay-btn-primary"
              style={{ padding: "8px 14px", fontSize: 12.5 }}
              disabled={browsersBusy || installedBrowsers.length === 0}
              onClick={handleProtectAll}
              data-testid="protect-all-browsers-btn"
            >
              Protect All
            </button>
          </div>
        </div>

        {installedBrowsers.length === 0 ? (
          <div className="clay-inset" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
            No supported browsers detected on this system yet.
          </div>
        ) : (
          <div className="grid-2">
            {installedBrowsers.map((b) => {
              const statusLabel = b.note
                ? "Sandboxed"
                : b.protected && b.running
                ? "Restart Required"
                : b.protected
                ? "Protected"
                : "Unprotected";
              const statusColor = b.note || (b.protected && b.running)
                ? "#F59E0B"
                : b.protected
                ? "#10B981"
                : "#F43F5E";
              const statusBg = b.note || (b.protected && b.running)
                ? "rgba(245, 158, 11, 0.14)"
                : b.protected
                ? "rgba(16, 185, 129, 0.14)"
                : "rgba(244, 63, 94, 0.14)";
              return (
                <div
                  key={b.id}
                  className="clay-inset"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}
                  data-testid={`browser-row-${b.id}`}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                    <div
                      className="squircle-badge"
                      style={{
                        width: 36,
                        height: 36,
                        borderRadius: 12,
                        fontSize: 12,
                        fontWeight: 800,
                        flexShrink: 0,
                      }}
                    >
                      {b.name.slice(0, 2).toUpperCase()}
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                        <span style={{ fontSize: 13.5, fontWeight: 700 }}>{b.name}</span>
                        <span
                          style={{
                            fontSize: 10.5,
                            fontWeight: 800,
                            padding: "2px 8px",
                            borderRadius: 999,
                            color: statusColor,
                            background: statusBg,
                          }}
                        >
                          {statusLabel}
                        </span>
                      </div>
                      <div
                        style={{
                          fontSize: 11.5,
                          color: "var(--text-secondary)",
                          marginTop: 2,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                        title={b.note ?? b.policy_path}
                      >
                        {b.note ?? `${b.family.toUpperCase()} · ${b.policy_path}`}
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={b.protected}
                    className={`clay-switch ${b.protected ? "on" : ""}`}
                    disabled={browsersBusy}
                    onClick={() => handleToggleBrowser(b)}
                    data-testid={`toggle-browser-${b.id}`}
                  >
                    <span className="clay-switch-thumb" />
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Browser URL & Keyword Rules Card */}
      <section className="clay-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>Browser URL Patterns &amp; Keyword Shield</h2>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
              Enforced in MV3 Chrome, Brave, Edge &amp; Firefox with local {policy?.popup_duration_secs ?? 5}-second Claymorphism popup (zero external redirects).
            </div>
          </div>
          <div style={{ fontSize: 11.5, fontWeight: 700, color: "var(--text-secondary)" }} className="tabular">
            Policy v{policy?.policy_version ?? 1}
          </div>
        </div>

        <form onSubmit={handleAddBrowserRule} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
          <div style={{ width: 190, flexShrink: 0 }}>
            <ClaySelect
              value={browserRuleKind}
              ariaLabel="Browser rule type"
              testId="browser-rule-kind"
              options={[
                { value: "url", label: "URL Pattern" },
                { value: "keyword", label: "Whole-Word kw:" },
                { value: "whitelist", label: "Whitelist (!)" },
              ]}
              onChange={(v) => setBrowserRuleKind(v as BrowserRuleKind)}
            />
          </div>
          <input
            className="clay-input"
            style={{ flex: 1, minWidth: 220 }}
            value={browserInput}
            onChange={(e) => setBrowserInput(e.target.value)}
            data-testid="browser-rule-input"
            placeholder={
              browserRuleKind === "url"
                ? "e.g. reddit.com/r/nsfw or *://*.site.com/path/*"
                : browserRuleKind === "keyword"
                ? "e.g. kw:gambling (matches whole words across URL, queries & title)"
                : "e.g. !kw:analytics or !reddit.com/r/programming"
            }
          />
          <button
            type="submit"
            className="clay-btn clay-btn-primary"
            disabled={browserBusy || !browserInput.trim()}
            data-testid="add-browser-rule-btn"
          >
            {browserRuleKind === "whitelist" ? "Authorize Whitelist" : "Add Browser Rule"}
          </button>
        </form>

        <div className="grid-2">
          <div>
            <div style={{ fontSize: 12.5, fontWeight: 800, marginBottom: 8, color: "#7C5CFA" }}>
              Browser URL &amp; Keyword Rules ({browserUrls.length + browserKeywords.length})
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 260, overflowY: "auto" }}>
              {browserUrls.length === 0 && browserKeywords.length === 0 ? (
                <div className="clay-inset" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  No custom browser URL or keyword rules configured yet.
                </div>
              ) : (
                <>
                  {browserUrls.map((u) => (
                    <div
                      key={`u:${u}`}
                      className="clay-inset"
                      style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontSize: 13, fontWeight: 700, wordBreak: "break-all" }}>{u}</div>
                        <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>url pattern</div>
                      </div>
                      <button
                        type="button"
                        className="clay-btn clay-btn-danger"
                        style={{ padding: "6px 12px", fontSize: 11.5, flexShrink: 0 }}
                        onClick={() => handleRemoveBrowserUrl(u)}
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                  {browserKeywords.map((k) => (
                    <div
                      key={`k:${k}`}
                      className="clay-inset"
                      style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontSize: 13, fontWeight: 700, wordBreak: "break-all" }}>{k}</div>
                        <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>whole-word browser keyword</div>
                      </div>
                      <button
                        type="button"
                        className="clay-btn clay-btn-danger"
                        style={{ padding: "6px 12px", fontSize: 11.5, flexShrink: 0 }}
                        onClick={() => handleRemoveBrowserKeyword(k)}
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </>
              )}
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12.5, fontWeight: 800, marginBottom: 8, color: "#10B981" }}>
              Browser Shield Whitelist Overrides ({browserWhitelist.length})
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 260, overflowY: "auto" }}>
              {browserWhitelist.length === 0 ? (
                <div className="clay-inset" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  No custom browser whitelist exceptions.
                </div>
              ) : (
                browserWhitelist.map((w) => (
                  <div
                    key={`w:${w}`}
                    className="clay-inset"
                    style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontSize: 13, fontWeight: 700, wordBreak: "break-all" }}>{w}</div>
                      <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>allow override (priority first)</div>
                    </div>
                    <button
                      type="button"
                      className="clay-btn clay-btn-soft"
                      style={{ padding: "6px 12px", fontSize: 11.5, flexShrink: 0 }}
                      onClick={() => handleRemoveBrowserWhitelist(w)}
                      disabled={browserBusy}
                    >
                      Tighten
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </section>

      {/* DNS Rule / Category Creator Card */}
      <section className="clay-card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>DNS Filter Rule / Shield Category</h2>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
              Adding DNS block rules is instant. Whitelisting or removing rules activates the Lock Ratchet.
            </div>
          </div>
          <span
            style={{
              padding: "5px 12px",
              borderRadius: 999,
              fontSize: 11.5,
              fontWeight: 700,
              background: selectedColor,
              color: "#FFFFFF",
              boxShadow: "var(--tile-shadow)",
            }}
          >
            {selectedCat.toUpperCase()}
          </span>
        </div>

        <form onSubmit={handleAddRule} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {selectedCat === "import" ? (
            <textarea
              className="clay-input"
              rows={4}
              placeholder="Paste domains, hosts-file lines, globs (*.tracker.net), or kw:keywords (one per line)..."
              value={batchText}
              onChange={(e) => setBatchText(e.target.value)}
            />
          ) : (
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
              <input
                className="clay-input"
                placeholder={
                  selectedCat === "whitelist"
                    ? "Whitelist domain or keyword (e.g. cambridge.org or kw:analytics)..."
                    : selectedCat === "search"
                    ? "Enter keyword to block across domains (e.g. kw:gambling)..."
                    : "Enter domain, =exact.host, *.glob*, or kw:keyword..."
                }
                value={ruleInput}
                onChange={(e) => setRuleInput(e.target.value)}
                data-testid="rule-creator-input"
              />
              <button
                type="submit"
                className="clay-btn clay-btn-primary"
                disabled={busy || !ruleInput.trim()}
                style={{ flexShrink: 0 }}
                data-testid="add-rule-cta"
              >
                {selectedCat === "whitelist" ? "Request Whitelist" : "Add Rule"}
              </button>
            </div>
          )}

          {/* Squircle Clay Icon Picker Grid */}
          <div>
            <div style={{ fontSize: 12, fontWeight: 700, color: "var(--text-secondary)", marginBottom: 8 }}>
              Category &amp; Rule Type
            </div>
            <div className="cat-picker-grid">
              {CATEGORIES.map((c) => (
                <button
                  key={c.key}
                  type="button"
                  className={`cat-tile ${c.key === "import" ? "dashed" : ""} ${
                    selectedCat === c.key ? "selected" : ""
                  }`}
                  onClick={() => setSelectedCat(c.key)}
                >
                  {c.icon}
                  <span>{c.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
            <div className="color-dots">
              <span style={{ fontSize: 12, fontWeight: 700, color: "var(--text-secondary)", marginRight: 4 }}>
                Badge Accent
              </span>
              {CLAY_COLORS.map((col) => (
                <button
                  key={col}
                  type="button"
                  className={`color-dot ${selectedColor === col ? "selected" : ""}`}
                  style={{ background: col }}
                  onClick={() => setSelectedColor(col)}
                  aria-label={`Select color ${col}`}
                />
              ))}
            </div>

            {selectedCat === "import" && (
              <button
                type="submit"
                className="clay-btn clay-btn-primary"
                disabled={busy || !batchText.trim()}
              >
                Import Rules
              </button>
            )}
          </div>
        </form>
      </section>

      {/* Search & DNS Rule Lists */}
      <section className="clay-card">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12, marginBottom: 14 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15.5, fontWeight: 800 }}>Active DNS Rules &amp; Exceptions</h3>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
              {(rulesData?.total_builtin ?? 0).toLocaleString()} encrypted built-in rules active in vault
            </div>
          </div>

          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <input
              className="clay-input"
              style={{ width: 240 }}
              placeholder="Search custom or allow rules..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            {rulesData?.hidden && (
              <button
                type="button"
                className="clay-btn clay-btn-soft"
                onClick={() =>
                  onRequireLock("Reveal custom block rules", async (pw) => {
                    await onRefresh(pw);
                    return { ok: true, code: "OK", message: "Custom rules unlocked" };
                  })
                }
              >
                Reveal Custom Rules
              </button>
            )}
          </div>
        </div>

        <div className="grid-2">
          <div>
            <div style={{ fontSize: 12.5, fontWeight: 800, marginBottom: 8, color: "#F43F5E" }}>
              Custom Block Rules ({rulesData?.hidden ? "Hidden while locked" : filteredBlocks.length})
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {rulesData?.hidden ? (
                <div className="clay-inset" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  Block rules are hidden by <code>hide_rules</code>. Unlock with password + delay to inspect or remove.
                </div>
              ) : filteredBlocks.length === 0 ? (
                <div className="clay-inset" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  No custom block rules added yet.
                </div>
              ) : (
                filteredBlocks.map((item) => (
                  <div
                    key={item.canon}
                    className="clay-inset"
                    style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
                  >
                    <div>
                      <div style={{ fontSize: 13, fontWeight: 700 }}>{item.canon}</div>
                      <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>{item.kind}</div>
                    </div>
                    <button
                      type="button"
                      className="clay-btn clay-btn-danger"
                      style={{ padding: "6px 12px", fontSize: 11.5 }}
                      onClick={() => handleRemoveBlock(item)}
                    >
                      Remove
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          <div>
            <div style={{ fontSize: 12.5, fontWeight: 800, marginBottom: 8, color: "#10B981" }}>
              Whitelist &amp; False-Positive Overrides ({filteredAllows.length})
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 320, overflowY: "auto" }}>
              {filteredAllows.map((item) => (
                <div
                  key={item.canon}
                  className="clay-inset"
                  style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}
                >
                  <div>
                    <div style={{ fontSize: 13, fontWeight: 700 }}>{item.canon}</div>
                    <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      {item.kind} {item.is_builtin ? "· built-in boundary" : "· user exception"}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="clay-btn clay-btn-soft"
                    style={{ padding: "6px 12px", fontSize: 11.5 }}
                    onClick={() => handleRemoveAllow(item)}
                    disabled={busy}
                  >
                    Tighten
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
