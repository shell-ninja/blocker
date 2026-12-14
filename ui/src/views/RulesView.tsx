import React, { useMemo, useState } from "react";
import type { RuleItem, RulesListResult } from "../types";
import { api } from "../api";
import {
  AddNewIcon,
  CustomIcon,
  GamingIcon,
  SearchIcon,
  SocialIcon,
  StreamingIcon,
  VideoIcon,
  WhitelistHeartIcon,
} from "../icons/ClayIcons";

interface RulesViewProps {
  rulesData: RulesListResult | null;
  onRefresh: (password?: string) => Promise<void>;
  onRequireLock: (label: string, run: (pw?: string) => Promise<{ ok: boolean; code: string; message: string }>) => void;
  onToast: (msg: string, ok?: boolean) => void;
}

type CategoryKey = "social" | "search" | "video" | "streaming" | "gaming" | "custom" | "whitelist" | "import";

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

export const RulesView: React.FC<RulesViewProps> = ({
  rulesData,
  onRefresh,
  onRequireLock,
  onToast,
}) => {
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

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18, paddingBottom: 40 }}>
      {/* Rule / Category Creator Card */}
      <section className="clay-card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 16.5, fontWeight: 800 }}>New Rule / Shield Category</h2>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginTop: 2 }}>
              Adding block rules is instant. Whitelisting or removing rules activates the Lock Ratchet.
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

      {/* Search & Rule Lists */}
      <section className="clay-card">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12, marginBottom: 14 }}>
          <div>
            <h3 style={{ margin: 0, fontSize: 15.5, fontWeight: 800 }}>Active Rules &amp; Exceptions</h3>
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
