# Blocker — AI Agent & Contributor Reference

Single-file architecture, invariants, and workflow guide for AI assistants and contributors working on **Blocker** (`github.com/shell-ninja/blocker`).

---

## 1. High-Level Architecture (3-Tier Privilege Separation)

1. **`crates/blocker-core`** (pure Rust shared library)
   - `dns.rs`: Zero-alloc RFC 1035 DNS parser/builder + SafeSearch VIP/CNAME rewrites + DoH/DoT sinkholing.
   - `rules.rs`: `RuleSet` supporting suffix (`example.com`), exact (`=host`), glob (`*.a.b`, `*word*`), keyword (`kw:word`), and allowlist overrides (`!domain`, `!=host`, `!kw:word`) with false-positive word-boundary tables.
   - `build.rs` + `embedded.rs`: Compresses & AES-256-GCM encrypts built-in blocklists and `extension/` assets at compile time (no plaintext adult terms in binary `strings`).
   - `vault.rs`: AES-256-GCM encrypted persistence (`atomic` temp-write + `fsync` + `rename`) for runtime rules, `shield.bin`, `lock.bin`, `curfew.bin`, and `analytics.bin`.
   - `lock.rs`: Asymmetric Lock Ratchet (`Password`, `Delay`, `Both`). Tightening is always instant; loosening requires PBKDF2-HMAC-SHA256 (`200,000+` iterations) and/or a persistent 24h (`86_400s`) waiting timer that survives reboots and resists forward clock jumps (monotonic + startup SNTP).
   - `shield.rs`: `BrowserShieldPolicy` + per-UID `UserFeedBlockingPrefs` (`per_user_feed_prefs: HashMap<String, UserFeedBlockingPrefs>`), `disabled_browsers`, `auto_protect_new_browsers`.
   - `curfew.rs`: Recurring overnight schedules (`days_mask`, `start_minute_of_day`, `end_minute_of_day`) + one-shot monotonic countdown timers + pre-enforcement warnings (`5m`, `1m`).
   - `ipc.rs`: Versioned JSON IPC protocol (`IpcRequest`, `IpcResponse`, `IpcPayload`, `DetectedBrowser`, `BrowserListResult`).

2. **`crates/blocker-daemon`** (privileged headless service: `root` on Linux, `LocalSystem` on Windows)
   - `main.rs` & `engine.rs`: Async Tokio UDP/TCP DNS proxy on `127.0.0.1:53` with LRU cache and configurable upstreams (`1.1.1.3`, `1.0.0.3`, etc.).
   - `redirect.rs`: Local Claymorphism block page server (`127.0.0.1:80`).
   - `crx_server.rs` + `build.rs`: Local HTTP server on `127.0.0.1:19288` serving:
     - `/shield.crx` & `/shield_update.xml` (pure-Rust RSA-signed CRX3 built from `embedded::extension_assets()`).
     - `/shield.xpi` (raw AMO-signed `assets/shield.xpi` embedded via `include_bytes!`; returns `503` if unbundled in local dev).
     - `/api/v1/shield-policy` (CORS + `Cache-Control: no-store`, scoped per Linux UID via `/proc/net/tcp` client-row lookup).
     - `/api/v1/block-event` (feeds `analytics.rs`).
   - `ipc_server.rs`: Listens on `/var/lib/blocker/control.sock` (`0666`, resolves peer UID via `SO_PEERCRED`) on Linux and `\\.\pipe\blocker-control` on Windows. **All Lock Ratchet checks are enforced server-side here.**
   - `protect_linux.rs` & `protect_win.rs` (via `protect.rs`):
     - **Linux:** `systemd` (`blocker-daemon.service`, `blocker-guard.timer`), `nftables` `inet blocker` outbound `53`/`853` drop, `/etc/resolv.conf` -> `127.0.0.1` + `chattr +i`, `libtimeprotect.so` (`/etc/ld.so.preload`), Polkit rule (`/etc/polkit-1/rules.d/99-blocker-tamper.rules`), and browser detection + policy management.
     - **Windows:** `LocalSystem` Service + restricted DACL, scheduled watchdog task, WFP outbound `53`/`853` filters, adapter DNS pinning, Registry GPOs (`HKLM\SOFTWARE\Policies\...`), and browser detection + policy management.
     - **Gecko policy safety:** `merge_gecko_policies_json` & `remove_gecko_blocker_keys` deep-merge Blocker keys without erasing vendor keys (e.g. Zen Browser's `DisableAppUpdate: true`).

3. **`src-tauri/` + `ui/`** (`blocker-gui`, unprivileged user session)
   - `src-tauri/src/commands.rs` & `main.rs`: Thin Tauri v2 IPC wrappers + system tray (no unauthenticated stop/quit actions).
   - `ui/src/`: React + TypeScript + Vite Claymorphism UI (`clay.css` Light/Dark/System themes, custom SVG `ClayIcons.tsx` — **zero emojis**, **zero `backdrop-filter: blur()`**).
   - Key views: `OverviewView.tsx`, `AnalyticsView.tsx`, `RulesView.tsx` (DNS rules, Browser Shield short-form toggles, URL/keyword rules, **Installed Browsers** manager), `CurfewLockView.tsx`, `SettingsView.tsx` (includes authorized Uninstall), `SetupView.tsx`, `LockModal.tsx`.

4. **`extension/`** (MV3 Browser Shield)
   - `manifest.json` (`host_permissions` includes `http://127.0.0.1/*`; desktop + mobile FB/IG/YT matches at `document_start`).
   - `background.js`: Only component that fetches `http://127.0.0.1:19288/api/v1/shield-policy`; caches in `chrome.storage.local`, syncs DNR rules, pushes updates to open social tabs, listens to `webNavigation.onHistoryStateUpdated` + `tabs.onUpdated`.
   - `shield_matcher.js`: Pure matcher shared with Node unit tests (`shield_matcher.test.js`); handles `snake_case` + `camelCase` policy keys, `!` whitelists, whole-word `kw:` matching, and compound Instagram handle/tag matching (`kw.length >= 4`).
   - `shortform_shield.js` & `shield_popup.js`: SPA-safe enforcement (`yt-navigate-start`/`finish`, `popstate`, `250ms` visible URL guard, throttled `MutationObserver`), Instagram Search drawer `input`/`Enter`/`submit` interception, media silencing, and `location.replace` to platform home / isolated Shadow DOM Clay popup.

---

## 2. Critical Invariants (Do Not Break)

- **Asymmetric Lock Ratchet:** Tightening (adding block rules, enabling short-form blockers, enabling/tightening curfew, enabling a browser, `Protect All`) MUST be instant. Loosening (removing block rules, adding `!` whitelists, disabling short-form blockers, disabling/shortening curfew, disabling a protected browser, disabling `auto_protect_new_browsers`, stopping daemon, uninstalling) MUST be verified server-side in `ipc_server.rs` via `ctx.lock`.
- **Adult Blocking is Global; Short-Form Toggles are Per-UID (Linux):** Never leak `per_user_feed_prefs` from one Linux UID to another, and never relax global DNS/URL/keyword adult rules.
- **No Plaintext Adult Terms:** Keep built-in adult lists encrypted in `build.rs` / `vault.rs`; never log search query terms into `analytics.rs` (`sanitize_event_target` strips query paths).
- **Signed Firefox XPI:** Standard Release Firefox enforces `MOZ_REQUIRE_SIGNING`. `assets/shield.xpi` must be signed via Mozilla AMO (`./scripts/sign-firefox-xpi.sh`) and embedded byte-for-byte in `crates/blocker-daemon/build.rs`. Never unzip/re-zip `assets/shield.xpi` at runtime.
- **Gecko `policies.json` Deep-Merge:** Always use `merge_gecko_policies_json` / `remove_gecko_blocker_keys` so vendor policies (like Zen's `DisableAppUpdate: true`) are preserved.
- **UI Visual Rules:** Use inline Clay SVG icons only (no emojis), `<ClaySelect>` for dropdowns, `tabular-nums` for timers/metrics, and zero `backdrop-filter: blur(...)`.

---

## 3. Scripts & Build Workflows

All scripts live in `scripts/`:
- `scripts/prepare-extension.sh` — Generates `extension/icons/icon{16,32,48,128}.png` from `assets/blocker.png`, checks JS syntax & `shield_matcher.test.js`, signs `assets/shield.xpi` via AMO if version changed, then invokes `scripts/package.sh`.
- `scripts/sign-firefox-xpi.sh` / `scripts/sign-firefox-xpi.ps1` — Stages `extension/` with Gecko manifest fields and runs `web-ext sign --channel=unlisted` using `AMO_JWT_ISSUER` and `AMO_JWT_SECRET` (from env or `.env`).
- `scripts/package.sh` — Builds UI, runs Rust tests, compiles release binaries (`blocker-daemon`, `blocker-gui`, `libtimeprotect.so`), and outputs Linux & Windows installers into `pkgs/` (ignored in git).

---

## 4. Verification Checklist

```sh
cargo test --workspace
cargo test -p blocker-daemon --features dev-paths
node extension/shield_matcher.test.js
./ui/node_modules/.bin/tsc -p ui/tsconfig.json --noEmit && npm --prefix ui run build
cargo test --no-run --workspace --target x86_64-pc-windows-gnu
```
