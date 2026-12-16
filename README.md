<p align="center">
  <img src="assets/blocker.png" alt="Blocker" width="160">
</p>

<h1 align="center">Blocker</h1>

<p align="center">
  <b>Cross-Platform, Tamper-Resistant System DNS &amp; Browser-Shield Desktop App</b><br/>
  Built with <b>Rust + Tauri v2</b> and a <b>Claymorphism UI</b> (Light &amp; Dark Modes) for <b>Linux</b> and <b>Windows</b>.
</p>

---

Blocker pairs a privileged headless Rust background service (`blocker-daemon`) with an unprivileged Tauri v2 desktop Control Center (`blocker-gui`) and a force-installed Manifest V3 Browser Shield extension. Tightening protection is always instant; loosening rules, whitelisting, disabling a protected browser, modifying curfew schedules, stopping the daemon, or uninstalling is gated by an **asymmetric Lock Ratchet** (PBKDF2-HMAC-SHA256 password and/or persistent 24-hour waiting period).

## Screenshots

| Overview &amp; Live Traffic | Rules, Browser Shield &amp; Installed Browsers |
|---|---|
| ![Overview](assets/screenshots/home.png) | ![Rules and Browser Shield](assets/screenshots/rules.png) |

| PC Curfew &amp; Lock Ratchet | Settings, Upstream DNS &amp; Uninstall |
|---|---|
| ![Curfew and Lock](assets/screenshots/curfew.png) | ![Settings](assets/screenshots/settings.png) |

## Architecture (Privilege Separation)

| Component | Role | Privileges |
|---|---|---|
| `crates/blocker-core` | RFC 1035 DNS parser, `RuleSet` engine with false-positive overrides, AES-256-GCM vault &amp; compile-time encrypted blocklists, PBKDF2 + 24h lock ratchet, PC curfew engine, analytics | Shared Rust crate |
| `crates/blocker-daemon` | Async Tokio UDP/TCP DNS proxy (`127.0.0.1:53`), local Clay block page (`127.0.0.1:80`), CRX3/XPI &amp; policy server (`127.0.0.1:19288`), browser detection &amp; policy manager, OS hardening | `root` (`systemd`) / `LocalSystem` (Windows Service) |
| `src-tauri` + `ui` (`blocker-gui`) | Tauri v2 desktop app &amp; system tray (`WebKitGTK` / `WebView2`) talking to `blocker-daemon` over Unix socket (`/var/lib/blocker/control.sock`) or Windows Named Pipe (`\\.\pipe\blocker-control`) | Unprivileged user session (`pkexec`/UAC only on setup/repair) |
| `extension/` | MV3 Browser Shield (`shield.crx` for Chromium, AMO-signed `assets/shield.xpi` for Gecko) enforcing URL/keyword rules, YouTube Shorts, Instagram Reels/Explore/Search, and Facebook Reels | Force-installed via enterprise policy |

## Key Features

- **System-Wide DNS Filtering &amp; SafeSearch:** Blocks adult domains, keywords, and DoH/DoT bypass endpoints (`dns.google`, `cloudflare-dns.com`, `use-application-dns.net`) and rewrites search engines to SafeSearch VIPs.
- **Per-User Short-Form Blocking + Global Adult Shield:** Adult DNS/URL/keyword rules apply to every OS user; YouTube Shorts, Facebook Reels, Instagram Reels, and Instagram Explore toggles are scoped per Linux UID (`SO_PEERCRED` + `/proc/net/tcp`).
- **Installed Browsers Manager:** Automatically detects installed Gecko (`Firefox`, `Zen Browser`, `LibreWolf`, `Floorp`, `Waterfox`) and Chromium (`Chrome`, `Chromium`, `Brave`, `Vivaldi`, `Edge`, `Opera`) browsers, deep-merges Gecko `policies.json` without overwriting vendor keys (such as Zen's `DisableAppUpdate: true`), and gates disabling behind the Lock Ratchet.
- **Persistent 24-Hour / Password Lock Ratchet:** Survives app closes and PC shutdowns, blocks OS time-changing commands on Linux (`libtimeprotect.so` + Polkit rules), and guards against forward clock jumps via monotonic + SNTP checks.
- **PC Curfew (Schedule &amp; Countdown Timer):** Supports overnight recurring schedules, one-shot countdown timers, pre-enforcement notifications (`5m` &amp; `1m`), and clean shutdown or network-cut enforcement.
- **One-Click Authorized Uninstall:** Available in **Settings** only after Password or 24-hour Lock Ratchet authorization.

## Installation &amp; Usage

### First-Run Setup
1. Install the package for your OS (packages are generated in `pkgs/`).
2. Launch **Blocker** (`blocker-gui`) from your application launcher or terminal.
3. On first run, the **Setup** view prompts once for OS elevation (`pkexec` on Linux, UAC on Windows) to install `blocker-daemon`, configure your Lock Mode (`Both`, `Password Only`, or `Delay Only`), and arm OS protections.

### Packages by OS

| OS | Package Formats (`pkgs/`) | Install / Notes |
|---|---|---|
| **Linux** (`x86_64`) | `.run` self-extracting installer, `.deb` (Debian/Ubuntu), `.rpm` (Fedora/RHEL), `.AppImage`, `.tar.gz` | Run `sudo ./pkgs/blocker-*-linux-x86_64-installer.run` or install the `.deb`/`.rpm`, then launch `blocker-gui`. Uses `systemd`, `nftables`, `/etc/resolv.conf`, `chattr +i`, Polkit, and `libtimeprotect.so`. |
| **Windows** (`x86_64`) | `blocker-*-windows-x86_64-setup.exe` (NSIS installer), `.msi`, `.zip` portable bundle | Run the installer as Administrator (or launch `blocker-gui.exe` and complete the guided UAC Setup page). Uses Windows Service (`LocalSystem`) + restricted DACL, WFP outbound `53`/`853` filters, adapter DNS pinning, and Registry GPOs. |

## Building &amp; Packaging from Source

### Prerequisites
- **Rust** stable toolchain (`rustc` / `cargo`)
- **Node.js** 20+ &amp; `npm`
- **Linux deps:** `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `gcc`, `nftables`
- **Windows deps (native or cross):** MSVC build tools (for native `.exe`/`.msi`) or `mingw-w64` + `nsis`/`msitools` (for Linux cross-packaging), WebView2 runtime

### Build &amp; Package Commands
All automation scripts live in `scripts/`:

```sh
# Build UI + run tests + create Linux & Windows packages in pkgs/
./scripts/package.sh --all

# Linux packages only (.run, .deb, .tar.gz, optional .rpm/.AppImage)
./scripts/package.sh --linux

# Windows packages only
./scripts/package.sh --windows

# Regenerate extension icons from assets/blocker.png, run matcher tests,
# sign assets/shield.xpi via Mozilla AMO (requires AMO_JWT_ISSUER & AMO_JWT_SECRET),
# and then automatically invoke ./scripts/package.sh
./scripts/prepare-extension.sh --linux
```

### Verification Commands
```sh
cargo test --workspace
cargo test -p blocker-daemon --features dev-paths
node extension/shield_matcher.test.js
npm --prefix ui run build
```

## AI Agents &amp; Contributors

For a concise, single-file technical reference designed for AI coding agents and contributors, see **[AGENTS.md](AGENTS.md)**.

---

Created by **[Shell Ninja](https://github.com/shell-ninja)** · Source: **[github.com/shell-ninja/blocker](https://github.com/shell-ninja/blocker)**
