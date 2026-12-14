<p align="center">
  <img src="assets/blocker.png" alt="Blocker" width="180">
</p>

<h2 align="center">Blocker</h2>

<p align="center">
  <b>Cross-Platform, Tamper-Resistant System DNS &amp; Browser-Shield Blocker</b><br/>
  Built in <b>Rust + Tauri v2</b> with a <b>Claymorphism UI</b> (Light &amp; Dark Modes) for <b>Linux</b> and <b>Windows</b>.
</p>

---

Blocker pairs a privileged pure-Rust background service (`blocker-daemon`) with an unprivileged Tauri v2 desktop control center (`blocker-gui`) and a force-installed Manifest V3 browser shield extension. Tightening protection is instant and unauthenticated; loosening rules, whitelisting, modifying curfew schedules, or stopping the daemon is gated by a PBKDF2-HMAC-SHA256 + active-uptime monotonic Lock Ratchet.

## Architecture (Privilege Separation)

| Component | Role | Privileges |
|---|---|---|
| `blocker-core` | Zero-alloc RFC 1035 DNS parser, `RuleSet` engine with false-positive overrides, AES-256-GCM vault & compile-time encrypted tables, PBKDF2 lock ratchet, curfew scheduler, analytics | Shared library |
| `blocker-daemon` | Async Tokio UDP/TCP DNS proxy (`127.0.0.1:53`), HTTP redirect / Clay block page (`127.0.0.1:80`), pure-Rust CRX3/XPI server (`127.0.0.1:19288`), OS hardening (`systemd` + `nftables` + `chattr +i` + `LD_PRELOAD` on Linux; `LocalSystem` Service + DACL + WFP + Adapter DNS + Registry GPOs on Windows) | `root` (`systemd`) / `LocalSystem` (Windows Service) |
| `blocker-gui` | Tauri v2 desktop GUI + tray app (`WebKitGTK` / `WebView2`) communicating over authenticated Unix socket (`/var/lib/blocker/control.sock`) or Windows Named Pipe (`\\.\pipe\blocker-control`), requesting elevation (`pkexec` / UAC) only for service install/repair | Unprivileged user session |

## Key Features

- **High-Performance Local DNS Proxy & Rule Engine:** Supports domain suffix (`example.com`), TLD (`.xxx`), exact (`=host`), glob (`*.example.com`, `*sub*`), keyword (`kw:word` with hyphen stripping), and allow overrides (`!domain`, `!=host`, `!kw:word`, `!*glob*`) with word-boundary false-positive protection.
- **Zero Plaintext Adult Terms at Rest:** Built-in StevenBlack & custom tables are compressed and AES-256-GCM encrypted at compile time (`crates/blocker-core/build.rs`); runtime rule stores use AES-256-GCM (`vault.rs`).
- **SafeSearch & DoH/DoT Defense:** CNAME-rewrites major search engines to SafeSearch VIPs (suppressing `HTTPS`/`SVCB` bypass hints) and sinkholes known DoH/DoT endpoints + Firefox's canary domain.
- **Tamper-Resistant Delay + Password Ratchet:** PBKDF2-HMAC-SHA256 (`200,000+` iterations) combined with a strictly monotonic active-uptime unlock countdown that system clock rollbacks cannot shorten.
- **Night Curfew Auto-Shutdown:** Configurable 24h schedule (`HH:MM`) with midnight crossing, staged alerts at `30m`, `15m`, `5m`, and `1m`, boot grace timer (`15s`), and clock-rollback detection.
- **Bundled MV3 Browser Shield:** Pure-Rust CRX3 & XPI packager serving `127.0.0.1:19288` + enterprise policies for Brave, Chrome, Chromium, Edge, Vivaldi, and Firefox, plus stale extension cache cleanup when browsers are closed.
- **Claymorphism UI & Custom Clay SVG Icons:** Tactile Light & Dark themes, smooth gradient spline charts (`Today` / `Weekly` / `Monthly`), Quick DNS Check, Rules & Category Builder, Curfew & Lock controls, and native desktop notifications.

## Build & Verify

### Prerequisites
- Rust toolchain (`rustc` / `cargo` stable)
- Node.js 20+ & npm
- Linux GUI build deps: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `gcc`, `nftables`
- Windows GUI build deps: MSVC build tools & WebView2 runtime

### Run Tests
```sh
cargo test -p blocker-core
cargo test -p blocker-daemon
```

### Build Frontend & Release Binaries
```sh
npm --prefix ui install
npm --prefix ui run build
cargo build --release --workspace
```

### Install on Linux
```sh
./packaging/linux/install.sh --random-password --delay-hours 24 --curfew-start 01:00 --curfew-end 04:00
```

### Install on Windows (Elevated PowerShell)
```powershell
.\packaging\windows\blocker-service.ps1 -Action install
```
