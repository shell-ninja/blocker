#!/usr/bin/env bash
# package.sh - Build Linux (.deb, .run, .tar.gz, optional .rpm/.AppImage)
#              and Windows (setup .exe installer, .zip bundle, optional .msi) packages.
#
# Usage:
#   ./scripts/package.sh                 # Build Linux + Windows packages (auto-detects cross tools)
#   ./scripts/package.sh --linux         # Build Linux packages only
#   ./scripts/package.sh --windows       # Build Windows packages only
#   ./scripts/package.sh --install-deps  # Install missing cross-compilation / packaging deps (Arch/Debian/Fedora)
#   ./scripts/package.sh --out-dir DIR   # Output directory (default: ./pkgs)
#   ./scripts/package.sh --skip-tests    # Skip cargo test before packaging
#   ./scripts/package.sh --help          # Show help

set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."

VERSION="2.0.0"
BUILD_LINUX=0
BUILD_WINDOWS=0
EXPLICIT_WIN=0
INSTALL_DEPS=0
SKIP_TESTS=0

while [ $# -gt 0 ]; do
  case "$1" in
    --linux)        BUILD_LINUX=1 ;;
    --windows)      BUILD_WINDOWS=1; EXPLICIT_WIN=1 ;;
    --all)          BUILD_LINUX=1; BUILD_WINDOWS=1; EXPLICIT_WIN=1 ;;
    --install-deps) INSTALL_DEPS=1 ;;
    --out-dir)      OUT_DIR="${2:?missing directory for --out-dir}"; shift ;;
    --skip-tests)   SKIP_TESTS=1 ;;
    -h|--help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$BUILD_LINUX" = 0 ] && [ "$BUILD_WINDOWS" = 0 ]; then
  BUILD_LINUX=1
  BUILD_WINDOWS=1
fi

log()  { printf "\033[1;36m==>\033[0m \033[1m%s\033[0m\n" "$*"; }
ok()   { printf " \033[1;32m✔\033[0m %s\n" "$*"; }
warn() { printf " \033[1;33m▲\033[0m %s\n" "$*" >&2; }
die()  { printf " \033[1;31m✖\033[0m %s\n" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

HOST_OS="$(uname -s)"
DIST_DIR="${OUT_DIR:-$PWD/pkgs}"
STAGE_ROOT="$PWD/target/pkg-stage"
rm -rf "$STAGE_ROOT"
mkdir -p "$DIST_DIR" "$STAGE_ROOT"

if [ "$INSTALL_DEPS" = 1 ] && [ "$HOST_OS" = "Linux" ]; then
  log "Installing packaging & Windows cross-compilation dependencies..."
  if have pacman; then
    sudo pacman -S --needed --noconfirm mingw-w64-gcc msitools base-devel webkit2gtk-4.1 libappindicator-gtk3 || true
  elif have apt-get; then
    sudo apt-get update
    sudo apt-get install -y dpkg-dev rpm nsis gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 libwebkit2gtk-4.1-dev libappindicator3-dev || true
  elif have dnf; then
    sudo dnf install -y rpm-build dpkg mingw64-gcc mingw64-nsis webkit2gtk4.1-devel libappindicator-gtk3-devel || true
  fi
fi

# ------------------------------------------------------------------ 1. Frontend & Tests
log "Building Claymorphism UI (ui/dist)..."
if [ ! -d ui/node_modules ]; then
  npm --prefix ui install
fi
npm --prefix ui run build
ok "Frontend built in ui/dist"

# ------------------------------------------------------------------ 1b. Signed Firefox XPI
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

XPI_CURRENT=0
if [ -s assets/shield.xpi ] && python3 - <<'PYEOF'
import json, sys, zipfile
with open("extension/manifest.json", "r", encoding="utf-8") as f:
    want_ver = json.load(f).get("version")
with zipfile.ZipFile("assets/shield.xpi", "r") as zf:
    names = zf.namelist()
    if "META-INF/mozilla.rsa" not in names:
        sys.exit(1)
    m = json.loads(zf.read("manifest.json").decode("utf-8"))
    if m.get("version") != want_ver:
        sys.exit(1)
PYEOF
then
  XPI_CURRENT=1
fi

if [ "$XPI_CURRENT" = 1 ]; then
  ok "Using existing signed Firefox XPI at assets/shield.xpi (matches manifest version)"
elif [ -n "${AMO_JWT_ISSUER:-}" ] && [ -n "${AMO_JWT_SECRET:-}" ]; then
  log "Signing Firefox Browser Shield XPI via AMO..."
  bash ./scripts/sign-firefox-xpi.sh
  ok "Signed Firefox XPI bundled at assets/shield.xpi"
elif [ -s assets/shield.xpi ]; then
  ok "Using existing signed Firefox XPI at assets/shield.xpi"
else
  warn "AMO_JWT_ISSUER / AMO_JWT_SECRET not set and assets/shield.xpi missing; Firefox /shield.xpi will return 503."
fi

if [ "$SKIP_TESTS" = 0 ]; then
  log "Running Rust core & daemon tests..."
  cargo test -p blocker-core
  cargo test -p blocker-daemon --features dev-paths
  ok "All Rust unit and integration tests passed"
fi

# ------------------------------------------------------------------ 2. Linux Packaging
build_linux_packages() {
  if [ "$HOST_OS" != "Linux" ]; then
    warn "Skipping Linux package build on non-Linux host ($HOST_OS)"
    return 0
  fi

  log "Building Linux release binaries (blocker-daemon, blocker-gui, libtimeprotect.so)..."
  cargo build --release --workspace
  mkdir -p target/release
  gcc -O2 -fPIC -shared -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    src/libtimeprotect.c -o target/release/libtimeprotect.so -ldl

  local stage="$STAGE_ROOT/linux"
  mkdir -p "$stage/usr/local/sbin" \
           "$stage/usr/local/bin" \
           "$stage/usr/local/lib/blocker" \
           "$stage/usr/share/polkit-1/actions" \
           "$stage/usr/share/applications" \
           "$stage/usr/share/pixmaps" \
           "$stage/usr/share/icons/hicolor/32x32/apps" \
           "$stage/usr/share/icons/hicolor/128x128/apps" \
           "$stage/usr/share/icons/hicolor/256x256/apps" \
           "$stage/usr/share/icons/hicolor/512x512/apps" \
           "$stage/usr/share/doc/blocker"

  install -Dm755 target/release/blocker-daemon "$stage/usr/local/sbin/blocker-daemon"
  ln -sf /usr/local/sbin/blocker-daemon "$stage/usr/local/sbin/blocker"
  install -Dm755 target/release/blocker-gui "$stage/usr/local/bin/blocker-gui"
  install -Dm755 target/release/libtimeprotect.so "$stage/usr/local/lib/blocker/libtimeprotect.so"
  install -Dm644 packaging/linux/org.blocker.policy "$stage/usr/share/polkit-1/actions/org.blocker.policy"
  install -Dm644 packaging/linux/blocker.desktop "$stage/usr/share/applications/blocker.desktop"
  install -Dm644 src-tauri/icons/32x32.png "$stage/usr/share/icons/hicolor/32x32/apps/blocker.png"
  install -Dm644 src-tauri/icons/128x128.png "$stage/usr/share/icons/hicolor/128x128/apps/blocker.png"
  install -Dm644 src-tauri/icons/128x128@2x.png "$stage/usr/share/icons/hicolor/256x256/apps/blocker.png"
  install -Dm644 assets/blocker.png "$stage/usr/share/icons/hicolor/512x512/apps/blocker.png"
  install -Dm644 src-tauri/icons/128x128@2x.png "$stage/usr/share/pixmaps/blocker.png"
  install -Dm644 README.md "$stage/usr/share/doc/blocker/README.md"

  # 2a. Debian .deb package (uses dpkg-deb if available, else pure POSIX ar+tar+gzip)
  log "Creating Linux .deb package..."
  local deb_root="$STAGE_ROOT/deb"
  mkdir -p "$deb_root/DEBIAN"
  cp -a "$stage/." "$deb_root/"

  local installed_kb
  installed_kb=$(du -sk "$stage" | awk '{print $1}')
  cat > "$deb_root/DEBIAN/control" << CTL
Package: blocker
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Installed-Size: ${installed_kb}
Maintainer: Shell Ninja <shellninja.sh@gmail.com>
Depends: libwebkit2gtk-4.1-0, libgtk-3-0, nftables, polkitd | policykit-1
Description: Tamper-resistant system DNS & browser-shield blocker with Claymorphism GUI
 System-level DNS proxy, encrypted rule vault, browser shield policies,
 delay+password lock ratchet, and night curfew auto-shutdown.
CTL

  local prep_fn
  prep_fn=$(cat << 'PREP'
prepare_blocker_upgrade() {
  IS_UPGRADE=0
  if [ -f /etc/blocker/blocker.conf ] || [ -f /etc/systemd/system/blocker.service ] || [ -S /var/lib/blocker/control.sock ] || [ -S /run/blocker/control.sock ]; then
    IS_UPGRADE=1
  fi

  if [ "$IS_UPGRADE" = 1 ] || [ -x /usr/local/sbin/blocker-daemon ] || [ -x /usr/local/sbin/blocker ]; then
    mkdir -p /var/lib/blocker
    printf "paused\n" > /var/lib/blocker/disabled
    chmod 600 /var/lib/blocker/disabled 2>/dev/null || true

    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop blocker-guard.timer 2>/dev/null || true
      systemctl disable --now blocker-crxserve.service 2>/dev/null || true
    fi

    if [ -x /usr/local/sbin/blocker-daemon ]; then
      /usr/local/sbin/blocker-daemon stop --upgrade >/dev/null 2>&1 || true
    fi
    if [ -x /usr/local/sbin/blocker ]; then
      /usr/local/sbin/blocker stop --upgrade >/dev/null 2>&1 || true
      /usr/local/sbin/blocker upgrade >/dev/null 2>&1 || true
    fi

    if command -v systemctl >/dev/null 2>&1; then
      b_pid=$(systemctl show -p MainPID --value blocker.service 2>/dev/null || true)
      if [ -n "${b_pid:-}" ] && [ "$b_pid" -gt 0 ] 2>/dev/null && kill -0 "$b_pid" 2>/dev/null; then
        kill -STOP "$b_pid" 2>/dev/null || true
        if command -v chattr >/dev/null 2>&1; then
          chattr -i /etc/systemd/system/blocker* /etc/systemd/system/blocker*.d /etc/systemd/system/blocker*.d/* 2>/dev/null || true
        fi
        if [ -f /etc/systemd/system/blocker.service ]; then
          sed -i '/RefuseManualStop/d' /etc/systemd/system/blocker.service 2>/dev/null || true
          systemctl daemon-reload 2>/dev/null || true
        fi
        kill -KILL "$b_pid" 2>/dev/null || true
        systemctl stop blocker.service 2>/dev/null || true
      fi
      for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        systemctl is-active --quiet blocker.service 2>/dev/null || break
        sleep 0.2
      done
    fi
  fi

  if command -v chattr >/dev/null 2>&1; then
    chattr -i \
      /usr/local/sbin \
      /usr/local/bin \
      /usr/local/lib/blocker \
      /etc/blocker \
      /var/lib/.fc-cache \
      /usr/share/blocker \
      /usr/local/sbin/blocker \
      /usr/local/sbin/blocker-daemon \
      /usr/local/bin/blocker-gui \
      /usr/local/lib/blocker/* \
      /etc/ld.so.preload \
      /etc/blocker/* \
      /var/lib/.fc-cache/* \
      /usr/local/bin/date \
      /usr/local/bin/timedatectl \
      /usr/local/bin/hwclock \
      /etc/polkit-1/rules.d/90-blocker-time.rules \
      /etc/polkit-1/rules.d/99-blocker-time.rules \
      /etc/sudoers.d/90-blocker-time \
      /etc/sudoers.d/99-blocker-time \
      /etc/systemd/system/blocker* \
      /etc/systemd/system/blocker*.d \
      /etc/systemd/system/blocker*.d/* \
      /usr/share/blocker/* \
      /usr/share/blocker/*/* \
      /usr/share/blocker/*/*/* 2>/dev/null || true
  fi
  rm -f /etc/systemd/system/blocker-crxserve.service /usr/local/sbin/blocker /usr/local/sbin/blocker-daemon /usr/local/bin/blocker-gui 2>/dev/null || true
}
PREP
)

  cat > "$deb_root/DEBIAN/preinst" << PRE
#!/bin/sh
set -e
${prep_fn}
case "\${1:-}" in
  install|upgrade)
    prepare_blocker_upgrade
    if [ "\$IS_UPGRADE" = 1 ]; then
      mkdir -p /var/lib/blocker
      : > /var/lib/blocker/.deb-upgrade
    fi
    ;;
esac
PRE
  chmod 755 "$deb_root/DEBIAN/preinst"

  cat > "$deb_root/DEBIAN/postinst" << 'POST'
#!/bin/sh
set -e
chmod 755 /usr/local/sbin/blocker-daemon /usr/local/bin/blocker-gui /usr/local/lib/blocker/libtimeprotect.so
ln -sf /usr/local/sbin/blocker-daemon /usr/local/sbin/blocker
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || true
fi
if [ -f /var/lib/blocker/.deb-upgrade ]; then
  rm -f /var/lib/blocker/.deb-upgrade
  /usr/local/sbin/blocker-daemon install --upgrade
else
  echo "Blocker installed. Activate system protection with:"
  echo "  sudo blocker-daemon install --random-password"
  echo "Or launch the GUI with: blocker-gui"
fi
POST
  chmod 755 "$deb_root/DEBIAN/postinst"

  cat > "$deb_root/DEBIAN/prerm" << 'PRERM'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -S /var/lib/blocker/control.sock ]; then
  echo "Warning: run 'sudo blocker-daemon uninstall' before removing while locked." >&2
fi
PRERM
  chmod 755 "$deb_root/DEBIAN/prerm"

  local deb_out="$DIST_DIR/blocker-${VERSION}-linux-x86_64.deb"
  if have dpkg-deb; then
    dpkg-deb --root-owner-group --build "$deb_root" "$deb_out" >/dev/null
  else
    local deb_work="$STAGE_ROOT/deb_ar"
    mkdir -p "$deb_work"
    printf "2.0\n" > "$deb_work/debian-binary"
    (cd "$deb_root/DEBIAN" && tar --numeric-owner --owner=0 --group=0 -czf "$deb_work/control.tar.gz" .)
    (cd "$stage" && tar --numeric-owner --owner=0 --group=0 -czf "$deb_work/data.tar.gz" .)
    rm -f "$deb_out"
    (cd "$deb_work" && ar rc "$deb_out" debian-binary control.tar.gz data.tar.gz)
  fi
  ok "Created $deb_out ($(du -h "$deb_out" | awk '{print $1}'))"

  # 2b. Portable Linux Release Tarball
  local tgz_out="$DIST_DIR/blocker-${VERSION}-linux-x86_64.tar.gz"
  (cd "$stage" && tar --numeric-owner --owner=0 --group=0 -czf "$tgz_out" .)
  ok "Created $tgz_out ($(du -h "$tgz_out" | awk '{print $1}'))"

  # 2c. Self-extracting Linux .run universal installer (works on Ubuntu, Debian, Arch, Fedora)
  log "Creating universal Linux .run installer..."
  local run_out="$DIST_DIR/blocker-${VERSION}-linux-x86_64-installer.run"
  cat > "$run_out" << RUNHDR
#!/usr/bin/env bash
set -euo pipefail
if [ "\$(id -u)" -ne 0 ]; then
  exec sudo bash "\$0" "\$@"
fi
TMP_DIR=\$(mktemp -d /tmp/blocker-install.XXXXXX)
trap 'rm -rf "\$TMP_DIR"' EXIT
ARCHIVE_LINE=\$(awk '/^__ARCHIVE_BELOW__$/{print NR + 1; exit 0}' "\$0")
tail -n +"\$ARCHIVE_LINE" "\$0" | tar -xz -C "\$TMP_DIR"
${prep_fn}
prepare_blocker_upgrade
if [ -f "\$TMP_DIR/usr/local/lib/blocker/libtimeprotect.so" ]; then
  mkdir -p /usr/local/lib/blocker
  install -Dm755 "\$TMP_DIR/usr/local/lib/blocker/libtimeprotect.so" /usr/local/lib/blocker/.libtimeprotect.so.new
  mv -f /usr/local/lib/blocker/.libtimeprotect.so.new /usr/local/lib/blocker/libtimeprotect.so
  rm -f "\$TMP_DIR/usr/local/lib/blocker/libtimeprotect.so"
fi
cp -af --remove-destination "\$TMP_DIR/." /
chmod 755 /usr/local/sbin/blocker-daemon /usr/local/bin/blocker-gui /usr/local/lib/blocker/libtimeprotect.so
ln -sf /usr/local/sbin/blocker-daemon /usr/local/sbin/blocker
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor || true
fi
if [ "\$IS_UPGRADE" = 1 ] && [ -f /etc/blocker/auth ]; then
  echo "==> Staged updated binaries. Upgrading existing Blocker protection..."
  /usr/local/sbin/blocker-daemon install --upgrade "\$@"
  echo "==> Blocker upgraded! Run 'blocker-gui' or open Blocker from your App Launcher."
else
  echo "==> Blocker installed successfully (binaries, icons, and App Launcher entry staged)."
  echo "==> Next step: Open 'Blocker' from your App Launcher or run 'blocker-gui' to set your Lock Mode, delay/password, and permissions."
fi
exit 0
__ARCHIVE_BELOW__
RUNHDR
  cat "$tgz_out" >> "$run_out"
  chmod 755 "$run_out"
  ok "Created $run_out ($(du -h "$run_out" | awk '{print $1}'))"

  # 2d. Optional Tauri bundles (.rpm / .AppImage) if cargo-tauri is installed
  if have cargo-tauri; then
    log "cargo-tauri detected: building .rpm / .AppImage bundles..."
    local tauri_targets=""
    have rpmbuild && tauri_targets="rpm"
    if [ -n "$tauri_targets" ]; then
      (cd src-tauri && cargo tauri build --bundles "$tauri_targets" || true)
    fi
    (cd src-tauri && cargo tauri build --bundles appimage || true)
    find target/release/bundle -type f \( -name "*.rpm" -o -name "*.AppImage" \) -exec cp -f {} "$DIST_DIR/" \; 2>/dev/null || true
  fi
}

# ------------------------------------------------------------------ 3. Windows Packaging
build_windows_packages() {
  local win_stage="$STAGE_ROOT/windows"
  mkdir -p "$win_stage"

  if [ "$HOST_OS" = "Linux" ]; then
    local target=""
    local linker_env=()

    if have x86_64-w64-mingw32-gcc; then
      target="x86_64-pc-windows-gnu"
      export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="x86_64-w64-mingw32-gcc"
      if ! rustup target list --installed | grep -q "^${target}$"; then
        rustup target add "$target"
      fi
    elif have cargo-xwin; then
      target="x86_64-pc-windows-msvc"
      if ! rustup target list --installed | grep -q "^${target}$"; then
        rustup target add "$target"
      fi
    else
      warn "Windows cross-linker not found (need 'mingw-w64-gcc' or 'cargo-xwin')."
      warn "To enable Linux -> Windows .exe packaging, install:"
      warn "  Arch:   sudo pacman -S mingw-w64-gcc"
      warn "  Ubuntu: sudo apt install gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 nsis"
      warn "  Or run './scripts/package.sh --install-deps --windows'"
      return 2
    fi

    log "Cross-compiling Windows binaries ($target)..."
    local windres_dir="$STAGE_ROOT/windres-bin"
    mkdir -p "$windres_dir"
    if ! have x86_64-w64-mingw32-windres && have llvm-windres; then
      ln -sf "$(command -v llvm-windres)" "$windres_dir/x86_64-w64-mingw32-windres"
      export PATH="$windres_dir:$PATH"
    fi

    if [ "$target" = "x86_64-pc-windows-msvc" ]; then
      cargo xwin build --release --workspace --target "$target"
    else
      cargo build --release --workspace --target "$target"
    fi

    cp "target/${target}/release/blocker-daemon.exe" "$win_stage/"
    cp "target/${target}/release/blocker-gui.exe" "$win_stage/"

    local wv2_dll="target/${target}/release/WebView2Loader.dll"
    if [ ! -f "$wv2_dll" ]; then
      wv2_dll="$(find "target/${target}/release/build" -type f -path "*/x64/WebView2Loader.dll" 2>/dev/null | head -n1 || true)"
    fi
    if [ -n "$wv2_dll" ] && [ -f "$wv2_dll" ]; then
      cp "$wv2_dll" "$win_stage/WebView2Loader.dll"
    elif [ "$target" = "x86_64-pc-windows-gnu" ]; then
      warn "WebView2Loader.dll not found under target/${target}/release"
      return 1
    fi
  else
    log "Building native Windows release binaries..."
    cargo build --release --workspace
    cp "target/release/blocker-daemon.exe" "$win_stage/"
    cp "target/release/blocker-gui.exe" "$win_stage/"
    if [ -f "target/release/WebView2Loader.dll" ]; then
      cp "target/release/WebView2Loader.dll" "$win_stage/WebView2Loader.dll"
    else
      local wv2_dll
      wv2_dll="$(find "target/release/build" -type f -path "*/x64/WebView2Loader.dll" 2>/dev/null | head -n1 || true)"
      [ -n "$wv2_dll" ] && cp "$wv2_dll" "$win_stage/WebView2Loader.dll" || true
    fi
  fi

  cp src-tauri/icons/icon.ico "$win_stage/blocker.ico"
  cat > "$win_stage/Launch Blocker Setup.bat" << 'BAT'
@echo off
start "" "%~dp0blocker-gui.exe"
BAT

  # 3a. Portable Windows ZIP bundle (with installer script)
  local zip_out="$DIST_DIR/blocker-${VERSION}-windows-x86_64.zip"
  rm -f "$zip_out"
  (cd "$win_stage" && zip -q -r "$zip_out" .)
  ok "Created $zip_out ($(du -h "$zip_out" | awk '{print $1}'))"

  # 3b. Windows Setup .exe (built with NSIS if available; otherwise ship clean .zip where blocker-gui.exe runs first-run setup without PE-dropper Defender heuristics)
  local setup_out="$DIST_DIR/blocker-${VERSION}-windows-x86_64-setup.exe"
  rm -f "$setup_out"
  if have makensis; then
    log "Creating Windows NSIS installer (.exe)..."
    makensis -V2 \
      -DOUT_FILE="$setup_out" \
      -DSTAGE_DIR="$win_stage" \
      -DAPP_VERSION="$VERSION" \
      packaging/windows/blocker-installer.nsi
    ok "Created $setup_out ($(du -h "$setup_out" | awk '{print $1}'))"
  elif [ "${WITH_WIN_SETUP:-0}" = 1 ]; then
    log "Building optional Rust Windows UAC wrapper (.exe)..."
    local win_target="x86_64-pc-windows-gnu"
    if [ "$HOST_OS" != "Linux" ]; then
      win_target="x86_64-pc-windows-msvc"
    elif have cargo-xwin && ! have x86_64-w64-mingw32-gcc; then
      win_target="x86_64-pc-windows-msvc"
    fi
    if [ "$win_target" = "x86_64-pc-windows-gnu" ]; then
      export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="${CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER:-x86_64-w64-mingw32-gcc}"
    fi
    BLOCKER_STAGE_DIR="$win_stage" cargo build --release \
      --manifest-path packaging/windows/win-setup/Cargo.toml \
      --target "$win_target" || return 1
    cp "packaging/windows/win-setup/target/${win_target}/release/blocker-win-setup.exe" "$setup_out" || return 1
    ok "Created $setup_out ($(du -h "$setup_out" | awk '{print $1}'))"
  else
    log "Skipping unsigned PE-dropper setup.exe (use blocker-${VERSION}-windows-x86_64.zip -> blocker-gui.exe; set WITH_WIN_SETUP=1 to also emit setup.exe)."
  fi

  # 3c. Optional Tauri native Windows .msi if running on Windows with cargo-tauri
  if [ "$HOST_OS" != "Linux" ] && have cargo-tauri; then
    log "Building Windows MSI via cargo-tauri..."
    (cd src-tauri && cargo tauri build --bundles msi || true)
    find target/release/bundle -type f -name "*.msi" -exec cp -f {} "$DIST_DIR/" \; 2>/dev/null || true
  fi
}

if [ "$BUILD_LINUX" = 1 ]; then
  build_linux_packages
fi

WIN_STATUS=0
if [ "$BUILD_WINDOWS" = 1 ]; then
  build_windows_packages || WIN_STATUS=$?
fi

log "Package artifacts in $DIST_DIR:"
ls -lh "$DIST_DIR" || true

if [ "$BUILD_WINDOWS" = 1 ] && [ "$WIN_STATUS" != 0 ]; then
  if [ "$WIN_STATUS" = 2 ] && [ "$EXPLICIT_WIN" = 0 ]; then
    warn "Skipped Windows packaging (no cross-linker detected; run './scripts/package.sh --install-deps --windows' to enable)."
  else
    die "Windows packaging failed."
  fi
fi
