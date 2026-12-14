#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/../.."

echo "==> Building Claymorphism UI..."
npm --prefix ui ci --silent || npm --prefix ui install
npm --prefix ui run build

echo "==> Building Rust release binaries (blocker-daemon + blocker-gui)..."
cargo build --release --workspace

echo "==> Building libtimeprotect.so..."
mkdir -p target/release
gcc -O2 -fPIC -shared -Wall -Wextra -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
  src/libtimeprotect.c -o target/release/libtimeprotect.so -ldl

IS_UPGRADE=0
if sudo test -f /etc/blocker/blocker.conf || sudo test -f /etc/systemd/system/blocker.service || sudo test -S /var/lib/blocker/control.sock || sudo test -S /run/blocker/control.sock; then
  IS_UPGRADE=1
  echo "==> Preparing upgrade on existing Blocker install (sudo required)..."
  sudo mkdir -p /var/lib/blocker
  printf "paused\n" | sudo tee /var/lib/blocker/disabled >/dev/null
  sudo chmod 600 /var/lib/blocker/disabled 2>/dev/null || true
  sudo systemctl stop blocker-guard.timer 2>/dev/null || true
  sudo systemctl disable --now blocker-crxserve.service 2>/dev/null || true
  if sudo test -x /usr/local/sbin/blocker-daemon; then
    sudo /usr/local/sbin/blocker-daemon stop --upgrade >/dev/null 2>&1 || true
  fi
  if sudo test -x /usr/local/sbin/blocker; then
    sudo /usr/local/sbin/blocker stop --upgrade >/dev/null 2>&1 || true
    sudo /usr/local/sbin/blocker upgrade >/dev/null 2>&1 || true
  fi
  b_pid=$(sudo systemctl show -p MainPID --value blocker.service 2>/dev/null || true)
  if [ -n "${b_pid:-}" ] && [ "$b_pid" -gt 0 ] 2>/dev/null && sudo kill -0 "$b_pid" 2>/dev/null; then
    sudo kill -STOP "$b_pid" 2>/dev/null || true
    sudo chattr -i /etc/systemd/system/blocker* /etc/systemd/system/blocker*.d /etc/systemd/system/blocker*.d/* 2>/dev/null || true
    if sudo test -f /etc/systemd/system/blocker.service; then
      sudo sed -i '/RefuseManualStop/d' /etc/systemd/system/blocker.service 2>/dev/null || true
      sudo systemctl daemon-reload 2>/dev/null || true
    fi
    sudo kill -KILL "$b_pid" 2>/dev/null || true
    sudo systemctl stop blocker.service 2>/dev/null || true
  fi
fi

echo "==> Staging system files (sudo required)..."
sudo chattr -i \
  /usr/local/sbin /usr/local/bin /usr/local/lib/blocker /etc/blocker /var/lib/.fc-cache /usr/share/blocker \
  /usr/local/sbin/blocker /usr/local/sbin/blocker-daemon /usr/local/bin/blocker-gui \
  /usr/local/lib/blocker/* /etc/ld.so.preload /etc/blocker/* /var/lib/.fc-cache/* \
  /etc/systemd/system/blocker* /etc/systemd/system/blocker*.d /etc/systemd/system/blocker*.d/* \
  /usr/share/blocker/* /usr/share/blocker/*/* 2>/dev/null || true
sudo rm -f /etc/systemd/system/blocker-crxserve.service /usr/local/sbin/blocker /usr/local/sbin/blocker-daemon /usr/local/bin/blocker-gui 2>/dev/null || true
sudo mkdir -p /usr/local/lib/blocker
sudo install -Dm755 target/release/libtimeprotect.so /usr/local/lib/blocker/.libtimeprotect.so.new
sudo mv -f /usr/local/lib/blocker/.libtimeprotect.so.new /usr/local/lib/blocker/libtimeprotect.so
sudo install -Dm755 target/release/blocker-daemon /usr/local/sbin/blocker-daemon
sudo ln -sf /usr/local/sbin/blocker-daemon /usr/local/sbin/blocker
sudo install -Dm755 target/release/blocker-gui /usr/local/bin/blocker-gui
sudo install -Dm644 packaging/linux/org.blocker.policy /usr/share/polkit-1/actions/org.blocker.policy
sudo install -Dm644 packaging/linux/blocker.desktop /usr/share/applications/blocker.desktop
sudo install -Dm644 src-tauri/icons/32x32.png /usr/share/icons/hicolor/32x32/apps/blocker.png
sudo install -Dm644 src-tauri/icons/128x128.png /usr/share/icons/hicolor/128x128/apps/blocker.png
sudo install -Dm644 src-tauri/icons/128x128@2x.png /usr/share/icons/hicolor/256x256/apps/blocker.png
sudo install -Dm644 assets/blocker.png /usr/share/icons/hicolor/512x512/apps/blocker.png
sudo install -Dm644 src-tauri/icons/128x128@2x.png /usr/share/pixmaps/blocker.png
sudo update-desktop-database -q /usr/share/applications 2>/dev/null || true
sudo gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor 2>/dev/null || true

INSTALL_ARGS=("$@")
if [ "$IS_UPGRADE" = 1 ]; then
  HAS_UPG=0
  for a in "$@"; do
    [ "$a" = "--upgrade" ] && HAS_UPG=1
  done
  [ "$HAS_UPG" = 0 ] && INSTALL_ARGS=(--upgrade "$@")
  echo "==> Upgrading and re-arming systemd protection service..."
  sudo /usr/local/sbin/blocker-daemon install ${INSTALL_ARGS[@]+"${INSTALL_ARGS[@]}"}
elif [ "$#" -gt 0 ]; then
  echo "==> Installing and starting systemd protection service..."
  sudo /usr/local/sbin/blocker-daemon install "$@"
else
  echo "==> Blocker files & App Launcher entry staged."
fi
echo "==> Done! Open Blocker from your App Launcher or run: blocker-gui"
