#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

RUN_PACKAGE=1
PKG_ARGS=()
for arg in "$@"; do
  if [[ "$arg" == "--no-package" ]]; then
    RUN_PACKAGE=0
  else
    PKG_ARGS+=("$arg")
  fi
done

echo "==> Generating extension icons from assets/blocker.png..."
mkdir -p extension/icons
python3 - <<'PYEOF'
from PIL import Image
with Image.open("assets/blocker.png") as im:
    rgba = im.convert("RGBA")
    for sz in (16, 32, 48, 128):
        rgba.resize((sz, sz), Image.Resampling.LANCZOS).save(
            f"extension/icons/icon{sz}.png", format="PNG", optimize=True
        )
PYEOF

echo "==> Checking extension JS syntax and matcher tests..."
node --check extension/background.js
node --check extension/shortform_shield.js
node extension/shield_matcher.test.js

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

XPI_CURRENT=0
if [[ -s assets/shield.xpi ]] && python3 - <<'PYEOF'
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

if [[ "$XPI_CURRENT" == "1" ]]; then
  echo "==> Signed XPI at assets/shield.xpi already matches manifest version."
else
  echo "==> Submitting & signing Firefox XPI via AMO..."
  ./scripts/sign-firefox-xpi.sh
fi

if [[ "$RUN_PACKAGE" == "1" ]]; then
  echo "==> Extension ready! Running package.sh..."
  if [[ ${#PKG_ARGS[@]} -eq 0 ]]; then
    exec ./scripts/package.sh --all
  else
    exec ./scripts/package.sh "${PKG_ARGS[@]}"
  fi
fi
