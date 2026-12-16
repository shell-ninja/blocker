#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_DIR="${ROOT_DIR}/extension"
OUT_XPI="${ROOT_DIR}/assets/shield.xpi"

if [[ -f "${ROOT_DIR}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT_DIR}/.env"
  set +a
fi

if [[ -z "${AMO_JWT_ISSUER:-}" || -z "${AMO_JWT_SECRET:-}" ]]; then
  echo "error: AMO_JWT_ISSUER and AMO_JWT_SECRET must be set" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
ART_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${STAGE_DIR}" "${ART_DIR}"
}
trap cleanup EXIT

cp -R "${EXT_DIR}/." "${STAGE_DIR}/"

python3 - "${STAGE_DIR}/manifest.json" <<'PYEOF'
import json, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    m = json.load(f)
m["background"] = {"scripts": ["background.js"]}
m["browser_specific_settings"] = {
    "gecko": {
        "id": "blocker-shield@blocker.local",
        "strict_min_version": "140.0",
        "data_collection_permissions": {"required": ["none"]},
    }
}
with open(p, "w", encoding="utf-8") as f:
    json.dump(m, f, indent=2)
    f.write("\n")
PYEOF

npx --yes web-ext sign \
  --channel=unlisted \
  --source-dir="${STAGE_DIR}" \
  --artifacts-dir="${ART_DIR}" \
  --api-key="${AMO_JWT_ISSUER}" \
  --api-secret="${AMO_JWT_SECRET}"

SIGNED_XPI="$(find "${ART_DIR}" -maxdepth 2 -type f -name '*.xpi' | head -n 1)"
if [[ -z "${SIGNED_XPI}" || ! -f "${SIGNED_XPI}" ]]; then
  echo "error: web-ext sign did not produce an .xpi artifact" >&2
  exit 1
fi

python3 - "${SIGNED_XPI}" <<'PYEOF'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "r") as zf:
    names = zf.namelist()
    if "META-INF/mozilla.rsa" not in names:
        raise SystemExit("error: META-INF/mozilla.rsa missing from signed .xpi")
print("Verified META-INF/mozilla.rsa in signed .xpi")
PYEOF

mkdir -p "$(dirname "${OUT_XPI}")"
cp -f "${SIGNED_XPI}" "${OUT_XPI}"
echo "Signed XPI copied byte-for-byte to ${OUT_XPI}"
