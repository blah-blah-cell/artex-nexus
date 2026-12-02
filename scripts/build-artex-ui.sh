#!/usr/bin/env bash
set -euo pipefail
TARGET_OS="${1:-linux}"
TARGET_ARCH="${2:-amd64}"
RAW_OUTPUT="${3:-./dist/artex-nexus-server}"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ "$RAW_OUTPUT" = /* ]]; then
  OUTPUT="$RAW_OUTPUT"
else
  OUTPUT="$REPO_ROOT/${RAW_OUTPUT#./}"
fi

ARTEX_DIR="$REPO_ROOT/vendor/ARTEX"
OVERLAY_SRC="$REPO_ROOT/ui-overlay/src"
WEB_DIR="$ARTEX_DIR/web"
DIST_DIR="$ARTEX_DIR/server/webui/dist"

cleanup() {
  git -C "$ARTEX_DIR" checkout -- . 2>/dev/null || true
  rm -rf "$WEB_DIR/src/app/(main)/nexus"
  git -C "$ARTEX_DIR" clean -fd server/webui/dist 2>/dev/null || true
  git -C "$ARTEX_DIR" checkout -- server/webui/dist 2>/dev/null || true
}
trap cleanup EXIT

if [[ -d "$REPO_ROOT/patches/artex" ]]; then
  shopt -s nullglob
  for p in "$REPO_ROOT"/patches/artex/*.patch; do
    echo "[*] Applying ARTEX patch: $(basename "$p")"
    git -C "$ARTEX_DIR" apply --check "$p"
    git -C "$ARTEX_DIR" apply "$p"
  done
  shopt -u nullglob
fi

cp -R "$OVERLAY_SRC"/* "$WEB_DIR/src/"
OVERRIDES_FILE="$REPO_ROOT/patches/artex/npm-security-overrides.json"
(
  cd "$WEB_DIR"
  if [[ -f "$OVERRIDES_FILE" ]]; then
    echo "[*] Applying npm security overrides from patches/artex/npm-security-overrides.json..."
    node -e '
      const fs = require("fs");
      const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
      const ov = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      pkg.overrides = Object.assign({}, pkg.overrides || {}, ov);
      fs.writeFileSync("package.json", JSON.stringify(pkg, null, 2) + "\n");
    ' "$OVERRIDES_FILE"
    npm install --ignore-scripts --no-audit --no-fund
  else
    [ -d node_modules ] || npm ci --ignore-scripts
  fi
  NEXT_EXPORT=1 NEXT_TELEMETRY_DISABLED=1 npx next build
)
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"
cp -R "$WEB_DIR/out/"* "$DIST_DIR/"
mkdir -p "$(dirname "$OUTPUT")"
(
  cd "$ARTEX_DIR"
  GOOS="$TARGET_OS" GOARCH="$TARGET_ARCH" CGO_ENABLED=0 go build -tags embedui -trimpath -o "$OUTPUT" ./cmd/artex
)
echo "[+] Built ARTEX-Nexus UI-embedded binary: $OUTPUT"
