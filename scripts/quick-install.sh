#!/usr/bin/env bash
set -euo pipefail

# Zero-toolchain installer for ARTEX-Nexus single-archive prebuilt releases.
# Downloads the latest (or pinned) release from GitHub Releases, verifies
# SHA256SUMS.txt before extracting, and launches `nexus-sync onboard`.

REPO="${ARTEX_NEXUS_REPO:-blah-blah-cell/artex-nexus}"
VERSION="${ARTEX_NEXUS_VERSION:-latest}"
INSTALL_DIR="${ARTEX_NEXUS_HOME:-$HOME/.artex-nexus}"
NO_ONBOARD=0
LINK_BIN=1
ONBOARD_ARGS=()

usage() {
  cat <<'EOF'
Usage: quick-install.sh [installer options] [-- onboard options]

Installer options:
  --dir <path>            Install directory (default: ~/.artex-nexus)
  --version <tag|latest>  Release tag (default: latest; e.g. v0.7.0)
  --repo <owner/repo>     GitHub repository (default: blah-blah-cell/artex-nexus)
  --no-onboard            Extract and verify binaries without running onboarding
  --no-link               Do not symlink nexus-sync into ~/.local/bin
  -h, --help              Show this help

Onboarding options (forwarded directly to `nexus-sync onboard`):
  -y, --yes               Accept defaults without interactive prompts
  --profile <name>        full | core | kernel | minimal
  --servers <list>        Comma-separated: cve,patch,scope,surface,kernel
  --clients <list>        antigravity,claude-desktop,claude-code,cursor,zcode,freebuff,none
  --db <mode>             full | kev | skip
  --provider <name>       agy-cli | gemini | claude | claude-cli | openai | openai-compatible | ollama | skip
  --model <id>            Optional Sashiko model override
  --workspace <path>      Confined workspace root
  --dry-run               Preview onboarding changes without writing client configs
  --json                  Print JSON summary

Examples:
  curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash
  curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash -s -- --yes --profile full --clients antigravity,claude-desktop --db full
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      INSTALL_DIR="${2:?--dir requires a path}"
      shift 2
      ;;
    --version)
      VERSION="${2:?--version requires a tag or latest}"
      shift 2
      ;;
    --repo)
      REPO="${2:?--repo requires owner/repo}"
      shift 2
      ;;
    --no-onboard)
      NO_ONBOARD=1
      shift
      ;;
    --no-link)
      LINK_BIN=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      ONBOARD_ARGS+=("$@")
      break
      ;;
    *)
      ONBOARD_ARGS+=("$1")
      shift
      ;;
  esac
done

command -v curl >/dev/null 2>&1 || { echo "Missing required tool: curl" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "Missing required tool: tar" >&2; exit 1; }

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os:$arch" in
    Linux:x86_64|Linux:amd64)
      echo "linux-x86_64"
      ;;
    Darwin:arm64|Darwin:aarch64)
      echo "macos-arm64"
      ;;
    *)
      echo "Unsupported prebuilt platform '$os/$arch'. Prebuilt releases currently ship linux-x86_64, macos-arm64, and windows-x86_64." >&2
      echo "Build from source instead: git clone https://github.com/${REPO}.git && cd artex-nexus && ./scripts/install.sh" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "Missing required SHA-256 tool (sha256sum or shasum)" >&2
    exit 1
  fi
}

TARGET="$(detect_target)"
ARCHIVE="artex-nexus-${TARGET}.tar.gz"

if [[ "$VERSION" == "latest" ]]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[*] Downloading ARTEX-Nexus (${VERSION}, ${TARGET}) from ${REPO}..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*"f {print $1; exit}' "${TMP_DIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_SHA" ]]; then
  echo "Checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt; aborting." >&2
  exit 1
fi
ACTUAL_SHA="$(sha256_file "${TMP_DIR}/${ARCHIVE}")"
if [[ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
  echo "SHA-256 mismatch for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "[+] SHA-256 verified: ${ACTUAL_SHA}"

STAGE_DIR="${TMP_DIR}/stage"
mkdir -p "$STAGE_DIR" "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$STAGE_DIR" --strip-components=1

# Preserve existing user state (data/, config/scope.yaml, config/sashiko.toml, .env) during upgrades.
mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/config" "$INSTALL_DIR/data/receipts" "$INSTALL_DIR/data/auth" "$INSTALL_DIR/data/sashiko" "$INSTALL_DIR/workspace"
chmod 700 "$INSTALL_DIR/data/auth" 2>/dev/null || true

if [[ -d "$STAGE_DIR/bin" ]]; then
  cp -f "$STAGE_DIR/bin/"* "$INSTALL_DIR/bin/"
  chmod +x "$INSTALL_DIR/bin/"*
else
  for bin in nexus-sync cve-intel-mcp patch-diff-mcp scope-guard-mcp attack-surface-mcp kernel-intel-mcp; do
    if [[ -f "$STAGE_DIR/$bin" ]]; then
      cp -f "$STAGE_DIR/$bin" "$INSTALL_DIR/bin/$bin"
      chmod +x "$INSTALL_DIR/bin/$bin"
    fi
  done
fi

for dir in knowledge skills .agents scripts; do
  if [[ -d "$STAGE_DIR/$dir" ]]; then
    rm -rf "$INSTALL_DIR/$dir"
    cp -R "$STAGE_DIR/$dir" "$INSTALL_DIR/$dir"
  fi
done
if [[ -d "$INSTALL_DIR/scripts" ]]; then
  chmod +x "$INSTALL_DIR/scripts/"*.sh 2>/dev/null || true
fi

if [[ -d "$STAGE_DIR/config" ]]; then
  for f in "$STAGE_DIR/config/"*; do
    [[ -f "$f" ]] || continue
    base="$(basename "$f")"
    # Never overwrite live user config files during an upgrade.
    if [[ "$base" == "scope.yaml" || "$base" == "sashiko.toml" ]] && [[ -f "$INSTALL_DIR/config/$base" ]]; then
      continue
    fi
    cp -f "$f" "$INSTALL_DIR/config/$base"
  done
fi

for doc in README.md SETUP.md LICENSE THIRD_PARTY_NOTICES.md SECURITY.md; do
  if [[ -f "$STAGE_DIR/$doc" ]]; then
    cp -f "$STAGE_DIR/$doc" "$INSTALL_DIR/$doc"
  fi
done

if [[ "$LINK_BIN" -eq 1 ]]; then
  mkdir -p "$HOME/.local/bin"
  ln -sf "$INSTALL_DIR/bin/nexus-sync" "$HOME/.local/bin/nexus-sync"
  echo "[+] Linked nexus-sync -> $HOME/.local/bin/nexus-sync"
fi

echo "[+] Installed ARTEX-Nexus binaries into ${INSTALL_DIR}/bin"

if [[ "$NO_ONBOARD" -eq 1 ]]; then
  echo "[*] Skipping onboarding (--no-onboard). Run '${INSTALL_DIR}/bin/nexus-sync onboard --install-dir \"${INSTALL_DIR}\"' anytime."
  exit 0
fi

# Check whether user already requested non-interactive mode.
HAS_YES=0
for arg in "${ONBOARD_ARGS[@]}"; do
  if [[ "$arg" == "-y" || "$arg" == "--yes" ]]; then
    HAS_YES=1
    break
  fi
done

if [[ "$HAS_YES" -eq 0 && ! -t 0 ]]; then
  if [[ -r /dev/tty ]] && (exec </dev/tty) 2>/dev/null; then
    "${INSTALL_DIR}/bin/nexus-sync" onboard --install-dir "$INSTALL_DIR" "${ONBOARD_ARGS[@]}" </dev/tty
    exit $?
  else
    ONBOARD_ARGS+=(--yes)
  fi
fi

"${INSTALL_DIR}/bin/nexus-sync" onboard --install-dir "$INSTALL_DIR" "${ONBOARD_ARGS[@]}"
