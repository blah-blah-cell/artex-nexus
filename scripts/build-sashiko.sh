#!/usr/bin/env bash
set -euo pipefail

# Build upstream vendor/sashiko cleanly into ARTEX-Nexus's target/release/
# without modifying files inside vendor/sashiko, sync prompt bundles into
# data/sashiko/projects/, and initialize config/sashiko.toml.

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="local" # local (lightweight + cache) or daemon (full HTTP server + SQLite + web UI)
PROVIDER="${SASHIKO_LLM_PROVIDER:-}"
MODEL="${SASHIKO_LLM_MODEL:-}"

usage() {
  cat <<'EOF'
Usage: ./scripts/build-sashiko.sh [options]

Options:
  --mode local|daemon       Build local review/scan binary (default, fast) or full daemon + sashiko-cli
  --provider <name>         Configure config/sashiko.toml provider (agy-cli|gemini|claude|claude-cli|openai|openai-compatible|ollama)
  --model <id>              Override default model for the chosen provider
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="${2:-local}"
      shift 2
      ;;
    --provider)
      PROVIDER="${2:-}"
      shift 2
      ;;
    --model)
      MODEL="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$MODE" != "local" && "$MODE" != "daemon" ]]; then
  echo "Invalid --mode '$MODE' (expected local or daemon)" >&2
  exit 1
fi

cd "$REPO_ROOT"

if [[ -f "$REPO_ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$REPO_ROOT/.env"
  set +a
fi

if [[ -d .git && ! -f vendor/sashiko/Cargo.toml ]]; then
  echo "[*] Initializing vendor/sashiko git submodule..."
  git submodule update --init --depth 1 vendor/sashiko
fi

if [[ ! -f vendor/sashiko/Cargo.toml ]]; then
  echo "Missing vendor/sashiko/Cargo.toml. Run: git submodule update --init vendor/sashiko" >&2
  exit 1
fi

command -v cargo >/dev/null 2>&1 || { echo "Missing required tool: cargo" >&2; exit 1; }

mkdir -p "$REPO_ROOT/target/release" "$REPO_ROOT/data/sashiko/projects" "$REPO_ROOT/config"

SASHIKO_PATCHED=0
cleanup_sashiko() {
  if [[ "$SASHIKO_PATCHED" -eq 1 ]]; then
    git -C "$REPO_ROOT/vendor/sashiko" checkout -- . 2>/dev/null || true
    git -C "$REPO_ROOT/vendor/sashiko" clean -fd 2>/dev/null || true
  fi
}
trap cleanup_sashiko EXIT

if [[ -d "$REPO_ROOT/patches/sashiko" ]]; then
  shopt -s nullglob
  for p in "$REPO_ROOT"/patches/sashiko/*.patch; do
    echo "[*] Applying Sashiko hardening patch: $(basename "$p")"
    git -C "$REPO_ROOT/vendor/sashiko" apply --check "$p"
    git -C "$REPO_ROOT/vendor/sashiko" apply "$p"
    SASHIKO_PATCHED=1
  done
  shopt -u nullglob
fi

echo "[*] Building integrated Sashiko ($MODE mode) from vendor/sashiko..."
if [[ "$MODE" == "daemon" ]]; then
  cargo build --release --manifest-path "$REPO_ROOT/vendor/sashiko/Cargo.toml" \
    --target-dir "$REPO_ROOT/target/sashiko-build" \
    --bins
  cp "$REPO_ROOT/target/sashiko-build/release/sashiko" "$REPO_ROOT/target/release/sashiko"
  cp "$REPO_ROOT/target/sashiko-build/release/sashiko-cli" "$REPO_ROOT/target/release/sashiko-cli"
else
  cargo build --release --manifest-path "$REPO_ROOT/vendor/sashiko/Cargo.toml" \
    --target-dir "$REPO_ROOT/target/sashiko-build" \
    --no-default-features --features cache --bin sashiko
  cp "$REPO_ROOT/target/sashiko-build/release/sashiko" "$REPO_ROOT/target/release/sashiko"
fi

echo "[*] Syncing Sashiko prompt bundles into data/sashiko/projects/..."
for proj in linux gcc qemu zephyr llvm binutils-gdb e2fsprogs sashiko; do
  if [[ -d "$REPO_ROOT/vendor/sashiko/projects/$proj/prompts" ]]; then
    mkdir -p "$REPO_ROOT/data/sashiko/projects/$proj"
    rm -rf "$REPO_ROOT/data/sashiko/projects/$proj/prompts"
    cp -R "$REPO_ROOT/vendor/sashiko/projects/$proj/prompts" "$REPO_ROOT/data/sashiko/projects/$proj/prompts"
  fi
done

if [[ ! -f "$REPO_ROOT/config/sashiko.toml" || -n "$PROVIDER" ]]; then
  chosen_provider="$PROVIDER"
  if [[ -z "$chosen_provider" ]]; then
    if command -v agy >/dev/null 2>&1; then
      chosen_provider="agy-cli"
    elif [[ -n "${GEMINI_API_KEY:-}" || -n "${LLM_API_KEY:-}" ]]; then
      chosen_provider="gemini"
    elif [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
      chosen_provider="claude"
    elif [[ -n "${ARTEX_LLM_BASE_URL:-}" ]]; then
      chosen_provider="openai-compatible"
    elif [[ -n "${OPENAI_API_KEY:-}" ]]; then
      chosen_provider="openai"
    else
      chosen_provider="agy-cli"
    fi
  fi

  if [[ -x "$REPO_ROOT/target/release/nexus-sync" ]]; then
    cfg_args=(sashiko configure --provider "$chosen_provider" --config-dir "$REPO_ROOT/config")
    if [[ -n "$MODEL" ]]; then
      cfg_args+=(--model "$MODEL")
    fi
    if [[ "$MODE" == "daemon" ]]; then
      cfg_args+=(--enable-daemon)
    fi
    echo "[*] Writing integrated config/sashiko.toml (provider=$chosen_provider)..."
    "$REPO_ROOT/target/release/nexus-sync" "${cfg_args[@]}"
  else
    cp "$REPO_ROOT/config/sashiko.example.toml" "$REPO_ROOT/config/sashiko.toml"
    chmod 600 "$REPO_ROOT/config/sashiko.toml"
  fi
fi

echo "[+] Integrated Sashiko ready at: $REPO_ROOT/target/release/sashiko"
echo "    Config:  $REPO_ROOT/config/sashiko.toml"
echo "    Prompts: $REPO_ROOT/data/sashiko/projects/"
