#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="$REPO_ROOT/.run"
LOG_DIR="$RUN_DIR/logs"
CMD="${1:-start}"

if [[ -f "$REPO_ROOT/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$REPO_ROOT/.env"
  set +a
fi

HOST="${MCP_HOST:-127.0.0.1}"
DB_PATH="${CVE_DB_PATH:-$REPO_ROOT/data/cve_kb_med_plus.sqlite}"
CONFIG_DIR="${SCOPE_CONFIG_DIR:-$REPO_ROOT/config}"
STATE_DIR="${SCOPE_STATE_DIR:-$REPO_ROOT/data/receipts}"
AUTH_DIR="${NEXUS_AUTH_DIR:-$REPO_ROOT/data/auth}"
SASHIKO_STATE_DIR="${SASHIKO_STATE_DIR:-$REPO_ROOT/data/sashiko}"
WORKSPACE_DIR="${ATTACK_SURFACE_ROOT:-$REPO_ROOT/workspace}"
KNOWLEDGE_DIR="$REPO_ROOT/knowledge"
CORS_ORIGINS="${NEXUS_CORS_ORIGINS:-http://127.0.0.1:8787,http://localhost:8787}"

start_svc() {
  local name="$1"
  shift
  local pid_file="$RUN_DIR/$name.pid"
  if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
    echo "[*] $name already running (pid $(cat "$pid_file"))"
    return
  fi
  nohup "$@" >"$LOG_DIR/$name.log" 2>&1 &
  echo $! >"$pid_file"
  echo "[+] started $name (pid $!)"
}

stop_svc() {
  local name="$1"
  local pid_file="$RUN_DIR/$name.pid"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file")"
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      echo "[-] stopped $name (pid $pid)"
    fi
    rm -f "$pid_file"
  fi
}

status_svc() {
  local name="$1"
  local url="$2"
  local pid_file="$RUN_DIR/$name.pid"
  local pid_state="stopped"
  if [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
    pid_state="pid=$(cat "$pid_file")"
  fi
  local http_state="down"
  if command -v curl >/dev/null 2>&1 && curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
    http_state="healthy"
  fi
  printf "  %-20s %-14s %s (%s)\n" "$name" "$pid_state" "$http_state" "$url"
}

resolve_bin() {
  local name="$1"
  local fallback="$2"
  if [[ -x "$REPO_ROOT/bin/$name" ]]; then
    echo "$REPO_ROOT/bin/$name"
  elif [[ -x "$REPO_ROOT/$fallback" ]]; then
    echo "$REPO_ROOT/$fallback"
  else
    echo "$REPO_ROOT/$fallback"
  fi
}

case "$CMD" in
  start)
    mkdir -p "$RUN_DIR" "$LOG_DIR" "$STATE_DIR" "$AUTH_DIR" "$SASHIKO_STATE_DIR" "$WORKSPACE_DIR"
    chmod 700 "$AUTH_DIR" 2>/dev/null || true

    CVE_BIN="$(resolve_bin cve-intel-mcp target/release/cve-intel-mcp)"
    SYNC_BIN="$(resolve_bin nexus-sync target/release/nexus-sync)"
    PATCH_BIN="$(resolve_bin patch-diff-mcp go/bin/patch-diff-mcp)"
    SCOPE_BIN="$(resolve_bin scope-guard-mcp go/bin/scope-guard-mcp)"
    SURFACE_BIN="$(resolve_bin attack-surface-mcp go/bin/attack-surface-mcp)"
    KERNEL_BIN="$(resolve_bin kernel-intel-mcp go/bin/kernel-intel-mcp)"

    for bin in "$CVE_BIN" "$SYNC_BIN" "$PATCH_BIN" "$SCOPE_BIN" "$SURFACE_BIN" "$KERNEL_BIN"; do
      if [[ ! -x "$bin" ]]; then
        echo "Missing binary $bin. Run ./scripts/quick-install.sh or ./scripts/install.sh first." >&2
        exit 1
      fi
    done

    start_svc cve-intel-mcp "$CVE_BIN" \
      --transport http --host "$HOST" --port 8901 --db-path "$DB_PATH"
    start_svc patch-diff-mcp "$PATCH_BIN" \
      -transport http -host "$HOST" -port 8902

    scope_args=(-transport http -host "$HOST" -port 8903 -config-dir "$CONFIG_DIR" -state-dir "$STATE_DIR")
    if [[ -n "${SCOPE_DEFAULT_POLICY:-}" ]]; then
      scope_args+=(-default-policy "$SCOPE_DEFAULT_POLICY")
    fi
    start_svc scope-guard-mcp "$SCOPE_BIN" "${scope_args[@]}"

    start_svc attack-surface-mcp "$SURFACE_BIN" \
      -transport http -host "$HOST" -port 8904 -workspace-dir "$WORKSPACE_DIR"

    start_svc kernel-intel-mcp "$KERNEL_BIN" \
      -transport http -host "$HOST" -port 8905 \
      -config-dir "$CONFIG_DIR" -auth-dir "$AUTH_DIR" \
      -workspace-dir "$WORKSPACE_DIR" -repo-root "$REPO_ROOT" \
      -sashiko-state-dir "$SASHIKO_STATE_DIR"

    if [[ -f "$DB_PATH" ]]; then
      start_svc nexus-console "$SYNC_BIN" serve \
        --host "$HOST" --port 8088 --db "$DB_PATH" \
        --receipts-dir "$STATE_DIR" --knowledge-dir "$KNOWLEDGE_DIR" \
        --config-dir "$CONFIG_DIR" --auth-dir "$AUTH_DIR" \
        --sashiko-state-dir "$SASHIKO_STATE_DIR" --repo-root "$REPO_ROOT" \
        --cors-origin "$CORS_ORIGINS"
    else
      echo "[!] Skipping nexus-console (:8088): DB not found at $DB_PATH (run nexus-sync fetch)"
    fi

    sleep 1
    "$0" status
    ;;
  stop)
    for svc in nexus-console kernel-intel-mcp attack-surface-mcp scope-guard-mcp patch-diff-mcp cve-intel-mcp; do
      stop_svc "$svc"
    done
    ;;
  status)
    echo "ARTEX-Nexus HTTP services:"
    status_svc cve-intel-mcp "http://$HOST:8901/health"
    status_svc patch-diff-mcp "http://$HOST:8902/health"
    status_svc scope-guard-mcp "http://$HOST:8903/health"
    status_svc attack-surface-mcp "http://$HOST:8904/health"
    status_svc kernel-intel-mcp "http://$HOST:8905/health"
    status_svc nexus-console "http://$HOST:8088/api/stats"
    ;;
  *)
    echo "Usage: $0 [start|stop|status]" >&2
    exit 1
    ;;
esac
