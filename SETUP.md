# Setup guide

Install, configure, and verify ARTEX-Nexus on Linux, macOS, or Windows (for human operators and coding agents).

## Choose a mode

| Goal | Command | Prerequisites |
|---|---|---|
| **Fastest setup (prebuilt single release + onboarding)** | `curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh \| bash` | `curl`, `tar` (no Rust/Go needed) |
| **Windows fastest setup (prebuilt + onboarding)** | `irm https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.ps1 \| iex` | PowerShell 5.1+ / 7+ |
| Source build + onboarding / local Sashiko | `./scripts/install.sh --with-sashiko --onboard` | Rust (`cargo` 1.96+), Go 1.26+ |
| Full Docker stack (ARTEX + Postgres + 5 HTTP MCPs + Console) | `./scripts/install.sh --mode docker` (or `.\scripts\install.ps1 -Mode docker`) | Docker + `docker compose` |
| Native HTTP MCPs + local Web Console (`:8088`) | `./scripts/start-mcps.sh start` (works in both `~/.artex-nexus` and source checkouts) | Installed binaries |
| Native ARTEX with embedded `/nexus` UI | `./scripts/build-artex-ui.sh` (or `.\scripts\build-artex-ui.ps1`) | Go, Node.js 20+ / npm |

## 0. Zero-toolchain quick install & customizable onboarding

Every GitHub Release ships a single self-contained archive per OS (`artex-nexus-linux-x86_64.tar.gz`, `artex-nexus-macos-arm64.tar.gz`, `artex-nexus-windows-x86_64.zip`) containing all 6 binaries (`bin/`), starter configs (`config/`), playbooks (`knowledge/`), skills (`skills/`, `.agents/`), and `scripts/start-mcps.sh`, accompanied by `SHA256SUMS.txt` and GitHub build provenance attestations.

```bash
# Interactive guided onboarding (verifies SHA-256 before unpacking into ~/.artex-nexus)
curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash

# Scriptable non-interactive onboarding with custom profile, clients, DB, and LLM provider
curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash -s -- \
  --yes \
  --profile full \
  --clients antigravity,claude-desktop,cursor \
  --db full \
  --provider agy-cli
```

### `nexus-sync onboard` customization reference

| Flag | Values | Default |
|---|---|---|
| `--profile` | `full` (5 MCPs / 35 tools), `core` (4 Web/AppSec MCPs), `kernel` (4 Kernel/CVE MCPs), `minimal` (CVE + Scope) | `full` |
| `--servers` | Explicit comma-separated override: `cve,patch,scope,surface,kernel` | from `--profile` |
| `--clients` | `antigravity`, `claude-desktop`, `claude-code`, `cursor`, `zcode`, `freebuff`, `none` | auto-detected on host |
| `--claude-code-scope` | `user` (`~/.claude.json`) or `project` (`<workspace>/.mcp.json`) | `user` |
| `--db` | `full` (nightly Medium+ SQLite ~230k CVEs), `kev` (fast CISA KEV starter), `skip` | `full` |
| `--provider` | `agy-cli`, `gemini`, `claude`, `claude-cli`, `openai`, `openai-compatible`, `ollama`, `skip` | `agy-cli` (when kernel MCP enabled) |
| `--workspace` | Confined workspace path for `attack-surface-mcp` and `kernel-intel-mcp` | `<install-dir>/workspace` |
| `--dry-run` / `--json` | Preview without writing client configs or print machine-readable JSON | `false` |

Client configs are always merged atomically (`*.tmp` + rename) so existing unrelated MCP servers and settings are preserved.

## 1. Clone with submodules (for source builds, local Sashiko, or Docker)

```bash
git clone --recurse-submodules https://github.com/blah-blah-cell/artex-nexus.git
cd artex-nexus
```

If you already cloned without `--recurse-submodules`:

```bash
git submodule update --init --recursive
```

## 2. Source & Docker installation

### Linux / macOS
```bash
./scripts/install.sh
# Or with MCP JSON printed immediately:
./scripts/install.sh --client claude    # antigravity | claude | cursor | zcode | freebuff | artex
# Or Docker Compose mode:
./scripts/install.sh --mode docker
```

### Windows (PowerShell)
```powershell
.\scripts\install.ps1
# Or print MCP client JSON:
.\scripts\install.ps1 -Client claude
# Or Docker Compose mode:
.\scripts\install.ps1 -Mode docker
```

What the installer does:
1. Initializes `vendor/ARTEX` if empty.
2. Creates `data/`, `data/receipts/`, and `workspace/`.
3. Creates `.env` from `.env.example` with fresh random `POSTGRES_PASSWORD` and `MCP_AUTH_TOKEN` if `.env` does not already exist.
4. In `native` mode: compiles Rust (`target/release/nexus-sync`, `target/release/cve-intel-mcp`) and Go (`go/bin/patch-diff-mcp`, `go/bin/scope-guard-mcp`, `go/bin/attack-surface-mcp`), downloads the prebuilt SQLite database (`cve-db-latest`) with SHA-256 verification, and runs `nexus-sync doctor`.
5. In `docker` mode: fetches the CVE DB into `./data` and runs `docker compose up -d --build`.

Skip the DB download during offline testing with `--skip-db` (`-SkipDb` on Windows). For a lightweight KEV-only starter DB without downloading the full snapshot, run `nexus-sync seed-kev`. KEV and EPSS feed preference order and fallback mirrors are configured in `config/sources.json` (override with `--sources-config` or `NEXUS_SOURCES_CONFIG`).

## 3. Wire into an IDE or CLI agent (`stdio`)

Generate ready-to-paste JSON for your client:

```bash
./target/release/nexus-sync init-mcp --client claude       # Claude Code / Desktop
./target/release/nexus-sync init-mcp --client cursor       # Cursor
./target/release/nexus-sync init-mcp --client antigravity  # Antigravity
./target/release/nexus-sync init-mcp --client zcode        # ZCode
./target/release/nexus-sync init-mcp --client freebuff     # Freebuff
./target/release/nexus-sync init-mcp --client artex        # ARTEX HTTP MCP map
```

Notes for agents configuring `stdio` servers:
- `cve-intel-mcp` reads `--db-path` (default `data/cve_kb_med_plus.sqlite`).
- `scope-guard-mcp` confines policy reads to `--config-dir` (`SCOPE_CONFIG_DIR`, default `config/`) and stores receipts in `--state-dir` (`SCOPE_STATE_DIR`, default `data/receipts/`). Put engagement scope YAML/JSON files inside `config/` (see `config/scope.example.yaml`).
- `attack-surface-mcp` confines all file reads to `--workspace-dir` (`ATTACK_SURFACE_ROOT`, default `.`). Point `--workspace-dir` at the directory containing code, OpenAPI specs, or JS bundles you want audited.
- `patch-diff-mcp` works without a token; set `GITHUB_TOKEN` to raise GitHub API rate limits (sent only to `api.github.com`).

## 4. Wire into `BaaRai/ARTEX` (HTTP MCPs + UI overlay)

### Option A: Docker Compose (recommended)
```bash
./scripts/install.sh --mode docker
docker compose ps
```
All four MCP containers expose `/health` and require `Authorization: Bearer $MCP_AUTH_TOKEN` on `/mcp`. Once `artex` is healthy on `http://127.0.0.1:8787`, attach the 4 MCPs, 8 skills, prompts, and proxy traffic binding:

```bash
set -a && source .env && set +a
export ARTEX_UI_PASSWORD="<your-artex-ui-password>"
./target/release/nexus-sync bootstrap \
  --docker-network \
  --artex-url "http://127.0.0.1:${ARTEX_PORT:-8787}" \
  --mcp-auth-token "$MCP_AUTH_TOKEN"
```

### Option B: Native host services + embedded `/nexus` UI
1. Build ARTEX with the `/nexus` UI overlay embedded (leaves `vendor/ARTEX` clean):
   ```bash
   ./scripts/build-artex-ui.sh linux amd64 ./dist/artex-nexus-server
   # Windows: .\scripts\build-artex-ui.ps1 -TargetOS windows -TargetArch amd64 -Output .\dist\artex-nexus-server.exe
   ```
2. Start the 4 HTTP MCP servers (`:8901`-`:8904`) and local console (`:8088`):
   ```bash
   ./scripts/start-mcps.sh start
   ./scripts/start-mcps.sh status
   ```
3. Start your PostgreSQL instance and `./dist/artex-nexus-server`, then run `nexus-sync bootstrap`:
   ```bash
   set -a && source .env && set +a
   export ARTEX_UI_PASSWORD="<your-artex-ui-password>"
   ./target/release/nexus-sync bootstrap \
     --artex-url http://127.0.0.1:8787 \
     --mcp-host 127.0.0.1 \
     --mcp-auth-token "$MCP_AUTH_TOKEN" \
     --knowledge-dir "$PWD/knowledge" \
     --data-dir "$PWD/data" \
     --config-dir "$PWD/config"
   ```
   Pass `--password-file /path/to/pass` or `--password-stdin` instead of `--password` so credentials do not appear in process listings. If targeting a remote non-loopback ARTEX host, use `https://` (or pass `--allow-insecure-http` for an isolated lab).

## 5. Google Antigravity (v1), Syzbot, Sashiko.dev & Local Sashiko

### One-command Antigravity v1 integration
Build all 5 MCPs (`cve-intel-mcp`, `patch-diff-mcp`, `scope-guard-mcp`, `attack-surface-mcp`, `kernel-intel-mcp`), build integrated local Sashiko (`vendor/sashiko` -> `target/release/sashiko`), and merge the MCP config into Antigravity automatically:
```bash
./scripts/install.sh --with-sashiko --apply-antigravity
# Or run the Antigravity wiring step independently:
./target/release/nexus-sync init-antigravity --write --global-skills --provider agy-cli
```
This configures:
- `~/.gemini/antigravity/mcp_config.json` & `~/.gemini/config/mcp_config.json` with all 5 ARTEX-Nexus MCP servers.
- `.agents/rules/`, `.agents/skills/` (12 ARTEX-Nexus skills + 4 adapted Antigravity default skills: `env-setup`, `github-security-ops`, `subagent-orchestration`, `interactive-security-briefing`), `.agents/workflows/`, and root `GEMINI.md`.
- `config/sashiko.toml` with `provider = "agy-cli"` (uses Antigravity CLI OAuth with zero extra API keys).

### Switch Local Sashiko LLM Provider
Never put raw API keys in `config/sashiko.toml`; export them in `.env` or use CLI OAuth:
```bash
./target/release/nexus-sync sashiko configure --provider agy-cli --model gemini-4-argon
./target/release/nexus-sync sashiko configure --provider gemini --model gemini-4-argon
./target/release/nexus-sync sashiko configure --provider claude --model claude-sonnet-4-6
./target/release/nexus-sync sashiko configure --provider openai --model gpt-5.4 --openai-api responses
./target/release/nexus-sync sashiko configure --provider openai-compatible --base-url https://api.orcarouter.ai/v1 --model openai/gpt-4o-mini
./target/release/nexus-sync sashiko configure --provider ollama --model deepseek-v3
```
Agents can also call `kernel-intel-mcp:sashiko_configure_llm` or use the Web Console (`:8088`) / `/nexus` Kernel Intel tab.

### Authorized Account Sign-In (Syzbot & Sashiko.dev)
Credentials are stored in `data/auth/credentials.json` (mode `0600`), shared across `kernel-intel-mcp`, `nexus-sync auth`, and the Web Console, and strictly scoped to their host:
```bash
# Syzbot (syzkaller.appspot.com) — Google OAuth2 via gcloud (recommended), bearer token, or AppEngine SACSID cookie:
./target/release/nexus-sync auth syzbot-gcloud
./target/release/nexus-sync auth syzbot-token --token "$SYZBOT_BEARER_TOKEN"
./target/release/nexus-sync auth syzbot-cookie --cookie "$SYZBOT_COOKIE"

# Sashiko.dev (eligible MAINTAINERS / ACL principals) — official magic sign-in link flow:
./target/release/nexus-sync auth sashiko-request-link --email you@domain.org
./target/release/nexus-sync auth sashiko-verify --token "https://sashiko.dev/auth/verify?token=..."
./target/release/nexus-sync auth sashiko-mint-token --max-bug-access read   # optional scoped API token
# Or store an existing SASHIKO_API_TOKEN directly:
./target/release/nexus-sync auth sashiko-token --token "$SASHIKO_API_TOKEN"

# Check status without exposing secrets:
./target/release/nexus-sync auth status
```

## 6. Optional smart API fuzzers (`skills/smart-api-fuzzing`)

If you use the `smart-api-fuzzing` skill, install the two upstream open-source fuzzers:
- Schemathesis (Python): `python3 -m venv .venv-fuzz && .venv-fuzz/bin/pip install schemathesis`
- Endava CATS: download the native binary from [github.com/Endava/cats/releases](https://github.com/Endava/cats/releases) and place `cats` on `PATH`.

## 7. Environment variables

| Variable | Used By | Purpose |
|---|---|---|
| `CVE_DB_PATH` | `cve-intel-mcp`, `nexus-sync` | Path to SQLite DB (default `data/cve_kb_med_plus.sqlite`) |
| `CVE_DB_SHA256` | `nexus-sync fetch` | Optional out-of-band SHA-256 pin for DB authenticity |
| `MCP_AUTH_TOKEN` | All 5 HTTP MCPs, `bootstrap`, Compose | Bearer token required on HTTP `/mcp` when set |
| `MCP_HOST` / `MCP_TRANSPORT` | All 5 MCP servers | Bind host (`127.0.0.1`) and transport (`stdio` or `http`) |
| `GITHUB_TOKEN` | `patch-diff-mcp` | Optional GitHub token (sent only to `api.github.com`) |
| `SCOPE_CONFIG_DIR` | `scope-guard-mcp`, `kernel-intel-mcp` | Confined directory for scope policies and `sashiko.toml` |
| `SCOPE_STATE_DIR` | `scope-guard-mcp`, `nexus-sync serve` | Directory for `scopes.json` and `receipts.jsonl` |
| `SCOPE_DEFAULT_POLICY` | `scope-guard-mcp` | Optional policy filename inside `SCOPE_CONFIG_DIR` preloaded into `default` |
| `SCOPE_LEDGER_HMAC_KEY` | `scope-guard-mcp` | Optional HMAC-SHA256 key for ledger tamper/rewrite protection |
| `ATTACK_SURFACE_ROOT` | `attack-surface-mcp`, `kernel-intel-mcp` | Confined root directory for source reads and local Sashiko reviews/scans |
| `NEXUS_AUTH_DIR` | `kernel-intel-mcp`, `nexus-sync` | Directory for `0600` `credentials.json` auth vault (default `data/auth`) |
| `SYZBOT_BEARER_TOKEN` / `SYZBOT_COOKIE` | `kernel-intel-mcp`, `nexus-sync` | Optional env override for authorized `syzkaller.appspot.com` access |
| `SASHIKO_API_TOKEN` | `kernel-intel-mcp`, `nexus-sync` | Optional env override for authorized `sashiko.dev` API access |
| `SASHIKO_LLM_PROVIDER` / `SASHIKO_LLM_MODEL` | `build-sashiko.sh`, `init-antigravity` | Default LLM provider (`agy-cli`) and model for `config/sashiko.toml` |
| `SASHIKO_LOCAL_URL` / `SASHIKO_BIN` | `kernel-intel-mcp`, `nexus-sync` | Loopback URL (`http://127.0.0.1:8080`) and optional binary path for local Sashiko |
| `NEXUS_CORS_ORIGINS` | `nexus-sync serve` | Comma-separated origin allowlist for `:8088` API |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | `docker-compose.yml` | Passed to ARTEX via discrete `ARTEX_PG_*` vars (special chars safe) |

## 8. Verification checklist and common pitfalls

Run these checks after installation:

```bash
# 1. Verify DB integrity and live counts
./target/release/nexus-sync doctor --db data/cve_kb_med_plus.sqlite

# 2. Verify kernel intel auth + integrated local Sashiko status
./target/release/nexus-sync auth status
./target/release/nexus-sync sashiko status

# 3. Run Rust + Go test suites and linters
make test && make lint

# 4. Check HTTP MCP health (when running HTTP mode)
for p in 8901 8902 8903 8904 8905; do curl -fsS "http://127.0.0.1:$p/health" && echo " :$p ok"; done
```

Common pitfalls:
- `CVE database not found`: run `nexus-sync fetch` (or `nexus-sync seed-kev` for a small KEV-only DB).
- `local sashiko binary not found`: run `./scripts/build-sashiko.sh` (`make build-sashiko`) to build `vendor/sashiko` cleanly into `target/release/sashiko`.
- `sashiko denied access (HTTP 401/403)` on `/api/bugs`: pre-existing/embargoed bug access requires an authorized account; sign in via `nexus-sync auth sashiko-request-link` + `sashiko-verify` or `SASHIKO_API_TOKEN`.
- `syzbot requires authorized sign-in`: run `gcloud auth login` then `nexus-sync auth syzbot-gcloud` (or supply an AppEngine `SACSID` cookie).
- `path not found or outside configured root directory` in `attack-surface-mcp` or `kernel-intel-mcp`: place target files/git repos under `ATTACK_SURFACE_ROOT` (`workspace/`) or restart with `--workspace-dir <dir>`.
- `corrupt scopes.json` in `scope-guard-mcp`: `scope-guard-mcp` refuses to wipe a corrupt `scopes.json`; inspect or back up and remove the broken file in `SCOPE_STATE_DIR`.
- Docker Compose fails with `Set MCP_AUTH_TOKEN in .env`: run `./scripts/install.sh` (or `.\scripts\install.ps1`) or set `MCP_AUTH_TOKEN` and `POSTGRES_PASSWORD` in `.env`.
- Console `/api/*` returns `403`: the browser origin or `Host` header is not in `NEXUS_CORS_ORIGINS` / `--cors-origin`. Add your UI origin (for example `http://127.0.0.1:8787`).
- `*.example.com` scope rule didn't match `example.com`: wildcard rules match subdomains only; list `example.com` explicitly if the apex domain is also in scope.
