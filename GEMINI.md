# GEMINI.md — ARTEX-Nexus for Google Antigravity (v1)

This repository is natively integrated with **Google Antigravity** (IDE and `agy` CLI) as the v1 AI app target. Always follow [AGENTS.md](AGENTS.md) together with the workspace rules in `.agents/rules/`, skills in `.agents/skills/`, and workflows in `.agents/workflows/`.

## Quick Antigravity v1 Setup
1. Build all 5 MCP servers + `nexus-sync` + CVE DB:
   ```bash
   ./scripts/install.sh --client antigravity
   ```
2. Build the integrated local Sashiko review/scan engine (`vendor/sashiko` -> `target/release/sashiko`):
   ```bash
   ./scripts/build-sashiko.sh   # or: make build-sashiko
   ```
3. Wire all 5 MCP servers into Antigravity (`~/.gemini/antigravity/mcp_config.json` & `~/.gemini/config/mcp_config.json`) and write `config/sashiko.toml` with `provider = "agy-cli"`:
   ```bash
   ./target/release/nexus-sync init-antigravity --write --global-skills --provider agy-cli
   ```

## Attached MCP Servers (5 Servers, 35 Tools)
- `cve-intel-mcp` (`:8901`, Rust, 9 tools): offline Medium+ CVE/KEV/EPSS/OSV/writeups SQLite FTS5 KB (`data/cve_kb_med_plus.sqlite`).
- `patch-diff-mcp` (`:8902`, Go, 2 tools): SSRF-hardened GitHub/GitLab commit & PR diff analyzer.
- `scope-guard-mcp` (`:8903`, Go, 6 tools): scope allowlist enforcer (`config/`) + SHA-256 hash-chained evidence ledger (`data/receipts/`).
- `attack-surface-mcp` (`:8904`, Go, 4 tools): workspace-confined OpenAPI, SPA JS endpoint, static sink, and JWT/header auditor.
- `kernel-intel-mcp` (`:8905`, Go, 14 tools):
  - **Syzbot live fetch & authorized auth**: `syzbot_list_bugs`, `syzbot_get_bug`, `syzbot_fetch_artifact`, `syzbot_auth` (Google OAuth2 via `gcloud auth print-access-token`, bearer token, or AppEngine `SACSID` cookie).
  - **Sashiko.dev live fetch & authorized auth**: `sashiko_list_patchsets`, `sashiko_get_review`, `sashiko_list_bugs`, `sashiko_get_bug`, `sashiko_auth` (maintainer/ACL email magic link `request_link` -> `verify_link` -> `mint_api_token`, refresh, or `SASHIKO_API_TOKEN`).
  - **Integrated local Sashiko (`vendor/sashiko`)**: `sashiko_local_status`, `sashiko_configure_llm` (`agy-cli` default, `gemini`, `claude`, `claude-cli`, `openai`, `openai-compatible`, `ollama`, `bedrock`, `vertex`), `sashiko_local_review`, `sashiko_local_scan`, `sashiko_local_submit`.

## Antigravity Skills, Workflows & Subagents
- **Workspace skills** (`.agents/skills/`): all 12 ARTEX-Nexus security & kernel skills PLUS 4 adapted Antigravity default skills (`env-setup`, `github-security-ops`, `subagent-orchestration`, `interactive-security-briefing`).
- **Workflows** (`.agents/workflows/`): `/syzbot-triage`, `/sashiko-review`, `/kernel-hunt`, `/antigravity-setup`.
- **Subagents**: Delegate multi-step research and parallel triage using Antigravity's `research`, `self`, and `define_subagent` / `invoke_subagent` tools as documented in `.agents/rules/antigravity-subagent-routing.md` and `.agents/skills/subagent-orchestration/SKILL.md`.
- **Never dirty submodules**: Never edit files directly inside `vendor/ARTEX` or `vendor/sashiko`; ARTEX UI edits go in `ui-overlay/` and Sashiko config lives in `config/sashiko.toml`.
