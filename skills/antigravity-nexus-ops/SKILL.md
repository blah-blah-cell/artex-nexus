---
name: antigravity-nexus-ops
description: Configure, verify, and operate ARTEX-Nexus cleanly inside Google Antigravity (v1 IDE + agy CLI): all 5 MCP servers, workspace/global skills, syzbot & sashiko.dev authorized sign-in, and local Sashiko agy-cli LLM setup.
---

# Antigravity v1 + ARTEX-Nexus Operations

Use this skill when setting up, troubleshooting, or operating ARTEX-Nexus inside **Google Antigravity** (IDE or `agy` CLI):

1. **Build binaries & CVE DB**:
   - Native build (all 5 MCPs + `nexus-sync` + CVE DB): `./scripts/install.sh --client antigravity`
   - Also build integrated local Sashiko (`vendor/sashiko` -> `target/release/sashiko`): `./scripts/build-sashiko.sh` (or `make build-sashiko`)
   - Verify health: `./target/release/nexus-sync doctor` and `make test`.
2. **Wire all 5 MCP servers into Antigravity (`mcp_config.json`)**:
   - Print JSON only: `./target/release/nexus-sync init-antigravity`
   - Merge automatically into `~/.gemini/antigravity/mcp_config.json` & `~/.gemini/config/mcp_config.json` AND write `config/sashiko.toml` (`provider = "agy-cli"`):
     `./target/release/nexus-sync init-antigravity --write --provider agy-cli`
   - Add `--global-skills` to also copy `.agents/skills/*` into `~/.gemini/skills/` for cross-workspace availability.
3. **Configure local Sashiko LLM provider**:
   - Default for Antigravity v1: `agy-cli` (uses `agy` OAuth/subscription, no API key needed).
   - Switch providers anytime via `kernel-intel-mcp:sashiko_configure_llm` or `./target/release/nexus-sync sashiko configure --provider <agy-cli|gemini|claude|claude-cli|openai|openai-compatible|ollama> [--model <id>] [--base-url <url>]`.
4. **Authorized account sign-in (0600 `data/auth/credentials.json`)**:
   - **Syzbot**: `./target/release/nexus-sync auth syzbot-gcloud` (or MCP `syzbot_auth(action="sign_in_gcloud"|"sign_in_bearer"|"sign_in_cookie")`).
   - **Sashiko.dev**: `./target/release/nexus-sync auth sashiko-request-link --email you@domain.org` -> `sashiko-verify --token "<link-or-token>"` -> optional `sashiko-mint-token` (or MCP `sashiko_auth`).
5. **Leverage Antigravity workspace layout**:
   - Always-on guidance lives in `GEMINI.md`, `AGENTS.md`, and `.agents/rules/artex-nexus-core.md`.
   - On-demand domain skills live in `.agents/skills/*/SKILL.md` (including adapted Antigravity default skills: `env-setup`, `github-security-ops`, `subagent-orchestration`, `interactive-security-briefing`).
   - Slash-command playbooks live in `.agents/workflows/*.md` (`/syzbot-triage`, `/sashiko-review`, `/kernel-hunt`, `/antigravity-setup`).
