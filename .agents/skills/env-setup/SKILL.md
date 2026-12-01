---
name: env-setup
description: Inspect the ARTEX-Nexus workspace, initialize vendor/ARTEX and vendor/sashiko submodules, build all 5 MCP servers and integrated local Sashiko, fetch and verify the CVE DB, wire Antigravity mcp_config.json, and verify tests.
---

# ARTEX-Nexus Environment Setup (Antigravity Default Skill Integration)

Adapted from Antigravity's default `env-setup` workflow specifically for **ARTEX-Nexus**:

1. **Inspect toolchain & repo state**:
   - Check `rustc --version`, `cargo --version`, `go version`, `git submodule status`, and optional `agy --version` / `gcloud --version` / `docker --version`.
   - Never leave dirty edits inside `vendor/ARTEX` or `vendor/sashiko`.
2. **Initialize submodules & directories**:
   - `git submodule update --init --depth 1 vendor/sashiko` (and `vendor/ARTEX` if building full ARTEX stack).
   - Ensure `data/`, `data/receipts/`, `data/auth/`, `data/sashiko/`, and `workspace/` exist.
3. **Build all 5 MCP servers + `nexus-sync` + CVE DB**:
   - Run `./scripts/install.sh --client antigravity` (or `--skip-db` in offline environments, followed by `nexus-sync seed-kev` if needed).
   - Build integrated local Sashiko: `./scripts/build-sashiko.sh` (or `make build-sashiko`).
4. **Configure Antigravity v1 + Local Sashiko LLM**:
   - Run `./target/release/nexus-sync init-antigravity --write --global-skills --provider agy-cli` (or choose `--provider gemini|claude|openai|openai-compatible|ollama`).
   - Verify `config/sashiko.toml` has no embedded API keys and `data/auth/credentials.json` (if present) is mode `0600`.
5. **Verify everything end-to-end**:
   - `./target/release/nexus-sync doctor`
   - `make test && make lint`
   - `./target/release/nexus-sync sashiko status`
   - `./target/release/nexus-sync auth status`
