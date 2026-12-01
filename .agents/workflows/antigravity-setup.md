---
description: One-command setup to build ARTEX-Nexus + integrated local Sashiko and wire all 5 MCP servers and skills into Google Antigravity (v1).
---

# /antigravity-setup Workflow

1. Run native build + CVE DB fetch:
   ```bash
   ./scripts/install.sh --client antigravity
   ```
2. Build integrated local Sashiko (`vendor/sashiko` -> `target/release/sashiko` + prompt bundles):
   ```bash
   ./scripts/build-sashiko.sh
   ```
3. Wire all 5 MCP servers into Antigravity (`~/.gemini/antigravity/mcp_config.json` & `~/.gemini/config/mcp_config.json`), optionally install global skills (`~/.gemini/skills/`), and write `config/sashiko.toml` (`provider = "agy-cli"`):
   ```bash
   ./target/release/nexus-sync init-antigravity --write --global-skills --provider agy-cli
   ```
4. Optional: Sign in with authorized accounts:
   - Syzbot: `./target/release/nexus-sync auth syzbot-gcloud`
   - Sashiko.dev: `./target/release/nexus-sync auth sashiko-request-link --email you@domain.org`
5. Verify everything:
   ```bash
   ./target/release/nexus-sync doctor
   ./target/release/nexus-sync sashiko status
   ./target/release/nexus-sync auth status
   make test
   ```
