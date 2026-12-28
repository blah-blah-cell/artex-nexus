# Audit Report: `elementalsouls/Claude-BugHunter`

- **Repository**: https://github.com/elementalsouls/Claude-BugHunter
- **Audited commit**: `1c58d981e247b141e3e8f72efcf57f046cc34bd9` (code/skills identical to `f2fbee552cee50e7154e843220fed447db42cd98`; verified diff only updated `assets/star-history-*.svg`)
- **Audit date**: `2026-12-28`
- **Status**: **Audited — Approved as opt-in curated skill pack (do not auto-vendor all 88 skills)**

## 1. Licensing Check
- **Code (`LICENSE`)**: MIT License
- **Documentation & Skill Content (`LICENSE-CONTENT`, `NOTICE`)**: **CC BY 4.0**
- **Decision**: Because skill content is CC BY 4.0 (not MIT), ARTEX-Nexus does **not** copy upstream skill bodies into this repository. Users install them opt-in from a local clone via `nexus-sync integrations install-pack claude-bughunter --source-dir <clone>/skills`, which writes an `ATTRIBUTION.txt` notice alongside the installed pack. Attribution is also recorded in [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## 2. Static Safety & Script Audit
- **`mcp/hackerone/server.py`**: Pure Python stdlib (`urllib.request`, `json`). Connects only to `https://api.hackerone.com/v1/hackers`, `https://hackerone.com/graphql`, and `https://hackerone.com/reports/<int>.json`. Reads optional Basic Auth credentials from env vars. No `subprocess`, `os.system`, `eval`, or `exec`.
- **`scripts/install-community-skills.sh`**: Uses `git clone --depth=1` from explicit GitHub URLs; no `curl | bash` or `wget | sh`.
- **88 `skills/*/SKILL.md` scan**:
  - Flagged strings (`ignore previous instructions`, `eval(`, `os.system(`, `curl ... | bash`, `rm -rf /`) were manually reviewed and confirmed to be **defensive/educational examples** (e.g., `hunt-llm-ai` documenting OWASP LLM01 prompt injection, `bb-local-toolkit` listing sink `grep` patterns, `supply-chain-attack-recon` summarizing the historical Codecov incident).
  - No hidden prompt-injection overrides, credential exfiltration directives, or automatic scope bypasses were observed.

## 3. Overlap & Guardrail Filtering
- **Curated default pack (12 skills)**:
  `bb-methodology`, `triage-validation`, `evidence-hygiene`, `hunt-ssrf`, `hunt-idor`, `hunt-oauth`, `hunt-auth-bypass`, `hunt-sqli`, `hunt-xss`, `hunt-rce`, `hunt-graphql`, `hunt-race-condition`.
- **Excluded by default**:
  - `hunt-captcha-bypass` — excluded to honor anti-bot / ethics guardrails.
  - `bb-local-toolkit`, `bug-bounty` — large omnibus duplicates overlapping ARTEX-Nexus's MCP-wired skills (`attack-surface-auditing`, `evidence-based-triage`, `scope-disciplined-recon`, `spa-js-endpoint-hunting`).
  - `meme-coin-audit`, `web3-audit` — outside the core web/API/kernel focus.

## 4. Recommended Install Workflow
```bash
# One-command opt-in fetch, static audit gate, and install (with ATTRIBUTION.txt):
./target/release/nexus-sync integrations install-pack claude-bughunter --fetch

# Or from an existing local clone:
git clone --depth 1 https://github.com/elementalsouls/Claude-BugHunter.git /tmp/cbh
./target/release/nexus-sync integrations audit-skills --dir /tmp/cbh/skills
./target/release/nexus-sync integrations install-pack claude-bughunter --source-dir /tmp/cbh/skills
```
Always pair installed skills with `scope-guard-mcp` so target checks and SHA-256 evidence receipts remain enforced.
