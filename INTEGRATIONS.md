# ARTEX-Nexus Integrations & Skill Pack Shrine

ARTEX-Nexus brings high-signal security repositories together behind one contract:

**audit first → license boundary → scope check → normalized output/SARIF → SHA-256 evidence receipt**

## Integration Tiers

| Tier | Description | Example |
|---|---|---|
| `feed` | Public vulnerability data feeds with configurable fallback mirrors (`config/sources.json`). | `cisagov/kev-data`, `empiricalsec/epss_scores` |
| `importer` | Read-only parser for external tool outputs (no upstream code vendored or executed). | `KeygraphHQ/shannon` |
| `skill-pack` | Audited `SKILL.md` playbooks installed opt-in into `.agents/skills/` (never bloated into default context). | `elementalsouls/Claude-BugHunter`, `linux-sec-expert` |
| `core` | Rare foundational engines integrated directly via `vendor/` submodules. | `BaaRai/ARTEX`, `sashiko-dev/sashiko` |

## Registered Integrations

| ID | Upstream | License | Tier | Audit Status | Pinned Ref |
|---|---|---|---|---|---|
| `shannon` | [`KeygraphHQ/shannon`](https://github.com/KeygraphHQ/shannon) | `AGPL-3.0` (external read-only only) | `importer` | `audited` (2026-12-21) | `main` (format audited) |
| `claude-bughunter` | [`elementalsouls/Claude-BugHunter`](https://github.com/elementalsouls/Claude-BugHunter) | `MIT` code / `CC-BY-4.0` content | `skill-pack` | `audited` (2026-12-21) — [AUDIT.md](integrations/claude-bughunter/AUDIT.md) | `f2fbee55` |
| `linux-sec-expert` | First-party ARTEX-Nexus | `MIT` | `skill-pack` | `audited` (2026-12-21) | `0.7.0` |

## Weekly Drop Audit Gate

Before adding any new repo under `integrations/<slug>/manifest.json`:

1. **License check**: Verify code and content licenses separately (`AGPL-3.0` stays external/read-only; `CC BY 4.0` preserves attribution).
2. **Static safety & prompt-injection scan**: Run `nexus-sync integrations audit-skills --dir <path>` and manually review every flagged line.
3. **Egress & script review**: Inspect any bundled scripts or MCP servers for remote shell pipes, arbitrary exec, or unredacted credential handling.
4. **Offline fixture test**: Add a synthetic sanitized fixture under `integrations/<slug>/fixtures/` with unit tests.
5. **Pin ref & update notices**: Record exact commit/version in `manifest.json` and attribution in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## CLI Quickstart

```bash
# List all registered integrations and installation status
./target/release/nexus-sync integrations list

# Import a sanitized Shannon report read-only (strips raw exploit blocks, redacts secrets, enriches CVEs)
./target/release/nexus-sync import shannon \
  --input path/to/comprehensive_security_assessment_report.md \
  --db data/cve_kb_med_plus.sqlite \
  --sarif shannon-sanitized.sarif

# Install the original MIT Linux Security Expert skill pack (5 skills)
./target/release/nexus-sync integrations install-pack linux-sec-expert

# Audit & install the curated 12-skill web bug-hunt pack from a local Claude-BugHunter clone
git clone --depth 1 https://github.com/elementalsouls/Claude-BugHunter.git /tmp/cbh
./target/release/nexus-sync integrations audit-skills --dir /tmp/cbh/skills
./target/release/nexus-sync integrations install-pack claude-bughunter --source-dir /tmp/cbh/skills
```

All of the above are also exposed in the **Integrations & Shrine** section of the local web console (`nexus-sync serve --host 127.0.0.1 --port 8088`).
