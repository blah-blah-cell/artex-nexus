# ARTEX-Nexus

[![CI](https://github.com/blah-blah-cell/artex-nexus/actions/workflows/ci.yml/badge.svg)](https://github.com/blah-blah-cell/artex-nexus/actions/workflows/ci.yml)
[![Nightly CVE DB](https://github.com/blah-blah-cell/artex-nexus/actions/workflows/sync-cve-db.yml/badge.svg)](https://github.com/blah-blah-cell/artex-nexus/releases/tag/cve-db-latest)
[![Rust](https://img.shields.io/badge/Rust-engine-orange?logo=rust)](crates/)
[![Go](https://img.shields.io/badge/Go-MCP_services-00ADD8?logo=go)](go/)
[![Trophy Case](https://img.shields.io/badge/CVE_Trophies-Submit_Yours-blueviolet)](TROPHIES.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/blah-blah-cell-artex-nexus-77mfaz)](https://m8ven.ai/mcp/blah-blah-cell-artex-nexus-77mfaz?s=readme)

**Local CVE intelligence and kernel research tools for AI agents.** Ask your agent which packages are vulnerable, pull the patch diff, check scope, and save a verifiable receipt without sending your research data to a hosted service.

ARTEX-Nexus packages a local CVE/OSV/writeup SQLite database, five compiled MCP servers (Rust and Go, 38 tools total) including live **syzbot** + **sashiko.dev** intelligence and an integrated local [`sashiko-dev/sashiko`](https://github.com/sashiko-dev/sashiko) review engine, an offline lockfile scanner, first-class **Google Antigravity (v1)** workspace rules/skills/workflows, and [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX) integration for authorized security testing and vulnerability research.

Only run this against systems you own or have explicit scope to test.

## See it in action

Scan a single `package.json` dependency (`lodash@4.17.20`) offline against the local database:

```console
$ nexus-sync scan --path package.json
Offline SBOM scan: 1 manifests (max_depth=16), 1 deps checked, 4 Medium+ vulns, 0 skipped unpinned/unresolved, 0 unparseable deps, 0 unverifiable ranges (22.42 ms)
  [HIGH | CVSS 8.1 | KEV=false] package.json lodash@4.17.20 (npm) -> fix: 4.18.0 | CVE-2026-4800 (GHSA-r5fr-rjxr-66jc)
  [HIGH | CVSS 7.2 | KEV=false] package.json lodash@4.17.20 (npm) -> fix: 4.17.21 | CVE-2021-23337 (GHSA-35jh-r3h4-6jhm)
  [MEDIUM | CVSS 6.9 | KEV=false] package.json lodash@4.17.20 (npm) -> fix: 4.17.23 | CVE-2025-13465 (GHSA-xxjr-mmjv-4gpg)
  [MEDIUM | CVSS 5.3 | KEV=false] package.json lodash@4.17.20 (npm) -> fix: 4.17.21 | CVE-2020-28500 (GHSA-29mw-wpgm-hmr9)
```

Check the local knowledge base the same way (selected fields shown):

```console
$ nexus-sync doctor
{
  "status": "healthy",
  "schema_version": 2,
  "total_cves": 228783,
  "total_packages": 43267,
  "total_writeups": 1058113,
  "writeups_with_text": 21879,
  "kev_count": 1794,
  "quick_check": "ok"
}
```

The counts above come from the nightly `cve-db-latest` snapshot at the time of writing.

The optional lightweight local helper (`nexus-sync serve` at `http://127.0.0.1:8088`) exposes the API and offline search; the primary console is the original **`BaaRai/ARTEX` web UI** extended via `ui-overlay/` with `/nexus` tabs (CVE/SemVer lookup, Kernel Intel, Scope Ledger, and the Patch Hygiene & Disclosure Gate):

![ARTEX-Nexus local console helper: search lodash CVEs, open CVE-2025-13465, and check lodash 4.17.15](docs/demo-console.gif)

Or ask your agent questions like:

> "Scan this repo for Medium+ dependency CVEs. Show the fixed version and whether each one is in CISA KEV."

## Try it in 60 seconds

No Rust or Go needed. The quick installer verifies `SHA256SUMS.txt`, unpacks into `~/.artex-nexus`, and starts onboarding.

```bash
# Linux / macOS — guided setup
curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash

# Linux / macOS — fast starter using the small CISA KEV database
curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash -s -- \
  --yes --profile core --db kev
```

```powershell
# Windows PowerShell — guided setup
irm https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.ps1 | iex
```

Full flags, client options, and troubleshooting live in [SETUP.md](SETUP.md).

## Why ARTEX-Nexus

- **Local-first CVE intelligence.** 228k+ Medium+ CVEs, 43k+ tracked packages, 1M+ writeup rows, CISA KEV, FIRST EPSS, OSV/GHSA version ranges, and CWE playbooks in one SQLite file. Query it through MCP tools or the web console without a hosted API key.
- **Kernel and patch research loop.** Live syzbot and sashiko.dev feeds, GitHub/GitLab commit and PR diffs, and an integrated local Sashiko review engine for kernel and OSS code.
- **Evidence you can verify.** Scope allowlists and a SHA-256 hash-chained receipt ledger for authorized testing, plus report export.
- **Works with the agent you already use.** stdio and HTTP MCP, with one-command onboarding for Antigravity, Claude, Cursor, Freebuff, and ZCode.

See the [roadmap](ROADMAP.md) for future work and [CONTRIBUTING.md](CONTRIBUTING.md) for ways to help.

## CVE database snapshot (`cve-db-latest`)

GitHub Actions rebuilds the SQLite database nightly from `CVEProject/cvelistV5`, CISA KEV, FIRST EPSS, `github/advisory-database` (OSV/GHSA), `trickest/cve`, and `nuclei-templates`. Each nightly run checks row counts and `PRAGMA quick_check`, then records upstream commit SHAs in the release notes. Unscored KEV records leave `cvss_score` as `NULL` and set `cvss_severity` to `KEV_UNSCORED`. Run `nexus-sync doctor` (or the `get_kb_stats` MCP tool) against your downloaded database to inspect live counts.

## Layout

```mermaid
flowchart TB
    ARTEX["BaaRai/ARTEX (Go + Next.js + Postgres)"]
    AGY["Google Antigravity v1 (IDE + agy CLI)\n.agents/{rules,skills,workflows} + GEMINI.md"]

    subgraph Rust["Rust Workspace + Integrated Sashiko"]
        SYNC["nexus-sync\nDB builder, fetcher, SBOM scanner, web UI, auth/sashiko CLI, Antigravity init"]
        CVE["cve-intel-mcp (:8901)\n12 tools: FTS5 CVEs, writeups, OSV SemVer, CWEs, Shannon/scan/packs"]
        SASHIKO["Local Sashiko (vendor/sashiko -> target/release/sashiko)\nMulti-stage kernel/OSS review + scan (agy-cli / API LLMs)"]
    end

    subgraph Go["Go MCP Services"]
        PATCH["patch-diff-mcp (:8902)\nGitHub/GitLab commit & PR diffs"]
        SCOPE["scope-guard-mcp (:8903)\nScope allowlists + SHA-256 ledger"]
        SURFACE["attack-surface-mcp (:8904)\nOpenAPI, JS endpoints, sinks, JWT/headers"]
        KERNEL["kernel-intel-mcp (:8905)\n14 tools: Live syzbot, sashiko.dev, authorized auth, local Sashiko"]
    end

    DB[("data/cve_kb_med_plus.sqlite")]
    AUTH[("data/auth/credentials.json (0600)")]
    SKILLS["skills/ & .agents/skills/"]

    SYNC -. "ETag + SHA-256 + rename" .-> DB
    ARTEX -- "HTTP /mcp" --> CVE
    ARTEX -- "HTTP /mcp" --> PATCH
    ARTEX -- "HTTP /mcp" --> SCOPE
    ARTEX -- "HTTP /mcp" --> SURFACE
    ARTEX -- "HTTP /mcp" --> KERNEL
    ARTEX -- "ARTEX_SKILL_DIR" --> SKILLS
    AGY -- "stdio" --> CVE
    AGY -- "stdio" --> PATCH
    AGY -- "stdio" --> SCOPE
    AGY -- "stdio" --> SURFACE
    AGY -- "stdio" --> KERNEL
    KERNEL --> AUTH
    KERNEL --> SASHIKO
    CVE --> DB
```

## What's included

### `nexus-sync` (`crates/nexus-sync`)
- `fetch` / `build` / `seed-kev` / `doctor`: builds or pulls `cve_kb_med_plus.sqlite.zst` with ETag caching, `SHA256SUMS.txt` verification, and `PRAGMA quick_check`.
- `scan`: offline lockfile/manifest scanner across 10 formats with SARIF 2.1.0 export and `--fail-on <medium|high|critical>`.
- `serve`: local web console (`127.0.0.1:8088`, strict CORS allowlist) with CVE/writeup search, SemVer checks, SHA-256 receipt verification, local playbooks, **live syzbot + sashiko.dev browser**, **authorized account sign-in**, and **local Sashiko LLM provider configurator**.
- `onboard`: interactive or flag-driven customizable setup wizard — selects MCP server profiles (`full`, `core`, `kernel`, `minimal`, or custom `--servers`), auto-wires multiple AI clients (`antigravity`, `claude-desktop`, `claude-code`, `cursor`, `zcode`, `freebuff`), fetches the CVE DB (`full` or fast `kev`), initializes `config/scope.yaml`, and configures `config/sashiko.toml`.
- `init-antigravity`: one-command Google Antigravity v1 setup — merges all 5 MCP servers into `~/.gemini/{antigravity,config}/mcp_config.json`, installs `.agents/skills/*` into `~/.gemini/skills/`, and writes `config/sashiko.toml` (default `provider = "agy-cli"`).
- `auth`: CLI sign-in manager for authorized **syzbot** (`syzbot-gcloud`, `syzbot-token`, `syzbot-cookie`) and **sashiko.dev** (`sashiko-request-link`, `sashiko-verify`, `sashiko-mint-token`, `sashiko-token`), storing host-scoped credentials in `data/auth/credentials.json` (`0600`).
- `sashiko`: configures `config/sashiko.toml` (`agy-cli`, `gemini`, `claude`, `claude-cli`, `openai`, `openai-compatible`, `ollama`, `bedrock`, `vertex`) and checks integrated local Sashiko readiness.
- `bootstrap`: configures a running ARTEX instance with all 5 HTTP MCP servers, all 14 skills, updated V3 role prompts, `traffic_capture` + `agent_traffic_binding`, turn caps, and optional proxy header rewrite rules.

### MCP servers (stdio + HTTP `/mcp`, 38 tools total)
- `cve-intel-mcp` (`:8901`, Rust, 12 tools): `search_cves`, `search_writeups`, `get_cve_details`, `match_product_cves`, `check_package_version`, `scan_dependencies`, `list_cwe_writeups`, `whats_new`, `get_kb_stats`, `import_shannon_report`, `scan_project_lockfiles`, `manage_integrations`.
- `patch-diff-mcp` (`:8902`, Go, 2 tools): `fetch_cve_patch_diff`, `extract_diff_hunks`.
- `scope-guard-mcp` (`:8903`, Go, 6 tools): `load_scope_policy`, `check_target_in_scope`, `list_in_scope_assets`, `record_evidence_receipt`, `verify_ledger_chain`, `export_report`.
- `attack-surface-mcp` (`:8904`, Go, 4 tools): `audit_openapi_spec`, `scan_source_sinks`, `inspect_jwt_and_headers`, `extract_js_endpoints`.
- `kernel-intel-mcp` (`:8905`, Go, 14 tools):
  - **Syzbot live fetch & auth**: `syzbot_list_bugs`, `syzbot_get_bug`, `syzbot_fetch_artifact`, `syzbot_auth`.
  - **Sashiko.dev live fetch & auth**: `sashiko_list_patchsets`, `sashiko_get_review`, `sashiko_list_bugs`, `sashiko_get_bug`, `sashiko_auth`.
  - **Integrated local Sashiko (`vendor/sashiko`)**: `sashiko_local_status`, `sashiko_configure_llm`, `sashiko_local_review`, `sashiko_local_scan`, `sashiko_local_submit`.

### Google Antigravity v1 Integration, Vendor UI Overlay & Skills
- **`GEMINI.md` + `.agents/{rules,skills,workflows}`**: native Antigravity workspace rules (`artex-nexus-core.md`, `kernel-intel-syzbot-sashiko.md`, `antigravity-subagent-routing.md`), slash-command workflows (`/syzbot-triage`, `/sashiko-review`, `/kernel-hunt`, `/antigravity-setup`), all 14 ARTEX-Nexus skills (including `kernel-patch-hygiene` for real `git format-patch` verification, self-audits, and upstream disclosure hygiene), plus 4 integrated Antigravity default agent skills (`env-setup`, `github-security-ops`, `subagent-orchestration`, `interactive-security-briefing`).
- **`ui-overlay/` + `scripts/build-artex-ui.{sh,ps1}`**: keeps the **original `BaaRai/ARTEX` vendor UI** intact (no separate custom replacement UI) and overlays `/nexus` tabs — **Kernel Intel (Syzbot & Sashiko)**, **Patch Hygiene & Disclosure Gate** (8-item persistent checklist + copy buttons), agent routing, CVE/SemVer lookups, and receipt verification — without mutating `vendor/ARTEX`.

## Install options

Full setup steps, authorized sign-in guides, Sashiko LLM presets, and troubleshooting live in [SETUP.md](SETUP.md).

### 1. Zero-toolchain quick install (recommended — no Rust or Go needed)

Downloads the single self-contained latest release archive for your OS (`linux-x86_64`, `macos-arm64`, or `windows-x86_64`), verifies `SHA256SUMS.txt` before extracting into `~/.artex-nexus`, and launches the guided onboarding wizard:

```bash
# Linux / macOS (interactive guided setup)
curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash

# Linux / macOS (customizable non-interactive setup)
curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash -s -- \
  --yes --profile full --clients antigravity,claude-desktop,cursor --db full --provider agy-cli
```

```powershell
# Windows PowerShell (interactive guided setup)
irm https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.ps1 | iex

# Windows PowerShell (customizable non-interactive setup)
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.ps1))) `
  -Yes -Profile full -Clients antigravity,claude-desktop,cursor -Db full -Provider agy-cli
```

Re-run onboarding anytime to add/remove AI clients, switch MCP server profiles (`full`, `core`, `kernel`, `minimal`, or `--servers cve,patch,scope,surface,kernel`), or change the LLM provider:

```bash
nexus-sync onboard --install-dir ~/.artex-nexus
# Preview changes without writing:
nexus-sync onboard --install-dir ~/.artex-nexus --yes --profile kernel --clients claude-code,cursor --dry-run
```

### 2. Build from source (includes optional integrated local Sashiko & Docker stack)

```bash
git clone --recurse-submodules https://github.com/blah-blah-cell/artex-nexus.git
cd artex-nexus

# Linux / macOS: build all 5 MCPs + local Sashiko + CVE DB + launch onboarding (or --apply-antigravity)
./scripts/install.sh --with-sashiko --onboard

# Windows PowerShell
.\scripts\install.ps1 -WithSashiko -Onboard

# Full Docker Compose stack (Postgres + ARTEX + 5 HTTP MCPs + Web Console)
./scripts/install.sh --mode docker      # or .\scripts\install.ps1 -Mode docker
```

### Common commands
```bash
# Re-run customizable onboarding (profiles, clients, DB mode, scope, Sashiko LLM)
nexus-sync onboard

# Sign in with authorized accounts (0600 local vault in data/auth/credentials.json)
nexus-sync auth syzbot-gcloud
nexus-sync auth sashiko-request-link --email you@domain.org
nexus-sync auth sashiko-verify --token "<emailed-link-or-token>"

# Switch local Sashiko LLM provider anytime (agy-cli | gemini | claude | claude-cli | openai | openai-compatible | ollama)
nexus-sync sashiko configure --provider agy-cli --model gemini-4-argon

# Start / check / stop all 5 HTTP MCP servers + local helper API (Linux / macOS)
./scripts/start-mcps.sh start
./scripts/start-mcps.sh status
```

## Verify it works

Mirrors [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
# Rust workspace (includes nexus-sync --fail-on & SARIF unit tests)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Go MCP services (with race detector)
cd go && go vet ./... && go test -race ./...
```

Prebuilt release binaries (`v0.8.0`: `linux-x86_64`, `macos-arm64`, `windows-x86_64`, and `SHA256SUMS.txt`) are published on the [Releases page](https://github.com/blah-blah-cell/artex-nexus/releases).

## Found a bug with this?

If ARTEX-Nexus helped find a disclosed vulnerability or CVE, add it to [TROPHIES.md](TROPHIES.md) using the [issue template](https://github.com/blah-blah-cell/artex-nexus/issues/new?template=cve-trophy.yml). Do not post undisclosed vulnerabilities or private program details in public issues.

## License

- ARTEX-Nexus code, MCP servers, templates, and skills: MIT ([LICENSE](LICENSE))
- `vendor/ARTEX` (`BaaRai/ARTEX`): AGPL-3.0 ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))
- `vendor/sashiko` (`sashiko-dev/sashiko`): Apache-2.0, The Linux Foundation ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))
- Upstream CVE/OSV/KEV/EPSS/syzbot feeds keep their original licenses ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))
