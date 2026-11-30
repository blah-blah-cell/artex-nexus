# ARTEX-Nexus

[![CI](https://github.com/blah-blah-cell/artex-nexus/actions/workflows/ci.yml/badge.svg)](https://github.com/blah-blah-cell/artex-nexus/actions/workflows/ci.yml)
[![Nightly CVE DB](https://github.com/blah-blah-cell/artex-nexus/actions/workflows/sync-cve-db.yml/badge.svg)](https://github.com/blah-blah-cell/artex-nexus/releases/tag/cve-db-latest)
[![Rust](https://img.shields.io/badge/Rust-engine-orange?logo=rust)](crates/)
[![Go](https://img.shields.io/badge/Go-MCP_services-00ADD8?logo=go)](go/)
[![Trophy Case](https://img.shields.io/badge/CVE_Trophies-Submit_Yours-blueviolet)](TROPHIES.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/blah-blah-cell-artex-nexus-77mfaz?v=4e628846d3d416865dcff9957ca8d424)](https://m8ven.ai/mcp/blah-blah-cell-artex-nexus-77mfaz?s=readme)

ARTEX-Nexus packages a local CVE/OSV/writeup SQLite database, four compiled MCP servers (Rust and Go, 21 tools total), an offline lockfile scanner, and [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX) integration for authorized security testing and vulnerability research.

Only run this against systems you own or have explicit scope to test. See [SECURITY.md](SECURITY.md).

## CVE database snapshot (`cve-db-latest`)

GitHub Actions rebuilds the SQLite database nightly from `CVEProject/cvelistV5`, CISA KEV, FIRST EPSS, `github/advisory-database` (OSV/GHSA), `trickest/cve`, and `nuclei-templates`. Each nightly run checks row counts and `PRAGMA quick_check`, then records upstream commit SHAs in the release notes. Unscored KEV records leave `cvss_score` as `NULL` and set `cvss_severity` to `KEV_UNSCORED`.

Run `nexus-sync doctor` (or the `get_kb_stats` MCP tool) against your downloaded database to inspect live counts for Medium+ CVEs, CISA KEV entries, writeup excerpts (`writeups_fts`), and OSV/GHSA package version ranges.

## Layout

```mermaid
flowchart TB
    ARTEX["BaaRai/ARTEX (Go + Next.js + Postgres)"]
    IDE["MCP Clients (stdio)"]

    subgraph Rust["Rust Workspace"]
        SYNC["nexus-sync\nDB builder, fetcher, SBOM scanner, web UI, bootstrapper"]
        CVE["cve-intel-mcp (:8901)\n9 tools: FTS5 CVEs, writeups, OSV SemVer, CWEs"]
    end

    subgraph Go["Go MCP Services"]
        PATCH["patch-diff-mcp (:8902)\nGitHub/GitLab commit & PR diffs"]
        SCOPE["scope-guard-mcp (:8903)\nScope allowlists + SHA-256 ledger"]
        SURFACE["attack-surface-mcp (:8904)\nOpenAPI, JS endpoints, sinks, JWT/headers"]
    end

    DB[("data/cve_kb_med_plus.sqlite")]
    SKILLS["skills/*/SKILL.md"]

    SYNC -. "ETag + SHA-256 + rename" .-> DB
    ARTEX -- "HTTP /mcp" --> CVE
    ARTEX -- "HTTP /mcp" --> PATCH
    ARTEX -- "HTTP /mcp" --> SCOPE
    ARTEX -- "HTTP /mcp" --> SURFACE
    ARTEX -- "ARTEX_SKILL_DIR" --> SKILLS
    IDE -- "stdio" --> CVE
    IDE -- "stdio" --> PATCH
    IDE -- "stdio" --> SCOPE
    IDE -- "stdio" --> SURFACE
    CVE --> DB
```

## What's included

### `nexus-sync` (`crates/nexus-sync`)
- `fetch`: pulls `cve_kb_med_plus.sqlite.zst` from GitHub Releases with ETag caching (`304`), verifies `SHA256SUMS.txt` (fails if missing unless `--allow-unverified`), runs `PRAGMA quick_check`, and swaps the file in place.
- `build`: builds the SQLite database locally across multiple threads using `rayon`.
- `scan`: checks lockfiles and manifests offline across 10 formats (`package-lock.json`, `package.json` pinned versions, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `go.mod`, `Cargo.lock`, `composer.lock`, `pom.xml`), exports SARIF 2.1.0, and supports `--fail-on <medium|high|critical>`.
- `serve`: runs the local web console (`127.0.0.1:8088` by default, CORS allowlist via `--cors-origin`) for CVE/writeup search, SemVer checks, SHA-256 receipt verification, and local playbooks.
- `bootstrap`: configures a running ARTEX instance with the 4 HTTP MCP servers, all 8 skills, role prompts, `traffic_capture` + `agent_traffic_binding`, turn caps, and optional proxy header rewrite rules.
- `init-mcp` / `doctor`: prints MCP client config JSON and checks DB health.

### MCP servers (stdio + HTTP `/mcp`)
- `cve-intel-mcp` (`:8901`, Rust, 9 tools): `search_cves`, `search_writeups`, `get_cve_details`, `match_product_cves`, `check_package_version`, `scan_dependencies`, `list_cwe_writeups`, `whats_new`, `get_kb_stats`. Pooled read-only SQLite connections reload automatically when the DB file changes.
- `patch-diff-mcp` (`:8902`, Go, 2 tools): `fetch_cve_patch_diff`, `extract_diff_hunks`. Fetches unified diffs from `github.com`, `api.github.com`, and `gitlab.com` with redirects disabled and private/reserved IPs blocked at dial time. Sends `GITHUB_TOKEN` only to `api.github.com`.
- `scope-guard-mcp` (`:8903`, Go, 6 tools): `load_scope_policy`, `check_target_in_scope`, `list_in_scope_assets`, `record_evidence_receipt`, `verify_ledger_chain`, `export_report`. Loads YAML/JSON scope policies confined to `SCOPE_CONFIG_DIR`, supports `--default-policy` at startup, isolates scopes by `scope_id`, and writes a SHA-256 hash-chained `receipts.jsonl` that exports to Markdown or SARIF 2.1.0.
- `attack-surface-mcp` (`:8904`, Go, 4 tools): `audit_openapi_spec`, `scan_source_sinks`, `inspect_jwt_and_headers`, `extract_js_endpoints`. Runs offline OpenAPI audits (resolving `#/components/schemas` `$ref`s), JS bundle endpoint/version extraction, static source sink scans (all file reads confined to `--workspace-dir` / `ATTACK_SURFACE_ROOT`), and JWT + HTTP header/cookie checks.

### UI overlay and skills
- `ui-overlay/` + `scripts/build-artex-ui.{sh,ps1}`: embeds a `/nexus` page into `BaaRai/ARTEX` (`-tags embedui`) without modifying `vendor/ARTEX`. Shows agent routing status, MCP tool refresh, CVE/SemVer lookups, receipt verification, and OpenAI-compatible model routing.
- `skills/*/SKILL.md`: 8 skill playbooks, including `spa-js-endpoint-hunting` and `smart-api-fuzzing` (routes upstream [`schemathesis/schemathesis`](https://github.com/schemathesis/schemathesis) and [`Endava/cats`](https://github.com/Endava/cats) through ARTEX's capture proxy).

## Quick start

Full setup steps, environment variables, and troubleshooting live in [SETUP.md](SETUP.md).

Clone with the upstream `BaaRai/ARTEX` submodule:
```bash
git clone --recurse-submodules https://github.com/blah-blah-cell/artex-nexus.git
cd artex-nexus
```

### One-command install
Builds binaries, generates `.env`, and fetches and verifies the CVE database:
```bash
# Linux / macOS (native binaries + CVE DB)
./scripts/install.sh --client claude    # antigravity | claude | cursor | zcode | freebuff | artex

# Windows PowerShell
.\scripts\install.ps1 -Client claude

# Full Docker Compose stack (Postgres + ARTEX + 4 HTTP MCPs + Web Console)
./scripts/install.sh --mode docker      # or .\scripts\install.ps1 -Mode docker
```

### Common commands
```bash
# Start / check / stop all 4 HTTP MCP servers + local web console (Linux / macOS)
./scripts/start-mcps.sh start
./scripts/start-mcps.sh status

# Run just the local web console (http://127.0.0.1:8088)
./target/release/nexus-sync serve

# Offline lockfile scan + SARIF 2.1.0 output
./target/release/nexus-sync scan --path . --sarif sbom.sarif --fail-on high

# Print stdio MCP config JSON for any supported client
./target/release/nexus-sync init-mcp --client claude
```

## Found a bug with this?

If ARTEX-Nexus helped find a disclosed vulnerability or CVE, add it to [TROPHIES.md](TROPHIES.md) using the [issue template](https://github.com/blah-blah-cell/artex-nexus/issues/new?template=cve-trophy.yml). Do not post undisclosed vulnerabilities or private program details in public issues.

## License

- ARTEX-Nexus code, MCP servers, templates, and skills: MIT ([LICENSE](LICENSE))
- `vendor/ARTEX` (`BaaRai/ARTEX`): AGPL-3.0 ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))
- Upstream CVE/OSV/KEV/EPSS feeds keep their original licenses ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))
