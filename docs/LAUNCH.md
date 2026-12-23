# ARTEX-Nexus launch kit

Drafts for the first public launch. Post one place at a time and answer comments for the first few hours. Use real demo output only. Do not promise a CVE, a bounty, or that the tool finds zero-days automatically.

Before posting:
- [x] Tag the next release (`v0.8.0`) after the README changes are pushed. Release: https://github.com/blah-blah-cell/artex-nexus/releases/tag/v0.8.0
- [x] Add a short screen recording or GIF of the local web console (`docs/demo-console.gif`, 10 seconds). The agent tool call is not in the GIF yet.
- [ ] Confirm `curl ... quick-install.sh | bash` works on a clean Linux or macOS machine. The `v0.8.0` archive download, SHA-256 check, and extraction passed for the Linux and Windows archives, and the Windows binary passed `nexus-sync doctor`.
- [ ] Check the rules of each community before posting. Some subreddits limit self-promotion.

## Show HN

**Title:** Show HN: ARTEX-Nexus – local CVE data and MCP servers for security research

**URL:** https://github.com/blah-blah-cell/artex-nexus

**First comment:**

Hi HN,

I built ARTEX-Nexus because my security research workflow was split across browser tabs: CVE lists, OSV ranges, patch diffs, CISA KEV, and notes in chat. I wanted an AI agent to query the same local data and leave an evidence trail.

ARTEX-Nexus is a local SQLite CVE/writeup database plus five MCP servers (Rust and Go, 35 tools). It includes:
- offline dependency scanning with SARIF output and `--fail-on`
- CVE, writeup, CWE, EPSS, KEV and OSV version lookups over MCP
- GitHub/GitLab patch diff tools
- a scope allowlist and SHA-256 hash-chained receipt ledger
- live syzbot and sashiko.dev tools, plus an optional local Sashiko review engine
- one-command onboarding for Claude, Cursor, Antigravity, Freebuff and ZCode

Quick start on Linux/macOS:
`curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash`

The nightly database has about 228k Medium+ CVEs and 1M writeup rows. The full database is large; `--db kev` gives a small CISA KEV starter database if you want to try the workflow first.

It is MIT licensed. `vendor/ARTEX` is AGPL-3.0 and `vendor/sashiko` is Apache-2.0. The tool is for systems you own or have written scope to test. It does not launch attacks for you.

I would like feedback on three things: the setup flow, the MCP tool names and schemas, and what data source or workflow is missing for your triage work. I am happy to answer questions about the design, packaging, or security boundaries.

## Reddit

### r/netsec

**Title:** ARTEX-Nexus: local CVE/writeup database and MCP servers for triage, patch diffs, and scope receipts

**Body:**

I released ARTEX-Nexus, an MIT-licensed local toolkit for authorized security research and vulnerability triage.

It combines:
- a local SQLite knowledge base (Medium+ CVEs, CISA KEV, FIRST EPSS, OSV/GHSA ranges, CWE playbooks, writeups)
- five MCP servers for CVE lookup, patch diffs, scope checks, open API/JS surface review, and syzbot/sashiko.dev kernel intelligence
- an offline lockfile scanner with SARIF export
- a local web console and one-command setup for common AI clients

Example: `nexus-sync scan --path package.json` checks a dependency against the local database and prints the fixed version. `nexus-sync serve` opens a local console for search, SemVer checks, receipts, and playbooks.

Repo: https://github.com/blah-blah-cell/artex-nexus

It is not an exploit framework and it does not test third-party targets. Scope policies and receipts are there to make authorized work auditable. Feedback on missing data sources and MCP tools is welcome.

### r/mcp (or r/LocalLLaMA)

**Title:** I built 5 MCP servers for local CVE and kernel research (Rust + Go, 35 tools)

**Body:**

ARTEX-Nexus gives an MCP client a local CVE/OSV/KEV database and security research tools without a hosted API:
- `cve-intel-mcp`: search CVEs and writeups, check package versions, scan dependencies, get KB stats
- `patch-diff-mcp`: fetch GitHub/GitLab commit and PR diffs
- `scope-guard-mcp`: scope checks and hash-chained evidence receipts
- `attack-surface-mcp`: OpenAPI, source sinks, JWT/headers, JS endpoints
- `kernel-intel-mcp`: syzbot, sashiko.dev, and local Sashiko review tools

It supports stdio and HTTP `/mcp`. `nexus-sync onboard` wires the configs for Antigravity, Claude, Cursor, Freebuff, or ZCode.

Repo: https://github.com/blah-blah-cell/artex-nexus

The small KEV database mode is the fastest way to test it. I would like feedback on tool schemas, client compatibility, and setup bugs.

### r/rust and r/golang

**Title:** Open-source security research platform: Rust CVE engine + Go MCP servers (35 tools)

**Body:**

I maintain ARTEX-Nexus, a mixed Rust/Go project for local security research:
- Rust: `nexus-sync` (SQLite FTS5 DB builder, lockfile scanner, web console, onboarding) and `cve-intel-mcp`
- Go: `patch-diff-mcp`, `scope-guard-mcp`, `attack-surface-mcp`, `kernel-intel-mcp`

It ships prebuilt binaries for Linux, macOS, and Windows, plus Docker Compose support. The MCP servers use stdio and HTTP transports.

Repo: https://github.com/blah-blah-cell/artex-nexus

Feedback on packaging, error handling, and test coverage is welcome. The contribution guide lists the local build and lint commands.

## X / Twitter thread

1. I released ARTEX-Nexus: a local CVE database + 5 MCP servers for authorized security research. Ask your agent which packages are vulnerable, pull the patch diff, check scope, and save a verifiable receipt. MIT licensed. https://github.com/blah-blah-cell/artex-nexus
2. What is inside: 228k+ Medium+ CVEs, 1M+ writeup rows, CISA KEV, EPSS, OSV/GHSA ranges, and CWE playbooks in one SQLite file. Five MCP servers (Rust + Go), 35 tools.
3. Kernel workflow: live syzbot and sashiko.dev tools, GitHub/GitLab patch diffs, and an optional local Sashiko review engine.
4. Works with Antigravity, Claude, Cursor, Freebuff, and ZCode. One command sets up the MCP configs. Stdio and HTTP transports are both supported.
5. Offline scanner: `nexus-sync scan --path package.json` gives fixed versions and SARIF output. No hosted API key.
6. Try it on Linux/macOS: `curl -fsSL https://raw.githubusercontent.com/blah-blah-cell/artex-nexus/main/scripts/quick-install.sh | bash` Use `--db kev` for a small starter database.
7. It is for systems you own or have written scope to test. It is not an exploit framework. I would like feedback on setup, MCP tool schemas, and missing data sources.

## LinkedIn

I released ARTEX-Nexus, an open-source (MIT) local security research platform for AI agents.

It combines a local Medium+ CVE/writeup SQLite database, five MCP servers with 35 tools, offline dependency scanning, patch diff lookup, scope allowlists with SHA-256 receipt chains, and kernel research tools for syzbot and sashiko.dev. It works with Antigravity, Claude, Cursor, Freebuff, and ZCode.

Repo and setup guide: https://github.com/blah-blah-cell/artex-nexus

If you work in vulnerability management, AppSec, or kernel security, I would value feedback on the data sources and workflow gaps.

## MCP directory blurb (about 50 words)

ARTEX-Nexus gives AI agents local CVE intelligence and security research tools: a Medium+ CVE/OSV/KEV database, 1M+ writeup rows, patch diffs, scope receipts, dependency scanning, and syzbot/sashiko.dev kernel tools. Five MCP servers, 35 tools, stdio and HTTP. Works with Claude, Cursor, Antigravity, Freebuff, and ZCode. MIT licensed.

## Follow-up plan

- Reply to every technical comment in the first 3 hours.
- Turn repeated questions into README FAQ entries or issues with the `good first issue` label.
- Post a short follow-up only when there is a real update: a release, a public disclosed finding, or a new integration.
- Do not buy stars, join star-for-star groups, or send bulk DMs.
