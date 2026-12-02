# Security policy

## Supported versions

| Version | Supported | Notes |
|---|---|---|
| `main` / `v0.6.x` | Yes | Current Rust + Go release branch (5 MCPs, Antigravity v1, Sashiko/syzbot) |
| `v0.4.x` - `v0.5.x` | Yes | Security fixes backported where applicable |
| `< v0.4.0` | No | Prior releases |

## Authorized use

ARTEX-Nexus and its `BaaRai/ARTEX` submodule are built for:
- Authorized penetration testing and bug bounty engagements within declared program scope
- Owned infrastructure, isolated lab environments, and defensive engineering
- White-box open-source auditing, patch-diff analysis, and coordinated disclosure

Do not run active security testing against third-party systems without explicit written authorization. Configure and enforce `scope-guard-mcp` before active testing.

## Reporting a vulnerability in ARTEX-Nexus

If you find a security bug in an ARTEX-Nexus binary, MCP server, or workflow (for example, an SSRF bypass in `patch-diff-mcp`, a path-confinement escape in `scope-guard-mcp` or `attack-surface-mcp`, or a SQL/FTS injection bug in `cve-intel-mcp`):

1. Do not open a public GitHub issue.
2. Report it privately through [GitHub Security Advisories](https://github.com/blah-blah-cell/artex-nexus/security/advisories/new).
3. Include the affected component (`nexus-sync`, `cve-intel-mcp`, `patch-diff-mcp`, `scope-guard-mcp`, `attack-surface-mcp`, or workflow), a minimal reproducer or failing unit test, and expected vs. observed behavior.

Target response times:
- Initial acknowledgment: 48 hours
- Triage and fix plan: 7 days
- Coordinated disclosure and credit when the patch ships (plus a CVE request if warranted)

## Reporting vulnerabilities found with ARTEX-Nexus

If you used ARTEX-Nexus to find a vulnerability in another project or product:
- Follow the target vendor's disclosure policy or bug bounty program rules first.
- Never post undisclosed zero-days or private findings in ARTEX-Nexus issues, discussions, or pull requests.
- After public disclosure or CVE assignment, you can list it in [TROPHIES.md](TROPHIES.md) using the [CVE trophy issue form](https://github.com/blah-blah-cell/artex-nexus/issues/new?template=cve-trophy.yml).

## Built-in MCP security boundaries

- `cve-intel-mcp` (Rust): opens the SQLite database with `SQLITE_OPEN_READ_ONLY` and `PRAGMA query_only = ON`, sanitizes FTS5 tokens, and makes no shell or outbound network calls.
- `patch-diff-mcp` (Go): allows HTTPS requests only to `github.com`, `api.github.com`, and `gitlab.com`, refuses HTTP redirects (`http.ErrUseLastResponse`), resolves DNS in `DialContext` to block loopback, RFC1918, CGNAT, link-local, and metadata IPs (`169.254.169.254`), sends `GITHUB_TOKEN` only to `api.github.com`, and caps patch bodies at 256 KiB.
- `scope-guard-mcp` (Go): confines `load_scope_policy` inside `SCOPE_CONFIG_DIR` via symlink-resolved path checks, isolates scopes per `scope_id`, and writes findings to a SHA-256 hash-chained append-only JSONL ledger verified by `verify_ledger_chain`.
- `attack-surface-mcp` (Go): runs offline with no network or shell calls, confines all file reads inside `--workspace-dir` / `ATTACK_SURFACE_ROOT`, and caps scans at 2,000 files (1 MiB per source file, 8 MiB per JS bundle file, 16 MiB per OpenAPI spec).
- `kernel-intel-mcp` (Go): enforces HTTPS-only host allowlists (`syzkaller.appspot.com`, `sashiko.dev`, `gcc.sashiko.dev`, `sashiko.sashiko.dev`), disables redirects, blocks private/loopback/link-local/metadata IPs in `DialContext` (except loopback for an explicit local Sashiko daemon), confines local Sashiko repo scans inside `--workspace-dir`, and stores authorized syzbot/sashiko credentials in a host-scoped `0600` vault (`data/auth/credentials.json`).
