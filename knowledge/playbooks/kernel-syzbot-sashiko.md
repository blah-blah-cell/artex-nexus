# Kernel Intelligence Playbook: Syzbot, Sashiko.dev & Local Sashiko

This playbook explains how ARTEX-Nexus agents and researchers combine **live syzbot**, **live sashiko.dev**, and the **integrated local Sashiko review engine** (`vendor/sashiko`) with `cve-intel-mcp`, `patch-diff-mcp`, and `scope-guard-mcp`.

## 1. Architecture & Trust Boundaries

- **`kernel-intel-mcp` (`:8905`, stdio & HTTP `/mcp`)**:
  - **Syzbot allowlist**: HTTPS only to `syzkaller.appspot.com` / `www.syzkaller.appspot.com`, no redirects, private/reserved IPs blocked at dial time.
  - **Sashiko remote allowlist**: HTTPS only to `sashiko.dev`, `gcc.sashiko.dev`, `sashiko.sashiko.dev`, no redirects, private/reserved IPs blocked.
  - **Local Sashiko daemon**: loopback only (`127.0.0.1`, `localhost`, `::1`, default `:8080`).
  - **Local Sashiko CLI (`sashiko review` / `sashiko scan`)**: target repository path confined under `ATTACK_SURFACE_ROOT` / `--workspace-dir` (`workspace/`), git revisions validated against flag injection, config confined to `config/sashiko.toml`.
  - **Auth Vault (`data/auth/credentials.json`, mode `0600`)**: shared between `kernel-intel-mcp`, `nexus-sync auth`, and `nexus-sync serve` (`:8088`). Credentials are strictly host-scoped and never echoed in API or MCP responses.

## 2. Authorized Account Sign-In

### Syzbot (`syzkaller.appspot.com`)
Syzbot's AppEngine backend (`dashboard/app/access.go`) supports two authorized authentication modes:
1. **Google OAuth2 Bearer Token** (recommended for CLI/agents):
   - Generated via `gcloud auth print-access-token` (`userinfo.email` scope).
   - Sign in via `nexus-sync auth syzbot-gcloud` or MCP `syzbot_auth(action="sign_in_gcloud")`.
   - Or supply an OAuth2 token directly via `SYZBOT_BEARER_TOKEN` / `syzbot_auth(action="sign_in_bearer")`.
2. **AppEngine Session Cookie**:
   - After signing in at `https://syzkaller.appspot.com`, supply `SACSID` / `__Host-SACSID` via `SYZBOT_COOKIE` or `syzbot_auth(action="sign_in_cookie")`.

Authorized syzbot sessions disable robot throttling and unlock restricted namespaces, internal/embargoed bugs, credit emails, and AI triage details.

### Sashiko.dev (`sashiko.dev`, `gcc.sashiko.dev`, `sashiko.sashiko.dev`)
Sashiko uses stateless HS256 JWT sessions and scoped API tokens for eligible `MAINTAINERS` and `[server.acl]` principals:
1. Request magic sign-in email: `nexus-sync auth sashiko-request-link --email you@domain.org` (or MCP `sashiko_auth(action="request_link", email="...")`).
2. Verify emailed link (`/auth/verify?token=...`): `nexus-sync auth sashiko-verify --token "<link-or-token>"` (or MCP `sashiko_auth(action="verify_link", ...)`).
3. Optional: mint a scoped API token from the active session: `nexus-sync auth sashiko-mint-token --max-bug-access read` (or MCP `sashiko_auth(action="mint_api_token")`).
4. Direct token: export `SASHIKO_API_TOKEN` or run `nexus-sync auth sashiko-token --token "..."`.

## 3. Integrated Local Sashiko & Fitting LLM Providers

Build `vendor/sashiko` cleanly into ARTEX-Nexus without dirtying the submodule:
```bash
./scripts/build-sashiko.sh            # lightweight local review/scan binary -> target/release/sashiko
./scripts/build-sashiko.sh --mode daemon  # full daemon + sashiko-cli -> target/release/{sashiko,sashiko-cli}
```

Choose the LLM provider that fits your environment (`config/sashiko.toml`, never stores raw API keys):
| Provider | Best For | Auth / Env Var | Recommended Model |
|---|---|---|---|
| `agy-cli` | **Antigravity v1 default** | `agy` CLI OAuth / subscription | `gemini-4-argon`, `gemini-4-carbon` |
| `gemini` | Fast direct API reviews | `LLM_API_KEY` | `gemini-4-argon` |
| `claude` | Prompt-cached Anthropic API | `ANTHROPIC_API_KEY` | `claude-sonnet-4-6`, `claude-opus-4-7` |
| `claude-cli` | Claude Code subscription | `claude` CLI login | `claude-sonnet-4-6` |
| `openai` | OpenAI `/v1/responses` | `OPENAI_API_KEY` | `gpt-5.4` |
| `openai-compatible` | OpenRouter / OrcaRouter / vLLM / ARTEX gateway | `OPENAI_API_KEY` + `base_url` | Matches gateway model |
| `ollama` | Fully offline / air-gapped labs | Local Ollama (`:11434`) | `deepseek-v3`, `qwen3-coder` |

## 4. Recommended Triage Workflow

1. Pull live subsystem crashes via `syzbot_list_bugs(view="subsystem", subsystem="netfilter")` and check `syzbot_list_bugs(view="backports")`.
2. Inspect bug details (`syzbot_get_bug`) and fetch crash reports & reproducers (`syzbot_fetch_artifact`).
3. Cross-check whether a fix patchset is already being reviewed on `sashiko.dev` (`sashiko_list_patchsets`, `sashiko_get_review`) or logged in Sashiko's verified bug tracker (`sashiko_list_bugs`, `sashiko_get_bug`).
4. Run `sashiko_local_review` (with `report_related_preexisting=true`) or `sashiko_local_scan` on the affected subsystem inside `workspace/` to hunt incomplete fixes and sibling variants.
5. Disprove false positives, reproduce minimally in an authorized test kernel, and record a hash-chained receipt via `scope-guard-mcp:record_evidence_receipt`.
