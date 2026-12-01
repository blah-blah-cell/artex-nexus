---
name: sashiko-patch-review
description: Query live sashiko.dev patchsets, inline AI reviews, and pre-existing bugs (with authorized maintainer magic-link sign-in) and run integrated local Sashiko reviews/scans using Antigravity agy-cli or configured LLM providers.
---

# Sashiko Patch Review (Live + Integrated Local Engine)

Combine upstream `sashiko.dev` intelligence with ARTEX-Nexus's integrated local `sashiko` binary via `kernel-intel-mcp`:

1. **Live `sashiko.dev` lookup**:
   - Browse recent mailing-list reviews with `kernel-intel-mcp:sashiko_list_patchsets(target="sashiko.dev"|"gcc"|"self"|"local", query=..., mailing_list=...)`.
   - Inspect inline findings and verification logs via `kernel-intel-mcp:sashiko_get_review(patchset_id="<message_id-or-slug>", review_id=..., include_log=false|true)` (use `message_id` or `slug` from `sashiko_list_patchsets` for public lookups; numeric patchset IDs require authorized sign-in).
   - Search verified pre-existing bugs with `kernel-intel-mcp:sashiko_list_bugs` and `sashiko_get_bug(bug_id=..., markdown=true)`.
2. **Authorized maintainer / security sign-in**:
   - If `/api/bugs` or embargoed findings return HTTP 401/403, call `sashiko_auth(action="status")`.
   - Official Sashiko magic-link flow: `sashiko_auth(action="request_link", email="...")` -> operator pastes emailed `/auth/verify?token=...` link -> `sashiko_auth(action="verify_link", sign_in_link_or_token="...")` -> optional `sashiko_auth(action="mint_api_token", max_bug_access="read")`.
   - Operators with an existing `SASHIKO_API_TOKEN` can use `sashiko_auth(action="sign_in_token", token="...")`.
3. **Integrated local Sashiko (`vendor/sashiko`)**:
   - Check readiness with `kernel-intel-mcp:sashiko_local_status()`. If the binary is missing, build it cleanly via `./scripts/build-sashiko.sh` (`make build-sashiko`).
   - Configure a fitting LLM provider in `config/sashiko.toml` via `kernel-intel-mcp:sashiko_configure_llm(provider="agy-cli"|"gemini"|"claude"|"claude-cli"|"openai"|"openai-compatible"|"ollama", model=...)`. For Antigravity v1, **`agy-cli`** is the default (uses Antigravity OAuth, zero extra API keys).
   - Run machine-readable multi-stage commit reviews via `kernel-intel-mcp:sashiko_local_review(repo_path="linux", revision="HEAD~3..HEAD", project="linux", cheap=false, report_related_preexisting=true)`.
   - Run targeted pre-existing bug scans via `kernel-intel-mcp:sashiko_local_scan(repo_path="linux", paths=["net/netfilter/nf_tables_api.c"], min_severity="high")`.
4. **Disprove false positives**: Sashiko findings are probabilistic leads. Always verify call-graph reachability, locks/lifetimes, and preconditions directly in source before confirming or reporting.
