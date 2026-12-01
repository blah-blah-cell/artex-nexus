---
description: Review local git commits or scan a subsystem using integrated local Sashiko and cross-check live sashiko.dev reviews.
---

# /sashiko-review Workflow

1. Check local Sashiko readiness via `kernel-intel-mcp:sashiko_local_status`.
   - If the binary is missing, build it cleanly with `./scripts/build-sashiko.sh` (`make build-sashiko`).
   - If `config/sashiko.toml` is missing or needs a different LLM backend, configure it via `kernel-intel-mcp:sashiko_configure_llm` (default `agy-cli` for Antigravity OAuth).
2. Run `kernel-intel-mcp:sashiko_local_review` (pass `repo_path`, `revision`, `project`, and optionally `report_related_preexisting=true`) or `sashiko_local_scan` for targeted files/directories inside `workspace/`.
3. Cross-check live `sashiko.dev` via `sashiko_list_patchsets` / `sashiko_list_bugs` (signing in via `sashiko_auth` magic link if maintainer/security bug visibility is required).
4. Independently verify every reported finding in source code, discard false positives, and record confirmed issues via `scope-guard-mcp:record_evidence_receipt`.
