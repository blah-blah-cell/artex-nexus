---
name: subagent-orchestration
description: Orchestrate Antigravity subagents (research, self, define_subagent, invoke_subagent) to parallelize syzbot crash triage, sashiko.dev review analysis, local Sashiko scans, CVE/OSV lookups, and verification.
---

# Subagent Orchestration for ARTEX-Nexus (Antigravity v1)

Use Antigravity's native subagent tools (`define_subagent`, `invoke_subagent`, `send_message`, `manage_subagents`) to decompose broad security engagements cleanly without polluting the main context window:

## Recommended Specialist Subagent Roster

Define specialized subagents on demand with `define_subagent` (all subagents run in `inherit` workspace mode):

1. **`syzbot-triager`**:
   - Focus: `kernel-intel-mcp:syzbot_list_bugs`, `syzbot_get_bug`, `syzbot_fetch_artifact`.
   - Deliverable: prioritized table of unfixed/missing-backport crashes with crash type (KASAN UAF, OOB, race, NULL deref), bisected cause commit, and reproducer availability.
2. **`sashiko-auditor`**:
   - Focus: `kernel-intel-mcp:sashiko_list_patchsets`, `sashiko_get_review`, `sashiko_list_bugs`, `sashiko_local_review`, `sashiko_local_scan`, plus `patch-diff-mcp`.
   - Deliverable: verified patch defects, incomplete fix gaps, and pre-existing sibling bugs (filtered for false positives).
3. **`cve-surface-hunter`**:
   - Focus: `cve-intel-mcp` (`scan_dependencies`, `check_package_version`, `search_writeups`, `list_cwe_writeups`) + `attack-surface-mcp` (`audit_openapi_spec`, `extract_js_endpoints`, `scan_source_sinks`, `inspect_jwt_and_headers`).
   - Deliverable: reachable dependency CVEs, unverifiable version ranges, and high-signal source sinks.
4. **`verification-engineer`**:
   - Focus: falsification testing, minimal reproduction in an authorized environment, regression tests, and `scope-guard-mcp:record_evidence_receipt` + `export_report`.

## Execution Rules
- Launch independent specialist subagents in a **single parallel `invoke_subagent` call**; never poll in a loop — wait for reactive completion messages.
- Reuse an idle subagent with `send_message` for follow-up queries on the same track.
- Always pass `Model: "inherit"` unless the user explicitly asks for another tier.
- Synthesize findings in the parent agent and verify scope via `scope-guard-mcp` before any active test.
