---
description: Parallel multi-agent kernel vulnerability hunt combining syzbot, sashiko.dev, integrated local Sashiko, cve-intel-mcp, and patch-diff-mcp.
---

# /kernel-hunt Workflow

1. Confirm scope & authorization via `scope-guard-mcp:load_scope_policy` and `check_target_in_scope`.
2. Fan out three parallel specialist tracks (using Antigravity subagents per `.agents/skills/subagent-orchestration/SKILL.md`):
   - **Track A (Syzbot)**: `syzbot_list_bugs` (`subsystem` + `backports`) -> `syzbot_get_bug` -> `syzbot_fetch_artifact`.
   - **Track B (Sashiko)**: `sashiko_list_patchsets` + `sashiko_list_bugs` + local `sashiko_local_review` / `sashiko_local_scan` on `workspace/<repo>`.
   - **Track C (CVE & Diffs)**: `cve-intel-mcp:search_cves` + `patch-diff-mcp:fetch_cve_patch_diff` for historical subsystem fix commits and sibling variants.
3. Synthesize leads, attempt to disprove each candidate, verify minimally in an authorized lab, and log confirmed receipts with `scope-guard-mcp:record_evidence_receipt` + `export_report`.
