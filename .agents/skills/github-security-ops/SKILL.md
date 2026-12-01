---
name: github-security-ops
description: Combine Antigravity's GitHub (gh CLI) skill with ARTEX-Nexus's patch-diff-mcp, cve-intel-mcp, and kernel-intel-mcp to audit commits, PRs, advisories, Linux/OSS fix patches, and Sashiko reviews.
---

# GitHub Security Operations (Antigravity `github` + ARTEX-Nexus)

Bridges Antigravity's default **`github`** (`gh` CLI) skill with ARTEX-Nexus MCP tools:

1. **Auth & safety rules**:
   - Always check `gh auth status` before GitHub operations. Never echo `GH_TOKEN` or run `gh auth token`.
   - GitHub writes (comments, PR reviews, issues, merges) are public and irreversible — never perform writes unless explicitly requested by the user.
2. **Pull request & commit security auditing**:
   - Inspect changed files first (`gh pr diff <n> -R <o/r> --name-only`), then inspect security-relevant diffs with `patch-diff-mcp:fetch_cve_patch_diff` (which extracts `analysis.security_signals` automatically) or `gh pr diff`.
   - For Linux kernel, QEMU, GCC, Zephyr, LLVM, or Sashiko repos checked out inside `workspace/`, run `kernel-intel-mcp:sashiko_local_review` (`--agent --format json`) to execute Sashiko's multi-stage bug verification pipeline on the commit range.
3. **Cross-reference advisories & CVEs**:
   - Map GHSA/CVE IDs with `cve-intel-mcp:get_cve_details` and `cve-intel-mcp:check_package_version`.
   - For kernel fixes, check whether a corresponding crash exists on syzbot (`kernel-intel-mcp:syzbot_list_bugs`) or whether `sashiko.dev` already reviewed the series (`kernel-intel-mcp:sashiko_list_patchsets`).
4. **Keep `vendor/sashiko` & `vendor/ARTEX` clean**:
   - Inspect upstream repos via `gh api` or inside `workspace/`, never by modifying files inside git submodules.
