---
name: kernel-vuln-research
description: End-to-end Linux kernel, QEMU, GCC, and Zephyr vulnerability research workflow combining syzbot, sashiko.dev, integrated local Sashiko, patch-diff-mcp, cve-intel-mcp, and scope-guard-mcp.
---

# Kernel & Systems Vulnerability Research

Follow this disciplined pipeline when auditing Linux kernel subsystems, QEMU, GCC, Zephyr, LLVM, or systems codebases:

1. **Scope & authorization**: Load engagement policy via `scope-guard-mcp:load_scope_policy` and check authorization before testing any live host or kernel target. Verify auth status on `kernel-intel-mcp:syzbot_auth(action="status")` and `sashiko_auth(action="status")`.
2. **Triangulate live signals (parallelize via subagents when available)**:
   - Pull active/recent subsystem crashes from `kernel-intel-mcp:syzbot_list_bugs(view="subsystem", subsystem="<subsys>")` and missing backports (`view="backports"`).
   - Pull recent mailing-list reviews & pre-existing bugs from `kernel-intel-mcp:sashiko_list_patchsets` and `sashiko_list_bugs`.
   - Query `cve-intel-mcp:search_cves` and `cve-intel-mcp:list_cwe_writeups` for historical bug classes in that subsystem (e.g., CWE-416 UAF, CWE-787 OOB write, CWE-362 race, CWE-190 integer overflow).
3. **Diff & sibling-variant hunting**:
   - Inspect upstream fix commits with `patch-diff-mcp:fetch_cve_patch_diff` or `gh` CLI.
   - Run integrated local `kernel-intel-mcp:sashiko_local_review` (with `report_related_preexisting=true`) or `sashiko_local_scan` on sibling files/handlers in `workspace/<repo>`.
4. **Trace end-to-end & attempt falsification**:
   - Map untrusted input (syscall, ioctl, netlink, packet, guest MMIO, file image) -> entry point -> lock/refcount/trust boundary -> memory safety or privilege sink -> impact.
   - Actively try to disprove the bug (check `CAP_NET_ADMIN` / `CONFIG_*` gates, RCU grace periods, refcount invariants, and sanitizers).
5. **Confirm, self-audit & record**:
   - Load `skills/kernel-patch-hygiene/SKILL.md` before writing any patch or disclosure email.
   - Verify live `v7.4`/mainline source and deduplicate against `cve_kb_med_plus.sqlite`, `git log`, and `lore.kernel.org` (never fake empty `lore` checks).
   - Reproduce minimally in an authorized VM/lab (KASAN/KCSAN/KUnit) and log a hash-chained receipt with `scope-guard-mcp:record_evidence_receipt`.
   - Keep severity honest (NULL derefs, single-bit reads, and leaks are High ~7.5 DoS, not Critical 9.0+).
   - Self-audit the patch for dead code, ordering bugs, debug-macro UAF windows, lock inversion, and mixed-flag regressions, then generate **real** `git format-patch` files (LF-only, `git am` round-trip verified) with real full-name `Signed-off-by:`.
   - Export a disclosure-ready report via `scope-guard-mcp:export_report` and follow `knowledge/templates/cve-disclosure-template.md`.
