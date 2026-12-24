---
name: kernel-patch-hygiene
description: Strict Linux kernel patch engineering, self-audit, git format-patch verification, and upstream disclosure hygiene. Load before patching any kernel vulnerability or drafting any maintainer/security@kernel.org submission.
---

# Kernel Patch Hygiene & Self-Audit Gate

Apply every gate below **before** submitting any Linux kernel patch or disclosure email.

## 1. Duplicate & Live-Source Check First
- Verify exact vulnerable lines exist in **both** target release (e.g., `v7.4`) **and** current `master`.
- Query `cve-intel-mcp` / `data/cve_kb_med_plus.sqlite`, `git log`, and `lore.kernel.org`. If a `lore` query returns empty HTML/0 bytes, mark it **unverified** — never claim "0 duplicates on lore".
- Cross-check multi-report notes for contradictions (e.g., one wave marking a subsystem "clean" while another flags High leads). Treat all static-only entries as `[HYPOTHESIS / UNVERIFIED]`.

## 2. Severity Realism
- Do **not** label NULL pointer dereferences (`CWE-476`), single-bit `test_bit()` OOB reads, or memory-leak DoS as Critical (9.0+) — those are typically **High (~7.5)** or Medium.
- Reserve Critical for remote memory corruption (heap/slab OOB write, remote UAF, double-free, type confusion) or remote auth bypass to data compromise/RCE.

## 3. Dynamic-First Before Contacting Maintainers
- Never send `"Proposed fix (not tested)"` or untested prose fixes.
- Reproduce dynamically in QEMU/KVM with KASAN/KCSAN/kmemleak/KUnit first.
- Apply the minimal fix, compile cleanly (zero warnings on touched files, check `WERROR=y` when possible), and re-test **Before/After** plus functional controls (and disclose any lab-only wideners such as `usleep_range()` explicitly — never include wideners in the patch).

## 4. Real `git format-patch` Only (Zero Hand-Crafted Headers)
- **Never** hand-wrap `diff -u` output with fake `From:` / `index` / `-- \n2.x.y` headers.
- Always commit each change cleanly on a real `torvalds/linux` checkout (sparse shallow clone with **`-c core.autocrlf=false`** on Windows to prevent `\r\n` corruption).
- Use `git commit -s` with the author's real full name (`First Last <email>`).
- Generate patches with real `git format-patch` (`-v2`, `-v3`, ... for revisions).
- Generate multi-patch series on a **single branch** so patches never conflict with each other on overlapping lines.
- Verify before handoff:
  1. Zero `\r` / CRLF bytes in every `.patch` file.
  2. Sequential `git am` round-trip succeeds cleanly on a detached base commit.
  3. Attach the actual `.patch` files when sending via webmail (web editors mangle tabs/wrapping).

## 5. Mandatory Patch Self-Audit (Before Sending)
Audit **your own patch** adversarially before anyone else reviews it:
- **Dead code & early exits:** Ensure no post-loop fold relies on a variable skipped by an earlier `break`/`continue` (e.g., `open_max && member` skipping `grp_granted`). Evaluate ALLOW and DENY ACEs in exact order inside the walk.
- **Mixed-flag & fallback paths:** Test `MAXIMUM_ALLOWED | <explicit>` (`MxAc`), empty vs non-empty ACLs, owner vs non-owner, and `INHERIT_ONLY` ordering (`OWNER RIGHTS` before/after matching SIDs).
- **Locking & debug macros:** Hold locks across `#ifdef *_DEBUG` `pr_debug()` prints that dereference protected pointers; lock **all** readers of a mutated field (e.g., `ctrl_sesskey` as well as `host_hash`/`ctrl_hash`).
- **Lock ordering & recursion:** Confirm helpers do not invert locks (`subsys->lock` vs `pr_sem`) or recursively re-enter non-strict paths (`smb_parent_derived_rights(..., strict = true)`).
- **Bounds before helpers:** Confirm size/count validation runs before calling helpers on variable-length wire structs.
- **Functional trade-offs:** Explicitly disclose known behavioral trade-offs (e.g., create-once `ctrl->tls_key` preventing intentional `qid 0` `NEWTLSPSK` rotation).

## 6. Upstream Email & Threading Hygiene
- Always **Reply All** inside the **exact original thread** (`In-Reply-To` / `References`) — never start detached duplicate threads.
- Route each patch **only** to the maintainer/list for that subsystem (e.g., `ksmbd` → `linkinjeon@kernel.org`, `nvmet` → `linux-nvme@lists.infradead.org`).
- **Do not Cc `cve@kernel.org`** on unmerged patch submissions; the kernel CNA evaluates merged commits automatically.
- **Do not** dump unverified static leads from other subsystems into a patch review thread.
- Disclose AI assistance per `Documentation/process/security-bugs.rst`.
- Fact-check every number in the email body (RAM size, `Before` vs `After` results, file names, `Cc:` list, and real full name in `Signed-off-by:`) against raw logs before sending.
