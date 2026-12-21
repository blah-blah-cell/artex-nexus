---
name: linux-elf-and-binary-triage
description: Inspect ELF binaries and shared libraries for security mitigations, symbols, dynamic dependencies, RPATH/RUNPATH issues, and dangerous imports using readelf, objdump, nm, ldd, and strings.
---

# Linux ELF & Binary Triage

Treat all target binaries as untrusted input. Prefer static inspection (`file`, `readelf`, `nm`, `objdump`) before ever executing an unknown binary — `ldd` can execute untrusted dynamic linkers on malformed binaries, so prefer `readelf -d` for untrusted artifacts.

## 1. Identity & Mitigations Checklist
```bash
file target.bin
readelf -h target.bin | grep -E 'Class|Data|Type|Machine|Entry'
readelf -lW target.bin | grep -E 'GNU_STACK|GNU_RELRO|LOAD|INTERP'
readelf -d target.bin | grep -E 'NEEDED|RPATH|RUNPATH|BIND_NOW|FLAGS'
readelf -sW target.bin | grep -E '__stack_chk_fail|__fortify_fail'
```
What to look for:
- **PIE**: `Type: DYN` + `PT_INTERP` + `DF_1_PIE` (otherwise fixed base `EXEC`).
- **NX**: `GNU_STACK` flags `RW` (good) vs `RWE` (executable stack — high risk).
- **RELRO**: `GNU_RELRO` + `BIND_NOW` = Full RELRO (protects GOT from overwrites).
- **RPATH / RUNPATH**: relative paths (`.`, `$ORIGIN/../writable`) or world-writable directories enable library hijacking (`CWE-426` / `CWE-427`).
- **Canary**: absence of `__stack_chk_fail` in stack-buffer-heavy binaries.

## 2. Imports, Hardening & Attack Surface
- Dangerous C imports (`system`, `popen`, `exec*`, `strcpy`, `sprintf`, `gets`, `dlopen`, `setuid`, `tmpnam`):
  ```bash
  nm -Du target.bin 2>/dev/null | grep -E 'system|popen|exec|strcpy|strcat|sprintf|gets|dlopen|mktemp|setuid|setgid'
  ```
- Inspect `.init_array` / `.fini_array` constructors and note sections (`.note.gnu.property` for CET/IBT/SHSTK):
  ```bash
  readelf -n target.bin
  readelf -S target.bin | grep -E 'init_array|fini_array|got|plt|debug'
  ```
- Disassemble a specific function cleanly with Intel syntax:
  ```bash
  objdump -d -M intel --disassemble=main target.bin | head -n 80
  ```

## 3. Correlate & Verify
- Identify embedded versions (`strings -n 6 target.bin | grep -iE 'openssl|zlib|curl|expat|sqlite' | head -n 40`) and verify against `cve-intel-mcp:match_product_cves` or `cve-intel-mcp:check_package_version`.
- Never mark a finding confirmed from missing hardening flags alone — demonstrate concrete reachability and impact in an authorized environment.
