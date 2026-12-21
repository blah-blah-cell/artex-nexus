---
name: linux-dfir-and-hardening
description: Perform read-only Linux host triage, persistence discovery (systemd, cron, SSH, SUID), journald/auditd log correlation, and baseline hardening checks with evidence hashing.
---

# Linux DFIR Triage & Hardening Baseline

Preserve volatile evidence before making changes. Collect read-only snapshots, hash every exported artifact (`sha256sum`), and avoid printing private keys or `/etc/shadow` hashes.

## 1. Users, Auth & Persistence Checks
```bash
# Privileged accounts & recent logins
awk -F: '$3 == 0 {print $1}' /etc/passwd
last -n 20
lastb -n 20 2>/dev/null || true

# Systemd units & timers
systemctl list-units --type=service --state=running --no-pager
systemctl list-timers --all --no-pager

# Cron & startup persistence
ls -la /etc/cron.* /var/spool/cron/crontabs 2>/dev/null || true
find /etc/systemd/system ~/.config/systemd/user -maxdepth 2 -type f 2>/dev/null || true

# SUID/SGID & world-writable executables (skip virtual filesystems)
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%m %u:%g %p\n' 2>/dev/null | sort
```

## 2. Log & Audit Trail Correlation
- Inspect recent auth/sudo/kernel anomalies via `journalctl`:
  ```bash
  journalctl -u ssh -u sshd --since "24 hours ago" --no-pager | tail -n 100
  journalctl -k -p err..emerg --since "24 hours ago" --no-pager | tail -n 50
  ```
- Query `auditd` (when active) for privileged execs or modified `/etc/sudoers` / `/etc/ssh`:
  ```bash
  sudo ausearch -ts recent -m USER_AUTH,EXECVE -i 2>/dev/null | tail -n 80
  ```

## 3. Kernel & Baseline Hardening Checks
```bash
uname -a
cat /proc/sys/kernel/tainted
sysctl -a 2>/dev/null | grep -E '^(net\.ipv4\.ip_forward|net\.ipv4\.conf\.all\.accept_redirects|kernel\.yama\.ptrace_scope|kernel\.kptr_restrict|kernel\.randomize_va_space)'
```
- Cross-check installed package versions with `cve-intel-mcp:scan_dependencies` or `nexus-sync scan --path <project>`.
- Record confirmed issues with minimal remediation steps and regression tests using `scope-guard-mcp:record_evidence_receipt`.
