---
name: linux-namespaces-and-containers
description: Audit Linux namespaces, cgroups, capabilities, seccomp filters, LSM confinement (AppArmor/SELinux), and container mounts for isolation gaps and privilege-escalation risks.
---

# Linux Namespaces & Container Isolation Audit

Use on authorized hosts/containers to verify least-privilege isolation and detect misconfigurations (not to escape unauthorized hosts).

## 1. Process Isolation Snapshot (`/proc/<pid>/`)
```bash
PID=$$
ls -la /proc/$PID/ns
grep -E 'Uid|Gid|NoNewPrivs|Seccomp|Cap(Inh|Prm|Eff|Bnd|Amb)' /proc/$PID/status
cat /proc/$PID/attr/current 2>/dev/null || true
cat /proc/$PID/cgroup
```
Decode effective/bounding capabilities cleanly (when `capsh` is installed):
```bash
capsh --decode=00000000a80425fb
```
High-risk capabilities to justify or drop: `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, `CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_PERFMON`.

## 2. Mounts, Sockets & Namespace Sharing
- Inspect mounted filesystems and writable host paths (e.g., `/var/run/docker.sock`, `/proc/sysrq-trigger`, host `/etc`, unmasked `/sys`):
  ```bash
  findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS
  ls -la /var/run/docker.sock /run/containerd/containerd.sock 2>/dev/null || true
  ```
- Compare container vs host namespace IDs when running with host inspection access:
  ```bash
  readlink /proc/1/ns/*
  ```
- Check `user_namespaces` and unprivileged sysctl hardening:
  ```bash
  sysctl kernel.unprivileged_userns_clone kernel.unprivileged_bpf_disabled kernel.kptr_restrict kernel.dmesg_restrict fs.protected_symlinks fs.protected_hardlinks 2>/dev/null || true
  ```

## 3. Remediation Baseline
- Run non-root UID/GID with `no_new_privs` (`NoNewPrivs: 1`), read-only root filesystem, `cap_drop: [ALL]` + explicit minimal adds, seccomp profile (`Seccomp: 2`), and never bind-mount container runtime sockets into untrusted workloads.
- Record verified isolation gaps via `scope-guard-mcp:record_evidence_receipt` with exact `/proc` status summaries (no secrets from `/proc/<pid>/environ`).
