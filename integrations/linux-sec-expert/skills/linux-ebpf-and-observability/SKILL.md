---
name: linux-ebpf-and-observability
description: Trace Linux syscalls, file/network activity, and hot execution paths safely using strace, perf, bpftrace, and /proc for root-cause debugging and vulnerability triage.
---

# Linux eBPF & Syscall Observability

Use bounded durations (`timeout`), explicit PID/command filters, and non-production or authorized environments so tracing does not disrupt services or leak secrets.

## 1. Syscall & Path Tracing (`strace`)
- Trace file opens, execs, and network calls of a specific binary or PID (with bounded string length):
  ```bash
  timeout 15 strace -f -s 128 -e trace=execve,openat,connect,bind,listen,setuid,setgid -p <PID>
  ```
- Summarize syscall counts/errors quickly to spot permission errors or tight retry loops:
  ```bash
  strace -f -c ./target-under-test --help
  ```
- Never leave `-s 65535` running on production traffic handling passwords, session cookies, or private keys.

## 2. Lightweight eBPF / `bpftrace` One-Liners (Authorized Root/CAP_BPF)
- Log new process executions with parent PID and comm:
  ```bash
  sudo timeout 20 bpftrace -e 'tracepoint:syscalls:sys_enter_execve { printf("%d %s -> %s\n", pid, comm, str(args->filename)); }'
  ```
- Observe outbound TCP connect attempts (`connect(2)`):
  ```bash
  sudo timeout 20 bpftrace -e 'tracepoint:syscalls:sys_enter_connect { printf("%d %s fd=%d\n", pid, comm, args->fd); }'
  ```
- Count openat failures (`ENOENT` / `EACCES`) to spot config lookups or path-hijack candidates:
  ```bash
  sudo timeout 20 bpftrace -e 'tracepoint:syscalls:sys_exit_openat /args->ret < 0/ { @[comm, args->ret] = count(); }'
  ```

## 3. CPU / Kernel Hotspot Profiling (`perf`)
```bash
sudo timeout 10 perf stat -p <PID> -- sleep 5
sudo perf top -g --call-graph dwarf -p <PID>
```
- Pair observed kernel stack traces or panic paths with `kernel-intel-mcp:syzbot_list_bugs` / `sashiko_local_scan` and `cve-intel-mcp` when hunting root causes or missing backports.
