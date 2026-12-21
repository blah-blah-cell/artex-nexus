---
name: linux-net-and-pcap
description: Practical Linux network diagnostics, socket-to-process attribution, firewall inspection, DNS/TLS checks, and authorized packet capture using ss, ip, nft, tcpdump, and tshark.
---

# Linux Network & Packet Triage

Use only against interfaces, hosts, and traffic you own or have explicit scope authorization to inspect. Check target scope first via `scope-guard-mcp:check_target_in_scope` before probing remote hosts.

## 1. Socket & Process Attribution (Fastest First)
- List listening TCP/UDP sockets with owning PID/program and timers:
  ```bash
  ss -tulpn
  ss -tanp state established
  ```
- Inspect routing table, policy rules, VRFs, and active interfaces:
  ```bash
  ip -br addr
  ip route show table all
  ip rule show
  ip neigh show
  ```
- Check effective firewall rules (prefer `nft` when present; inspect legacy `iptables` if empty):
  ```bash
  sudo nft list ruleset
  sudo iptables-save -c 2>/dev/null || true
  ```

## 2. Targeted, Bounded Packet Capture
- Always bound captures by interface, BPF filter, packet count (`-c`), or snaplen (`-s`) so you don't fill disk or capture unrelated sensitive data:
  ```bash
  sudo tcpdump -i eth0 -n -c 200 -s 0 'tcp port 443 and host <target-ip>' -w /tmp/scoped.pcap
  ```
- Quick non-destructive live read of DNS/HTTP metadata (avoid printing credentials or cookies into shared logs):
  ```bash
  sudo tshark -r /tmp/scoped.pcap -Y 'dns || tls.handshake.type == 1' \
    -T fields -e frame.time_relative -e ip.src -e ip.dst -e dns.qry.name -e tls.handshake.extensions_server_name
  ```
- Extract conversations and top talkers:
  ```bash
  tshark -r /tmp/scoped.pcap -q -z conv,tcp
  ```

## 3. Verification & Hygiene
- Hash captured PCAPs immediately (`sha256sum /tmp/scoped.pcap`) and delete temporary captures once triage notes are recorded.
- Never paste raw `Authorization`, `Cookie`, or session tokens into reports; redact them and record confirmed findings with `scope-guard-mcp:record_evidence_receipt`.
