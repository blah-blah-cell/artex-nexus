---
trigger: model_decision
description: Use when orchestrating multi-step security audits, parallel syzbot/sashiko/CVE triage, or delegating work to Antigravity subagents and skills.
---

# Antigravity Subagent & Default Skill Routing (v1)

When handling broad or multi-track security research tasks in Antigravity:

1. **Fan Out Independent Tracks in Parallel**:
   - **Syzbot Crash Researcher** (`research` or `self` with `kernel-intel-mcp`): pulls open/subsystem syzbot bugs, bisection commits, crash reports, and reproducers.
   - **Sashiko Patch Auditor** (`self` with `kernel-intel-mcp` + `patch-diff-mcp`): pulls live `sashiko.dev` reviews/bugs and runs integrated `sashiko_local_review` / `sashiko_local_scan` on target checkouts in `workspace/`.
   - **CVE & Dependency Hunter** (`self` with `cve-intel-mcp` + `attack-surface-mcp`): runs OSV/SemVer version checks, CWE writeup searches, OpenAPI/JS endpoint extraction, and source sink scans.
   - **Verification & Disclosure Engineer** (`self` with `scope-guard-mcp`): validates reachability, writes minimal regression tests, logs SHA-256 receipts, and exports Markdown/SARIF or interactive HTML briefings.
2. **Combine Antigravity Default Skills with ARTEX-Nexus Skills**:
   - Environment setup & builds -> load `env-setup` + `antigravity-nexus-ops`.
   - GitHub commits, PRs, advisories, CI -> load `github` / `github-security-ops` + `patch-diff-auditing`.
   - Visual triage reports, architecture diagrams, interactive tables -> load `generative_ui` / `interactive-security-briefing` + `evidence-based-triage`.
   - Complex multi-agent fan-out -> load `subagent-orchestration` + `kernel-vuln-research`.
3. **Never Poll Subagents in a Loop**: Launch independent subagents in one parallel turn and wait for reactive completion notifications.
