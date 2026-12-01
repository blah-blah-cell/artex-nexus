---
name: interactive-security-briefing
description: Combine Antigravity's generative_ui and Markdown artifact capabilities with scope-guard-mcp, cve-intel-mcp, and kernel-intel-mcp to present interactive triage dashboards, Mermaid attack paths, and verified disclosure reports.
---

# Interactive Security Briefing (Antigravity `generative_ui` + ARTEX-Nexus)

When presenting complex triage results (syzbot crash matrices, sashiko.dev review summaries, CVE/SemVer dependency trees, or verified ledger receipts) to the user in Antigravity:

1. **Ground every claim in tool output**:
   - Pull verified receipts from `scope-guard-mcp:verify_ledger_chain` and `export_report`.
   - Pull CVE metadata from `cve-intel-mcp:get_cve_details`.
   - Pull live syzbot & sashiko.dev metadata from `kernel-intel-mcp`.
2. **Choose the right presentation artifact**:
   - **Disclosure / Triage Report (Markdown artifact)**: Follow `knowledge/templates/cve-disclosure-template.md`, include a Mermaid `flowchart LR` or `sequenceDiagram` showing `Untrusted Input -> Entry Point -> Trust Boundary -> Sink -> Impact`, link exact files/lines, and include minimal remediation + regression test.
   - **Interactive Triage Dashboard (HTML artifact via `generative_ui`)**: Create a self-contained `.html` artifact (searchable/filterable table of syzbot crashes, Sashiko findings, CVE/KEV scores, and receipt chain status) — never rely on a remote `localhost` server URL for user previews.
3. **Redaction**: Never embed raw auth tokens, cookies, private keys, or unredacted secrets in any artifact or briefing.
