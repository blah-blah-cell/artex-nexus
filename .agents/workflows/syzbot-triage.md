---
description: Live-fetch and triage syzbot crashes, reproducers, and bisected commits using kernel-intel-mcp.
---

# /syzbot-triage Workflow

1. Check syzbot authorization status via `kernel-intel-mcp:syzbot_auth(action="status")`. If authorized access is needed, offer `sign_in_gcloud`, `sign_in_bearer`, or `sign_in_cookie`.
2. Query live bugs via `kernel-intel-mcp:syzbot_list_bugs` (default `namespace="upstream"`, `view="open"` or `view="subsystem"`).
3. For the top candidate bugs, fetch full details via `kernel-intel-mcp:syzbot_get_bug` and pull `/x/report.txt` + `/x/repro.c` or `/x/repro.syz` via `kernel-intel-mcp:syzbot_fetch_artifact`.
4. Cross-reference with `cve-intel-mcp:search_cves` and `kernel-intel-mcp:sashiko_list_patchsets` to check whether a fix patchset is already under review.
5. Summarize prioritized root-cause leads, reproduction requirements, and next verification steps.
