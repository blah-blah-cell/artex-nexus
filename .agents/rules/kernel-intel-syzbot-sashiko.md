---
trigger: model_decision
description: Use when working with Linux kernel, QEMU, GCC, Zephyr, syzbot crashes, sashiko.dev patch reviews, authorized syzbot/sashiko sign-in, or local Sashiko LLM configuration.
---

# Kernel Intelligence: Syzbot, Sashiko.dev & Integrated Local Sashiko

When investigating kernel/systems vulnerabilities, syzbot reports, or upstream mailing-list patches:

- **Live Syzbot (`syzkaller.appspot.com`)**:
  - Use `kernel-intel-mcp:syzbot_list_bugs` (`namespace`, `view`: `open|fixed|invalid|subsystem|backports`, `subsystem`, `query`), `syzbot_get_bug`, and `syzbot_fetch_artifact` (`/x/report.txt`, `/x/repro.c`, `/x/repro.syz`, `/x/.config`, `/x/patch.diff`).
  - If syzbot returns HTTP 401/403 or login redirect, inspect `syzbot_auth(action="status")` and guide the user to sign in via `syzbot_auth(action="sign_in_gcloud")` (`gcloud auth print-access-token`), `sign_in_bearer`, or `sign_in_cookie` (AppEngine `SACSID`).
- **Live Sashiko.dev (`sashiko.dev`, `gcc.sashiko.dev`, `sashiko.sashiko.dev`, or local `:8080`)**:
  - Use `kernel-intel-mcp:sashiko_list_patchsets`, `sashiko_get_review`, `sashiko_list_bugs`, and `sashiko_get_bug`.
  - For maintainer/security/embargoed bug access, use `sashiko_auth`: `request_link(email)` -> operator supplies emailed `/auth/verify?token=...` -> `verify_link` -> optional `mint_api_token` (or `sign_in_token` with `SASHIKO_API_TOKEN`).
- **Integrated Local Sashiko (`vendor/sashiko` -> `target/release/sashiko`)**:
  - Check installation via `sashiko_local_status`. Build via `./scripts/build-sashiko.sh` (`make build-sashiko`) if missing.
  - Configure fitting LLM provider via `sashiko_configure_llm` (`agy-cli` is the recommended Antigravity v1 default; also supports `gemini`, `claude`, `claude-cli`, `openai`, `openai-compatible`, `ollama`, `bedrock`, `vertex`).
  - Run `sashiko_local_review` (structured `--agent --format json`) or `sashiko_local_scan` on repos inside `workspace/`.
  - Treat every Sashiko finding as a lead to independently verify against source code and runtime behavior.
