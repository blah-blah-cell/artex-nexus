package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blah-blah-cell/artex-nexus/internal/mcpserver"
)

func argStr(args map[string]any, k string) string {
	v, _ := args[k].(string)
	return strings.TrimSpace(v)
}

func argInt(args map[string]any, k string, fallback int) int {
	switch v := args[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	default:
		return fallback
	}
}

func argBool(args map[string]any, k string) bool {
	v, _ := args[k].(bool)
	return v
}

func argOptBool(args map[string]any, k string) *bool {
	v, ok := args[k].(bool)
	if !ok {
		return nil
	}
	return &v
}

func argStrSlice(args map[string]any, k string) []string {
	raw, ok := args[k].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func buildServer(syzbot *SyzbotClient, sashikoRemote *SashikoRemoteClient, sashikoLocal *LocalSashikoConfig, vault *AuthVault) *mcpserver.Server {
	srv := mcpserver.New("kernel-intel-mcp", "0.6.0")

	// 1. syzbot_list_bugs
	srv.Register(mcpserver.Tool{
		Name:        "syzbot_list_bugs",
		Description: "Live-fetch open, fixed, invalid, subsystem, or backport bugs from syzbot (syzkaller.appspot.com) using JSON APIs. Automatically sends authorized syzbot OAuth2 bearer token or AppEngine cookie if signed in.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"namespace": map[string]any{"type": "string", "description": "syzbot kernel namespace (default: upstream; e.g. linux-next, linux-6.1, linux-5.15, netbsd, openbsd, freebsd, fuchsia)"},
				"view":      map[string]any{"type": "string", "enum": []string{"open", "fixed", "invalid", "subsystem", "backports"}, "description": "Bug list view (default: open)"},
				"subsystem": map[string]any{"type": "string", "description": "Subsystem slug when view='subsystem' (e.g. net, netfilter, mm, fs, usb, bpf, kvm, io-uring)"},
				"query":     map[string]any{"type": "string", "description": "Case-insensitive substring filter on bug title or link"},
				"has_fix":   map[string]any{"type": "boolean", "description": "Optional filter: true for bugs with fix commits, false for unfixed"},
				"limit":     map[string]any{"type": "integer", "description": "Max bugs to return (1-200, default 30)"},
				"offset":    map[string]any{"type": "integer", "description": "Pagination offset (default 0)"},
			},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return syzbot.ListBugs(
				ctx,
				argStr(args, "namespace"),
				argStr(args, "view"),
				argStr(args, "subsystem"),
				argStr(args, "query"),
				argOptBool(args, "has_fix"),
				argInt(args, "limit", 30),
				argInt(args, "offset", 0),
			)
		},
	})

	// 2. syzbot_get_bug
	srv.Register(mcpserver.Tool{
		Name:        "syzbot_get_bug",
		Description: "Live-fetch detailed syzbot bug JSON including crash instances, bisected cause commit, fix commits, reproducer links, kernel config links, and discussions.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"bug_id_or_url": map[string]any{"type": "string", "description": "syzbot bug URL, extid (20-char hex), id hash, or 'extid=<hex>' / 'id=<hex>'"},
			},
			"required": []string{"bug_id_or_url"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return syzbot.GetBug(ctx, argStr(args, "bug_id_or_url"))
		},
	})

	// 3. syzbot_fetch_artifact
	srv.Register(mcpserver.Tool{
		Name:        "syzbot_fetch_artifact",
		Description: "Live-fetch a syzbot text artifact (/x/report.txt, /x/log.txt, /x/repro.c, /x/repro.syz, /x/.config, /x/patch.diff, /x/bisect.txt, /text) up to 256 KiB.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"artifact_url_or_path": map[string]any{"type": "string", "description": "Full https://syzkaller.appspot.com/x/... URL or relative /x/... path from syzbot_get_bug"},
			},
			"required": []string{"artifact_url_or_path"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return syzbot.FetchArtifact(ctx, argStr(args, "artifact_url_or_path"))
		},
	})

	// 4. syzbot_auth
	srv.Register(mcpserver.Tool{
		Name:        "syzbot_auth",
		Description: "Manage authorized syzbot account sign-in (status, sign_in_gcloud via `gcloud auth print-access-token`, sign_in_bearer, sign_in_cookie for AppEngine SACSID, or sign_out). Credentials are stored in 0600 auth vault and strictly scoped to syzkaller.appspot.com.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":        map[string]any{"type": "string", "enum": []string{"status", "sign_in_gcloud", "sign_in_bearer", "sign_in_cookie", "sign_out"}},
				"bearer_token":  map[string]any{"type": "string", "description": "Google OAuth2 access token with userinfo.email scope (for sign_in_bearer)"},
				"cookie":        map[string]any{"type": "string", "description": "AppEngine SACSID / __Host-SACSID cookie value (for sign_in_cookie)"},
				"account_email": map[string]any{"type": "string", "description": "Optional authorized email label for status display"},
			},
			"required": []string{"action"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: false,
			IdempotentHint:  false,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			switch strings.ToLower(argStr(args, "action")) {
			case "status":
				return vault.SyzbotStatus(), nil
			case "sign_in_gcloud":
				tok, email, err := fetchGcloudAccessToken(ctx)
				if err != nil {
					return nil, err
				}
				if err := vault.SetSyzbot(&SyzbotCredential{
					Method:       "gcloud",
					BearerToken:  tok,
					AccountEmail: email,
				}); err != nil {
					return nil, err
				}
				return map[string]any{"status": "signed_in", "auth": vault.SyzbotStatus()}, nil
			case "sign_in_bearer":
				tok := argStr(args, "bearer_token")
				if tok == "" {
					return nil, errors.New("bearer_token is required for sign_in_bearer")
				}
				if err := vault.SetSyzbot(&SyzbotCredential{
					Method:       "bearer",
					BearerToken:  tok,
					AccountEmail: argStr(args, "account_email"),
				}); err != nil {
					return nil, err
				}
				return map[string]any{"status": "signed_in", "auth": vault.SyzbotStatus()}, nil
			case "sign_in_cookie":
				cookie := argStr(args, "cookie")
				if cookie == "" {
					return nil, errors.New("cookie is required for sign_in_cookie")
				}
				if err := vault.SetSyzbot(&SyzbotCredential{
					Method:       "cookie",
					Cookie:       cookie,
					AccountEmail: argStr(args, "account_email"),
				}); err != nil {
					return nil, err
				}
				return map[string]any{"status": "signed_in", "auth": vault.SyzbotStatus()}, nil
			case "sign_out":
				if err := vault.SetSyzbot(nil); err != nil {
					return nil, err
				}
				return map[string]any{"status": "signed_out", "auth": vault.SyzbotStatus()}, nil
			default:
				return nil, errors.New("unknown action; expected status, sign_in_gcloud, sign_in_bearer, sign_in_cookie, or sign_out")
			}
		},
	})

	// 5. sashiko_list_patchsets
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_list_patchsets",
		Description: "Live-fetch Linux/GCC/Sashiko patchsets and AI review statuses from sashiko.dev, gcc.sashiko.dev, sashiko.sashiko.dev, or local Sashiko daemon.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":       map[string]any{"type": "string", "description": "Target instance: 'sashiko.dev' (default), 'gcc', 'self', or 'local'"},
				"query":        map[string]any{"type": "string", "description": "Search filter (subject, author, subsystem, commit)"},
				"mailing_list": map[string]any{"type": "string", "description": "Filter by mailing list (e.g. linux-mm, netdev, linux-kernel)"},
				"page":         map[string]any{"type": "integer", "description": "Page number (default 1)"},
				"per_page":     map[string]any{"type": "integer", "description": "Items per page (1-100, default 20)"},
			},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return sashikoRemote.ListPatchsets(
				ctx,
				argStr(args, "target"),
				argStr(args, "query"),
				argStr(args, "mailing_list"),
				argInt(args, "page", 1),
				argInt(args, "per_page", 20),
			)
		},
	})

	// 6. sashiko_get_review
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_get_review",
		Description: "Live-fetch full patchset details, inline AI review findings, or stage logs from sashiko.dev (or local Sashiko daemon). Pass message_id or slug for public patchsets; numeric patchset id requires authorized sign-in via sashiko_auth. Set summary_only=true for large multi-part series.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":       map[string]any{"type": "string", "description": "Target instance: 'sashiko.dev' (default), 'gcc', 'self', or 'local'"},
				"patchset_id":  map[string]any{"type": "string", "description": "Patchset message_id (recommended for public queries) or slug (or numeric id when signed in) to fetch via /api/patch or /api/patchset"},
				"review_id":    map[string]any{"type": "integer", "description": "Review ID to fetch via /api/review or /api/review_log"},
				"include_log":  map[string]any{"type": "boolean", "description": "If true with review_id, fetch raw stage review log (/api/review_log)"},
				"summary_only": map[string]any{"type": "boolean", "description": "If true with patchset_id, query lightweight /api/patchset summary instead of full /api/patch diffs"},
				"page":         map[string]any{"type": "integer", "description": "Optional patch page number for multi-part series"},
				"per_page":     map[string]any{"type": "integer", "description": "Optional patches per page (1-100)"},
			},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return sashikoRemote.GetReview(
				ctx,
				argStr(args, "target"),
				argStr(args, "patchset_id"),
				int64(argInt(args, "review_id", 0)),
				argBool(args, "include_log"),
				argBool(args, "summary_only"),
				argInt(args, "page", 0),
				argInt(args, "per_page", 0),
			)
		},
	})

	// 7. sashiko_list_bugs
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_list_bugs",
		Description: "Live-fetch pre-existing verified bugs tracked by sashiko.dev (or local daemon). Sign in via sashiko_auth for authorized maintainer/security/embargoed bug access.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":             map[string]any{"type": "string", "description": "Target instance: 'sashiko.dev' (default), 'gcc', 'self', or 'local'"},
				"query":              map[string]any{"type": "string", "description": "Keyword search"},
				"subsystem":          map[string]any{"type": "string", "description": "Kernel subsystem filter"},
				"min_severity":       map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
				"min_security_score": map[string]any{"type": "string", "description": "Minimum CVSS score filter"},
				"security_class":     map[string]any{"type": "string", "description": "Security class filter"},
				"lifecycle_status":   map[string]any{"type": "string", "description": "Bug lifecycle status (e.g. open, fixed, dismissed)"},
				"assignee":           map[string]any{"type": "string", "description": "'none', 'me', or email"},
				"page":               map[string]any{"type": "integer"},
				"per_page":           map[string]any{"type": "integer"},
			},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			filters := map[string]string{
				"q":                  argStr(args, "query"),
				"subsystem":          argStr(args, "subsystem"),
				"min_severity":       argStr(args, "min_severity"),
				"min_security_score": argStr(args, "min_security_score"),
				"security_class":     argStr(args, "security_class"),
				"lifecycle_status":   argStr(args, "lifecycle_status"),
				"assignee":           argStr(args, "assignee"),
			}
			return sashikoRemote.ListBugs(ctx, argStr(args, "target"), filters, argInt(args, "page", 1), argInt(args, "per_page", 20))
		},
	})

	// 8. sashiko_get_bug
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_get_bug",
		Description: "Live-fetch a specific verified bug from sashiko.dev (or local daemon) by numeric ID or bugid slug, as structured JSON or Markdown.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":   map[string]any{"type": "string", "description": "Target instance: 'sashiko.dev' (default), 'gcc', 'self', or 'local'"},
				"bug_id":   map[string]any{"type": "string", "description": "Numeric bug ID or bugid slug"},
				"markdown": map[string]any{"type": "boolean", "description": "Return Markdown summary from /api/bug/markdown"},
			},
			"required": []string{"bug_id"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return sashikoRemote.GetBug(ctx, argStr(args, "target"), argStr(args, "bug_id"), argBool(args, "markdown"))
		},
	})

	// 9. sashiko_auth
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_auth",
		Description: "Manage authorized sashiko.dev / local Sashiko sign-in: status, request_link (email magic link for eligible MAINTAINERS/ACL principals), verify_link (exchange link/token for session JWT), mint_api_token, refresh, sign_in_token, or sign_out.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":                map[string]any{"type": "string", "enum": []string{"status", "request_link", "verify_link", "mint_api_token", "refresh", "sign_in_token", "sign_out"}},
				"target":                map[string]any{"type": "string", "description": "Target instance: 'sashiko.dev' (default), 'gcc', 'self', or 'local'"},
				"email":                 map[string]any{"type": "string", "description": "Authorized maintainer/ACL email (for request_link)"},
				"sign_in_link_or_token": map[string]any{"type": "string", "description": "Emailed /auth/verify?token=... URL or raw sign-in token (for verify_link)"},
				"token":                 map[string]any{"type": "string", "description": "Existing Sashiko API token, session JWT, or local operator token (for sign_in_token)"},
				"max_bug_access":        map[string]any{"type": "string", "description": "Optional scope when minting an API token (e.g. 'read')"},
				"ttl_days":              map[string]any{"type": "integer", "description": "Optional token lifetime in days for mint_api_token"},
			},
			"required": []string{"action"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: false,
			IdempotentHint:  false,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			target := argStr(args, "target")
			_, credHost, _, err := sashikoRemote.resolveTarget(target)
			if err != nil {
				return nil, err
			}
			switch strings.ToLower(argStr(args, "action")) {
			case "status":
				return vault.SashikoStatus(credHost, sashikoLocal.LocalStateDir), nil
			case "request_link":
				return sashikoRemote.RequestSignInLink(ctx, target, argStr(args, "email"))
			case "verify_link":
				return sashikoRemote.VerifySignInLink(ctx, target, argStr(args, "sign_in_link_or_token"))
			case "mint_api_token":
				return sashikoRemote.MintAPIToken(ctx, target, argStr(args, "max_bug_access"), argInt(args, "ttl_days", 0))
			case "refresh":
				return sashikoRemote.RefreshSession(ctx, target)
			case "sign_in_token":
				tok := argStr(args, "token")
				if tok == "" {
					return nil, errors.New("token is required for sign_in_token")
				}
				method := "api_token"
				if strings.HasPrefix(credHost, "local:") && len(tok) == 64 {
					method = "local_token"
				}
				if err := vault.SetSashiko(credHost, &SashikoCredential{Host: credHost, Method: method, Token: tok}); err != nil {
					return nil, err
				}
				return map[string]any{"status": "signed_in", "auth": vault.SashikoStatus(credHost, sashikoLocal.LocalStateDir)}, nil
			case "sign_out":
				if err := vault.SetSashiko(credHost, nil); err != nil {
					return nil, err
				}
				return map[string]any{"status": "signed_out", "auth": vault.SashikoStatus(credHost, sashikoLocal.LocalStateDir)}, nil
			default:
				return nil, errors.New("unknown action; expected status, request_link, verify_link, mint_api_token, refresh, sign_in_token, or sign_out")
			}
		},
	})

	// 10. sashiko_local_status
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_local_status",
		Description: "Inspect the integrated local Sashiko installation inside ARTEX-Nexus: compiled binary, bundled prompts, active LLM provider in config/sashiko.toml, Antigravity CLI (`agy`) availability, and local daemon health.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
		Handler: func(ctx context.Context, _ map[string]any) (any, error) {
			return sashikoLocal.Status(ctx, sashikoRemote), nil
		},
	})

	// 11. sashiko_configure_llm
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_configure_llm",
		Description: "Configure ARTEX-Nexus's integrated local Sashiko LLM provider in config/sashiko.toml (supports agy-cli for Antigravity OAuth, gemini, claude, claude-cli, openai, openai-compatible, ollama, bedrock, vertex). Never stores raw API keys in TOML.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"provider":               map[string]any{"type": "string", "enum": []string{"agy-cli", "gemini", "claude", "claude-cli", "openai", "openai-compatible", "ollama", "bedrock", "vertex"}, "description": "LLM backend (recommended for Antigravity v1: 'agy-cli')"},
				"model":                  map[string]any{"type": "string", "description": "Model ID (e.g. gemini-4-argon, gemini-4-carbon, claude-sonnet-4-6, gpt-5.4, deepseek-v3)"},
				"base_url":               map[string]any{"type": "string", "description": "Endpoint URL for openai-compatible, ollama, or custom Claude/OpenAI gateway"},
				"effort":                 map[string]any{"type": "string", "description": "Reasoning effort (low, mid/medium, high, dynamic)"},
				"openai_api":             map[string]any{"type": "string", "enum": []string{"chat", "responses"}, "description": "OpenAI endpoint mode (default: responses)"},
				"max_input_tokens":       map[string]any{"type": "integer"},
				"max_tokens":             map[string]any{"type": "integer"},
				"context_window_size":    map[string]any{"type": "integer"},
				"concurrency":            map[string]any{"type": "integer", "description": "Concurrent review stages (default 2 for agy-cli, 4 for API providers)"},
				"send_reasoning_content": map[string]any{"type": "boolean"},
				"cleanup_conversations":  map[string]any{"type": "boolean", "description": "For agy-cli: automatically clean temporary agy conversations (default true)"},
				"enable_daemon":          map[string]any{"type": "boolean", "description": "Include [database], [git], [server] sections for running the local Sashiko daemon"},
				"daemon_port":            map[string]any{"type": "integer", "description": "Local Sashiko daemon port (default 8080)"},
				"git_repository_path":    map[string]any{"type": "string", "description": "Reference git checkout path inside workspace/ for daemon mode"},
			},
			"required": []string{"provider"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: false,
			IdempotentHint:  true,
			OpenWorldHint:   false,
		},
		Handler: func(_ context.Context, args map[string]any) (any, error) {
			return sashikoLocal.ConfigureLLM(LLMProviderConfigInput{
				Provider:             argStr(args, "provider"),
				Model:                argStr(args, "model"),
				BaseURL:              argStr(args, "base_url"),
				Effort:               argStr(args, "effort"),
				OpenAIAPI:            argStr(args, "openai_api"),
				MaxInputTokens:       argInt(args, "max_input_tokens", 0),
				MaxTokens:            argInt(args, "max_tokens", 0),
				ContextWindowSize:    argInt(args, "context_window_size", 0),
				Concurrency:          argInt(args, "concurrency", 0),
				SendReasoningContent: argBool(args, "send_reasoning_content"),
				CleanupConversations: argOptBool(args, "cleanup_conversations"),
				EnableDaemonSections: argBool(args, "enable_daemon"),
				DaemonPort:           argInt(args, "daemon_port", 8080),
				GitRepositoryPath:    argStr(args, "git_repository_path"),
			})
		},
	})

	// 12. sashiko_local_review
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_local_review",
		Description: "Run integrated local Sashiko multi-stage agentic code review (`sashiko review --agent --format json`) on a git repository inside workspace/ using ARTEX-Nexus's config/sashiko.toml LLM provider.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"repo_path":                  map[string]any{"type": "string", "description": "Git repo path relative to workspace root (e.g. 'linux' or 'qemu')"},
				"revision":                   map[string]any{"type": "string", "description": "Git commit or range (default: HEAD; e.g. HEAD~3..HEAD)"},
				"project":                    map[string]any{"type": "string", "enum": []string{"linux", "gcc", "qemu", "zephyr", "llvm", "binutils-gdb", "e2fsprogs", "sashiko"}, "description": "Sashiko review profile (default: linux)"},
				"baseline":                   map[string]any{"type": "string", "description": "Optional baseline git ref"},
				"cheap":                      map[string]any{"type": "boolean", "description": "Combine exploratory analysis stages into a single pass to save tokens"},
				"report_preexisting":         map[string]any{"type": "boolean", "description": "Also verify and report pre-existing bugs in touched code"},
				"report_related_preexisting": map[string]any{"type": "boolean", "description": "Report closely related pre-existing bugs"},
				"no_ai":                      map[string]any{"type": "boolean", "description": "Dry-run patch extraction without calling the LLM"},
				"resume":                     map[string]any{"type": "boolean", "description": "Resume an interrupted review from local response cache"},
				"ai_provider":                map[string]any{"type": "string", "description": "Optional per-run AI provider override"},
				"model":                      map[string]any{"type": "string", "description": "Optional per-run model override"},
				"effort":                     map[string]any{"type": "string", "enum": []string{"low", "mid", "high", "dynamic"}},
				"custom_prompt":              map[string]any{"type": "string", "description": "Optional security focus prompt appended to the review task"},
				"timeout_secs":               map[string]any{"type": "integer", "description": "Execution timeout in seconds (default 300, max 1800)"},
			},
			"required": []string{"repo_path"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  false,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return sashikoLocal.RunReview(ctx, LocalReviewArgs{
				RepoPath:                 argStr(args, "repo_path"),
				Revision:                 argStr(args, "revision"),
				Project:                  argStr(args, "project"),
				Baseline:                 argStr(args, "baseline"),
				Cheap:                    argBool(args, "cheap"),
				ReportPreexisting:        argBool(args, "report_preexisting"),
				ReportRelatedPreexisting: argBool(args, "report_related_preexisting"),
				NoAI:                     argBool(args, "no_ai"),
				Resume:                   argBool(args, "resume"),
				AIProvider:               argStr(args, "ai_provider"),
				Model:                    argStr(args, "model"),
				Effort:                   argStr(args, "effort"),
				CustomPrompt:             argStr(args, "custom_prompt"),
				TimeoutSecs:              argInt(args, "timeout_secs", 300),
			})
		},
	})

	// 13. sashiko_local_scan
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_local_scan",
		Description: "Run integrated local Sashiko active codebase scanner (`sashiko scan`) over specific files or subsystem directories inside a workspace git repo to hunt pre-existing bugs.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"repo_path":    map[string]any{"type": "string", "description": "Git repo path relative to workspace root"},
				"paths":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Repository-relative file or directory paths to scan (e.g. ['net/netfilter/nf_tables_api.c'])"},
				"git_ref":      map[string]any{"type": "string", "description": "Git revision to scan (default HEAD)"},
				"project":      map[string]any{"type": "string", "enum": []string{"linux", "gcc", "qemu", "zephyr", "llvm", "binutils-gdb", "e2fsprogs", "sashiko"}},
				"min_severity": map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
				"concurrency":  map[string]any{"type": "integer"},
				"max_files":    map[string]any{"type": "integer"},
				"max_chunks":   map[string]any{"type": "integer"},
				"ai_provider":  map[string]any{"type": "string"},
				"model":        map[string]any{"type": "string"},
				"timeout_secs": map[string]any{"type": "integer"},
			},
			"required": []string{"repo_path", "paths"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: false,
			IdempotentHint:  false,
			OpenWorldHint:   true,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return sashikoLocal.RunScan(ctx, LocalScanArgs{
				RepoPath:    argStr(args, "repo_path"),
				Paths:       argStrSlice(args, "paths"),
				GitRef:      argStr(args, "git_ref"),
				Project:     argStr(args, "project"),
				MinSeverity: argStr(args, "min_severity"),
				Concurrency: argInt(args, "concurrency", 0),
				MaxFiles:    argInt(args, "max_files", 0),
				MaxChunks:   argInt(args, "max_chunks", 0),
				AIProvider:  argStr(args, "ai_provider"),
				Model:       argStr(args, "model"),
				TimeoutSecs: argInt(args, "timeout_secs", 600),
			})
		},
	})

	// 14. sashiko_local_submit
	srv.Register(mcpserver.Tool{
		Name:        "sashiko_local_submit",
		Description: "Submit a commit SHA, commit range, lore.kernel.org message-id, or raw mbox patch to a running local Sashiko daemon (/api/submit) using auto-discovered .sashiko-local-token.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"submission_type": map[string]any{"type": "string", "enum": []string{"remote", "remote-range", "thread", "inject"}},
				"sha":             map[string]any{"type": "string", "description": "Commit SHA or range (for remote / remote-range)"},
				"repo":            map[string]any{"type": "string", "description": "Optional git repo identifier"},
				"msgid":           map[string]any{"type": "string", "description": "lore.kernel.org message-id (for thread)"},
				"raw_mbox":        map[string]any{"type": "string", "description": "Raw mbox patch content (for inject)"},
				"base_commit":     map[string]any{"type": "string", "description": "Optional baseline commit (for inject)"},
			},
			"required": []string{"submission_type"},
		},
		Annotations: mcpserver.ToolAnnotations{
			ReadOnlyHint:    false,
			DestructiveHint: false,
			IdempotentHint:  false,
			OpenWorldHint:   false,
		},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			subType := strings.ToLower(argStr(args, "submission_type"))
			payload := map[string]any{"type": subType}
			switch subType {
			case "remote", "remote-range":
				sha := argStr(args, "sha")
				if sha == "" {
					return nil, errors.New("sha is required for remote/remote-range submissions")
				}
				payload["sha"] = sha
				if r := argStr(args, "repo"); r != "" {
					payload["repo"] = r
				}
			case "thread":
				msgid := argStr(args, "msgid")
				if msgid == "" {
					return nil, errors.New("msgid is required for thread submissions")
				}
				payload["msgid"] = msgid
			case "inject":
				raw := argStr(args, "raw_mbox")
				if raw == "" {
					return nil, errors.New("raw_mbox is required for inject submissions")
				}
				payload["raw"] = raw
				if bc := argStr(args, "base_commit"); bc != "" {
					payload["base_commit"] = bc
				}
			default:
				return nil, fmt.Errorf("unsupported submission_type %q", subType)
			}
			return sashikoRemote.SubmitToDaemon(ctx, payload)
		},
	})

	return srv
}

func main() {
	transport := flag.String("transport", mcpserver.EnvOr("MCP_TRANSPORT", "stdio"), "stdio or http")
	host := flag.String("host", mcpserver.EnvOr("MCP_HOST", "127.0.0.1"), "HTTP bind host")
	port := flag.Int("port", 8905, "HTTP bind port")
	configDir := flag.String("config-dir", mcpserver.EnvOr("SCOPE_CONFIG_DIR", "config"), "Directory for sashiko.toml and config files")
	authDir := flag.String("auth-dir", mcpserver.EnvOr("NEXUS_AUTH_DIR", filepath.Join("data", "auth")), "Directory for 0600 credentials.json vault")
	workspaceDir := flag.String("workspace-dir", mcpserver.EnvOr("ATTACK_SURFACE_ROOT", "workspace"), "Confined workspace root for local Sashiko git reviews/scans")
	repoRoot := flag.String("repo-root", mcpserver.EnvOr("ARTEX_NEXUS_ROOT", "."), "ARTEX-Nexus repository root (for resolving target/release/sashiko and prompts)")
	sashikoBin := flag.String("sashiko-bin", mcpserver.EnvOr("SASHIKO_BIN", ""), "Optional explicit path to compiled sashiko binary")
	sashikoLocalURL := flag.String("sashiko-local-url", mcpserver.EnvOr("SASHIKO_LOCAL_URL", defaultSashikoLocalBaseURL), "Loopback URL of optional local Sashiko daemon")
	sashikoStateDir := flag.String("sashiko-state-dir", mcpserver.EnvOr("SASHIKO_STATE_DIR", filepath.Join("data", "sashiko")), "Local Sashiko daemon state directory (for .sashiko-local-token discovery)")
	flag.Parse()

	vault := NewAuthVault(*authDir)
	remoteHTTP := newSSRFHardenedClient(25 * time.Second)
	localHTTP := newLoopbackClient(25 * time.Second)

	syzbot := NewSyzbotClient(defaultSyzbotBaseURL, remoteHTTP, vault)
	sashikoRemote := NewSashikoRemoteClient(remoteHTTP, localHTTP, *sashikoLocalURL, *sashikoStateDir, vault)
	sashikoLocal := &LocalSashikoConfig{
		RepoRoot:      *repoRoot,
		ConfigDir:     *configDir,
		WorkspaceDir:  *workspaceDir,
		SashikoBin:    *sashikoBin,
		LocalBaseURL:  *sashikoLocalURL,
		LocalStateDir: *sashikoStateDir,
	}

	srv := buildServer(syzbot, sashikoRemote, sashikoLocal, vault)
	if err := srv.Run(*transport, *host, *port); err != nil {
		fmt.Fprintf(os.Stderr, "kernel-intel-mcp error: %v\n", err)
		os.Exit(1)
	}
}
