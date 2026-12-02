package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/blah-blah-cell/artex-nexus/internal/pathguard"
)

var (
	validSashikoProjects = map[string]bool{
		"linux":        true,
		"gcc":          true,
		"qemu":         true,
		"zephyr":       true,
		"llvm":         true,
		"binutils-gdb": true,
		"e2fsprogs":    true,
		"sashiko":      true,
	}

	validSashikoProviders = map[string]bool{
		"agy-cli":           true,
		"gemini":            true,
		"claude":            true,
		"claude-cli":        true,
		"openai":            true,
		"openai-compatible": true,
		"ollama":            true,
		"bedrock":           true,
		"vertex":            true,
	}

	gitRevRe = regexp.MustCompile(`^[A-Za-z0-9._/~^@:{}-]{1,160}$`)
)

type LocalSashikoConfig struct {
	RepoRoot      string
	ConfigDir     string
	WorkspaceDir  string
	SashikoBin    string
	LocalBaseURL  string
	LocalStateDir string
}

type LLMProviderConfigInput struct {
	Provider             string
	Model                string
	BaseURL              string
	Effort               string
	OpenAIAPI            string // "chat" or "responses"
	MaxInputTokens       int
	MaxTokens            int
	ContextWindowSize    int
	Concurrency          int
	SendReasoningContent bool
	CleanupConversations *bool
	AgyBinary            string
	EnableDaemonSections bool
	DaemonPort           int
	GitRepositoryPath    string
}

func absOrClean(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}

func (l *LocalSashikoConfig) findSashikoBin() string {
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	candidates := []string{
		strings.TrimSpace(l.SashikoBin),
		strings.TrimSpace(os.Getenv("SASHIKO_BIN")),
		filepath.Join(l.RepoRoot, "target", "release", "sashiko"+ext),
		filepath.Join(l.RepoRoot, "vendor", "sashiko", "target", "release", "sashiko"+ext),
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		abs := absOrClean(c)
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			return abs
		}
	}
	if p, err := exec.LookPath("sashiko"); err == nil {
		return absOrClean(p)
	}
	return ""
}

func (l *LocalSashikoConfig) findPromptsDir(project string) string {
	if project == "" {
		project = "linux"
	}
	candidates := []string{
		filepath.Join(l.RepoRoot, "data", "sashiko", "projects", project, "prompts"),
		filepath.Join(l.RepoRoot, "vendor", "sashiko", "projects", project, "prompts"),
	}
	for _, c := range candidates {
		abs := absOrClean(c)
		if st, err := os.Stat(abs); err == nil && st.IsDir() {
			return abs
		}
	}
	return ""
}

func (l *LocalSashikoConfig) settingsPath() string {
	return absOrClean(filepath.Join(l.ConfigDir, "sashiko.toml"))
}

func tomlQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// RenderSashikoSettingsTOML generates a Sashiko Settings.toml compliant with upstream
// #[serde(deny_unknown_fields)] structs without ever embedding raw API keys.
func RenderSashikoSettingsTOML(in LLMProviderConfigInput) (string, map[string]any, error) {
	provider := strings.ToLower(strings.TrimSpace(in.Provider))
	if provider == "" {
		provider = "agy-cli"
	}
	if !validSashikoProviders[provider] {
		return "", nil, fmt.Errorf("unsupported LLM provider %q (supported: agy-cli, gemini, claude, claude-cli, openai, openai-compatible, ollama, bedrock, vertex)", provider)
	}

	model := strings.TrimSpace(in.Model)
	concurrency := in.Concurrency
	maxInput := in.MaxInputTokens
	var envHint string

	var buf strings.Builder
	buf.WriteString("# Managed by ARTEX-Nexus (kernel-intel-mcp / nexus-sync)\n")
	buf.WriteString("# API keys are read from environment variables or CLI OAuth — never stored in this file.\n\n")

	switch provider {
	case "agy-cli":
		if model == "" {
			model = "gemini-4-argon"
		}
		if maxInput <= 0 {
			maxInput = 120000
		}
		if concurrency <= 0 {
			concurrency = 2
		}
		cleanup := true
		if in.CleanupConversations != nil {
			cleanup = *in.CleanupConversations
		}
		envHint = "Uses Google Antigravity CLI (`agy`) OAuth/subscription — no standalone API key needed."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n", maxInput))
		buf.WriteString("max_interactions = 100\n\n")
		buf.WriteString("[ai.agy_cli]\n")
		if strings.TrimSpace(in.AgyBinary) != "" {
			b := strings.TrimSpace(in.AgyBinary)
			if b != "agy" && b != "agy.exe" {
				return "", nil, errors.New("custom agy_binary paths are prohibited; Sashiko resolves 'agy' from PATH")
			}
			buf.WriteString(fmt.Sprintf("binary = %s\n", tomlQuote(b)))
		}
		if strings.TrimSpace(in.Effort) != "" {
			buf.WriteString(fmt.Sprintf("effort = %s\n", tomlQuote(strings.TrimSpace(in.Effort))))
		}
		if in.ContextWindowSize > 0 {
			buf.WriteString(fmt.Sprintf("context_window_size = %d\n", in.ContextWindowSize))
		}
		buf.WriteString(fmt.Sprintf("cleanup_conversations = %t\n", cleanup))

	case "gemini":
		if model == "" {
			model = "gemini-4-argon"
		}
		if maxInput <= 0 {
			maxInput = 900000
		}
		if concurrency <= 0 {
			concurrency = 4
		}
		envHint = "Export LLM_API_KEY (or GEMINI_API_KEY) in .env or shell."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n", maxInput))

	case "claude":
		if model == "" {
			model = "claude-sonnet-4-6"
		}
		if maxInput <= 0 {
			maxInput = 120000
		}
		if concurrency <= 0 {
			concurrency = 4
		}
		maxTok := in.MaxTokens
		if maxTok <= 0 {
			maxTok = 32768
		}
		envHint = "Export ANTHROPIC_API_KEY (or LLM_API_KEY) in .env or shell."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n\n", maxInput))
		buf.WriteString("[ai.claude]\n")
		buf.WriteString("prompt_caching = true\n")
		buf.WriteString(fmt.Sprintf("max_tokens = %d\n", maxTok))
		if strings.TrimSpace(in.BaseURL) != "" {
			safeURL, err := validateLLMBaseURL(in.BaseURL, false)
			if err != nil {
				return "", nil, err
			}
			buf.WriteString(fmt.Sprintf("base_url = %s\n", tomlQuote(safeURL)))
		}
		if strings.TrimSpace(in.Effort) != "" {
			buf.WriteString(fmt.Sprintf("effort = %s\n", tomlQuote(strings.TrimSpace(in.Effort))))
		}

	case "claude-cli":
		if model == "" {
			model = "claude-sonnet-4-6"
		}
		if maxInput <= 0 {
			maxInput = 180000
		}
		if concurrency <= 0 {
			concurrency = 4
		}
		envHint = "Uses local Claude Code CLI (`claude`) subscription — no standalone API key needed."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n", maxInput))
		buf.WriteString("max_interactions = 120\n")
		if strings.TrimSpace(in.Effort) != "" {
			buf.WriteString("\n[ai.claude_cli]\n")
			buf.WriteString(fmt.Sprintf("effort = %s\n", tomlQuote(strings.TrimSpace(in.Effort))))
		}

	case "openai":
		if model == "" {
			model = "gpt-5.4"
		}
		if concurrency <= 0 {
			concurrency = 4
		}
		apiMode := strings.ToLower(strings.TrimSpace(in.OpenAIAPI))
		if apiMode == "" {
			apiMode = "responses"
		}
		maxTok := in.MaxTokens
		if maxTok <= 0 {
			maxTok = 65536
		}
		envHint = "Export OPENAI_API_KEY (or LLM_API_KEY) in .env or shell."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		if maxInput > 0 {
			buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n", maxInput))
		}
		buf.WriteString("\n[ai.openai_compat]\n")
		buf.WriteString(fmt.Sprintf("api = %s\n", tomlQuote(apiMode)))
		buf.WriteString(fmt.Sprintf("max_tokens = %d\n", maxTok))
		if strings.TrimSpace(in.BaseURL) != "" {
			safeURL, err := validateLLMBaseURL(in.BaseURL, false)
			if err != nil {
				return "", nil, err
			}
			buf.WriteString(fmt.Sprintf("base_url = %s\n", tomlQuote(safeURL)))
		}
		if in.ContextWindowSize > 0 {
			buf.WriteString(fmt.Sprintf("context_window_size = %d\n", in.ContextWindowSize))
		}
		if strings.TrimSpace(in.Effort) != "" {
			buf.WriteString(fmt.Sprintf("effort = %s\n", tomlQuote(strings.TrimSpace(in.Effort))))
		}

	case "openai-compatible":
		baseURL := strings.TrimSpace(in.BaseURL)
		if baseURL == "" {
			baseURL = strings.TrimSpace(os.Getenv("ARTEX_LLM_BASE_URL"))
		}
		if baseURL == "" {
			return "", nil, errors.New("base_url is required for provider 'openai-compatible' (or set ARTEX_LLM_BASE_URL)")
		}
		safeURL, err := validateLLMBaseURL(baseURL, true)
		if err != nil {
			return "", nil, err
		}
		baseURL = safeURL
		if model == "" {
			model = strings.TrimSpace(os.Getenv("ARTEX_LLM_MODEL"))
		}
		if model == "" {
			model = "gpt-4.1-mini"
		}
		if concurrency <= 0 {
			concurrency = 4
		}
		ctxWin := in.ContextWindowSize
		if ctxWin <= 0 {
			ctxWin = 128000
		}
		maxTok := in.MaxTokens
		if maxTok <= 0 {
			maxTok = 16384
		}
		envHint = "Export OPENAI_API_KEY or LLM_API_KEY for the OpenAI-compatible gateway."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		if maxInput > 0 {
			buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n", maxInput))
		}
		buf.WriteString("\n[ai.openai_compat]\n")
		buf.WriteString(fmt.Sprintf("base_url = %s\n", tomlQuote(baseURL)))
		buf.WriteString(fmt.Sprintf("context_window_size = %d\n", ctxWin))
		buf.WriteString(fmt.Sprintf("max_tokens = %d\n", maxTok))
		if strings.TrimSpace(in.Effort) != "" {
			buf.WriteString(fmt.Sprintf("effort = %s\n", tomlQuote(strings.TrimSpace(in.Effort))))
		}
		if in.SendReasoningContent {
			buf.WriteString("send_reasoning_content = true\n")
		}

	case "ollama":
		if model == "" {
			model = "deepseek-v3"
		}
		baseURL := strings.TrimSpace(in.BaseURL)
		if baseURL == "" {
			baseURL = "http://127.0.0.1:11434"
		}
		safeURL, err := validateLLMBaseURL(baseURL, true)
		if err != nil {
			return "", nil, err
		}
		baseURL = safeURL
		ctxWin := in.ContextWindowSize
		if ctxWin <= 0 {
			ctxWin = 32768
		}
		if maxInput <= 0 {
			maxInput = ctxWin - 4096
			if maxInput < 4096 {
				maxInput = 4096
			}
		}
		if concurrency <= 0 {
			concurrency = 2
		}
		envHint = "Uses local Ollama daemon (offline, no API key)."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n\n", maxInput))
		buf.WriteString("[ai.ollama]\n")
		buf.WriteString(fmt.Sprintf("base_url = %s\n", tomlQuote(baseURL)))
		buf.WriteString(fmt.Sprintf("context_window_size = %d\n", ctxWin))

	case "bedrock", "vertex":
		if model == "" {
			if provider == "bedrock" {
				model = "us.anthropic.claude-sonnet-4-6-v1:0"
			} else {
				model = "gemini-4-argon"
			}
		}
		if concurrency <= 0 {
			concurrency = 4
		}
		envHint = "Uses cloud credentials (AWS_PROFILE/AWS_REGION for Bedrock or GOOGLE_APPLICATION_CREDENTIALS for Vertex). Build vendor/sashiko with --features " + provider + "."
		buf.WriteString("[ai]\n")
		buf.WriteString(fmt.Sprintf("provider = %s\n", tomlQuote(provider)))
		buf.WriteString(fmt.Sprintf("model = %s\n", tomlQuote(model)))
		if maxInput > 0 {
			buf.WriteString(fmt.Sprintf("max_input_tokens = %d\n", maxInput))
		}
	}

	buf.WriteString("\n[review]\n")
	buf.WriteString(fmt.Sprintf("concurrency = %d\n", concurrency))
	if provider == "gemini" && strings.TrimSpace(in.Effort) != "" {
		buf.WriteString(fmt.Sprintf("effort = %s\n", tomlQuote(strings.TrimSpace(in.Effort))))
	}
	if in.EnableDaemonSections {
		buf.WriteString("worktree_dir = \"data/sashiko/review_trees\"\n")
		buf.WriteString("\n[database]\n")
		buf.WriteString("url = \"data/sashiko/sashiko.db\"\n")
		repoPath := strings.TrimSpace(in.GitRepositoryPath)
		if repoPath == "" {
			repoPath = "workspace/linux"
		} else if filepath.IsAbs(repoPath) || strings.Contains(repoPath, "..") || strings.ContainsAny(repoPath, "\r\n") {
			return "", nil, errors.New("git_repository_path must be a relative path inside workspace/ without '..'")
		}
		buf.WriteString("\n[git]\n")
		buf.WriteString(fmt.Sprintf("repository_path = %s\n", tomlQuote(repoPath)))
		port := in.DaemonPort
		if port <= 0 {
			port = 8080
		}
		buf.WriteString("\n[server]\n")
		buf.WriteString("host = \"127.0.0.1\"\n")
		buf.WriteString(fmt.Sprintf("port = %d\n", port))
	}

	summary := map[string]any{
		"provider":             provider,
		"model":                model,
		"concurrency":          concurrency,
		"credential_guidance":  envHint,
		"daemon_mode_sections": in.EnableDaemonSections,
	}
	return buf.String(), summary, nil
}

func validateLLMBaseURL(raw string, allowLoopbackHTTP bool) (string, error) {
	s := strings.TrimSpace(raw)
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid base_url: %w", err)
	}
	if u.User != nil {
		return "", errors.New("base_url must not contain userinfo")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", errors.New("base_url must include a host")
	}
	isLoop := isLoopbackHost(host)
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		if ip := net.ParseIP(host); ip != nil && isBlockedIP(ip) {
			return "", fmt.Errorf("base_url refuses private/link-local IP %q", host)
		}
	} else if scheme == "http" && allowLoopbackHTTP && isLoop {
		// Local Ollama / loopback OpenAI-compatible gateway only.
	} else {
		return "", errors.New("base_url must use https:// (or loopback http:// for local ollama/openai-compatible gateways)")
	}
	if !isLoop {
		if ip := net.ParseIP(host); ip != nil && isBlockedIP(ip) {
			return "", fmt.Errorf("base_url refuses private/link-local IP %q", host)
		}
		if strings.HasSuffix(host, ".internal") || host == "metadata.google.internal" {
			return "", fmt.Errorf("base_url refuses internal metadata host %q", host)
		}
	}
	return u.String(), nil
}

func (l *LocalSashikoConfig) ConfigureLLM(in LLMProviderConfigInput) (map[string]any, error) {
	if err := os.MkdirAll(l.ConfigDir, 0o755); err != nil {
		return nil, err
	}
	if in.EnableDaemonSections && strings.TrimSpace(in.GitRepositoryPath) != "" {
		rel := strings.TrimPrefix(strings.TrimSpace(in.GitRepositoryPath), "workspace/")
		if _, err := pathguard.ResolveConfined(l.WorkspaceDir, rel, false); err != nil {
			return nil, fmt.Errorf("git_repository_path rejected: %w", err)
		}
	}
	content, summary, err := RenderSashikoSettingsTOML(in)
	if err != nil {
		return nil, err
	}
	settingsFile := l.settingsPath()
	f, err := os.CreateTemp(l.ConfigDir, ".sashiko-*.toml.tmp")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, settingsFile); err != nil {
		return nil, err
	}
	cleanup = false
	summary["settings_path"] = settingsFile
	summary["status"] = "configured"
	return summary, nil
}

func (l *LocalSashikoConfig) Status(ctx context.Context, remote *SashikoRemoteClient) map[string]any {
	bin := l.findSashikoBin()
	settingsFile := l.settingsPath()
	_, settingsErr := os.Stat(settingsFile)
	promptsDir := l.findPromptsDir("linux")
	agyPath, _ := exec.LookPath("agy")

	var activeProvider, activeModel string
	if raw, err := os.ReadFile(settingsFile); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "provider =") {
				activeProvider = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "provider =")), `"`)
			} else if strings.HasPrefix(trimmed, "model =") {
				activeModel = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "model =")), `"`)
			}
		}
	}

	daemonHealthy := false
	if remote != nil {
		hctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, code, _, _, err := remote.doRequest(hctx, "local", "GET", "/health", nil, nil, "")
		cancel()
		daemonHealthy = err == nil && code == 200
	}

	return map[string]any{
		"sashiko_binary_found": bin != "",
		"sashiko_binary":       bin,
		"settings_configured":  settingsErr == nil,
		"settings_path":        settingsFile,
		"active_provider":      activeProvider,
		"active_model":         activeModel,
		"prompts_available":    promptsDir != "",
		"prompts_dir":          promptsDir,
		"agy_cli_available":    agyPath != "",
		"agy_cli_path":         agyPath,
		"local_daemon_url":     l.LocalBaseURL,
		"local_daemon_healthy": daemonHealthy,
		"build_hint":           "./scripts/build-sashiko.sh (or make build-sashiko)",
	}
}

func (l *LocalSashikoConfig) resolveWorkspaceRepo(repoPath string) (string, error) {
	target := strings.TrimSpace(repoPath)
	if target == "" {
		return "", errors.New("repo_path is required (path to a local git repo inside workspace)")
	}
	resolved, err := pathguard.ResolveConfined(l.WorkspaceDir, target, true)
	if err != nil {
		return "", fmt.Errorf("repo_path rejected: %w", err)
	}
	st, err := os.Stat(resolved)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("repo_path %q is not an accessible directory", target)
	}
	dotGit := filepath.Join(resolved, ".git")
	if _, err := os.Lstat(dotGit); err != nil {
		return "", fmt.Errorf("repo_path %q must contain its own .git directory inside workspace", target)
	}
	resolvedDotGit, err := pathguard.ResolveConfined(l.WorkspaceDir, dotGit, true)
	if err != nil {
		return "", fmt.Errorf("repo_path .git rejected: %w", err)
	}
	if gst, err := os.Stat(resolvedDotGit); err == nil && !gst.IsDir() {
		raw, rerr := os.ReadFile(resolvedDotGit)
		if rerr != nil {
			return "", fmt.Errorf("cannot read .git pointer file: %w", rerr)
		}
		line := strings.TrimSpace(string(raw))
		if !strings.HasPrefix(line, "gitdir:") {
			return "", errors.New("invalid .git pointer file")
		}
		ptr := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
		if !filepath.IsAbs(ptr) {
			ptr = filepath.Join(resolved, ptr)
		}
		if _, err := pathguard.ResolveConfined(l.WorkspaceDir, ptr, true); err != nil {
			return "", fmt.Errorf("repo_path .git gitdir target escapes workspace: %w", err)
		}
	}
	return resolved, nil
}

func (l *LocalSashikoConfig) gitCeilingEnv() []string {
	ws := l.WorkspaceDir
	if realWS, err := filepath.EvalSymlinks(ws); err == nil {
		ws = realWS
	}
	if absWS, err := filepath.Abs(ws); err == nil {
		ws = absWS
	}
	ceiling := filepath.Dir(ws)
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_CEILING_DIRECTORIES=") || strings.HasPrefix(kv, "GIT_DIR=") || strings.HasPrefix(kv, "GIT_WORK_TREE=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "GIT_CEILING_DIRECTORIES="+ceiling)
}

type LocalReviewArgs struct {
	RepoPath                 string
	Revision                 string
	Project                  string
	Baseline                 string
	Cheap                    bool
	ReportPreexisting        bool
	ReportRelatedPreexisting bool
	NoAI                     bool
	Resume                   bool
	AIProvider               string
	Model                    string
	Effort                   string
	CustomPrompt             string
	TimeoutSecs              int
}

func (l *LocalSashikoConfig) RunReview(ctx context.Context, args LocalReviewArgs) (map[string]any, error) {
	bin := l.findSashikoBin()
	if bin == "" {
		return nil, errors.New("local sashiko binary not found; build it cleanly into ARTEX-Nexus via `./scripts/build-sashiko.sh` (or `make build-sashiko`)")
	}
	repoDir, err := l.resolveWorkspaceRepo(args.RepoPath)
	if err != nil {
		return nil, err
	}
	rev := strings.TrimSpace(args.Revision)
	if rev == "" {
		rev = "HEAD"
	}
	if strings.HasPrefix(rev, "-") || !gitRevRe.MatchString(rev) {
		return nil, fmt.Errorf("invalid git revision/range %q", rev)
	}
	project := strings.ToLower(strings.TrimSpace(args.Project))
	if project == "" {
		project = "linux"
	}
	if !validSashikoProjects[project] {
		return nil, fmt.Errorf("unsupported sashiko project %q", project)
	}

	cmdArgs := []string{"--project", project, "review", rev, "--agent", "--format", "json", "--color", "never"}
	if st, err := os.Stat(l.settingsPath()); err == nil && !st.IsDir() {
		cmdArgs = append(cmdArgs, "--settings", l.settingsPath())
	}
	if pdir := l.findPromptsDir(project); pdir != "" {
		cmdArgs = append(cmdArgs, "--prompts", pdir)
	}
	if strings.TrimSpace(args.Baseline) != "" {
		if strings.HasPrefix(args.Baseline, "-") || !gitRevRe.MatchString(args.Baseline) {
			return nil, fmt.Errorf("invalid baseline revision %q", args.Baseline)
		}
		cmdArgs = append(cmdArgs, "--baseline", strings.TrimSpace(args.Baseline))
	}
	if args.Cheap {
		cmdArgs = append(cmdArgs, "--cheap")
	}
	if args.ReportPreexisting {
		cmdArgs = append(cmdArgs, "--report-preexisting")
	} else if args.ReportRelatedPreexisting {
		cmdArgs = append(cmdArgs, "--report-related-preexisting")
	}
	if args.NoAI {
		cmdArgs = append(cmdArgs, "--no-ai")
	}
	if args.Resume {
		cmdArgs = append(cmdArgs, "--resume")
	}
	if strings.TrimSpace(args.AIProvider) != "" {
		p := strings.ToLower(strings.TrimSpace(args.AIProvider))
		if !validSashikoProviders[p] {
			return nil, fmt.Errorf("unsupported ai_provider override %q", p)
		}
		cmdArgs = append(cmdArgs, "--ai-provider", p)
	}
	if strings.TrimSpace(args.Model) != "" {
		if strings.HasPrefix(strings.TrimSpace(args.Model), "-") {
			return nil, errors.New("invalid model name")
		}
		cmdArgs = append(cmdArgs, "--model", strings.TrimSpace(args.Model))
	}
	if strings.TrimSpace(args.Effort) != "" {
		e := strings.ToLower(strings.TrimSpace(args.Effort))
		switch e {
		case "low", "mid", "high", "dynamic":
			cmdArgs = append(cmdArgs, "--effort", e)
		default:
			return nil, fmt.Errorf("invalid effort %q (expected low, mid, high, dynamic)", e)
		}
	}
	if strings.TrimSpace(args.CustomPrompt) != "" {
		cmdArgs = append(cmdArgs, "--custom-prompt="+strings.TrimSpace(args.CustomPrompt))
	}

	timeoutSecs := args.TimeoutSecs
	if timeoutSecs <= 0 {
		timeoutSecs = 300
	}
	if timeoutSecs > 1800 {
		timeoutSecs = 1800
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSecs)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(rctx, bin, cmdArgs...)
	cmd.Dir = repoDir
	cmd.Env = l.gitCeilingEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return nil, fmt.Errorf("failed executing sashiko review: %w", runErr)
		}
	}

	outStr := strings.TrimSpace(stdout.String())
	errStr := strings.TrimSpace(stderr.String())
	if len(errStr) > 8192 {
		errStr = errStr[len(errStr)-8192:]
	}

	var parsed any
	if outStr != "" {
		if err := json.Unmarshal([]byte(outStr), &parsed); err != nil {
			parsed = outStr
		}
	}
	return map[string]any{
		"status":    "completed",
		"exit_code": exitCode,
		"project":   project,
		"revision":  rev,
		"repo_dir":  repoDir,
		"settings":  l.settingsPath(),
		"result":    parsed,
		"stderr":    errStr,
	}, nil
}

type LocalScanArgs struct {
	RepoPath    string
	Paths       []string
	GitRef      string
	Project     string
	MinSeverity string
	Concurrency int
	MaxFiles    int
	MaxChunks   int
	AIProvider  string
	Model       string
	TimeoutSecs int
}

func (l *LocalSashikoConfig) RunScan(ctx context.Context, args LocalScanArgs) (map[string]any, error) {
	bin := l.findSashikoBin()
	if bin == "" {
		return nil, errors.New("local sashiko binary not found; build it cleanly into ARTEX-Nexus via `./scripts/build-sashiko.sh` (or `make build-sashiko`)")
	}
	repoDir, err := l.resolveWorkspaceRepo(args.RepoPath)
	if err != nil {
		return nil, err
	}
	if len(args.Paths) == 0 {
		return nil, errors.New("at least one repository-relative path is required for sashiko scan")
	}
	cleanPaths := make([]string, 0, len(args.Paths))
	for _, p := range args.Paths {
		t := strings.TrimSpace(p)
		if t == "" || strings.HasPrefix(t, "-") || filepath.IsAbs(t) || strings.Contains(t, "..") {
			return nil, fmt.Errorf("invalid repository-relative scan path %q", p)
		}
		cleanPaths = append(cleanPaths, t)
	}

	project := strings.ToLower(strings.TrimSpace(args.Project))
	if project == "" {
		project = "linux"
	}
	if !validSashikoProjects[project] {
		return nil, fmt.Errorf("unsupported sashiko project %q", project)
	}

	cmdArgs := []string{"--project", project, "scan", "--repo", repoDir}
	if st, err := os.Stat(l.settingsPath()); err == nil && !st.IsDir() {
		cmdArgs = append(cmdArgs, "--settings", l.settingsPath())
	}
	if pdir := l.findPromptsDir(project); pdir != "" {
		cmdArgs = append(cmdArgs, "--prompts", pdir)
	}
	if strings.TrimSpace(args.GitRef) != "" {
		if strings.HasPrefix(args.GitRef, "-") || !gitRevRe.MatchString(args.GitRef) {
			return nil, fmt.Errorf("invalid git_ref %q", args.GitRef)
		}
		cmdArgs = append(cmdArgs, "--ref", strings.TrimSpace(args.GitRef))
	}
	if args.Concurrency > 0 {
		cmdArgs = append(cmdArgs, "--concurrency", fmt.Sprintf("%d", args.Concurrency))
	}
	if args.MaxFiles > 0 {
		cmdArgs = append(cmdArgs, "--max-files", fmt.Sprintf("%d", args.MaxFiles))
	}
	if args.MaxChunks > 0 {
		cmdArgs = append(cmdArgs, "--max-chunks", fmt.Sprintf("%d", args.MaxChunks))
	}
	if sev := strings.ToLower(strings.TrimSpace(args.MinSeverity)); sev != "" {
		switch sev {
		case "low", "medium", "high", "critical":
			cmdArgs = append(cmdArgs, "--min-severity", sev)
		default:
			return nil, fmt.Errorf("invalid min_severity %q", sev)
		}
	}
	if strings.TrimSpace(args.AIProvider) != "" {
		p := strings.ToLower(strings.TrimSpace(args.AIProvider))
		if !validSashikoProviders[p] {
			return nil, fmt.Errorf("unsupported ai_provider override %q", p)
		}
		cmdArgs = append(cmdArgs, "--ai-provider", p)
	}
	if strings.TrimSpace(args.Model) != "" {
		if strings.HasPrefix(strings.TrimSpace(args.Model), "-") {
			return nil, errors.New("invalid model name")
		}
		cmdArgs = append(cmdArgs, "--model", strings.TrimSpace(args.Model))
	}
	cmdArgs = append(cmdArgs, "--")
	cmdArgs = append(cmdArgs, cleanPaths...)

	timeoutSecs := args.TimeoutSecs
	if timeoutSecs <= 0 {
		timeoutSecs = 600
	}
	if timeoutSecs > 1800 {
		timeoutSecs = 1800
	}
	rctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSecs)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(rctx, bin, cmdArgs...)
	cmd.Dir = repoDir
	cmd.Env = l.gitCeilingEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			return nil, fmt.Errorf("failed executing sashiko scan: %w", runErr)
		}
	}

	outStr := strings.TrimSpace(stdout.String())
	errStr := strings.TrimSpace(stderr.String())
	if len(errStr) > 8192 {
		errStr = errStr[len(errStr)-8192:]
	}
	var parsed any
	if outStr != "" {
		if err := json.Unmarshal([]byte(outStr), &parsed); err != nil {
			parsed = outStr
		}
	}
	return map[string]any{
		"status":    "completed",
		"exit_code": exitCode,
		"project":   project,
		"repo_dir":  repoDir,
		"paths":     cleanPaths,
		"result":    parsed,
		"stderr":    errStr,
	}, nil
}
