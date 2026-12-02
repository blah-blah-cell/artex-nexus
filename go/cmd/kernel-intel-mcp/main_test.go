package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTestJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	bodyBytes, _ := json.Marshal(claims)
	body := base64.RawURLEncoding.EncodeToString(bodyBytes)
	return hdr + "." + body + ".sig"
}

func TestResolveSashikoBaseRejectsUntrustedHosts(t *testing.T) {
	if base, host, isLocal, err := resolveSashikoBase("sashiko.dev", ""); err != nil || base != "https://sashiko.dev" || host != "sashiko.dev" || isLocal {
		t.Fatalf("unexpected sashiko.dev resolution: %q %q %v %v", base, host, isLocal, err)
	}
	if base, host, isLocal, err := resolveSashikoBase("gcc", ""); err != nil || base != "https://gcc.sashiko.dev" || host != "gcc.sashiko.dev" || isLocal {
		t.Fatalf("unexpected gcc resolution: %q %q %v %v", base, host, isLocal, err)
	}
	if base, host, isLocal, err := resolveSashikoBase("local", "http://127.0.0.1:8080"); err != nil || base != "http://127.0.0.1:8080" || host != "local:127.0.0.1:8080" || !isLocal {
		t.Fatalf("unexpected local resolution: %q %q %v %v", base, host, isLocal, err)
	}
	for _, bad := range []string{
		"http://sashiko.dev",
		"https://evil.example.com",
		"http://169.254.169.254/latest/meta-data",
		"https://user:pass@sashiko.dev",
	} {
		if _, _, _, err := resolveSashikoBase(bad, ""); err == nil {
			t.Fatalf("expected error for untrusted Sashiko target %q", bad)
		}
	}
}

func TestSyzbotLiveFetchAndAuthHeaders(t *testing.T) {
	var seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/upstream":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": 1,
				"bugs": []map[string]any{
					{"title": "KASAN: slab-use-after-free in nf_tables_delset", "link": "/bug?extid=abcdef0123456789abcd", "fix-commits": []any{}},
					{"title": "WARNING in usb_submit_urb", "link": "/bug?extid=11111111111111111111", "fix-commits": []any{map[string]any{"hash": "deadbeef"}}},
				},
			})
		case "/bug":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": 1,
				"title":   "KASAN: slab-use-after-free in nf_tables_delset",
				"id":      "abcdef0123456789abcd",
				"crashes": []map[string]any{
					{
						"title":             "KASAN: slab-use-after-free in nf_tables_delset",
						"c-reproducer":      "/x/repro.c?x=12345",
						"crash-report-link": "/x/report.txt?x=12345",
					},
				},
			})
		case "/x/repro.c":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("int main(void) { return 0; }\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	vault := NewAuthVault(t.TempDir())
	if err := vault.SetSyzbot(&SyzbotCredential{Method: "bearer", BearerToken: "oauth2-test-token", AccountEmail: "researcher@example.org"}); err != nil {
		t.Fatalf("SetSyzbot failed: %v", err)
	}
	st := vault.SyzbotStatus()
	if st["signed_in"] != true || st["account_email"] != "researcher@example.org" {
		t.Fatalf("unexpected syzbot status: %#v", st)
	}
	if _, hasRaw := st["bearer_token"]; hasRaw {
		t.Fatalf("raw bearer_token leaked in status output")
	}

	client := NewSyzbotClient(srv.URL, srv.Client(), vault)
	listRes, err := client.ListBugs(context.Background(), "upstream", "open", "", "nf_tables", nil, 10, 0)
	if err != nil {
		t.Fatalf("ListBugs failed: %v", err)
	}
	if seenAuth != "Bearer oauth2-test-token" {
		t.Fatalf("expected bearer auth header on syzbot request, got %q", seenAuth)
	}
	if listRes["returned"] != 1 {
		t.Fatalf("expected 1 filtered bug, got %#v", listRes["returned"])
	}

	bugRes, err := client.GetBug(context.Background(), "abcdef0123456789abcd")
	if err != nil {
		t.Fatalf("GetBug failed: %v", err)
	}
	bugObj := bugRes["bug"].(map[string]any)
	crashes := bugObj["crashes"].([]any)
	firstCrash := crashes[0].(map[string]any)
	if !strings.HasPrefix(firstCrash["c-reproducer"].(string), srv.URL+"/x/repro.c") {
		t.Fatalf("expected normalized reproducer URL, got %v", firstCrash["c-reproducer"])
	}

	artRes, err := client.FetchArtifact(context.Background(), "/x/repro.c?x=12345")
	if err != nil {
		t.Fatalf("FetchArtifact failed: %v", err)
	}
	if !strings.Contains(artRes["content"].(string), "int main(void)") {
		t.Fatalf("unexpected artifact content: %v", artRes["content"])
	}
	if _, err := client.FetchArtifact(context.Background(), "/admin"); err == nil {
		t.Fatalf("expected non-artifact path /admin to be rejected")
	}
}

func TestSashikoRemoteMagicLinkAuthAndFetch(t *testing.T) {
	sessionJWT := makeTestJWT(map[string]any{"sub": "maintainer@kernel.org", "typ": "session", "exp": 4102444800})
	apiJWT := makeTestJWT(map[string]any{"sub": "maintainer@kernel.org", "typ": "api_token", "max_bug_access": "read", "exp": 4102444800})

	var lastAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/request-link":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/api/auth/verify":
			if r.URL.Query().Get("token") != "magic-sign-in-jwt" {
				http.Error(w, "invalid", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": sessionJWT})
		case "/api/auth/token":
			if lastAuth != "Bearer "+sessionJWT {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": apiJWT})
		case "/api/bugs":
			if lastAuth != "Bearer "+apiJWT {
				http.Error(w, "Please log in", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": 42, "bugid": "netfilter-uaf-42", "severity": "high"}},
				"total": 1,
			})
		case "/api/patchsets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{"id": 7, "subject": "[PATCH net] netfilter: fix UAF"}},
				"total": 1,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	vaultDir := t.TempDir()
	vault := NewAuthVault(vaultDir)
	client := NewSashikoRemoteClient(srv.Client(), srv.Client(), defaultSashikoLocalBaseURL, "", vault)
	client.testOverrideBase = srv.URL

	reqRes, err := client.RequestSignInLink(context.Background(), "sashiko.dev", "maintainer@kernel.org")
	if err != nil || reqRes["status"] != "sign_in_link_requested" {
		t.Fatalf("RequestSignInLink failed: %v %#v", err, reqRes)
	}
	verRes, err := client.VerifySignInLink(context.Background(), "sashiko.dev", "https://sashiko.dev/auth/verify?token=magic-sign-in-jwt")
	if err != nil || verRes["status"] != "signed_in" {
		t.Fatalf("VerifySignInLink failed: %v %#v", err, verRes)
	}
	// Verify 0600 permissions on stored credentials.json.
	info, err := os.Stat(filepath.Join(vaultDir, authVaultFilename))
	if err != nil {
		t.Fatalf("expected credentials.json to exist: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on auth vault, got %o", info.Mode().Perm())
	}

	mintRes, err := client.MintAPIToken(context.Background(), "sashiko.dev", "read", 30)
	if err != nil || mintRes["status"] != "api_token_minted" {
		t.Fatalf("MintAPIToken failed: %v %#v", err, mintRes)
	}
	authMap := mintRes["auth"].(map[string]any)
	if authMap["account_email"] != "maintainer@kernel.org" || authMap["max_bug_access"] != "read" {
		t.Fatalf("unexpected minted token claims: %#v", authMap)
	}

	bugsRes, err := client.ListBugs(context.Background(), "sashiko.dev", map[string]string{"subsystem": "netfilter"}, 1, 10)
	if err != nil || bugsRes["authenticated"] != true {
		t.Fatalf("ListBugs failed: %v %#v", err, bugsRes)
	}
	psRes, err := client.ListPatchsets(context.Background(), "sashiko.dev", "netfilter", "netdev", 1, 10)
	if err != nil {
		t.Fatalf("ListPatchsets failed: %v", err)
	}
	if psRes["source"] != "sashiko" {
		t.Fatalf("unexpected patchsets source: %#v", psRes)
	}
}

func TestSashikoConfigureLLMGeneratesValidTOMLForProviders(t *testing.T) {
	cfgDir := t.TempDir()
	local := &LocalSashikoConfig{
		RepoRoot:     cfgDir,
		ConfigDir:    cfgDir,
		WorkspaceDir: cfgDir,
		LocalBaseURL: defaultSashikoLocalBaseURL,
	}

	res, err := local.ConfigureLLM(LLMProviderConfigInput{
		Provider:             "agy-cli",
		Model:                "gemini-4-carbon",
		Effort:               "high",
		Concurrency:          2,
		EnableDaemonSections: true,
	})
	if err != nil {
		t.Fatalf("ConfigureLLM agy-cli failed: %v", err)
	}
	if res["provider"] != "agy-cli" || res["model"] != "gemini-4-carbon" {
		t.Fatalf("unexpected summary: %#v", res)
	}
	raw, err := os.ReadFile(filepath.Join(cfgDir, "sashiko.toml"))
	if err != nil {
		t.Fatalf("failed reading generated sashiko.toml: %v", err)
	}
	text := string(raw)
	for _, want := range []string{`provider = "agy-cli"`, `[ai.agy_cli]`, `cleanup_conversations = true`, `[database]`, `[server]`} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %q in sashiko.toml, got:\n%s", want, text)
		}
	}

	// OpenAI-compatible requires base_url if ARTEX_LLM_BASE_URL is unset.
	t.Setenv("ARTEX_LLM_BASE_URL", "")
	if _, _, err := RenderSashikoSettingsTOML(LLMProviderConfigInput{Provider: "openai-compatible"}); err == nil {
		t.Fatalf("expected error when openai-compatible has no base_url")
	}

	// Ollama offline preset.
	ollamaToml, _, err := RenderSashikoSettingsTOML(LLMProviderConfigInput{Provider: "ollama", Model: "qwen3-coder"})
	if err != nil || !strings.Contains(ollamaToml, "[ai.ollama]") || !strings.Contains(ollamaToml, `model = "qwen3-coder"`) {
		t.Fatalf("unexpected ollama config: %v\n%s", err, ollamaToml)
	}
}

func TestKernelIntelMCPToolsListHasAnnotations(t *testing.T) {
	dir := t.TempDir()
	vault := NewAuthVault(dir)
	srv := buildServer(
		NewSyzbotClient(defaultSyzbotBaseURL, newSSRFHardenedClient(5), vault),
		NewSashikoRemoteClient(newSSRFHardenedClient(5), newLoopbackClient(5), defaultSashikoLocalBaseURL, dir, vault),
		&LocalSashikoConfig{RepoRoot: dir, ConfigDir: dir, WorkspaceDir: dir, LocalBaseURL: defaultSashikoLocalBaseURL},
		vault,
	)
	raw, _ := srv.HandleRPC(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	var resp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				Annotations map[string]any `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("unmarshal tools/list failed: %v", err)
	}
	if len(resp.Result.Tools) != 14 {
		t.Fatalf("expected 14 tools in kernel-intel-mcp, got %d", len(resp.Result.Tools))
	}
	for _, tool := range resp.Result.Tools {
		for _, k := range []string{"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"} {
			if _, ok := tool.Annotations[k]; !ok {
				t.Fatalf("tool %s missing explicit annotation %s", tool.Name, k)
			}
		}
	}
}

func TestSecurityHardening(t *testing.T) {
	// 1. Custom agy_binary paths must be rejected.
	if _, _, err := RenderSashikoSettingsTOML(LLMProviderConfigInput{Provider: "agy-cli", AgyBinary: "/tmp/evil"}); err == nil {
		t.Fatal("expected error for arbitrary agy_binary path")
	}
	// 2. Remote non-HTTPS or metadata/private base_url must be rejected.
	for _, bad := range []string{
		"http://attacker.example/v1",
		"https://169.254.169.254/latest",
		"https://metadata.google.internal/v1",
		"https://user:pass@api.openai.com/v1",
	} {
		if _, _, err := RenderSashikoSettingsTOML(LLMProviderConfigInput{Provider: "claude", BaseURL: bad}); err == nil {
			t.Fatalf("expected error for unsafe base_url %q", bad)
		}
	}
	// 3. Syzbot FetchArtifact must refuse plaintext http:// and custom ports on production host.
	sc := NewSyzbotClient(defaultSyzbotBaseURL, newSSRFHardenedClient(5*time.Second), nil)
	if _, err := sc.FetchArtifact(context.Background(), "http://syzkaller.appspot.com/text?tag=CrashReport&x=1"); err == nil {
		t.Fatal("expected FetchArtifact to reject plaintext http:// on syzkaller.appspot.com")
	}
	if _, err := sc.FetchArtifact(context.Background(), "https://syzkaller.appspot.com:8443/text?tag=CrashReport&x=1"); err == nil {
		t.Fatal("expected FetchArtifact to reject custom port on syzkaller.appspot.com")
	}
	// 4. resolveSashikoBase must reject arbitrary loopback ports not matching configured local daemon.
	if _, _, _, err := resolveSashikoBase("http://127.0.0.1:6379", "http://127.0.0.1:8080"); err == nil {
		t.Fatal("expected resolveSashikoBase to reject unconfigured loopback port 6379")
	}
	if base, _, isLocal, err := resolveSashikoBase("http://127.0.0.1:8080", "http://127.0.0.1:8080"); err != nil || !isLocal || base != "http://127.0.0.1:8080" {
		t.Fatalf("expected configured loopback daemon to succeed, got base=%q isLocal=%v err=%v", base, isLocal, err)
	}
	// 5. resolveWorkspaceRepo must reject non-git directories and .git gitdir pointers escaping workspace.
	ws := t.TempDir()
	outside := t.TempDir()
	local := &LocalSashikoConfig{RepoRoot: ws, ConfigDir: ws, WorkspaceDir: ws, LocalBaseURL: defaultSashikoLocalBaseURL}
	nonGit := filepath.Join(ws, "plain")
	_ = os.MkdirAll(nonGit, 0o755)
	if _, err := local.resolveWorkspaceRepo("plain"); err == nil {
		t.Fatal("expected resolveWorkspaceRepo to reject directory without .git")
	}
	escaped := filepath.Join(ws, "escaped")
	_ = os.MkdirAll(escaped, 0o755)
	_ = os.WriteFile(filepath.Join(escaped, ".git"), []byte("gitdir: "+outside+"\n"), 0o600)
	if _, err := local.resolveWorkspaceRepo("escaped"); err == nil {
		t.Fatal("expected resolveWorkspaceRepo to reject .git gitdir pointer escaping workspace")
	}
}

