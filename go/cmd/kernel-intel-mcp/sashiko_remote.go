package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type SashikoRemoteClient struct {
	remoteHTTP    *http.Client
	localHTTP     *http.Client
	localBaseURL  string
	localStateDir string
	vault         *AuthVault
	// testOverrideBase allows httptest servers in unit tests without relaxing production allowlists.
	testOverrideBase string
}

func NewSashikoRemoteClient(remoteHTTP, localHTTP *http.Client, localBaseURL, localStateDir string, vault *AuthVault) *SashikoRemoteClient {
	return &SashikoRemoteClient{
		remoteHTTP:    remoteHTTP,
		localHTTP:     localHTTP,
		localBaseURL:  localBaseURL,
		localStateDir: localStateDir,
		vault:         vault,
	}
}

func (c *SashikoRemoteClient) resolveTarget(target string) (baseURL, credHost string, client *http.Client, err error) {
	if c.testOverrideBase != "" {
		return strings.TrimRight(c.testOverrideBase, "/"), "sashiko.dev", c.remoteHTTP, nil
	}
	base, host, isLocal, err := resolveSashikoBase(target, c.localBaseURL)
	if err != nil {
		return "", "", nil, err
	}
	if isLocal {
		return base, host, c.localHTTP, nil
	}
	return base, host, c.remoteHTTP, nil
}

func (c *SashikoRemoteClient) doRequest(ctx context.Context, target, method, path string, query url.Values, body any, overrideToken string) ([]byte, int, string, bool, error) {
	base, credHost, client, err := c.resolveTarget(target)
	if err != nil {
		return nil, 0, "", false, err
	}
	fullURL := base + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}

	var reqBody io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, credHost, false, err
		}
		reqBody = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, reqBody)
	if err != nil {
		return nil, 0, credHost, false, err
	}
	req.Header.Set("User-Agent", userAgentHeader)
	req.Header.Set("Accept", "application/json, text/markdown;q=0.9, text/plain;q=0.8")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	authenticated := false
	if tok := strings.TrimSpace(overrideToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
		authenticated = true
	} else if c.vault != nil {
		if cred, _ := c.vault.GetSashiko(credHost, c.localStateDir); cred != nil && cred.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cred.Token)
			authenticated = true
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, credHost, authenticated, fmt.Errorf("sashiko request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, credHost, authenticated, fmt.Errorf("sashiko returned HTTP %d redirect (no-redirect policy)", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRemoteBodyBytes+1))
	if err != nil {
		return nil, resp.StatusCode, credHost, authenticated, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return raw, resp.StatusCode, credHost, authenticated, fmt.Errorf("sashiko denied access (HTTP %d: %s); sign in via sashiko_auth with an authorized account", resp.StatusCode, msg)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return raw, resp.StatusCode, credHost, authenticated, fmt.Errorf("sashiko upstream returned HTTP %d: %s", resp.StatusCode, msg)
	}
	return raw, resp.StatusCode, credHost, authenticated, nil
}

func (c *SashikoRemoteClient) ListPatchsets(ctx context.Context, target, query, mailingList string, page, perPage int) (map[string]any, error) {
	if page <= 0 {
		page = 1
	}
	if perPage <= 0 {
		perPage = 20
	}
	if perPage > 100 {
		perPage = 100
	}
	q := url.Values{}
	q.Set("page", strconv.Itoa(page))
	q.Set("per_page", strconv.Itoa(perPage))
	if strings.TrimSpace(query) != "" {
		q.Set("q", strings.TrimSpace(query))
	}
	if strings.TrimSpace(mailingList) != "" {
		q.Set("mailing_list", strings.TrimSpace(mailingList))
	}

	raw, _, credHost, authed, err := c.doRequest(ctx, target, http.MethodGet, "/api/patchsets", q, nil, "")
	if err != nil {
		return nil, err
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed parsing sashiko patchsets JSON: %w", err)
	}
	return map[string]any{
		"source":        "sashiko",
		"host":          credHost,
		"authenticated": authed,
		"data":          parsed,
	}, nil
}

func (c *SashikoRemoteClient) GetReview(ctx context.Context, target, patchsetID string, reviewID int64, includeLog, summaryOnly bool, page, perPage int) (map[string]any, error) {
	var path string
	q := url.Values{}
	switch {
	case includeLog && reviewID > 0:
		path = "/api/review_log"
		q.Set("id", strconv.FormatInt(reviewID, 10))
	case reviewID > 0:
		path = "/api/review"
		q.Set("id", strconv.FormatInt(reviewID, 10))
	case strings.TrimSpace(patchsetID) != "":
		if summaryOnly {
			path = "/api/patchset"
		} else {
			path = "/api/patch"
		}
		q.Set("id", strings.TrimSpace(patchsetID))
		if page > 0 {
			q.Set("page", strconv.Itoa(page))
		}
		if perPage > 0 {
			if perPage > 100 {
				perPage = 100
			}
			q.Set("per_page", strconv.Itoa(perPage))
		}
	default:
		return nil, errors.New("either patchset_id or review_id is required")
	}

	raw, _, credHost, authed, err := c.doRequest(ctx, target, http.MethodGet, path, q, nil, "")
	if err != nil {
		return nil, err
	}
	var note string
	if path == "/api/patch" && len(raw) > maxRemoteBodyBytes {
		path = "/api/patchset"
		raw, _, credHost, authed, err = c.doRequest(ctx, target, http.MethodGet, path, q, nil, "")
		if err != nil {
			return nil, err
		}
		note = "full /api/patch payload exceeded 4 MiB cap; automatically fell back to /api/patchset summary (use review_id or page/per_page for individual patches)"
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed parsing sashiko review JSON: %w", err)
	}
	res := map[string]any{
		"source":        "sashiko",
		"host":          credHost,
		"endpoint":      path,
		"authenticated": authed,
		"data":          parsed,
	}
	if note != "" {
		res["note"] = note
	}
	return res, nil
}

func (c *SashikoRemoteClient) ListBugs(ctx context.Context, target string, filters map[string]string, page, perPage int) (map[string]any, error) {
	if page <= 0 {
		page = 1
	}
	if perPage <= 0 {
		perPage = 20
	}
	if perPage > 100 {
		perPage = 100
	}
	q := url.Values{}
	q.Set("page", strconv.Itoa(page))
	q.Set("per_page", strconv.Itoa(perPage))
	for _, key := range []string{"q", "subsystem", "min_severity", "severity", "min_security_score", "security_class", "lifecycle_status", "pipeline_state", "assignee", "sort_by", "sort_order"} {
		if val := strings.TrimSpace(filters[key]); val != "" {
			q.Set(key, val)
		}
	}

	raw, _, credHost, authed, err := c.doRequest(ctx, target, http.MethodGet, "/api/bugs", q, nil, "")
	if err != nil {
		return nil, err
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed parsing sashiko bugs JSON: %w", err)
	}
	return map[string]any{
		"source":        "sashiko",
		"host":          credHost,
		"authenticated": authed,
		"data":          parsed,
	}, nil
}

func (c *SashikoRemoteClient) GetBug(ctx context.Context, target, bugRef string, asMarkdown bool) (map[string]any, error) {
	ref := strings.TrimSpace(bugRef)
	if ref == "" {
		return nil, errors.New("bug_id is required (numeric id or bugid slug)")
	}
	q := url.Values{}
	if _, err := strconv.ParseInt(ref, 10, 64); err == nil {
		q.Set("id", ref)
	} else {
		q.Set("bugid", ref)
	}

	path := "/api/bug"
	if asMarkdown {
		path = "/api/bug/markdown"
	}

	raw, _, credHost, authed, err := c.doRequest(ctx, target, http.MethodGet, path, q, nil, "")
	if err != nil {
		return nil, err
	}
	if asMarkdown {
		return map[string]any{
			"source":        "sashiko",
			"host":          credHost,
			"authenticated": authed,
			"format":        "markdown",
			"content":       string(raw),
		}, nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed parsing sashiko bug JSON: %w", err)
	}
	return map[string]any{
		"source":        "sashiko",
		"host":          credHost,
		"authenticated": authed,
		"data":          parsed,
	}, nil
}

// RequestSignInLink invokes POST /api/auth/request-link for an eligible maintainer / ACL email.
func (c *SashikoRemoteClient) RequestSignInLink(ctx context.Context, target, email string) (map[string]any, error) {
	addr := strings.TrimSpace(email)
	if addr == "" || !strings.Contains(addr, "@") {
		return nil, errors.New("valid email address is required")
	}
	_, status, credHost, _, err := c.doRequest(ctx, target, http.MethodPost, "/api/auth/request-link", nil, map[string]string{"email": addr}, "")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"status":    "sign_in_link_requested",
		"host":      credHost,
		"http_code": status,
		"email":     addr,
		"next_step": "Check your email for the Sashiko sign-in link (/auth/verify?token=...) and call sashiko_auth(action='verify_link', sign_in_link_or_token='<link-or-token>').",
	}, nil
}

// VerifySignInLink exchanges a Sashiko sign-in link URL or token via GET /api/auth/verify?token=...
// and persists the returned session JWT in the 0600 auth vault.
func (c *SashikoRemoteClient) VerifySignInLink(ctx context.Context, target, linkOrToken string) (map[string]any, error) {
	tok := strings.TrimSpace(linkOrToken)
	if tok == "" {
		return nil, errors.New("sign_in_link_or_token is required")
	}
	if strings.Contains(tok, "://") || strings.Contains(tok, "token=") {
		if u, err := url.Parse(tok); err == nil {
			if qtok := strings.TrimSpace(u.Query().Get("token")); qtok != "" {
				tok = qtok
			}
		}
	}
	q := url.Values{}
	q.Set("token", tok)
	raw, _, credHost, _, err := c.doRequest(ctx, target, http.MethodGet, "/api/auth/verify", q, nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || strings.TrimSpace(resp.Token) == "" {
		return nil, errors.New("sashiko verify response did not contain a session token")
	}
	cred := &SashikoCredential{
		Host:   credHost,
		Method: "session_jwt",
		Token:  strings.TrimSpace(resp.Token),
	}
	if err := c.vault.SetSashiko(credHost, cred); err != nil {
		return nil, err
	}
	return map[string]any{
		"status": "signed_in",
		"auth":   c.vault.SashikoStatus(credHost, c.localStateDir),
	}, nil
}

// MintAPIToken exchanges an active interactive session JWT for a scoped API token via POST /api/auth/token.
func (c *SashikoRemoteClient) MintAPIToken(ctx context.Context, target, maxBugAccess string, ttlDays int) (map[string]any, error) {
	body := map[string]any{}
	if strings.TrimSpace(maxBugAccess) != "" {
		body["max_bug_access"] = strings.TrimSpace(maxBugAccess)
	}
	if ttlDays > 0 {
		body["ttl_days"] = ttlDays
	}
	raw, _, credHost, _, err := c.doRequest(ctx, target, http.MethodPost, "/api/auth/token", nil, body, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || strings.TrimSpace(resp.Token) == "" {
		return nil, errors.New("sashiko token endpoint did not return an API token")
	}
	cred := &SashikoCredential{
		Host:   credHost,
		Method: "api_token",
		Token:  strings.TrimSpace(resp.Token),
	}
	if err := c.vault.SetSashiko(credHost, cred); err != nil {
		return nil, err
	}
	return map[string]any{
		"status": "api_token_minted",
		"auth":   c.vault.SashikoStatus(credHost, c.localStateDir),
	}, nil
}

// RefreshSession refreshes the stored interactive session JWT via POST /api/auth/refresh.
func (c *SashikoRemoteClient) RefreshSession(ctx context.Context, target string) (map[string]any, error) {
	raw, _, credHost, _, err := c.doRequest(ctx, target, http.MethodPost, "/api/auth/refresh", nil, map[string]any{}, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil || strings.TrimSpace(resp.Token) == "" {
		return nil, errors.New("sashiko refresh endpoint did not return a session token")
	}
	cred := &SashikoCredential{
		Host:   credHost,
		Method: "session_jwt",
		Token:  strings.TrimSpace(resp.Token),
	}
	if err := c.vault.SetSashiko(credHost, cred); err != nil {
		return nil, err
	}
	return map[string]any{
		"status": "session_refreshed",
		"auth":   c.vault.SashikoStatus(credHost, c.localStateDir),
	}, nil
}

// SubmitToDaemon posts a SubmitRequest payload to a local Sashiko daemon (/api/submit).
func (c *SashikoRemoteClient) SubmitToDaemon(ctx context.Context, payload map[string]any) (map[string]any, error) {
	raw, _, credHost, authed, err := c.doRequest(ctx, "local", http.MethodPost, "/api/submit", nil, payload, "")
	if err != nil {
		return nil, err
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("failed parsing sashiko submit response: %w", err)
	}
	return map[string]any{
		"source":        "sashiko-local-daemon",
		"host":          credHost,
		"authenticated": authed,
		"response":      parsed,
	}, nil
}
