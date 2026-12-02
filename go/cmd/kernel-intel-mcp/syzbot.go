package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var (
	syzbotNSRe        = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	syzbotSubsystemRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,96}$`)
	syzbotBugIDRe     = regexp.MustCompile(`^[0-9a-fA-F]{12,64}$`)
	syzbotArtifactTag = map[string]bool{
		"/x/report.txt": true,
		"/x/log.txt":    true,
		"/x/repro.c":    true,
		"/x/repro.syz":  true,
		"/x/.config":    true,
		"/x/patch.diff": true,
		"/x/bisect.txt": true,
		"/x/error.txt":  true,
		"/x/minfo.txt":  true,
		"/x/fsck.log":   true,
		"/x/repro.log":  true,
		"/text":         true,
	}
)

type SyzbotClient struct {
	baseURL string
	http    *http.Client
	vault   *AuthVault
}

func NewSyzbotClient(baseURL string, httpClient *http.Client, vault *AuthVault) *SyzbotClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultSyzbotBaseURL
	}
	return &SyzbotClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    httpClient,
		vault:   vault,
	}
}

func (c *SyzbotClient) doGet(ctx context.Context, rawURL string, maxBytes int64) ([]byte, int, bool, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, 0, false, fmt.Errorf("invalid syzbot URL: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("User-Agent", userAgentHeader)
	req.Header.Set("Accept", "application/json, text/plain;q=0.9")

	// Strictly scope syzbot credentials to HTTPS syzkaller.appspot.com (or explicit loopback test baseURL).
	authenticated := false
	baseParsed, _ := url.Parse(c.baseURL)
	isProdHost := allowedSyzbotHosts[strings.ToLower(u.Hostname())] && strings.EqualFold(u.Scheme, "https") && u.Port() == ""
	isTestBase := baseParsed != nil && isLoopbackHost(baseParsed.Hostname()) &&
		strings.EqualFold(u.Scheme, baseParsed.Scheme) && strings.EqualFold(u.Host, baseParsed.Host)
	if (isProdHost || isTestBase) && c.vault != nil {
		if cred, _ := c.vault.GetSyzbot(); cred != nil {
			if cred.BearerToken != "" {
				req.Header.Set("Authorization", "Bearer "+cred.BearerToken)
				authenticated = true
			} else if cred.Cookie != "" {
				cookieVal := cred.Cookie
				if !strings.Contains(cookieVal, "=") {
					cookieVal = "SACSID=" + cookieVal
				}
				req.Header.Set("Cookie", cookieVal)
				authenticated = true
			}
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, authenticated, fmt.Errorf("syzbot request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		if strings.Contains(loc, "accounts.google.com") || strings.Contains(loc, "_ah/login") {
			return nil, resp.StatusCode, authenticated, errors.New("syzbot requires authorized sign-in for this resource (use syzbot_auth with gcloud OAuth2 bearer token or AppEngine SACSID cookie)")
		}
		return nil, resp.StatusCode, authenticated, fmt.Errorf("syzbot returned HTTP %d redirect (no-redirect policy)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, resp.StatusCode, authenticated, fmt.Errorf("syzbot denied access (HTTP %d); check authorized account sign-in via syzbot_auth", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, authenticated, fmt.Errorf("syzbot upstream returned HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, resp.StatusCode, authenticated, err
	}
	return raw, resp.StatusCode, authenticated, nil
}

func (c *SyzbotClient) ListBugs(ctx context.Context, namespace, view, subsystem, query string, hasFix *bool, limit, offset int) (map[string]any, error) {
	ns := strings.TrimSpace(namespace)
	if ns == "" {
		ns = "upstream"
	}
	if !syzbotNSRe.MatchString(ns) {
		return nil, fmt.Errorf("invalid syzbot namespace %q", ns)
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	v := strings.ToLower(strings.TrimSpace(view))
	var endpointPath string
	switch v {
	case "", "open":
		endpointPath = fmt.Sprintf("/%s?json=1", url.PathEscape(ns))
	case "fixed":
		endpointPath = fmt.Sprintf("/%s/fixed?json=1", url.PathEscape(ns))
	case "invalid":
		endpointPath = fmt.Sprintf("/%s/invalid?json=1", url.PathEscape(ns))
	case "backports":
		endpointPath = fmt.Sprintf("/%s/backports?json=1", url.PathEscape(ns))
	case "subsystem":
		sub := strings.TrimSpace(subsystem)
		if sub == "" || !syzbotSubsystemRe.MatchString(sub) || strings.Contains(sub, "..") {
			return nil, fmt.Errorf("invalid or missing syzbot subsystem %q", sub)
		}
		endpointPath = fmt.Sprintf("/%s/s/%s?json=1", url.PathEscape(ns), sub)
	default:
		return nil, fmt.Errorf("unsupported view %q (expected open, fixed, invalid, subsystem, backports)", view)
	}

	targetURL := c.baseURL + endpointPath
	raw, code, authed, err := c.doGet(ctx, targetURL, maxRemoteBodyBytes)
	var fallbackNote string
	if v == "subsystem" && ((err != nil && code == http.StatusBadRequest) || (err == nil && len(raw) > 0 && strings.HasPrefix(strings.TrimSpace(string(raw)), "<"))) {
		// Upstream syzbot /<ns>/s/<subsys> serves HTML (or 400 for non-canonical subsystem names); fall back to /<ns>?json=1.
		targetURL = fmt.Sprintf("%s/%s?json=1", c.baseURL, url.PathEscape(ns))
		raw, _, authed, err = c.doGet(ctx, targetURL, maxRemoteBodyBytes)
		if strings.TrimSpace(query) == "" {
			query = strings.TrimSpace(subsystem)
		}
		fallbackNote = "syzbot /s/<subsystem> did not return JSON; automatically fell back to namespace JSON filtered by subsystem keyword"
	}
	if err != nil {
		return nil, err
	}

	if v == "backports" {
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("failed parsing syzbot backports JSON: %w", err)
		}
		return map[string]any{
			"source":        "syzbot",
			"namespace":     ns,
			"view":          "backports",
			"url":           targetURL,
			"authenticated": authed,
			"data":          parsed,
		}, nil
	}

	var payload struct {
		Version int              `json:"version"`
		Bugs    []map[string]any `json:"bugs"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("failed parsing syzbot JSON response: %w", err)
	}

	qLower := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]map[string]any, 0, len(payload.Bugs))
	for _, b := range payload.Bugs {
		title, _ := b["title"].(string)
		link, _ := b["link"].(string)
		if qLower != "" && !strings.Contains(strings.ToLower(title), qLower) && !strings.Contains(strings.ToLower(link), qLower) {
			continue
		}
		if hasFix != nil {
			commits, _ := b["fix-commits"].([]any)
			bugHasFix := len(commits) > 0
			if bugHasFix != *hasFix {
				continue
			}
		}
		// Attach full URL & extracted extid/id for convenient follow-up calls.
		entry := make(map[string]any, len(b)+2)
		for k, val := range b {
			entry[k] = val
		}
		if strings.HasPrefix(link, "/") {
			entry["url"] = c.baseURL + link
		}
		if extid := extractSyzbotBugParam(link); extid != "" {
			entry["bug_ref"] = extid
		}
		filtered = append(filtered, entry)
	}

	totalMatched := len(filtered)
	if offset > len(filtered) {
		offset = len(filtered)
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	page := filtered[offset:end]

	res := map[string]any{
		"source":        "syzbot",
		"namespace":     ns,
		"view":          v,
		"subsystem":     subsystem,
		"url":           targetURL,
		"authenticated": authed,
		"api_version":   payload.Version,
		"total_fetched": len(payload.Bugs),
		"total_matched": totalMatched,
		"offset":        offset,
		"limit":         limit,
		"returned":      len(page),
		"bugs":          page,
	}
	if fallbackNote != "" {
		res["note"] = fallbackNote
	}
	return res, nil
}

func extractSyzbotBugParam(link string) string {
	u, err := url.Parse(link)
	if err != nil {
		return ""
	}
	if ext := u.Query().Get("extid"); ext != "" {
		return "extid=" + ext
	}
	if id := u.Query().Get("id"); id != "" {
		return "id=" + id
	}
	return ""
}

func (c *SyzbotClient) GetBug(ctx context.Context, bugRef string) (map[string]any, error) {
	ref := strings.TrimSpace(bugRef)
	if ref == "" {
		return nil, errors.New("bug_id_or_url is required")
	}

	var paramKey, paramVal string
	if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "/bug") {
		u, err := url.Parse(ref)
		if err != nil {
			return nil, fmt.Errorf("invalid syzbot bug URL: %w", err)
		}
		if u.Host != "" && !allowedSyzbotHosts[strings.ToLower(u.Hostname())] {
			baseParsed, _ := url.Parse(c.baseURL)
			if baseParsed == nil || !strings.EqualFold(u.Host, baseParsed.Host) {
				return nil, fmt.Errorf("host %q is not an allowlisted syzbot host", u.Hostname())
			}
		}
		if ext := u.Query().Get("extid"); ext != "" {
			paramKey, paramVal = "extid", ext
		} else if id := u.Query().Get("id"); id != "" {
			paramKey, paramVal = "id", id
		} else {
			return nil, errors.New("syzbot bug URL must include ?extid=... or ?id=...")
		}
	} else if strings.HasPrefix(ref, "extid=") {
		paramKey, paramVal = "extid", strings.TrimPrefix(ref, "extid=")
	} else if strings.HasPrefix(ref, "id=") {
		paramKey, paramVal = "id", strings.TrimPrefix(ref, "id=")
	} else if len(ref) == 20 {
		paramKey, paramVal = "extid", ref
	} else {
		paramKey, paramVal = "id", ref
	}

	if !syzbotBugIDRe.MatchString(paramVal) {
		return nil, fmt.Errorf("invalid syzbot bug identifier %q (expected hex extid/id)", paramVal)
	}

	targetURL := fmt.Sprintf("%s/bug?%s=%s&json=1", c.baseURL, paramKey, url.QueryEscape(paramVal))
	raw, _, authed, err := c.doGet(ctx, targetURL, maxRemoteBodyBytes)
	if err != nil {
		return nil, err
	}

	var bug map[string]any
	if err := json.Unmarshal(raw, &bug); err != nil {
		return nil, fmt.Errorf("failed parsing syzbot bug JSON: %w", err)
	}

	// Normalize relative artifact links into full syzbot URLs for agent ergonomics.
	if crashes, ok := bug["crashes"].([]any); ok {
		for _, ci := range crashes {
			cm, ok := ci.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range []string{"syz-reproducer", "c-reproducer", "kernel-config", "crash-report-link", "crash-log-link"} {
				if rel, ok := cm[field].(string); ok && strings.HasPrefix(rel, "/") {
					cm[field] = c.baseURL + rel
				}
			}
		}
	}

	return map[string]any{
		"source":        "syzbot",
		"url":           targetURL,
		"authenticated": authed,
		"bug":           bug,
	}, nil
}

func (c *SyzbotClient) FetchArtifact(ctx context.Context, artifactURLOrPath string) (map[string]any, error) {
	rawRef := strings.TrimSpace(artifactURLOrPath)
	if rawRef == "" {
		return nil, errors.New("artifact_url_or_path is required")
	}

	var targetURL string
	if strings.HasPrefix(rawRef, "/") {
		u, err := url.Parse(rawRef)
		if err != nil {
			return nil, fmt.Errorf("invalid artifact path: %w", err)
		}
		if !syzbotArtifactTag[u.Path] {
			return nil, fmt.Errorf("unsupported syzbot artifact path %q", u.Path)
		}
		targetURL = c.baseURL + u.RequestURI()
	} else {
		u, err := url.Parse(rawRef)
		if err != nil {
			return nil, fmt.Errorf("invalid artifact URL: %w", err)
		}
		if u.User != nil {
			return nil, errors.New("URL userinfo is prohibited")
		}
		baseParsed, _ := url.Parse(c.baseURL)
		hostLower := strings.ToLower(u.Hostname())
		if !syzbotArtifactTag[u.Path] {
			return nil, fmt.Errorf("unsupported syzbot artifact path %q", u.Path)
		}
		if allowedSyzbotHosts[hostLower] {
			if !strings.EqualFold(u.Scheme, "https") {
				return nil, errors.New("syzbot artifact fetches require HTTPS")
			}
			if u.Port() != "" {
				return nil, errors.New("custom ports are prohibited on syzbot artifact URLs")
			}
			targetURL = "https://" + hostLower + u.RequestURI()
		} else if baseParsed != nil && isLoopbackHost(baseParsed.Hostname()) &&
			strings.EqualFold(u.Scheme, baseParsed.Scheme) && strings.EqualFold(u.Host, baseParsed.Host) {
			targetURL = strings.TrimRight(c.baseURL, "/") + u.RequestURI()
		} else {
			return nil, fmt.Errorf("artifact host %q is not allowlisted for syzbot", u.Hostname())
		}
	}

	raw, _, authed, err := c.doGet(ctx, targetURL, maxArtifactBytes)
	if err != nil {
		return nil, err
	}
	truncated := len(raw) > maxArtifactBytes
	if truncated {
		raw = raw[:maxArtifactBytes]
	}

	return map[string]any{
		"source":        "syzbot",
		"url":           targetURL,
		"authenticated": authed,
		"bytes":         len(raw),
		"truncated":     truncated,
		"content":       string(raw),
	}, nil
}
