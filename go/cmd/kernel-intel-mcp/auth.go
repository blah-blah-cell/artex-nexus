package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const authVaultFilename = "credentials.json"

type SyzbotCredential struct {
	Method       string `json:"method"` // "gcloud", "bearer", "cookie"
	BearerToken  string `json:"bearer_token,omitempty"`
	Cookie       string `json:"cookie,omitempty"`
	AccountEmail string `json:"account_email,omitempty"`
	UpdatedAt    string `json:"updated_at"`
}

type SashikoCredential struct {
	Host         string `json:"host"`
	Method       string `json:"method"` // "session_jwt", "api_token", "local_token"
	Token        string `json:"token"`
	AccountEmail string `json:"account_email,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	MaxBugAccess string `json:"max_bug_access,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	UpdatedAt    string `json:"updated_at"`
}

type AuthVaultData struct {
	Version int                           `json:"version"`
	Syzbot  *SyzbotCredential             `json:"syzbot,omitempty"`
	Sashiko map[string]*SashikoCredential `json:"sashiko,omitempty"`
}

type AuthVault struct {
	mu   sync.RWMutex
	dir  string
	path string
}

func NewAuthVault(dir string) *AuthVault {
	clean := strings.TrimSpace(dir)
	if clean == "" {
		clean = filepath.Join("data", "auth")
	}
	return &AuthVault{
		dir:  clean,
		path: filepath.Join(clean, authVaultFilename),
	}
}

func (v *AuthVault) loadLocked() (*AuthVaultData, error) {
	data := &AuthVaultData{
		Version: 1,
		Sashiko: map[string]*SashikoCredential{},
	}
	raw, err := os.ReadFile(v.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return data, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return data, nil
	}
	if err := json.Unmarshal(raw, data); err != nil {
		return nil, fmt.Errorf("corrupt auth vault %s: %w", v.path, err)
	}
	if data.Sashiko == nil {
		data.Sashiko = map[string]*SashikoCredential{}
	}
	return data, nil
}

func acquireVaultLock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, ".credentials.lock")
	deadline := time.Now().Add(5 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if info, serr := os.Stat(lockPath); serr == nil && time.Since(info.ModTime()) > 30*time.Second {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for auth vault lock %s", lockPath)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (v *AuthVault) saveLocked(data *AuthVaultData) error {
	if err := os.MkdirAll(v.dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(v.dir, 0o700); err != nil {
		return err
	}
	unlock, err := acquireVaultLock(v.dir)
	if err != nil {
		return err
	}
	defer unlock()
	data.Version = 1
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(v.dir, ".credentials-*.tmp")
	if err != nil {
		return err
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
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, v.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func tokenFingerprint(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:6])
}

type jwtClaimsPreview struct {
	Sub          string `json:"sub"`
	Exp          int64  `json:"exp"`
	Typ          string `json:"typ"`
	MaxBugAccess string `json:"max_bug_access"`
}

// decodeJWTClaimsPreview extracts non-verified metadata claims (sub, exp, typ)
// strictly for status display — signature verification happens server-side on Sashiko.
func decodeJWTClaimsPreview(token string) *jwtClaimsPreview {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var c jwtClaimsPreview
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil
	}
	return &c
}

func (v *AuthVault) GetSyzbot() (*SyzbotCredential, string) {
	// Environment variables override vault for stateless/CI/Docker runs.
	if tok := strings.TrimSpace(os.Getenv("SYZBOT_BEARER_TOKEN")); tok != "" {
		return &SyzbotCredential{
			Method:      "bearer",
			BearerToken: tok,
		}, "env:SYZBOT_BEARER_TOKEN"
	}
	if cookie := strings.TrimSpace(os.Getenv("SYZBOT_COOKIE")); cookie != "" {
		return &SyzbotCredential{
			Method: "cookie",
			Cookie: cookie,
		}, "env:SYZBOT_COOKIE"
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	data, err := v.loadLocked()
	if err != nil || data.Syzbot == nil {
		return nil, "none"
	}
	cp := *data.Syzbot
	return &cp, "vault"
}

func (v *AuthVault) SetSyzbot(cred *SyzbotCredential) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	data, err := v.loadLocked()
	if err != nil {
		return err
	}
	if cred != nil {
		cred.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	data.Syzbot = cred
	return v.saveLocked(data)
}

func (v *AuthVault) GetSashiko(credHost string, localStateDir string) (*SashikoCredential, string) {
	if strings.HasPrefix(credHost, "local:") {
		if tok := strings.TrimSpace(os.Getenv("SASHIKO_LOCAL_TOKEN")); tok != "" {
			return &SashikoCredential{Host: credHost, Method: "local_token", Token: tok}, "env:SASHIKO_LOCAL_TOKEN"
		}
		// Auto-discover local Sashiko operator token file (.sashiko-local-token) if present.
		if localStateDir != "" {
			if raw, err := os.ReadFile(filepath.Join(localStateDir, ".sashiko-local-token")); err == nil {
				if tok := strings.TrimSpace(string(raw)); len(tok) == 64 {
					return &SashikoCredential{Host: credHost, Method: "local_token", Token: tok}, "file:.sashiko-local-token"
				}
			}
		}
	} else {
		if tok := strings.TrimSpace(os.Getenv("SASHIKO_API_TOKEN")); tok != "" && credHost == "sashiko.dev" {
			cred := &SashikoCredential{Host: credHost, Method: "api_token", Token: tok}
			if c := decodeJWTClaimsPreview(tok); c != nil {
				cred.AccountEmail = c.Sub
				cred.TokenType = c.Typ
				cred.MaxBugAccess = c.MaxBugAccess
				if c.Exp > 0 {
					cred.ExpiresAt = time.Unix(c.Exp, 0).UTC().Format(time.RFC3339)
				}
			}
			return cred, "env:SASHIKO_API_TOKEN"
		}
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	data, err := v.loadLocked()
	if err != nil {
		return nil, "none"
	}
	cred, ok := data.Sashiko[credHost]
	if !ok || cred == nil || strings.TrimSpace(cred.Token) == "" {
		return nil, "none"
	}
	cp := *cred
	return &cp, "vault"
}

func (v *AuthVault) SetSashiko(credHost string, cred *SashikoCredential) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	data, err := v.loadLocked()
	if err != nil {
		return err
	}
	if cred == nil {
		delete(data.Sashiko, credHost)
	} else {
		cred.Host = credHost
		cred.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		if c := decodeJWTClaimsPreview(cred.Token); c != nil {
			if cred.AccountEmail == "" {
				cred.AccountEmail = c.Sub
			}
			if cred.TokenType == "" {
				cred.TokenType = c.Typ
			}
			if cred.MaxBugAccess == "" {
				cred.MaxBugAccess = c.MaxBugAccess
			}
			if c.Exp > 0 {
				cred.ExpiresAt = time.Unix(c.Exp, 0).UTC().Format(time.RFC3339)
			}
		}
		data.Sashiko[credHost] = cred
	}
	return v.saveLocked(data)
}

func (v *AuthVault) SyzbotStatus() map[string]any {
	cred, source := v.GetSyzbot()
	if cred == nil {
		return map[string]any{
			"signed_in":  false,
			"host":       "syzkaller.appspot.com",
			"source":     "none",
			"auth_modes": []string{"gcloud (OAuth2 bearer)", "bearer (OAuth2 access token)", "cookie (AppEngine SACSID)"},
		}
	}
	fp := tokenFingerprint(cred.BearerToken)
	if fp == "" {
		fp = tokenFingerprint(cred.Cookie)
	}
	return map[string]any{
		"signed_in":     true,
		"host":          "syzkaller.appspot.com",
		"method":        cred.Method,
		"source":        source,
		"account_email": cred.AccountEmail,
		"fingerprint":   fp,
		"updated_at":    cred.UpdatedAt,
	}
}

func (v *AuthVault) SashikoStatus(credHost string, localStateDir string) map[string]any {
	cred, source := v.GetSashiko(credHost, localStateDir)
	if cred == nil {
		return map[string]any{
			"signed_in":  false,
			"host":       credHost,
			"source":     "none",
			"auth_modes": []string{"request_link + verify_link (email magic link)", "mint_api_token", "sign_in_token (SASHIKO_API_TOKEN / session JWT)"},
		}
	}
	expired := false
	if cred.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, cred.ExpiresAt); err == nil && time.Now().UTC().After(t) {
			expired = true
		}
	}
	return map[string]any{
		"signed_in":      !expired,
		"expired":        expired,
		"host":           credHost,
		"method":         cred.Method,
		"source":         source,
		"account_email":  cred.AccountEmail,
		"token_type":     cred.TokenType,
		"max_bug_access": cred.MaxBugAccess,
		"expires_at":     cred.ExpiresAt,
		"fingerprint":    tokenFingerprint(cred.Token),
		"updated_at":     cred.UpdatedAt,
	}
}

// fetchGcloudAccessToken obtains a Google OAuth2 access token via `gcloud auth print-access-token`
// (the official non-browser auth mechanism documented in google/syzkaller/dashboard/app/access.go).
func fetchGcloudAccessToken(ctx context.Context) (token, email string, err error) {
	gcloudPath, err := exec.LookPath("gcloud")
	if err != nil {
		return "", "", errors.New("gcloud CLI not found on PATH; install Google Cloud SDK and run `gcloud auth login`, or pass a bearer token / AppEngine cookie directly")
	}
	tctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, gcloudPath, "auth", "print-access-token").Output()
	if err != nil {
		return "", "", fmt.Errorf("gcloud auth print-access-token failed (run `gcloud auth login` first): %w", err)
	}
	token = strings.TrimSpace(string(out))
	if token == "" {
		return "", "", errors.New("gcloud returned an empty access token")
	}
	if acctOut, aerr := exec.CommandContext(tctx, gcloudPath, "config", "get-value", "account").Output(); aerr == nil {
		email = strings.TrimSpace(string(acctOut))
	}
	return token, email, nil
}
