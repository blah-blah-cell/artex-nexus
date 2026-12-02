use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use walkdir::WalkDir;

const AUTH_VAULT_FILE: &str = "credentials.json";
const SYZBOT_BASE_URL: &str = "https://syzkaller.appspot.com";
const SASHIKO_REMOTE_URL: &str = "https://sashiko.dev";
const SASHIKO_LOCAL_URL: &str = "http://127.0.0.1:8080";
const USER_AGENT: &str = "artex-nexus-sync/0.6.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyzbotCredential {
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_email: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SashikoCredential {
    pub host: String,
    pub method: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bug_access: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthVaultData {
    #[serde(default = "default_vault_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syzbot: Option<SyzbotCredential>,
    #[serde(default)]
    pub sashiko: BTreeMap<String, SashikoCredential>,
}

fn default_vault_version() -> u32 {
    1
}

impl Default for AuthVaultData {
    fn default() -> Self {
        Self {
            version: 1,
            syzbot: None,
            sashiko: BTreeMap::new(),
        }
    }
}

fn vault_path(auth_dir: &Path) -> PathBuf {
    auth_dir.join(AUTH_VAULT_FILE)
}

pub fn load_vault(auth_dir: &Path) -> Result<AuthVaultData> {
    let path = vault_path(auth_dir);
    if !path.exists() {
        return Ok(AuthVaultData::default());
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("reading auth vault {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(AuthVaultData::default());
    }
    let data: AuthVaultData = serde_json::from_str(&raw)
        .with_context(|| format!("parsing auth vault {}", path.display()))?;
    Ok(data)
}

static ATOMIC_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_atomic_0600(dir: &Path, target: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".nexus-tmp-{pid}-{nanos}-{seq}"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res: Result<()> = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

struct VaultLockGuard(PathBuf);

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn acquire_vault_lock(dir: &Path) -> Result<VaultLockGuard> {
    use std::io::Write;
    let lock_path = dir.join(".credentials.lock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&lock_path) {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                return Ok(VaultLockGuard(lock_path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::metadata(&lock_path)
                    && let Ok(modified) = meta.modified()
                    && modified.elapsed().unwrap_or_default() > std::time::Duration::from_secs(30)
                {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                if std::time::Instant::now() >= deadline {
                    bail!(
                        "timed out waiting for auth vault lock {}",
                        lock_path.display()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

pub fn save_vault(auth_dir: &Path, data: &AuthVaultData) -> Result<()> {
    fs::create_dir_all(auth_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(auth_dir, fs::Permissions::from_mode(0o700))?;
    }
    let _lock = acquire_vault_lock(auth_dir)?;
    let path = vault_path(auth_dir);
    let body = serde_json::to_string_pretty(data)?;
    write_atomic_0600(auth_dir, &path, body.as_bytes())
}

fn token_fingerprint(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    format!("sha256:{}", hex::encode(&digest[..6]))
}

fn decode_base64url_nopad(input: &str) -> Option<Vec<u8>> {
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn decode_jwt_preview(token: &str) -> Option<Value> {
    let mut parts = token.trim().split('.');
    let _hdr = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let raw = decode_base64url_nopad(payload)?;
    serde_json::from_slice(&raw).ok()
}

fn populate_jwt_metadata(cred: &mut SashikoCredential) {
    if let Some(claims) = decode_jwt_preview(&cred.token) {
        if cred.account_email.is_none() {
            cred.account_email = claims
                .get("sub")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if cred.token_type.is_none() {
            cred.token_type = claims
                .get("typ")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if cred.max_bug_access.is_none() {
            cred.max_bug_access = claims
                .get("max_bug_access")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if cred.expires_at.is_none()
            && let Some(exp) = claims.get("exp").and_then(Value::as_i64)
            && let Some(dt) = DateTime::<Utc>::from_timestamp(exp, 0)
        {
            cred.expires_at = Some(dt.to_rfc3339());
        }
    }
}

pub fn resolve_sashiko_target(target: &str, local_url: &str) -> Result<(String, String, bool)> {
    let t = target.trim();
    if t.is_empty()
        || t.eq_ignore_ascii_case("remote")
        || t.eq_ignore_ascii_case("sashiko.dev")
        || t.eq_ignore_ascii_case("linux")
    {
        return Ok((
            SASHIKO_REMOTE_URL.to_string(),
            "sashiko.dev".to_string(),
            false,
        ));
    }
    if t.eq_ignore_ascii_case("gcc") || t.eq_ignore_ascii_case("gcc.sashiko.dev") {
        return Ok((
            "https://gcc.sashiko.dev".to_string(),
            "gcc.sashiko.dev".to_string(),
            false,
        ));
    }
    if t.eq_ignore_ascii_case("self") || t.eq_ignore_ascii_case("sashiko.sashiko.dev") {
        return Ok((
            "https://sashiko.sashiko.dev".to_string(),
            "sashiko.sashiko.dev".to_string(),
            false,
        ));
    }
    if t.eq_ignore_ascii_case("local") {
        let base = if local_url.trim().is_empty() {
            SASHIKO_LOCAL_URL
        } else {
            local_url.trim()
        };
        let parsed = reqwest::Url::parse(base).context("parsing local Sashiko daemon URL")?;
        let host = parsed.host_str().unwrap_or("");
        if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
            bail!("local Sashiko daemon URL must target loopback, refused '{host}'");
        }
        let host_port = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        return Ok((
            base.trim_end_matches('/').to_string(),
            format!("local:{host_port}"),
            true,
        ));
    }
    bail!("unsupported Sashiko target '{t}' (allowed: sashiko.dev, gcc, self, local)");
}

fn strict_http_client() -> Result<Client> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(Policy::none())
        .user_agent(USER_AGENT)
        .build()?)
}

fn active_syzbot_cred(auth_dir: &Path) -> (Option<SyzbotCredential>, String) {
    if let Ok(tok) = std::env::var("SYZBOT_BEARER_TOKEN")
        && !tok.trim().is_empty()
    {
        return (
            Some(SyzbotCredential {
                method: "bearer".to_string(),
                bearer_token: Some(tok.trim().to_string()),
                cookie: None,
                account_email: None,
                updated_at: String::new(),
            }),
            "env:SYZBOT_BEARER_TOKEN".to_string(),
        );
    }
    if let Ok(cookie) = std::env::var("SYZBOT_COOKIE")
        && !cookie.trim().is_empty()
    {
        return (
            Some(SyzbotCredential {
                method: "cookie".to_string(),
                bearer_token: None,
                cookie: Some(cookie.trim().to_string()),
                account_email: None,
                updated_at: String::new(),
            }),
            "env:SYZBOT_COOKIE".to_string(),
        );
    }
    match load_vault(auth_dir) {
        Ok(v) if v.syzbot.is_some() => (v.syzbot, "vault".to_string()),
        _ => (None, "none".to_string()),
    }
}

fn active_sashiko_cred(
    auth_dir: &Path,
    cred_host: &str,
    sashiko_state_dir: &Path,
) -> (Option<SashikoCredential>, String) {
    if cred_host.starts_with("local:") {
        if let Ok(tok) = std::env::var("SASHIKO_LOCAL_TOKEN")
            && !tok.trim().is_empty()
        {
            return (
                Some(SashikoCredential {
                    host: cred_host.to_string(),
                    method: "local_token".to_string(),
                    token: tok.trim().to_string(),
                    account_email: None,
                    token_type: None,
                    max_bug_access: None,
                    expires_at: None,
                    updated_at: String::new(),
                }),
                "env:SASHIKO_LOCAL_TOKEN".to_string(),
            );
        }
        let local_tok_file = sashiko_state_dir.join(".sashiko-local-token");
        if let Ok(raw) = fs::read_to_string(local_tok_file) {
            let trimmed = raw.trim();
            if trimmed.len() == 64 {
                return (
                    Some(SashikoCredential {
                        host: cred_host.to_string(),
                        method: "local_token".to_string(),
                        token: trimmed.to_string(),
                        account_email: None,
                        token_type: None,
                        max_bug_access: None,
                        expires_at: None,
                        updated_at: String::new(),
                    }),
                    "file:.sashiko-local-token".to_string(),
                );
            }
        }
    } else if cred_host == "sashiko.dev"
        && let Ok(tok) = std::env::var("SASHIKO_API_TOKEN")
        && !tok.trim().is_empty()
    {
        let mut cred = SashikoCredential {
            host: cred_host.to_string(),
            method: "api_token".to_string(),
            token: tok.trim().to_string(),
            account_email: None,
            token_type: None,
            max_bug_access: None,
            expires_at: None,
            updated_at: String::new(),
        };
        populate_jwt_metadata(&mut cred);
        return (Some(cred), "env:SASHIKO_API_TOKEN".to_string());
    }
    match load_vault(auth_dir) {
        Ok(mut v) => match v.sashiko.remove(cred_host) {
            Some(c) if !c.token.trim().is_empty() => (Some(c), "vault".to_string()),
            _ => (None, "none".to_string()),
        },
        _ => (None, "none".to_string()),
    }
}

pub fn syzbot_auth_status(auth_dir: &Path) -> Value {
    let (cred, source) = active_syzbot_cred(auth_dir);
    match cred {
        None => json!({
            "signed_in": false,
            "host": "syzkaller.appspot.com",
            "source": "none",
            "auth_modes": ["gcloud", "bearer", "cookie"]
        }),
        Some(c) => {
            let fp = c
                .bearer_token
                .as_deref()
                .map(token_fingerprint)
                .or_else(|| c.cookie.as_deref().map(token_fingerprint))
                .unwrap_or_default();
            json!({
                "signed_in": true,
                "host": "syzkaller.appspot.com",
                "method": c.method,
                "source": source,
                "account_email": c.account_email,
                "fingerprint": fp,
                "updated_at": c.updated_at,
            })
        }
    }
}

pub fn sashiko_auth_status(auth_dir: &Path, cred_host: &str, sashiko_state_dir: &Path) -> Value {
    let (cred, source) = active_sashiko_cred(auth_dir, cred_host, sashiko_state_dir);
    match cred {
        None => json!({
            "signed_in": false,
            "host": cred_host,
            "source": "none",
            "auth_modes": ["request_link + verify_link", "mint_api_token", "api_token"]
        }),
        Some(c) => {
            let expired = c
                .expires_at
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .is_some_and(|dt| dt.with_timezone(&Utc) < Utc::now());
            json!({
                "signed_in": !expired,
                "expired": expired,
                "host": cred_host,
                "method": c.method,
                "source": source,
                "account_email": c.account_email,
                "token_type": c.token_type,
                "max_bug_access": c.max_bug_access,
                "expires_at": c.expires_at,
                "fingerprint": token_fingerprint(&c.token),
                "updated_at": c.updated_at,
            })
        }
    }
}

pub fn syzbot_sign_in_gcloud(auth_dir: &Path) -> Result<Value> {
    let out = Command::new("gcloud")
        .args(["auth", "print-access-token"])
        .output()
        .context("running `gcloud auth print-access-token` (install Google Cloud SDK and run `gcloud auth login`)")?;
    if !out.status.success() {
        let err_msg = String::from_utf8_lossy(&out.stderr);
        bail!("gcloud auth print-access-token failed: {}", err_msg.trim());
    }
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if token.is_empty() {
        bail!("gcloud returned an empty OAuth2 access token");
    }
    let email = Command::new("gcloud")
        .args(["config", "get-value", "account"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let mut vault = load_vault(auth_dir)?;
    vault.syzbot = Some(SyzbotCredential {
        method: "gcloud".to_string(),
        bearer_token: Some(token),
        cookie: None,
        account_email: email,
        updated_at: Utc::now().to_rfc3339(),
    });
    save_vault(auth_dir, &vault)?;
    Ok(json!({ "status": "signed_in", "auth": syzbot_auth_status(auth_dir) }))
}

pub fn syzbot_sign_in_bearer(
    auth_dir: &Path,
    token: &str,
    account_email: Option<String>,
) -> Result<Value> {
    let tok = token.trim();
    if tok.is_empty() {
        bail!("bearer token must not be empty");
    }
    let mut vault = load_vault(auth_dir)?;
    vault.syzbot = Some(SyzbotCredential {
        method: "bearer".to_string(),
        bearer_token: Some(tok.to_string()),
        cookie: None,
        account_email: account_email.filter(|s| !s.trim().is_empty()),
        updated_at: Utc::now().to_rfc3339(),
    });
    save_vault(auth_dir, &vault)?;
    Ok(json!({ "status": "signed_in", "auth": syzbot_auth_status(auth_dir) }))
}

pub fn syzbot_sign_in_cookie(
    auth_dir: &Path,
    cookie: &str,
    account_email: Option<String>,
) -> Result<Value> {
    let ck = cookie.trim();
    if ck.is_empty() {
        bail!("AppEngine SACSID cookie must not be empty");
    }
    let mut vault = load_vault(auth_dir)?;
    vault.syzbot = Some(SyzbotCredential {
        method: "cookie".to_string(),
        bearer_token: None,
        cookie: Some(ck.to_string()),
        account_email: account_email.filter(|s| !s.trim().is_empty()),
        updated_at: Utc::now().to_rfc3339(),
    });
    save_vault(auth_dir, &vault)?;
    Ok(json!({ "status": "signed_in", "auth": syzbot_auth_status(auth_dir) }))
}

pub fn syzbot_sign_out(auth_dir: &Path) -> Result<Value> {
    let mut vault = load_vault(auth_dir)?;
    vault.syzbot = None;
    save_vault(auth_dir, &vault)?;
    Ok(json!({ "status": "signed_out", "auth": syzbot_auth_status(auth_dir) }))
}

pub fn sashiko_request_link(target: &str, local_url: &str, email: &str) -> Result<Value> {
    let addr = email.trim();
    if addr.is_empty() || !addr.contains('@') {
        bail!("valid maintainer/ACL email address is required");
    }
    let (base, cred_host, _) = resolve_sashiko_target(target, local_url)?;
    let client = strict_http_client()?;
    let url = format!("{base}/api/auth/request-link");
    let resp = client
        .post(&url)
        .json(&json!({ "email": addr }))
        .send()
        .with_context(|| format!("requesting sign-in link from {url}"))?;
    let code = resp.status().as_u16();
    if !(200..300).contains(&code) {
        bail!("sashiko request-link returned HTTP {code}");
    }
    Ok(json!({
        "status": "sign_in_link_requested",
        "host": cred_host,
        "email": addr,
        "http_code": code,
        "next_step": "Verify the emailed link/token with `nexus-sync auth sashiko-verify --token <link-or-token>` or the Web Console."
    }))
}

pub fn sashiko_verify_link(
    auth_dir: &Path,
    sashiko_state_dir: &Path,
    target: &str,
    local_url: &str,
    link_or_token: &str,
) -> Result<Value> {
    let mut tok = link_or_token.trim().to_string();
    if tok.is_empty() {
        bail!("sign-in link or token is required");
    }
    if let Ok(parsed) = reqwest::Url::parse(&tok) {
        for (k, v) in parsed.query_pairs() {
            if k == "token" && !v.trim().is_empty() {
                tok = v.trim().to_string();
                break;
            }
        }
    }
    let (base, cred_host, _) = resolve_sashiko_target(target, local_url)?;
    let client = strict_http_client()?;
    let resp = client
        .get(format!("{base}/api/auth/verify"))
        .query(&[("token", tok.as_str())])
        .send()?;
    let code = resp.status().as_u16();
    let body: Value = resp.json().unwrap_or_else(|_| json!({}));
    if !(200..300).contains(&code) {
        bail!("sashiko verify failed (HTTP {code}): {body}");
    }
    let Some(jwt) = body
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        bail!("sashiko verify response missing session token");
    };
    let mut cred = SashikoCredential {
        host: cred_host.clone(),
        method: "session_jwt".to_string(),
        token: jwt.to_string(),
        account_email: None,
        token_type: None,
        max_bug_access: None,
        expires_at: None,
        updated_at: Utc::now().to_rfc3339(),
    };
    populate_jwt_metadata(&mut cred);
    let mut vault = load_vault(auth_dir)?;
    vault.sashiko.insert(cred_host.clone(), cred);
    save_vault(auth_dir, &vault)?;
    Ok(json!({
        "status": "signed_in",
        "auth": sashiko_auth_status(auth_dir, &cred_host, sashiko_state_dir)
    }))
}

pub fn sashiko_mint_api_token(
    auth_dir: &Path,
    sashiko_state_dir: &Path,
    target: &str,
    local_url: &str,
    max_bug_access: Option<&str>,
) -> Result<Value> {
    let (base, cred_host, _) = resolve_sashiko_target(target, local_url)?;
    let (cred_opt, _) = active_sashiko_cred(auth_dir, &cred_host, sashiko_state_dir);
    let Some(existing) = cred_opt else {
        bail!("no active Sashiko session for {cred_host}; sign in with magic link first");
    };
    let mut payload = Map::new();
    if let Some(mba) = max_bug_access.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("max_bug_access".to_string(), json!(mba));
    }
    let client = strict_http_client()?;
    let resp = client
        .post(format!("{base}/api/auth/token"))
        .bearer_auth(&existing.token)
        .json(&Value::Object(payload))
        .send()?;
    let code = resp.status().as_u16();
    let body: Value = resp.json().unwrap_or_else(|_| json!({}));
    if !(200..300).contains(&code) {
        bail!("sashiko mint API token failed (HTTP {code}): {body}");
    }
    let Some(tok) = body
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        bail!("sashiko token response missing API token");
    };
    let mut cred = SashikoCredential {
        host: cred_host.clone(),
        method: "api_token".to_string(),
        token: tok.to_string(),
        account_email: None,
        token_type: None,
        max_bug_access: None,
        expires_at: None,
        updated_at: Utc::now().to_rfc3339(),
    };
    populate_jwt_metadata(&mut cred);
    let mut vault = load_vault(auth_dir)?;
    vault.sashiko.insert(cred_host.clone(), cred);
    save_vault(auth_dir, &vault)?;
    Ok(json!({
        "status": "api_token_minted",
        "auth": sashiko_auth_status(auth_dir, &cred_host, sashiko_state_dir)
    }))
}

pub fn sashiko_sign_in_token(
    auth_dir: &Path,
    sashiko_state_dir: &Path,
    target: &str,
    local_url: &str,
    token: &str,
) -> Result<Value> {
    let tok = token.trim();
    if tok.is_empty() {
        bail!("Sashiko token must not be empty");
    }
    let (_, cred_host, is_local) = resolve_sashiko_target(target, local_url)?;
    let method = if is_local && tok.len() == 64 {
        "local_token"
    } else {
        "api_token"
    };
    let mut cred = SashikoCredential {
        host: cred_host.clone(),
        method: method.to_string(),
        token: tok.to_string(),
        account_email: None,
        token_type: None,
        max_bug_access: None,
        expires_at: None,
        updated_at: Utc::now().to_rfc3339(),
    };
    populate_jwt_metadata(&mut cred);
    let mut vault = load_vault(auth_dir)?;
    vault.sashiko.insert(cred_host.clone(), cred);
    save_vault(auth_dir, &vault)?;
    Ok(json!({
        "status": "signed_in",
        "auth": sashiko_auth_status(auth_dir, &cred_host, sashiko_state_dir)
    }))
}

pub fn sashiko_sign_out(
    auth_dir: &Path,
    sashiko_state_dir: &Path,
    target: &str,
    local_url: &str,
) -> Result<Value> {
    let (_, cred_host, _) = resolve_sashiko_target(target, local_url)?;
    let mut vault = load_vault(auth_dir)?;
    vault.sashiko.remove(&cred_host);
    save_vault(auth_dir, &vault)?;
    Ok(json!({
        "status": "signed_out",
        "auth": sashiko_auth_status(auth_dir, &cred_host, sashiko_state_dir)
    }))
}

fn valid_slug(s: &str, allow_slash: bool) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-')
                || (allow_slash && b == b'/')
        })
}

pub fn syzbot_live_list_bugs(
    auth_dir: &Path,
    namespace: &str,
    view: &str,
    subsystem: &str,
    query: &str,
    limit: usize,
) -> Result<Value> {
    let ns = if namespace.trim().is_empty() {
        "upstream"
    } else {
        namespace.trim()
    };
    if !valid_slug(ns, false) {
        bail!("invalid syzbot namespace '{ns}'");
    }
    let v = view.trim().to_ascii_lowercase();
    let path = match v.as_str() {
        "" | "open" => format!("/{ns}?json=1"),
        "fixed" => format!("/{ns}/fixed?json=1"),
        "invalid" => format!("/{ns}/invalid?json=1"),
        "subsystem" => {
            let sub = subsystem.trim();
            if !valid_slug(sub, true) {
                bail!("invalid syzbot subsystem '{sub}'");
            }
            format!("/{ns}/s/{sub}?json=1")
        }
        other => bail!("unsupported syzbot view '{other}'"),
    };
    let url = format!("{SYZBOT_BASE_URL}{path}");
    let client = strict_http_client()?;
    let mut req = client.get(&url).header("Accept", "application/json");
    let mut authed = false;
    let (cred_opt, _) = active_syzbot_cred(auth_dir);
    if let Some(cred) = cred_opt {
        if let Some(tok) = cred.bearer_token.filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
            authed = true;
        } else if let Some(ck) = cred.cookie.filter(|s| !s.is_empty()) {
            let hdr = if ck.contains('=') {
                ck
            } else {
                format!("SACSID={ck}")
            };
            req = req.header("Cookie", hdr);
            authed = true;
        }
    }
    let resp = req.send().with_context(|| format!("fetching {url}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        bail!("syzbot returned HTTP {status} for {url}");
    }
    let parsed: Value = resp.json().context("parsing syzbot JSON")?;
    let q_lower = query.trim().to_ascii_lowercase();
    let bugs = parsed
        .get("bugs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let total_fetched = bugs.len();
    let filtered: Vec<Value> = bugs
        .into_iter()
        .filter(|b| {
            if q_lower.is_empty() {
                return true;
            }
            let title = b.get("title").and_then(Value::as_str).unwrap_or("");
            title.to_ascii_lowercase().contains(&q_lower)
        })
        .take(limit.clamp(1, 100))
        .map(|mut b| {
            if let Some(link) = b.get("link").and_then(Value::as_str).map(str::to_string)
                && link.starts_with('/')
                && let Some(obj) = b.as_object_mut()
            {
                obj.insert("url".to_string(), json!(format!("{SYZBOT_BASE_URL}{link}")));
            }
            b
        })
        .collect();
    Ok(json!({
        "source": "syzbot",
        "namespace": ns,
        "view": if v.is_empty() { "open" } else { v.as_str() },
        "authenticated": authed,
        "total_fetched": total_fetched,
        "returned": filtered.len(),
        "bugs": filtered,
    }))
}

pub fn syzbot_live_get_bug(auth_dir: &Path, bug_ref: &str) -> Result<Value> {
    let trimmed = bug_ref.trim();
    if trimmed.is_empty() {
        bail!("bug id or extid is required");
    }
    let (key, val) = if let Some(rest) = trimmed.strip_prefix("extid=") {
        ("extid", rest)
    } else if let Some(rest) = trimmed.strip_prefix("id=") {
        ("id", rest)
    } else if trimmed.len() == 20 {
        ("extid", trimmed)
    } else {
        ("id", trimmed)
    };
    if val.len() < 12 || val.len() > 64 || !val.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid syzbot bug identifier '{val}'");
    }
    let url = format!("{SYZBOT_BASE_URL}/bug?{key}={val}&json=1");
    let client = strict_http_client()?;
    let mut req = client.get(&url).header("Accept", "application/json");
    let mut authed = false;
    let (cred_opt, _) = active_syzbot_cred(auth_dir);
    if let Some(cred) = cred_opt {
        if let Some(tok) = cred.bearer_token.filter(|s| !s.is_empty()) {
            req = req.bearer_auth(tok);
            authed = true;
        } else if let Some(ck) = cred.cookie.filter(|s| !s.is_empty()) {
            let hdr = if ck.contains('=') {
                ck
            } else {
                format!("SACSID={ck}")
            };
            req = req.header("Cookie", hdr);
            authed = true;
        }
    }
    let resp = req.send().with_context(|| format!("fetching {url}"))?;
    let status = resp.status().as_u16();
    if status != 200 {
        bail!("syzbot bug fetch returned HTTP {status}");
    }
    let bug: Value = resp.json().context("parsing syzbot bug JSON")?;
    Ok(json!({
        "source": "syzbot",
        "url": url,
        "authenticated": authed,
        "bug": bug,
    }))
}

pub fn sashiko_live_fetch(
    auth_dir: &Path,
    sashiko_state_dir: &Path,
    target: &str,
    local_url: &str,
    endpoint: &str,
    query_pairs: Vec<(&str, String)>,
) -> Result<Value> {
    let (base, cred_host, _) = resolve_sashiko_target(target, local_url)?;
    let url = format!("{base}{endpoint}");
    let client = strict_http_client()?;
    let mut req = client.get(&url).header("Accept", "application/json");
    let non_empty: Vec<(&str, String)> = query_pairs
        .into_iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .collect();
    if !non_empty.is_empty() {
        req = req.query(&non_empty);
    }
    let mut authed = false;
    let (cred_opt, _) = active_sashiko_cred(auth_dir, &cred_host, sashiko_state_dir);
    if let Some(cred) = cred_opt {
        req = req.bearer_auth(&cred.token);
        authed = true;
    }
    let resp = req.send().with_context(|| format!("fetching {url}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().unwrap_or_default();
    if status == 401 || status == 403 {
        bail!(
            "sashiko {cred_host} returned HTTP {status} (authorized sign-in required via `nexus-sync auth sashiko-request-link` / `sashiko-token`): {}",
            text.chars().take(180).collect::<String>()
        );
    }
    if status != 200 {
        bail!(
            "sashiko {cred_host} returned HTTP {status}: {}",
            text.chars().take(180).collect::<String>()
        );
    }
    let data: Value = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    Ok(json!({
        "source": "sashiko",
        "host": cred_host,
        "authenticated": authed,
        "data": data,
    }))
}

#[derive(Debug, Clone)]
pub struct SashikoLlmConfigOpts {
    pub provider: String,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub effort: Option<String>,
    pub openai_api: Option<String>,
    pub concurrency: Option<usize>,
    pub enable_daemon: bool,
    pub daemon_port: u16,
    pub git_repo_path: Option<String>,
}

fn toml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

pub fn render_sashiko_toml(opts: &SashikoLlmConfigOpts) -> Result<(String, Value)> {
    let provider = opts.provider.trim().to_ascii_lowercase();
    let provider = if provider.is_empty() {
        "agy-cli".to_string()
    } else {
        provider
    };
    let mut out = String::from(
        "# Managed by ARTEX-Nexus (`nexus-sync sashiko configure` / `kernel-intel-mcp`)\n\
         # API keys are read from environment variables or CLI OAuth — never stored in this file.\n\n",
    );

    let (model, concurrency, hint) = match provider.as_str() {
        "agy-cli" => {
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gemini-4-argon".to_string());
            let conc = opts.concurrency.unwrap_or(2);
            out.push_str(&format!(
                "[ai]\nprovider = \"agy-cli\"\nmodel = {}\nmax_input_tokens = 120000\nmax_interactions = 100\n\n[ai.agy_cli]\ncleanup_conversations = true\n",
                toml_quote(&model)
            ));
            if let Some(eff) = opts.effort.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!("effort = {}\n", toml_quote(eff.trim())));
            }
            (
                model,
                conc,
                "Uses Google Antigravity CLI (`agy`) OAuth/subscription — no standalone API key required.",
            )
        }
        "gemini" => {
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gemini-4-argon".to_string());
            let conc = opts.concurrency.unwrap_or(4);
            out.push_str(&format!(
                "[ai]\nprovider = \"gemini\"\nmodel = {}\nmax_input_tokens = 900000\n",
                toml_quote(&model)
            ));
            (model, conc, "Export LLM_API_KEY (or GEMINI_API_KEY).")
        }
        "claude" => {
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "claude-sonnet-4-6".to_string());
            let conc = opts.concurrency.unwrap_or(4);
            out.push_str(&format!(
                "[ai]\nprovider = \"claude\"\nmodel = {}\nmax_input_tokens = 120000\n\n[ai.claude]\nprompt_caching = true\nmax_tokens = 32768\n",
                toml_quote(&model)
            ));
            if let Some(url) = opts.base_url.as_deref().filter(|s| !s.trim().is_empty()) {
                let safe = validate_llm_base_url(url, false)?;
                out.push_str(&format!("base_url = {}\n", toml_quote(&safe)));
            }
            if let Some(eff) = opts.effort.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!("effort = {}\n", toml_quote(eff.trim())));
            }
            (model, conc, "Export ANTHROPIC_API_KEY (or LLM_API_KEY).")
        }
        "claude-cli" => {
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "claude-sonnet-4-6".to_string());
            let conc = opts.concurrency.unwrap_or(4);
            out.push_str(&format!(
                "[ai]\nprovider = \"claude-cli\"\nmodel = {}\nmax_input_tokens = 180000\nmax_interactions = 120\n",
                toml_quote(&model)
            ));
            if let Some(eff) = opts.effort.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!(
                    "\n[ai.claude_cli]\neffort = {}\n",
                    toml_quote(eff.trim())
                ));
            }
            (
                model,
                conc,
                "Uses local Claude Code CLI (`claude`) subscription — no API key required.",
            )
        }
        "openai" => {
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "gpt-5.4".to_string());
            let conc = opts.concurrency.unwrap_or(4);
            let api_mode = opts
                .openai_api
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("responses");
            out.push_str(&format!(
                "[ai]\nprovider = \"openai\"\nmodel = {}\n\n[ai.openai_compat]\napi = {}\nmax_tokens = 65536\n",
                toml_quote(&model),
                toml_quote(api_mode)
            ));
            if let Some(url) = opts.base_url.as_deref().filter(|s| !s.trim().is_empty()) {
                let safe = validate_llm_base_url(url, false)?;
                out.push_str(&format!("base_url = {}\n", toml_quote(&safe)));
            }
            if let Some(eff) = opts.effort.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!("effort = {}\n", toml_quote(eff.trim())));
            }
            (model, conc, "Export OPENAI_API_KEY (or LLM_API_KEY).")
        }
        "openai-compatible" => {
            let base_url = opts
                .base_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("ARTEX_LLM_BASE_URL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                });
            let Some(base_url) = base_url else {
                bail!(
                    "--base-url (or ARTEX_LLM_BASE_URL) is required for provider 'openai-compatible'"
                );
            };
            let base_url = validate_llm_base_url(&base_url, true)?;
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    std::env::var("ARTEX_LLM_MODEL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or_else(|| "gpt-4.1-mini".to_string());
            let conc = opts.concurrency.unwrap_or(4);
            out.push_str(&format!(
                "[ai]\nprovider = \"openai-compatible\"\nmodel = {}\n\n[ai.openai_compat]\nbase_url = {}\ncontext_window_size = 128000\nmax_tokens = 16384\n",
                toml_quote(&model),
                toml_quote(&base_url)
            ));
            if let Some(eff) = opts.effort.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!("effort = {}\n", toml_quote(eff.trim())));
            }
            (
                model,
                conc,
                "Export OPENAI_API_KEY (or LLM_API_KEY) for the OpenAI-compatible gateway.",
            )
        }
        "ollama" => {
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "deepseek-v3".to_string());
            let base_url = opts
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("http://127.0.0.1:11434");
            let base_url = validate_llm_base_url(base_url, true)?;
            let conc = opts.concurrency.unwrap_or(2);
            out.push_str(&format!(
                "[ai]\nprovider = \"ollama\"\nmodel = {}\nmax_input_tokens = 28672\n\n[ai.ollama]\nbase_url = {}\ncontext_window_size = 32768\n",
                toml_quote(&model),
                toml_quote(&base_url)
            ));
            (
                model,
                conc,
                "Uses local Ollama server (offline, no API key).",
            )
        }
        "bedrock" | "vertex" => {
            let default_model = if provider == "bedrock" {
                "us.anthropic.claude-sonnet-4-6-v1:0"
            } else {
                "gemini-4-argon"
            };
            let model = opts
                .model
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_model.to_string());
            let conc = opts.concurrency.unwrap_or(4);
            out.push_str(&format!(
                "[ai]\nprovider = {}\nmodel = {}\n",
                toml_quote(&provider),
                toml_quote(&model)
            ));
            (
                model,
                conc,
                "Uses cloud IAM credentials (build vendor/sashiko with --features bedrock or vertex).",
            )
        }
        other => bail!(
            "unsupported Sashiko LLM provider '{other}' (expected: agy-cli, gemini, claude, claude-cli, openai, openai-compatible, ollama, bedrock, vertex)"
        ),
    };

    out.push_str(&format!("\n[review]\nconcurrency = {concurrency}\n"));
    if provider == "gemini"
        && let Some(eff) = opts.effort.as_deref().filter(|s| !s.trim().is_empty())
    {
        out.push_str(&format!("effort = {}\n", toml_quote(eff.trim())));
    }
    if opts.enable_daemon {
        let repo_path = opts
            .git_repo_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("workspace/linux");
        if Path::new(repo_path).is_absolute()
            || repo_path.contains("..")
            || repo_path.contains(['\r', '\n'])
        {
            bail!("git_repo_path must be a relative path inside workspace/ without '..'");
        }
        let port = if opts.daemon_port == 0 {
            8080
        } else {
            opts.daemon_port
        };
        out.push_str(&format!(
            "worktree_dir = \"data/sashiko/review_trees\"\n\n\
             [database]\nurl = \"data/sashiko/sashiko.db\"\n\n\
             [git]\nrepository_path = {}\n\n\
             [server]\nhost = \"127.0.0.1\"\nport = {port}\n",
            toml_quote(repo_path)
        ));
    }

    let summary = json!({
        "status": "configured",
        "provider": provider,
        "model": model,
        "concurrency": concurrency,
        "credential_guidance": hint,
        "daemon_mode_sections": opts.enable_daemon,
    });
    Ok((out, summary))
}

fn validate_llm_base_url(raw: &str, allow_loopback_http: bool) -> Result<String> {
    let s = raw.trim();
    let parsed = reqwest::Url::parse(s).with_context(|| format!("invalid base_url '{s}'"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("base_url must not contain userinfo");
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_ascii_lowercase())
        .unwrap_or_default();
    if host.is_empty() {
        bail!("base_url must include a host");
    }
    let is_loop = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme == "https" {
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && is_blocked_ip(ip)
        {
            bail!("base_url refuses private/link-local IP '{host}'");
        }
    } else if scheme == "http" && allow_loopback_http && is_loop {
        // Local Ollama / loopback OpenAI-compatible gateway only.
    } else {
        bail!(
            "base_url must use https:// (or loopback http:// for local ollama/openai-compatible gateways)"
        );
    }
    if !is_loop {
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && is_blocked_ip(ip)
        {
            bail!("base_url refuses private/link-local IP '{host}'");
        }
        if host.ends_with(".internal") || host == "metadata.google.internal" {
            bail!("base_url refuses internal metadata host '{host}'");
        }
    }
    Ok(parsed.to_string())
}

fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(std::net::IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn write_sashiko_config(config_dir: &Path, opts: &SashikoLlmConfigOpts) -> Result<Value> {
    fs::create_dir_all(config_dir)?;
    let (toml_text, mut summary) = render_sashiko_toml(opts)?;
    let path = config_dir.join("sashiko.toml");
    write_atomic_0600(config_dir, &path, toml_text.as_bytes())?;
    summary["settings_path"] = json!(path.display().to_string());
    Ok(summary)
}

pub fn local_sashiko_status(repo_root: &Path, config_dir: &Path) -> Value {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let candidates = [
        std::env::var("SASHIKO_BIN").ok().map(PathBuf::from),
        Some(
            repo_root
                .join("target")
                .join("release")
                .join(format!("sashiko{ext}")),
        ),
        Some(
            repo_root
                .join("vendor")
                .join("sashiko")
                .join("target")
                .join("release")
                .join(format!("sashiko{ext}")),
        ),
    ];
    let bin = candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
        .map(|p| p.display().to_string());

    let settings_path = config_dir.join("sashiko.toml");
    let mut active_provider = String::new();
    let mut active_model = String::new();
    if let Ok(text) = fs::read_to_string(&settings_path) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("provider =") {
                active_provider = rest.trim().trim_matches('"').to_string();
            } else if let Some(rest) = trimmed.strip_prefix("model =") {
                active_model = rest.trim().trim_matches('"').to_string();
            }
        }
    }
    let agy_available = Command::new("agy")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let prompts_ok = repo_root
        .join("data/sashiko/projects/linux/prompts")
        .is_dir()
        || repo_root
            .join("vendor/sashiko/projects/linux/prompts")
            .is_dir();

    json!({
        "sashiko_binary_found": bin.is_some(),
        "sashiko_binary": bin.unwrap_or_default(),
        "settings_configured": settings_path.is_file(),
        "settings_path": settings_path.display().to_string(),
        "active_provider": active_provider,
        "active_model": active_model,
        "prompts_available": prompts_ok,
        "agy_cli_available": agy_available,
        "build_hint": "./scripts/build-sashiko.sh (or make build-sashiko)",
    })
}

pub fn kernel_overall_status(
    repo_root: &Path,
    config_dir: &Path,
    auth_dir: &Path,
    sashiko_state_dir: &Path,
) -> Value {
    json!({
        "syzbot": syzbot_auth_status(auth_dir),
        "sashiko_remote": sashiko_auth_status(auth_dir, "sashiko.dev", sashiko_state_dir),
        "sashiko_local": local_sashiko_status(repo_root, config_dir),
    })
}

pub fn antigravity_mcp_servers_json(repo_root: &Path) -> Value {
    let abs = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let s = abs.to_string_lossy();
    let root = PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s));
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let cve_bin = root
        .join("target/release")
        .join(format!("cve-intel-mcp{ext}"));
    let patch_bin = root.join("go/bin").join(format!("patch-diff-mcp{ext}"));
    let scope_bin = root.join("go/bin").join(format!("scope-guard-mcp{ext}"));
    let surface_bin = root.join("go/bin").join(format!("attack-surface-mcp{ext}"));
    let kernel_bin = root.join("go/bin").join(format!("kernel-intel-mcp{ext}"));
    let db_path = root.join("data/cve_kb_med_plus.sqlite");
    let cfg_dir = root.join("config");
    let state_dir = root.join("data/receipts");
    let auth_dir = root.join("data/auth");
    let workspace_dir = root.join("workspace");

    json!({
        "cve-intel-mcp": {
            "command": cve_bin,
            "args": ["--transport", "stdio", "--db-path", db_path]
        },
        "patch-diff-mcp": {
            "command": patch_bin,
            "args": ["--transport", "stdio"]
        },
        "scope-guard-mcp": {
            "command": scope_bin,
            "args": ["--transport", "stdio", "--config-dir", cfg_dir, "--state-dir", state_dir]
        },
        "attack-surface-mcp": {
            "command": surface_bin,
            "args": ["--transport", "stdio", "--workspace-dir", workspace_dir]
        },
        "kernel-intel-mcp": {
            "command": kernel_bin,
            "args": [
                "--transport", "stdio",
                "--config-dir", cfg_dir,
                "--auth-dir", auth_dir,
                "--workspace-dir", workspace_dir,
                "--repo-root", root
            ]
        }
    })
}

fn merge_mcp_config_file(path: &Path, servers: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut doc: Value = if path.is_file() {
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if !doc.is_object() {
        doc = json!({});
    }
    let obj = doc.as_object_mut().expect("object");
    let mcp_entry = obj
        .entry("mcpServers".to_string())
        .or_insert_with(|| json!({}));
    if !mcp_entry.is_object() {
        *mcp_entry = json!({});
    }
    if let (Some(dst), Some(src)) = (mcp_entry.as_object_mut(), servers.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(&doc)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<usize> {
    let mut copied = 0usize;
    for entry in WalkDir::new(src).into_iter().filter_map(Result::ok) {
        let rel = entry.path().strip_prefix(src)?;
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(entry.path(), &target)?;
            copied += 1;
        }
    }
    Ok(copied)
}

pub fn init_antigravity(
    repo_root: &Path,
    write_config: bool,
    install_global_skills: bool,
    provider: &str,
    model: Option<String>,
    base_url: Option<String>,
) -> Result<Value> {
    let servers = antigravity_mcp_servers_json(repo_root);
    let mut written_paths: Vec<String> = Vec::new();
    let mut global_skills_installed: Vec<String> = Vec::new();

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .ok();

    if write_config {
        if let Some(ref home_dir) = home {
            // Merge into both shared Antigravity config and IDE config locations.
            let ide_cfg = home_dir.join(".gemini/antigravity/mcp_config.json");
            let shared_cfg = home_dir.join(".gemini/config/mcp_config.json");
            merge_mcp_config_file(&ide_cfg, &servers)?;
            merge_mcp_config_file(&shared_cfg, &servers)?;
            written_paths.push(ide_cfg.display().to_string());
            written_paths.push(shared_cfg.display().to_string());
        } else {
            bail!("HOME / USERPROFILE not set; cannot locate ~/.gemini/");
        }
    }

    if install_global_skills {
        let Some(ref home_dir) = home else {
            bail!("HOME / USERPROFILE not set; cannot locate ~/.gemini/skills/");
        };
        let src_skills = repo_root.join(".agents/skills");
        if src_skills.is_dir() {
            let dst_root = home_dir.join(".gemini/skills");
            fs::create_dir_all(&dst_root)?;
            for entry in fs::read_dir(&src_skills)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    let name = entry.file_name();
                    let dst = dst_root.join(&name);
                    copy_dir_recursive(&entry.path(), &dst)?;
                    global_skills_installed.push(name.to_string_lossy().to_string());
                }
            }
            global_skills_installed.sort();
        }
    }

    let sashiko_cfg = write_sashiko_config(
        &repo_root.join("config"),
        &SashikoLlmConfigOpts {
            provider: provider.to_string(),
            model,
            base_url,
            effort: None,
            openai_api: None,
            concurrency: None,
            enable_daemon: false,
            daemon_port: 8080,
            git_repo_path: None,
        },
    )?;

    let workspace_skills_count = repo_root
        .join(".agents/skills")
        .read_dir()
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
                .count()
        })
        .unwrap_or(0);

    Ok(json!({
        "status": "ok",
        "client": "antigravity-v1",
        "workspace_skills_dir": repo_root.join(".agents/skills").display().to_string(),
        "workspace_skills_count": workspace_skills_count,
        "workspace_rules_dir": repo_root.join(".agents/rules").display().to_string(),
        "workspace_workflows_dir": repo_root.join(".agents/workflows").display().to_string(),
        "mcp_configs_written": written_paths,
        "global_skills_installed": global_skills_installed,
        "sashiko_config": sashiko_cfg,
        "mcpServers": servers,
    }))
}
