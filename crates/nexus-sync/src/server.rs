use crate::kernel_intel::{
    SashikoLlmConfigOpts, kernel_overall_status, sashiko_live_fetch, sashiko_mint_api_token,
    sashiko_request_link, sashiko_sign_in_token, sashiko_sign_out, sashiko_verify_link,
    syzbot_live_get_bug, syzbot_live_list_bugs, syzbot_sign_in_bearer, syzbot_sign_in_cookie,
    syzbot_sign_in_gcloud, syzbot_sign_out, write_sashiko_config,
};
use anyhow::Result;
use http::{HeaderValue, Method, header};
use nexus_common::http_srv::{HttpRequest, HttpResponse, ServerConfig, serve_http_blocking};
#[cfg(test)]
use nexus_common::http_srv::{RunningServer, spawn_http_server};
use nexus_common::open_readonly;
use nexus_common::queries::{
    CachedDb, SearchCveOpts, norm_cwe, query_cve_details, query_kb_stats,
    query_package_vulns_detailed, query_search_cves, query_search_writeups, with_cached_db,
};
use serde::{Deserialize, Serialize};
use serde_json::ser::Formatter;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};
use walkdir::WalkDir;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");
const CONSOLE_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'";

pub struct KernelServeDirs {
    pub repo_root: PathBuf,
    pub config_dir: PathBuf,
    pub auth_dir: PathBuf,
    pub sashiko_state_dir: PathBuf,
    pub sashiko_local_url: String,
}

impl Default for KernelServeDirs {
    fn default() -> Self {
        Self {
            repo_root: PathBuf::from("."),
            config_dir: PathBuf::from("config"),
            auth_dir: PathBuf::from("data/auth"),
            sashiko_state_dir: PathBuf::from("data/sashiko"),
            sashiko_local_url: "http://127.0.0.1:8080".to_string(),
        }
    }
}

/// Field order matches Go's `scope-guard-mcp` LedgerEntry so JSON serialization
/// produces identical bytes for SHA-256 verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub scope_id: String,
    pub finding_id: String,
    pub program: String,
    pub title: String,
    pub target: String,
    pub cwe: String,
    pub severity: String,
    pub cvss_vector: String,
    pub verification_command: String,
    pub observed_output_summary: String,
    pub remediation: String,
    pub recorded_at: String,
    pub prev_sha256: String,
    pub sha256: String,
}

/// Formatter matching Go 1.22+ `encoding/json.Marshal` escaping (`\b`, `\f` via default
/// `serde_json::ser::Formatter`, plus HTML/JS-safe `\u0026`, `\u003c`, `\u003e`, `\u2028`, `\u2029`).
struct GoJsonFormatter;

impl Formatter for GoJsonFormatter {
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        for ch in fragment.chars() {
            match ch {
                '&' => writer.write_all(b"\\u0026")?,
                '<' => writer.write_all(b"\\u003c")?,
                '>' => writer.write_all(b"\\u003e")?,
                '\u{2028}' => writer.write_all(b"\\u2028")?,
                '\u{2029}' => writer.write_all(b"\\u2029")?,
                _ => {
                    let mut buf = [0u8; 4];
                    writer.write_all(ch.encode_utf8(&mut buf).as_bytes())?;
                }
            }
        }
        Ok(())
    }
}

fn go_canonical_json(entry: &LedgerEntry) -> Result<Vec<u8>> {
    let mut clone = entry.clone();
    clone.sha256.clear();
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut out, GoJsonFormatter);
    clone.serialize(&mut ser)?;
    Ok(out)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn compute_ledger_hash(entry: &LedgerEntry) -> Result<String> {
    let canonical = go_canonical_json(entry)?;
    let mut msg = Vec::with_capacity(entry.prev_sha256.len() + 1 + canonical.len());
    msg.extend_from_slice(entry.prev_sha256.as_bytes());
    msg.push(b'|');
    msg.extend_from_slice(&canonical);
    if let Ok(key) = std::env::var("SCOPE_LEDGER_HMAC_KEY")
        && !key.is_empty()
    {
        return Ok(hex::encode(hmac_sha256(key.as_bytes(), &msg)));
    }
    Ok(hex::encode(Sha256::digest(&msg)))
}

pub fn default_cors_origins() -> Vec<String> {
    vec![
        "http://127.0.0.1:8787".to_string(),
        "http://localhost:8787".to_string(),
        "http://127.0.0.1:8088".to_string(),
        "http://localhost:8088".to_string(),
    ]
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    let host_port = rest.split('/').next()?;
    if let Some(b) = host_port.strip_prefix('[') {
        let host = b.split(']').next()?;
        return Some(host.to_lowercase());
    }
    Some(host_port.split(':').next()?.to_lowercase())
}

fn extract_host_header(req: &HttpRequest) -> Option<String> {
    let raw = req.headers.get(header::HOST)?.to_str().ok()?.trim();
    if let Some(b) = raw.strip_prefix('[') {
        return b.split(']').next().map(str::to_lowercase);
    }
    raw.split(':').next().map(str::to_lowercase)
}

fn build_allowed_hosts(allowed_origins: &[String]) -> HashSet<String> {
    let mut hosts: HashSet<String> = ["127.0.0.1", "localhost", "::1"]
        .into_iter()
        .map(String::from)
        .collect();
    for o in allowed_origins {
        if let Some(h) = extract_origin_host(o) {
            hosts.insert(h);
        }
    }
    hosts
}

enum OriginCheck<'a> {
    None,
    Allowed(&'a str),
    Forbidden,
}

fn check_origin<'a>(req: &HttpRequest, allowed: &'a [String]) -> OriginCheck<'a> {
    let mut origins = Vec::new();
    for val in req.headers.get_all(header::ORIGIN) {
        let Ok(s) = val.to_str() else {
            return OriginCheck::Forbidden;
        };
        origins.push(s.trim());
    }
    if origins.is_empty() {
        return OriginCheck::None;
    }
    if origins.len() > 1 {
        return OriginCheck::Forbidden;
    }
    if origins[0].is_empty() {
        return OriginCheck::None;
    }
    match allowed
        .iter()
        .find(|o| o.eq_ignore_ascii_case(origins[0]))
        .map(String::as_str)
    {
        Some(matched) => OriginCheck::Allowed(matched),
        None => OriginCheck::Forbidden,
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_params(url: &str) -> (&str, HashMap<String, String>) {
    let Some((path, qs)) = url.split_once('?') else {
        return (url, HashMap::new());
    };
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    (path, map)
}

fn api_search(db: &mut CachedDb, params: &HashMap<String, String>) -> Result<Value> {
    let q = params.get("q").map(String::as_str).unwrap_or("");
    let mode = params.get("mode").map(String::as_str).unwrap_or("cves");
    let limit = params
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(30)
        .clamp(1, 100);
    let (conn, schema) = db.connection()?;

    if mode == "writeups" {
        return query_search_writeups(conn, schema, q, false, limit);
    }

    let min_cvss = params
        .get("min_cvss")
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(4.0);
    let kev_only = params
        .get("kev")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let cwe = params
        .get("cwe")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(norm_cwe);

    query_search_cves(
        conn,
        schema,
        &SearchCveOpts {
            query: q,
            min_cvss,
            severity: None,
            cwe,
            kev_only,
            has_writeup: false,
            limit,
        },
    )
}

fn api_package_check(db: &mut CachedDb, params: &HashMap<String, String>) -> Result<Value> {
    let start = Instant::now();
    let eco = params
        .get("ecosystem")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    let name = params.get("name").map(String::as_str).unwrap_or("").trim();
    let ver = params
        .get("version")
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if eco.is_empty() || name.is_empty() || ver.is_empty() {
        return Ok(json!({"error": "ecosystem, name, and version are required."}));
    }
    let (conn, schema) = db.connection()?;
    if schema < 2 {
        return Ok(json!({"error": "Package checking requires schema v2 DB."}));
    }
    let report = query_package_vulns_detailed(conn, eco, name, ver)?;
    let status = if !report.vulnerabilities.is_empty() {
        "vulnerable"
    } else if report.installed_unparseable || report.unverifiable_ranges > 0 {
        "unverifiable"
    } else {
        "no_known_match"
    };
    Ok(json!({
        "ecosystem": eco,
        "package_name": name,
        "installed_version": ver,
        "status": status,
        "vulnerable": !report.vulnerabilities.is_empty(),
        "installed_unparseable": report.installed_unparseable,
        "unverifiable_ranges": report.unverifiable_ranges,
        "count": report.vulnerabilities.len(),
        "elapsed_ms": start.elapsed().as_secs_f64() * 1000.0,
        "vulnerabilities": report.vulnerabilities
    }))
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct LedgerStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

fn ledger_stamp(path: &Path) -> Option<LedgerStamp> {
    let meta = fs::metadata(path).ok()?;
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    Some(LedgerStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        #[cfg(unix)]
        ino,
    })
}

#[derive(Default)]
struct ReceiptsCache {
    stamp: Option<LedgerStamp>,
    value: Option<Value>,
}

fn api_receipts_cached(receipts_dir: &Path, cache: &Mutex<ReceiptsCache>) -> Result<Value> {
    let ledger_path = receipts_dir.join("receipts.jsonl");
    let cur_stamp = ledger_stamp(&ledger_path);
    if let Ok(guard) = cache.lock()
        && guard.stamp == cur_stamp
        && let Some(ref val) = guard.value
    {
        return Ok(val.clone());
    }
    let fresh = api_receipts(receipts_dir)?;
    if let Ok(mut guard) = cache.lock() {
        guard.stamp = cur_stamp;
        guard.value = Some(fresh.clone());
    }
    Ok(fresh)
}

pub fn api_receipts(receipts_dir: &Path) -> Result<Value> {
    let ledger_path = receipts_dir.join("receipts.jsonl");
    if !ledger_path.exists() {
        return Ok(
            json!({"count": 0, "chain_valid": true, "head_sha256": "GENESIS", "receipts": []}),
        );
    }
    let raw = fs::read_to_string(&ledger_path)?;
    let mut entries = Vec::new();
    let mut expected_prev = "GENESIS".to_string();
    let mut chain_valid = true;
    let mut entry_num: u64 = 0;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        entry_num += 1;
        let entry: LedgerEntry = match serde_json::from_str(trimmed) {
            Ok(e) => e,
            Err(_) => {
                chain_valid = false;
                continue;
            }
        };
        let recomputed = compute_ledger_hash(&entry).unwrap_or_default();
        if entry.seq != entry_num
            || entry.prev_sha256 != expected_prev
            || entry.sha256 != recomputed
        {
            chain_valid = false;
        }
        expected_prev = entry.sha256.clone();
        entries.push(serde_json::to_value(&entry)?);
    }
    Ok(json!({
        "count": entries.len(),
        "chain_valid": chain_valid,
        "head_sha256": expected_prev,
        "receipts": entries,
    }))
}

fn api_playbooks(knowledge_dir: &Path) -> Result<Value> {
    let mut items = Vec::new();
    if knowledge_dir.exists() {
        for entry in WalkDir::new(knowledge_dir)
            .max_depth(3)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && entry
                    .path()
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                let rel = entry
                    .path()
                    .strip_prefix(knowledge_dir)
                    .unwrap_or(entry.path())
                    .display()
                    .to_string()
                    .replace('\\', "/");
                let text = fs::read_to_string(entry.path()).unwrap_or_default();
                let title = text
                    .lines()
                    .find(|l| l.starts_with('#'))
                    .map(|l| l.trim_start_matches('#').trim().to_string())
                    .unwrap_or_else(|| rel.clone());
                items.push(json!({
                    "path": rel,
                    "title": title,
                    "bytes": text.len(),
                    "preview": text.chars().take(600).collect::<String>(),
                }));
            }
        }
    }
    Ok(json!({"count": items.len(), "playbooks": items}))
}

fn with_security_headers(resp: HttpResponse) -> HttpResponse {
    resp.with_header("X-Content-Type-Options", "nosniff")
        .with_header("X-Frame-Options", "DENY")
        .with_header("Referrer-Policy", "no-referrer")
        .with_header("Content-Security-Policy", CONSOLE_CSP)
}

fn json_response(status: u16, body: Value, cors_origin: Option<&str>) -> HttpResponse {
    let mut resp = with_security_headers(HttpResponse::json(status, &body));
    if let Some(origin) = cors_origin {
        resp = resp
            .with_header("Access-Control-Allow-Origin", origin)
            .with_header("Vary", "Origin");
    }
    resp
}

fn handle_kernel_post(path: &str, body: &[u8], kernel: &KernelServeDirs) -> Result<Value> {
    let payload: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(body)?
    };
    let str_field = |k: &str| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };

    match path {
        "/api/kernel/auth/syzbot" => match str_field("action").to_ascii_lowercase().as_str() {
            "gcloud" | "sign_in_gcloud" => syzbot_sign_in_gcloud(&kernel.auth_dir),
            "bearer" | "sign_in_bearer" => {
                let email = payload
                    .get("account_email")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                syzbot_sign_in_bearer(&kernel.auth_dir, &str_field("bearer_token"), email)
            }
            "cookie" | "sign_in_cookie" => {
                let email = payload
                    .get("account_email")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                syzbot_sign_in_cookie(&kernel.auth_dir, &str_field("cookie"), email)
            }
            "sign_out" => syzbot_sign_out(&kernel.auth_dir),
            other => anyhow::bail!("unsupported syzbot auth action '{other}'"),
        },
        "/api/kernel/auth/sashiko" => {
            let target = {
                let t = str_field("target");
                if t.is_empty() {
                    "sashiko.dev".to_string()
                } else {
                    t
                }
            };
            match str_field("action").to_ascii_lowercase().as_str() {
                "request_link" => {
                    sashiko_request_link(&target, &kernel.sashiko_local_url, &str_field("email"))
                }
                "verify_link" => sashiko_verify_link(
                    &kernel.auth_dir,
                    &kernel.sashiko_state_dir,
                    &target,
                    &kernel.sashiko_local_url,
                    &str_field("token"),
                ),
                "mint_api_token" => {
                    let mba = payload.get("max_bug_access").and_then(Value::as_str);
                    sashiko_mint_api_token(
                        &kernel.auth_dir,
                        &kernel.sashiko_state_dir,
                        &target,
                        &kernel.sashiko_local_url,
                        mba,
                    )
                }
                "sign_in_token" => sashiko_sign_in_token(
                    &kernel.auth_dir,
                    &kernel.sashiko_state_dir,
                    &target,
                    &kernel.sashiko_local_url,
                    &str_field("token"),
                ),
                "sign_out" => sashiko_sign_out(
                    &kernel.auth_dir,
                    &kernel.sashiko_state_dir,
                    &target,
                    &kernel.sashiko_local_url,
                ),
                other => anyhow::bail!("unsupported sashiko auth action '{other}'"),
            }
        }
        "/api/kernel/sashiko/config" => {
            let opts = SashikoLlmConfigOpts {
                provider: str_field("provider"),
                model: payload
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                base_url: payload
                    .get("base_url")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                effort: payload
                    .get("effort")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                openai_api: payload
                    .get("openai_api")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                concurrency: payload
                    .get("concurrency")
                    .and_then(Value::as_u64)
                    .map(|v| v as usize),
                enable_daemon: payload
                    .get("enable_daemon")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                daemon_port: payload
                    .get("daemon_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(8080) as u16,
                git_repo_path: payload
                    .get("git_repo_path")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            write_sashiko_config(&kernel.config_dir, &opts)
        }
        _ => anyhow::bail!("unsupported kernel POST endpoint"),
    }
}

fn console_auth_token() -> Option<String> {
    std::env::var("NEXUS_CONSOLE_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("MCP_AUTH_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
        })
}

fn bearer_token_ok(req: &HttpRequest, expected: &str) -> bool {
    let Some(auth) = req
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(got) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    if got.len() != expected.len() {
        return false;
    }
    got.as_bytes()
        .iter()
        .zip(expected.as_bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn is_json_content_type(req: &HttpRequest) -> bool {
    let Some(ct) = req
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let media = ct.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

#[allow(clippy::too_many_arguments)]
fn handle_dashboard_request(
    req: HttpRequest,
    db_path: &Path,
    receipts_dir: &Path,
    receipts_cache: &Mutex<ReceiptsCache>,
    knowledge_dir: &Path,
    kernel_dirs: &KernelServeDirs,
    allowed_origins: &[String],
    allowed_hosts: &HashSet<String>,
) -> HttpResponse {
    // Reject DNS-rebinding or HTTP/1.0 requests carrying a missing, non-UTF8, or unknown Host header.
    match extract_host_header(&req) {
        Some(host) if allowed_hosts.contains(&host) => {}
        _ => return with_security_headers(HttpResponse::text(403, "Forbidden host")),
    }

    let origin_check = check_origin(&req, allowed_origins);
    let cors = match origin_check {
        OriginCheck::Allowed(o) => Some(o),
        OriginCheck::None => None,
        OriginCheck::Forbidden => {
            if req.method == Method::OPTIONS || req.uri.starts_with("/api/") {
                return with_security_headers(HttpResponse::text(403, "Forbidden origin"));
            }
            None
        }
    };

    if req.method == Method::OPTIONS {
        let mut resp = with_security_headers(
            HttpResponse::empty(204)
                .with_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
                .with_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization",
                ),
        );
        if let Some(origin) = cors {
            resp = resp
                .with_header("Access-Control-Allow-Origin", origin)
                .with_header("Vary", "Origin");
        }
        return resp;
    }

    let full_url = req.uri.clone();
    let (path, qparams) = parse_query_params(&full_url);

    // Require bearer auth on privileged kernel-intel API routes and pack installer whenever a console/MCP token is configured.
    if (path.starts_with("/api/kernel/") || path == "/api/integrations/install-pack")
        && let Some(expected) = console_auth_token()
        && !bearer_token_ok(&req, &expected)
    {
        return with_security_headers(HttpResponse::text(401, "Unauthorized"));
    }

    if req.method == Method::POST {
        if !is_json_content_type(&req) {
            return with_security_headers(HttpResponse::text(
                415,
                "Unsupported Media Type (expected application/json)",
            ));
        }
        if matches!(
            path,
            "/api/kernel/auth/syzbot" | "/api/kernel/auth/sashiko" | "/api/kernel/sashiko/config"
        ) {
            return match handle_kernel_post(path, &req.body, kernel_dirs) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(400, json!({"error": e.to_string()}), cors),
            };
        }
        if path == "/api/integrations/shannon/import" {
            let res: Result<Value> = (|| {
                let payload: Value = serde_json::from_slice(&req.body)?;
                let filename = payload
                    .get("filename")
                    .and_then(Value::as_str)
                    .unwrap_or("uploaded-report.md");
                let content = payload.get("content").and_then(Value::as_str).unwrap_or("");
                if content.trim().is_empty() {
                    anyhow::bail!("report content must not be empty");
                }
                let mut report = crate::shannon::parse_shannon_text(filename, content)?;
                let _ = crate::shannon::enrich_with_cve_db(&mut report, db_path);
                let sarif = crate::shannon::build_shannon_sarif(&report);
                Ok(json!({ "report": report, "sarif": sarif }))
            })();
            return match res {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(400, json!({"error": e.to_string()}), cors),
            };
        }
        if path == "/api/integrations/install-pack" {
            let res: Result<Value> = (|| {
                let payload: Value = serde_json::from_slice(&req.body)?;
                let id = payload
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let dry_run = payload
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                // Over HTTP, only install bundled local first-party packs (never accept arbitrary host source_dir).
                crate::integrations::install_skill_pack(
                    &kernel_dirs.repo_root,
                    id,
                    None,
                    None,
                    false,
                    dry_run,
                )
            })();
            return match res {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(400, json!({"error": e.to_string()}), cors),
            };
        }
        return with_security_headers(HttpResponse::text(405, "Method Not Allowed"));
    }

    if req.method != Method::GET && req.method != Method::HEAD {
        return with_security_headers(HttpResponse::text(405, "Method Not Allowed"));
    }

    match path {
        "/" | "/index.html" => with_security_headers(HttpResponse::html(200, DASHBOARD_HTML)),
        "/api/stats" => match with_cached_db(db_path, |db| {
            let (c, s) = db.connection()?;
            query_kb_stats(c, s)
        }) {
            Ok(v) => json_response(200, v, cors),
            Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
        },
        "/api/search" => match with_cached_db(db_path, |db| api_search(db, &qparams)) {
            Ok(v) => json_response(200, v, cors),
            Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
        },
        "/api/package" => match with_cached_db(db_path, |db| api_package_check(db, &qparams)) {
            Ok(v) => json_response(200, v, cors),
            Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
        },
        "/api/receipts" => match api_receipts_cached(receipts_dir, receipts_cache) {
            Ok(v) => json_response(200, v, cors),
            Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
        },
        "/api/playbooks" => match api_playbooks(knowledge_dir) {
            Ok(v) => json_response(200, v, cors),
            Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
        },
        "/api/integrations" => {
            match crate::integrations::list_integrations_json(&kernel_dirs.repo_root) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
            }
        }
        "/api/kernel/status" => json_response(
            200,
            kernel_overall_status(
                &kernel_dirs.repo_root,
                &kernel_dirs.config_dir,
                &kernel_dirs.auth_dir,
                &kernel_dirs.sashiko_state_dir,
            ),
            cors,
        ),
        "/api/kernel/syzbot/bugs" => {
            let ns = qparams.get("ns").map(String::as_str).unwrap_or("upstream");
            let view = qparams.get("view").map(String::as_str).unwrap_or("open");
            let sub = qparams.get("subsystem").map(String::as_str).unwrap_or("");
            let q = qparams.get("q").map(String::as_str).unwrap_or("");
            let limit = qparams
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(25);
            match syzbot_live_list_bugs(&kernel_dirs.auth_dir, ns, view, sub, q, limit) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(502, json!({"error": e.to_string()}), cors),
            }
        }
        "/api/kernel/syzbot/bug" => {
            let bug_ref = qparams
                .get("extid")
                .or_else(|| qparams.get("id"))
                .map(String::as_str)
                .unwrap_or("");
            match syzbot_live_get_bug(&kernel_dirs.auth_dir, bug_ref) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(502, json!({"error": e.to_string()}), cors),
            }
        }
        "/api/kernel/sashiko/patchsets" => {
            let target = qparams
                .get("target")
                .map(String::as_str)
                .unwrap_or("sashiko.dev");
            let qp = vec![
                (
                    "page",
                    qparams
                        .get("page")
                        .cloned()
                        .unwrap_or_else(|| "1".to_string()),
                ),
                (
                    "per_page",
                    qparams
                        .get("per_page")
                        .cloned()
                        .unwrap_or_else(|| "20".to_string()),
                ),
                ("q", qparams.get("q").cloned().unwrap_or_default()),
                (
                    "mailing_list",
                    qparams.get("mailing_list").cloned().unwrap_or_default(),
                ),
            ];
            match sashiko_live_fetch(
                &kernel_dirs.auth_dir,
                &kernel_dirs.sashiko_state_dir,
                target,
                &kernel_dirs.sashiko_local_url,
                "/api/patchsets",
                qp,
            ) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(502, json!({"error": e.to_string()}), cors),
            }
        }
        "/api/kernel/sashiko/bugs" => {
            let target = qparams
                .get("target")
                .map(String::as_str)
                .unwrap_or("sashiko.dev");
            let qp = vec![
                (
                    "page",
                    qparams
                        .get("page")
                        .cloned()
                        .unwrap_or_else(|| "1".to_string()),
                ),
                (
                    "per_page",
                    qparams
                        .get("per_page")
                        .cloned()
                        .unwrap_or_else(|| "20".to_string()),
                ),
                ("q", qparams.get("q").cloned().unwrap_or_default()),
                (
                    "subsystem",
                    qparams.get("subsystem").cloned().unwrap_or_default(),
                ),
                (
                    "min_severity",
                    qparams.get("min_severity").cloned().unwrap_or_default(),
                ),
            ];
            match sashiko_live_fetch(
                &kernel_dirs.auth_dir,
                &kernel_dirs.sashiko_state_dir,
                target,
                &kernel_dirs.sashiko_local_url,
                "/api/bugs",
                qp,
            ) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(502, json!({"error": e.to_string()}), cors),
            }
        }
        p if p.starts_with("/api/cve/") => {
            let cid = percent_decode(p.trim_start_matches("/api/cve/"));
            match with_cached_db(db_path, |db| {
                let (c, s) = db.connection()?;
                query_cve_details(c, s, &cid)
            }) {
                Ok(v) => json_response(200, v, cors),
                Err(e) => json_response(500, json!({"error": e.to_string()}), cors),
            }
        }
        _ => with_security_headers(HttpResponse::text(404, "Not Found")),
    }
}

fn filter_valid_origins(allowed_origins: Vec<String>) -> Vec<String> {
    allowed_origins
        .into_iter()
        .filter(|o| HeaderValue::from_str(o).is_ok())
        .collect()
}

#[cfg(test)]
pub fn spawn_dashboard(
    bind_addr: &str,
    db_path: PathBuf,
    receipts_dir: PathBuf,
    knowledge_dir: PathBuf,
    allowed_origins: Vec<String>,
) -> Result<RunningServer> {
    let base = receipts_dir
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let kernel_dirs = KernelServeDirs {
        repo_root: base.clone(),
        config_dir: base.join("config"),
        auth_dir: base.join("auth"),
        sashiko_state_dir: base.join("sashiko"),
        sashiko_local_url: "http://127.0.0.1:8080".to_string(),
    };
    spawn_dashboard_with_kernel(
        bind_addr,
        db_path,
        receipts_dir,
        knowledge_dir,
        kernel_dirs,
        allowed_origins,
    )
}

#[cfg(test)]
pub fn spawn_dashboard_with_kernel(
    bind_addr: &str,
    db_path: PathBuf,
    receipts_dir: PathBuf,
    knowledge_dir: PathBuf,
    kernel_dirs: KernelServeDirs,
    allowed_origins: Vec<String>,
) -> Result<RunningServer> {
    let origins = Arc::new(filter_valid_origins(allowed_origins));
    let hosts = Arc::new(build_allowed_hosts(&origins));
    let db_path = Arc::new(db_path);
    let receipts_dir = Arc::new(receipts_dir);
    let receipts_cache = Arc::new(Mutex::new(ReceiptsCache::default()));
    let knowledge_dir = Arc::new(knowledge_dir);
    let kernel_dirs = Arc::new(kernel_dirs);

    spawn_http_server(bind_addr, ServerConfig::default(), move |req| {
        handle_dashboard_request(
            req,
            &db_path,
            &receipts_dir,
            &receipts_cache,
            &knowledge_dir,
            &kernel_dirs,
            &origins,
            &hosts,
        )
    })
}

fn is_loopback_bind_host(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub fn cmd_serve(
    host: &str,
    port: u16,
    db_path: PathBuf,
    receipts_dir: PathBuf,
    knowledge_dir: PathBuf,
    kernel_dirs: KernelServeDirs,
    cors_origins: Vec<String>,
) -> Result<()> {
    if !is_loopback_bind_host(host) && console_auth_token().is_none() {
        anyhow::bail!(
            "refusing to bind nexus-sync serve on non-loopback host '{host}' without NEXUS_CONSOLE_TOKEN or MCP_AUTH_TOKEN"
        );
    }
    let _ = open_readonly(&db_path)?;
    let addr = format!("{host}:{port}");
    let mut origins = if cors_origins.is_empty() {
        default_cors_origins()
    } else {
        cors_origins
    };
    // If bound to an explicit non-wildcard host (e.g. a LAN IP), allow same-origin console access.
    if host != "0.0.0.0" && host != "::" {
        let self_origin = format!("http://{host}:{port}");
        if !origins.iter().any(|o| o.eq_ignore_ascii_case(&self_origin)) {
            origins.push(self_origin);
        }
    }
    let origins = Arc::new(filter_valid_origins(origins));
    let hosts = Arc::new(build_allowed_hosts(&origins));
    let db_path = Arc::new(db_path);
    let receipts_dir = Arc::new(receipts_dir);
    let receipts_cache = Arc::new(Mutex::new(ReceiptsCache::default()));
    let knowledge_dir = Arc::new(knowledge_dir);
    let kernel_dirs = Arc::new(kernel_dirs);

    eprintln!("[+] ARTEX-Nexus Web Console listening on http://{addr}");
    serve_http_blocking(&addr, ServerConfig::default(), move |req| {
        handle_dashboard_request(
            req,
            &db_path,
            &receipts_dir,
            &receipts_cache,
            &knowledge_dir,
            &kernel_dirs,
            &origins,
            &hosts,
        )
    })
}
