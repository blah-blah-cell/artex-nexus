use anyhow::{Context, Result, bail};
use nexus_common::open_readonly;
use regex::Regex;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShannonFinding {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub section: String,
    pub status: String,
    pub location: String,
    pub cwes: Vec<String>,
    pub cves: Vec<String>,
    pub overview: String,
    pub remediation: String,
    pub exploited_blocks_stripped: usize,
    pub secrets_redacted: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_kb_cves: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShannonImportReport {
    pub source: String,
    pub format: String,
    pub target: Option<String>,
    pub assessment_date: Option<String>,
    pub total_findings: usize,
    pub skipped_blocked_findings: usize,
    pub total_exploit_blocks_stripped: usize,
    pub total_secrets_redacted: usize,
    pub findings: Vec<ShannonFinding>,
}

fn heading_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^###\s+([A-Z][A-Z0-9_-]*-\d+)\s*:\s*(.+)$").unwrap())
}

fn cve_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)CVE-\d{4}-\d{4,}").unwrap())
}

fn cwe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)CWE-\d+").unwrap())
}

fn field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[-*]\s*\*\*([^*:]+):?\*\*:?\s*(.*)$").unwrap())
}

fn secret_patterns() -> &'static [(&'static Regex, &'static str)] {
    static STATIC_PATS: OnceLock<Vec<(&'static Regex, &'static str)>> = OnceLock::new();
    STATIC_PATS.get_or_init(|| {
        let specs = [
            (
                r"(?i)(Authorization\s*:\s*(?:Bearer|Token)\s+)[A-Za-z0-9\-._~+/]+=*",
                "${1}[REDACTED]",
            ),
            (
                r"(?i)(Authorization\s*:\s*Basic\s+)[A-Za-z0-9+/]+=*",
                "${1}[REDACTED]",
            ),
            (
                r"(?i)((?:Set-)?Cookie\s*:\s*)[^\r\n]+",
                "${1}[REDACTED]",
            ),
            (
                r"(?i)(X-API-Key\s*:\s*)[^\r\n\s]+",
                "${1}[REDACTED]",
            ),
            (
                r"(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|client[_-]?secret)\s*[:=]\s*)['\x22]?[^\s,'\x22;]+['\x22]?",
                "${1}[REDACTED]",
            ),
            (
                r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+",
                "[REDACTED_JWT]",
            ),
            (
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                "[REDACTED_PRIVATE_KEY]",
            ),
            (
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
                "[REDACTED_GH_TOKEN]",
            ),
            (
                r"\bsk_(?:live|test)_[A-Za-z0-9_-]{8,}\b",
                "[REDACTED_API_KEY]",
            ),
        ];
        specs
            .into_iter()
            .map(|(pat, rep)| {
                let re: &'static Regex = Box::leak(Box::new(Regex::new(pat).unwrap()));
                (re, rep)
            })
            .collect()
    })
}

pub fn redact_sensitive_text(input: &str) -> (String, usize) {
    let mut out = input.to_string();
    let mut total = 0usize;
    for (re, replacement) in secret_patterns() {
        let count = re.find_iter(&out).count();
        if count > 0 {
            total += count;
            out = re.replace_all(&out, *replacement).into_owned();
        }
    }
    (out, total)
}

pub fn strip_fenced_blocks(input: &str) -> (String, usize) {
    let mut out = Vec::new();
    let mut in_fence = false;
    let mut stripped = 0usize;
    for line in input.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            if !in_fence {
                in_fence = true;
                stripped += 1;
                out.push("[raw evidence/code block omitted by read-only importer]".to_string());
            } else {
                in_fence = false;
            }
            continue;
        }
        if !in_fence {
            out.push(line.to_string());
        }
    }
    (out.join("\n"), stripped)
}

fn normalize_severity(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.contains("CRIT") {
        "CRITICAL".to_string()
    } else if upper.contains("HIGH") {
        "HIGH".to_string()
    } else if upper.contains("MED") {
        "MEDIUM".to_string()
    } else if upper.contains("LOW") {
        "LOW".to_string()
    } else if upper.contains("INFO") {
        "INFO".to_string()
    } else {
        "UNKNOWN".to_string()
    }
}

fn extract_ids(re: &Regex, text: &str) -> Vec<String> {
    let set: BTreeSet<String> = re
        .find_iter(text)
        .map(|m| m.as_str().to_ascii_uppercase())
        .collect();
    set.into_iter().collect()
}

fn should_skip_section(section: &str) -> bool {
    let s = section.to_ascii_lowercase();
    s.contains("validation blocked")
        || s.contains("false positive")
        || s.starts_with("recommendations")
        || s.starts_with("conclusion")
        || s.starts_with("next steps")
        || s.starts_with("additional analysis")
}

fn finalize_finding(
    id: String,
    title: String,
    section: String,
    fields: &HashMap<String, String>,
    raw_body: &str,
) -> ShannonFinding {
    let (body_no_blocks, stripped_blocks) = strip_fenced_blocks(raw_body);
    let (clean_body, body_redacted) = redact_sensitive_text(&body_no_blocks);
    let (clean_title, title_redacted) = redact_sensitive_text(title.trim());

    let get_field = |keys: &[&str]| -> String {
        for k in keys {
            if let Some(v) = fields.get(*k)
                && !v.trim().is_empty()
            {
                return v.trim().to_string();
            }
        }
        String::new()
    };

    let (clean_loc, loc_redacted) =
        redact_sensitive_text(&get_field(&["vulnerable location", "location", "endpoint"]));
    let (clean_overview, ov_redacted) =
        redact_sensitive_text(&get_field(&["overview", "description", "summary"]));
    let (clean_remediation, rem_redacted) =
        redact_sensitive_text(&get_field(&["remediation", "recommendation", "fix"]));

    let severity = normalize_severity(&get_field(&["severity", "cvss severity"]));
    let combined = format!("{title} {clean_loc} {clean_overview} {clean_body}");
    let cwes = extract_ids(cwe_re(), &combined);
    let cves = extract_ids(cve_re(), &combined);

    let overview = if !clean_overview.is_empty() {
        clean_overview
    } else {
        clean_body
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim().starts_with("- **"))
            .take(4)
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(600)
            .collect()
    };

    ShannonFinding {
        id,
        title: clean_title,
        severity,
        section,
        status: "imported_unverified".to_string(),
        location: clean_loc.trim_matches('`').to_string(),
        cwes,
        cves,
        overview,
        remediation: clean_remediation,
        exploited_blocks_stripped: stripped_blocks,
        secrets_redacted: body_redacted
            + title_redacted
            + loc_redacted
            + ov_redacted
            + rem_redacted,
        matched_kb_cves: Vec::new(),
    }
}

pub fn parse_shannon_markdown(source: &str, text: &str) -> ShannonImportReport {
    let mut target: Option<String> = None;
    let mut assessment_date: Option<String> = None;
    let mut current_section = String::new();
    let mut findings = Vec::new();
    let mut skipped_blocked = 0usize;

    let mut cur_id: Option<String> = None;
    let mut cur_title = String::new();
    let mut cur_section = String::new();
    let mut cur_fields: HashMap<String, String> = HashMap::new();
    let mut cur_body = Vec::new();

    let flush = |cur_id: &mut Option<String>,
                 cur_title: &mut String,
                 cur_section: &mut String,
                 cur_fields: &mut HashMap<String, String>,
                 cur_body: &mut Vec<String>,
                 findings: &mut Vec<ShannonFinding>,
                 skipped_blocked: &mut usize| {
        if let Some(id) = cur_id.take() {
            if should_skip_section(cur_section) {
                *skipped_blocked += 1;
            } else {
                findings.push(finalize_finding(
                    id,
                    std::mem::take(cur_title),
                    std::mem::take(cur_section),
                    cur_fields,
                    &cur_body.join("\n"),
                ));
            }
            cur_fields.clear();
            cur_body.clear();
            cur_title.clear();
            cur_section.clear();
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if cur_id.is_none() {
            if let Some(t) = trimmed
                .strip_prefix("Target:")
                .or_else(|| trimmed.strip_prefix("Target URL:"))
            {
                let v = t.trim();
                if !v.is_empty() {
                    target = Some(redact_sensitive_text(v).0);
                }
            } else if let Some(d) = trimmed
                .strip_prefix("Date:")
                .or_else(|| trimmed.strip_prefix("Assessment Date:"))
            {
                let v = d.trim();
                if !v.is_empty() {
                    assessment_date = Some(v.to_string());
                }
            }
        }

        if let Some(sec) = trimmed.strip_prefix("## ") {
            flush(
                &mut cur_id,
                &mut cur_title,
                &mut cur_section,
                &mut cur_fields,
                &mut cur_body,
                &mut findings,
                &mut skipped_blocked,
            );
            current_section = sec.trim().to_string();
            continue;
        }

        if let Some(caps) = heading_re().captures(trimmed) {
            flush(
                &mut cur_id,
                &mut cur_title,
                &mut cur_section,
                &mut cur_fields,
                &mut cur_body,
                &mut findings,
                &mut skipped_blocked,
            );
            cur_id = Some(caps[1].to_string());
            cur_title = caps[2].trim().to_string();
            cur_section = current_section.clone();
            continue;
        }

        if cur_id.is_some() {
            if let Some(caps) = field_re().captures(trimmed) {
                let key = caps[1].trim().trim_end_matches(':').to_ascii_lowercase();
                let val = caps[2].trim().to_string();
                cur_fields.insert(key, val);
            }
            cur_body.push(line.to_string());
        }
    }

    flush(
        &mut cur_id,
        &mut cur_title,
        &mut cur_section,
        &mut cur_fields,
        &mut cur_body,
        &mut findings,
        &mut skipped_blocked,
    );

    let total_exploit_blocks_stripped = findings.iter().map(|f| f.exploited_blocks_stripped).sum();
    let total_secrets_redacted = findings.iter().map(|f| f.secrets_redacted).sum();
    let total_findings = findings.len();

    ShannonImportReport {
        source: source.to_string(),
        format: "shannon-markdown".to_string(),
        target,
        assessment_date,
        total_findings,
        skipped_blocked_findings: skipped_blocked,
        total_exploit_blocks_stripped,
        total_secrets_redacted,
        findings,
    }
}

pub fn parse_shannon_sarif(source: &str, val: &Value) -> Result<ShannonImportReport> {
    let runs = val
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("invalid SARIF: missing 'runs' array"))?;

    let mut target: Option<String> = None;
    let mut findings = Vec::new();

    for run in runs {
        if target.is_none()
            && let Some(auto_id) = run
                .get("automationDetails")
                .and_then(|a| a.get("id"))
                .and_then(Value::as_str)
            && !auto_id.trim().is_empty()
        {
            target = Some(redact_sensitive_text(auto_id.trim()).0);
        }

        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };

        for (idx, res) in results.iter().enumerate() {
            let rule_id = res
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("shannon/miscellaneous");
            let id = format!(
                "{}-{:02}",
                rule_id
                    .rsplit('/')
                    .next()
                    .unwrap_or("SHN")
                    .to_ascii_uppercase(),
                idx + 1
            );
            let level = res
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("warning");
            let severity = match level.to_ascii_lowercase().as_str() {
                "error" => "HIGH",
                "warning" => "MEDIUM",
                "note" => "LOW",
                _ => "UNKNOWN",
            };

            let msg_text = res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("Untitled SARIF Finding");
            let msg_md = res
                .get("message")
                .and_then(|m| m.get("markdown"))
                .and_then(Value::as_str)
                .unwrap_or(msg_text);

            let title = msg_text
                .split('.')
                .next()
                .unwrap_or(msg_text)
                .trim()
                .chars()
                .take(160)
                .collect::<String>();

            let mut location = String::new();
            let mut loc_notes = Vec::new();
            if let Some(locs) = res.get("locations").and_then(Value::as_array)
                && let Some(first) = locs.first()
            {
                if let Some(uri) = first
                    .get("physicalLocation")
                    .and_then(|p| p.get("artifactLocation"))
                    .and_then(|a| a.get("uri"))
                    .and_then(Value::as_str)
                {
                    let line = first
                        .get("physicalLocation")
                        .and_then(|p| p.get("region"))
                        .and_then(|r| r.get("startLine"))
                        .and_then(Value::as_u64);
                    location = match line {
                        Some(ln) => format!("{uri}:{ln}"),
                        None => uri.to_string(),
                    };
                }
                if let Some(note) = first
                    .get("message")
                    .and_then(|m| m.get("text"))
                    .and_then(Value::as_str)
                {
                    loc_notes.push(note);
                }
            }
            if location.is_empty()
                && let Some(wr) = res.get("webRequest")
            {
                let method = wr.get("method").and_then(Value::as_str).unwrap_or("");
                let tgt = wr.get("target").and_then(Value::as_str).unwrap_or("");
                if !tgt.is_empty() {
                    location = format!("{method} {tgt}").trim().to_string();
                }
            }

            let mut fields = HashMap::new();
            fields.insert("severity".to_string(), severity.to_string());
            fields.insert("location".to_string(), location);
            fields.insert("overview".to_string(), msg_text.to_string());

            let extra = loc_notes.join(" ");
            let body = format!("{msg_md}\n{extra}");
            findings.push(finalize_finding(
                id,
                title,
                format!("SARIF ({rule_id})"),
                &fields,
                &body,
            ));
        }
    }

    let total_exploit_blocks_stripped = findings.iter().map(|f| f.exploited_blocks_stripped).sum();
    let total_secrets_redacted = findings.iter().map(|f| f.secrets_redacted).sum();
    let total_findings = findings.len();

    Ok(ShannonImportReport {
        source: source.to_string(),
        format: "shannon-sarif".to_string(),
        target,
        assessment_date: None,
        total_findings,
        skipped_blocked_findings: 0,
        total_exploit_blocks_stripped,
        total_secrets_redacted,
        findings,
    })
}

pub fn parse_shannon_json(source: &str, text: &str) -> Result<ShannonImportReport> {
    let val: Value = serde_json::from_str(text).context("parsing Shannon JSON report")?;
    if val.get("runs").is_some_and(Value::is_array) {
        return parse_shannon_sarif(source, &val);
    }
    let target = val
        .get("target")
        .or_else(|| val.get("target_url"))
        .and_then(Value::as_str)
        .map(|s| redact_sensitive_text(s).0);
    let assessment_date = val
        .get("assessment_date")
        .or_else(|| val.get("date"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let items: &[Value] = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val.get("findings").and_then(Value::as_array) {
        arr.as_slice()
    } else if let Some(arr) = val.get("vulnerabilities").and_then(Value::as_array) {
        arr.as_slice()
    } else {
        bail!("unsupported Shannon JSON structure: expected array or object with 'findings'");
    };

    let mut findings = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let id = item
            .get("finding_id")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("SHN-{:02}", idx + 1));
        let raw_title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("Untitled Finding");
        let raw_loc = item
            .get("vulnerable_location")
            .or_else(|| item.get("location"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_ov = item
            .get("overview")
            .or_else(|| item.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_rem = item
            .get("remediation")
            .or_else(|| item.get("recommendation"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_ev = item.get("evidence").and_then(Value::as_str).unwrap_or("");
        let raw_sev = item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN");

        let mut fields = HashMap::new();
        fields.insert("severity".to_string(), raw_sev.to_string());
        fields.insert("location".to_string(), raw_loc.to_string());
        fields.insert("overview".to_string(), raw_ov.to_string());
        fields.insert("remediation".to_string(), raw_rem.to_string());

        let extra_cwe = item.get("cwe").and_then(Value::as_str).unwrap_or("");
        let extra_cve = item.get("cve").and_then(Value::as_str).unwrap_or("");
        let combined_body = format!("{raw_ev}\n{extra_cwe} {extra_cve}");
        findings.push(finalize_finding(
            id,
            raw_title.to_string(),
            "JSON Findings".to_string(),
            &fields,
            &combined_body,
        ));
    }

    let total_exploit_blocks_stripped = findings.iter().map(|f| f.exploited_blocks_stripped).sum();
    let total_secrets_redacted = findings.iter().map(|f| f.secrets_redacted).sum();
    let total_findings = findings.len();

    Ok(ShannonImportReport {
        source: source.to_string(),
        format: "shannon-json".to_string(),
        target,
        assessment_date,
        total_findings,
        skipped_blocked_findings: 0,
        total_exploit_blocks_stripped,
        total_secrets_redacted,
        findings,
    })
}

pub fn parse_shannon_text(source: &str, text: &str) -> Result<ShannonImportReport> {
    if text.len() > MAX_REPORT_BYTES {
        bail!(
            "Shannon report exceeds {} byte safety cap",
            MAX_REPORT_BYTES
        );
    }
    let trimmed = text.trim_start();
    let lower = source.to_ascii_lowercase();
    if lower.ends_with(".json")
        || lower.ends_with(".sarif")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        parse_shannon_json(source, text)
    } else {
        Ok(parse_shannon_markdown(source, text))
    }
}

pub fn enrich_with_cve_db(report: &mut ShannonImportReport, db_path: &Path) -> Result<()> {
    if !db_path.is_file() {
        return Ok(());
    }
    let conn: Connection = open_readonly(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT cve_id, cvss_score, cvss_severity, is_kev, epss_score, title FROM cves WHERE cve_id = ?1",
    )?;
    for f in &mut report.findings {
        for cid in &f.cves {
            let row = stmt.query_row([cid], |r| {
                Ok(json!({
                    "cve_id": r.get::<_, String>(0)?,
                    "cvss_score": r.get::<_, Option<f64>>(1)?,
                    "cvss_severity": r.get::<_, String>(2)?,
                    "is_kev": r.get::<_, i32>(3)? == 1,
                    "epss_score": r.get::<_, Option<f64>>(4)?,
                    "title": r.get::<_, String>(5)?,
                }))
            });
            if let Ok(obj) = row {
                f.matched_kb_cves.push(obj);
            }
        }
    }
    Ok(())
}

pub fn build_shannon_sarif(report: &ShannonImportReport) -> Value {
    let rules: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "shortDescription": { "text": f.title },
                "properties": {
                    "severity": f.severity,
                    "cwes": f.cwes,
                    "cves": f.cves,
                }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity.as_str() {
                "CRITICAL" | "HIGH" => "error",
                "MEDIUM" => "warning",
                _ => "note",
            };
            json!({
                "ruleId": f.id,
                "level": level,
                "message": {
                    "text": format!("{} — {} (status: imported_unverified)", f.title, f.overview)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": if f.location.is_empty() { &report.source } else { &f.location }
                        }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ARTEX-Nexus Shannon Importer (Read-Only)",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

pub fn render_shannon_markdown(report: &ShannonImportReport) -> String {
    let mut out = format!(
        "# Sanitized Shannon Import\n\n- **Source**: `{}`\n- **Target**: `{}`\n- **Findings**: {} (skipped blocked: {}, exploit blocks stripped: {}, secrets redacted: {})\n\n",
        report.source,
        report.target.as_deref().unwrap_or("unspecified"),
        report.total_findings,
        report.skipped_blocked_findings,
        report.total_exploit_blocks_stripped,
        report.total_secrets_redacted
    );
    for f in &report.findings {
        out.push_str(&format!(
            "## {} [{}] — {}\n- **Status**: `{}`\n- **Location**: `{}`\n- **CWE**: {}\n- **CVE**: {}\n- **Overview**: {}\n",
            f.id,
            f.severity,
            f.title,
            f.status,
            f.location,
            if f.cwes.is_empty() { "none".to_string() } else { f.cwes.join(", ") },
            if f.cves.is_empty() { "none".to_string() } else { f.cves.join(", ") },
            f.overview
        ));
        if !f.remediation.is_empty() {
            out.push_str(&format!("- **Remediation**: {}\n", f.remediation));
        }
        out.push('\n');
    }
    out
}

pub fn cmd_import_shannon(
    input: &Path,
    db: Option<&Path>,
    sarif_out: Option<&Path>,
    as_markdown: bool,
) -> Result<()> {
    let target_file = if input.is_dir() {
        let preferred = input.join("comprehensive_security_assessment_report.md");
        if preferred.is_file() {
            preferred
        } else {
            let mut sarif_match = None;
            if let Ok(entries) = fs::read_dir(input) {
                let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                paths.sort();
                for p in paths {
                    let name = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if p.is_file() && (name.ends_with(".sarif") || name.ends_with(".sarif.json")) {
                        sarif_match = Some(p);
                        break;
                    }
                }
            }
            if let Some(p) = sarif_match {
                p
            } else {
                bail!(
                    "directory {} does not contain comprehensive_security_assessment_report.md or a *.sarif report; pass a specific .md, .json, or .sarif file",
                    input.display()
                );
            }
        }
    } else {
        input.to_path_buf()
    };

    let meta = fs::metadata(&target_file)
        .with_context(|| format!("reading metadata for {}", target_file.display()))?;
    if meta.len() > MAX_REPORT_BYTES as u64 {
        bail!(
            "Shannon report {} exceeds {} byte safety cap",
            target_file.display(),
            MAX_REPORT_BYTES
        );
    }
    let text = fs::read_to_string(&target_file)
        .with_context(|| format!("reading Shannon report {}", target_file.display()))?;
    let mut report = parse_shannon_text(&target_file.display().to_string(), &text)?;
    if let Some(db_path) = db {
        enrich_with_cve_db(&mut report, db_path)?;
    }

    if let Some(sarif_path) = sarif_out {
        let sarif = build_shannon_sarif(&report);
        fs::write(sarif_path, serde_json::to_string_pretty(&sarif)?)
            .with_context(|| format!("writing SARIF report to {}", sarif_path.display()))?;
        eprintln!(
            "[+] Wrote sanitized SARIF 2.1.0 report to {}",
            sarif_path.display()
        );
    }

    if as_markdown {
        print!("{}", render_shannon_markdown(&report));
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

pub fn parse_nuclei_jsonl(source: &str, text: &str) -> Result<ShannonImportReport> {
    if text.len() > MAX_REPORT_BYTES {
        bail!("Nuclei report exceeds {} byte safety cap", MAX_REPORT_BYTES);
    }
    let mut findings = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let item: Value = serde_json::from_str(line)
            .with_context(|| format!("parsing Nuclei JSONL line {}", idx + 1))?;
        let template_id = item
            .get("template-id")
            .or_else(|| item.get("templateID"))
            .and_then(Value::as_str)
            .unwrap_or("nuclei-finding");
        let info = item.get("info").unwrap_or(&Value::Null);
        let title = info
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(template_id);
        let severity = info
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN");
        let location = item
            .get("matched-at")
            .or_else(|| item.get("host"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let description = info
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let remediation = info
            .get("remediation")
            .and_then(Value::as_str)
            .unwrap_or("");

        let mut extra_ids = Vec::new();
        if let Some(cls) = info.get("classification") {
            for key in ["cve-id", "cwe-id"] {
                if let Some(val) = cls.get(key) {
                    if let Some(s) = val.as_str() {
                        extra_ids.push(s.to_string());
                    } else if let Some(arr) = val.as_array() {
                        for entry in arr {
                            if let Some(s) = entry.as_str() {
                                extra_ids.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }

        let mut fields = HashMap::new();
        fields.insert("severity".to_string(), severity.to_string());
        fields.insert("location".to_string(), location.to_string());
        fields.insert("overview".to_string(), description.to_string());
        fields.insert("remediation".to_string(), remediation.to_string());

        let body = format!("{description}\n{}", extra_ids.join(" "));
        findings.push(finalize_finding(
            format!("{}-{}", template_id.to_ascii_uppercase(), idx + 1),
            title.to_string(),
            "Nuclei JSONL".to_string(),
            &fields,
            &body,
        ));
    }

    let total_exploit_blocks_stripped = findings.iter().map(|f| f.exploited_blocks_stripped).sum();
    let total_secrets_redacted = findings.iter().map(|f| f.secrets_redacted).sum();
    let total_findings = findings.len();

    Ok(ShannonImportReport {
        source: source.to_string(),
        format: "nuclei-jsonl".to_string(),
        target: None,
        assessment_date: None,
        total_findings,
        skipped_blocked_findings: 0,
        total_exploit_blocks_stripped,
        total_secrets_redacted,
        findings,
    })
}

pub fn cmd_import_sarif(
    input: &Path,
    db: Option<&Path>,
    sarif_out: Option<&Path>,
    as_markdown: bool,
) -> Result<()> {
    let meta =
        fs::metadata(input).with_context(|| format!("reading metadata for {}", input.display()))?;
    if meta.len() > MAX_REPORT_BYTES as u64 {
        bail!(
            "SARIF report {} exceeds {} byte safety cap",
            input.display(),
            MAX_REPORT_BYTES
        );
    }
    let text = fs::read_to_string(input)
        .with_context(|| format!("reading SARIF report {}", input.display()))?;
    let val: Value = serde_json::from_str(&text)
        .with_context(|| format!("parsing SARIF JSON {}", input.display()))?;
    let mut report = parse_shannon_sarif(&input.display().to_string(), &val)?;
    report.format = "sarif-2.1.0".to_string();
    if let Some(db_path) = db {
        enrich_with_cve_db(&mut report, db_path)?;
    }
    if let Some(sarif_path) = sarif_out {
        let sarif = build_shannon_sarif(&report);
        fs::write(sarif_path, serde_json::to_string_pretty(&sarif)?)
            .with_context(|| format!("writing SARIF report to {}", sarif_path.display()))?;
        eprintln!(
            "[+] Wrote sanitized SARIF 2.1.0 report to {}",
            sarif_path.display()
        );
    }
    if as_markdown {
        print!("{}", render_shannon_markdown(&report));
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

pub fn cmd_import_nuclei(
    input: &Path,
    db: Option<&Path>,
    sarif_out: Option<&Path>,
    as_markdown: bool,
) -> Result<()> {
    let meta =
        fs::metadata(input).with_context(|| format!("reading metadata for {}", input.display()))?;
    if meta.len() > MAX_REPORT_BYTES as u64 {
        bail!(
            "Nuclei report {} exceeds {} byte safety cap",
            input.display(),
            MAX_REPORT_BYTES
        );
    }
    let text = fs::read_to_string(input)
        .with_context(|| format!("reading Nuclei report {}", input.display()))?;
    let mut report = parse_nuclei_jsonl(&input.display().to_string(), &text)?;
    if let Some(db_path) = db {
        enrich_with_cve_db(&mut report, db_path)?;
    }
    if let Some(sarif_path) = sarif_out {
        let sarif = build_shannon_sarif(&report);
        fs::write(sarif_path, serde_json::to_string_pretty(&sarif)?)
            .with_context(|| format!("writing SARIF report to {}", sarif_path.display()))?;
        eprintln!(
            "[+] Wrote sanitized SARIF 2.1.0 report to {}",
            sarif_path.display()
        );
    }
    if as_markdown {
        print!("{}", render_shannon_markdown(&report));
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}
