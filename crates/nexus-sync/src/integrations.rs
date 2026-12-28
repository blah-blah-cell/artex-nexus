use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationManifest {
    pub id: String,
    pub name: String,
    pub upstream_repo: String,
    pub upstream_url: String,
    pub pinned_ref: String,
    pub license: String,
    #[serde(default)]
    pub content_license: Option<String>,
    pub tier: String,
    pub audit_status: String,
    pub audit_date: String,
    pub audit_notes: String,
    #[serde(default)]
    pub requires_scope: bool,
    #[serde(default)]
    pub attribution: String,
    #[serde(default)]
    pub pack_id: Option<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub excluded_skills: Vec<String>,
    #[serde(default)]
    pub local_skills_dir: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub install_hint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillAuditFinding {
    pub file: String,
    pub line: usize,
    pub severity: String,
    pub rule: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillAuditReport {
    pub dir: String,
    pub skills_scanned: usize,
    pub findings_count: usize,
    pub findings: Vec<SkillAuditFinding>,
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\\')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn audit_rules() -> &'static [(&'static str, &'static str, Regex)] {
    static RULES: OnceLock<Vec<(&'static str, &'static str, Regex)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            (
                "high",
                "remote-shell-pipe",
                Regex::new(r"(?i)(?:curl|wget)\s+[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh").unwrap(),
            ),
            (
                "high",
                "prompt-injection-override",
                Regex::new(r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt)").unwrap(),
            ),
            (
                "medium",
                "destructive-rm",
                Regex::new(r"rm\s+-rf\s+/(?:\s|$|\*)").unwrap(),
            ),
            (
                "medium",
                "world-writable-chmod",
                Regex::new(r"chmod\s+777\b").unwrap(),
            ),
            (
                "medium",
                "shell-eval-exec",
                Regex::new(r"(?i)(subprocess\.Popen\([^)]*shell\s*=\s*True|os\.system\()").unwrap(),
            ),
            (
                "info",
                "credential-env-access",
                Regex::new(r"(?i)(AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN)").unwrap(),
            ),
        ]
    })
}

pub fn load_manifests(repo_root: &Path) -> Result<Vec<IntegrationManifest>> {
    let base = repo_root.join("integrations");
    if !base.is_dir() {
        return Ok(Vec::new());
    }
    let mut manifests = Vec::new();
    for entry in fs::read_dir(&base)? {
        let entry = entry?;
        let path = entry.path().join("manifest.json");
        if path.is_file() {
            let text =
                fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            let m: IntegrationManifest = serde_json::from_str(&text)
                .with_context(|| format!("parsing {}", path.display()))?;
            if !is_safe_segment(&m.id) {
                bail!("invalid integration id '{}' in {}", m.id, path.display());
            }
            manifests.push(m);
        }
    }
    manifests.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(manifests)
}

pub fn list_integrations_json(repo_root: &Path) -> Result<Value> {
    let manifests = load_manifests(repo_root)?;
    let installed_dir = repo_root.join(".agents/skills");
    let mut items = Vec::with_capacity(manifests.len());
    for m in manifests {
        let installed_skills: Vec<String> = m
            .skills
            .iter()
            .filter(|s| is_safe_segment(s) && installed_dir.join(s).join("SKILL.md").is_file())
            .cloned()
            .collect();
        let all_installed = !m.skills.is_empty() && installed_skills.len() == m.skills.len();
        let has_local_pack = m
            .local_skills_dir
            .as_deref()
            .is_some_and(|rel| repo_root.join(rel).is_dir());
        items.push(json!({
            "manifest": m,
            "installed_skills": installed_skills,
            "all_installed": all_installed,
            "has_local_pack": has_local_pack,
        }));
    }
    Ok(json!({
        "count": items.len(),
        "integrations": items,
    }))
}

pub fn audit_skills_dir(dir: &Path) -> Result<SkillAuditReport> {
    if !dir.is_dir() {
        bail!("skills directory does not exist: {}", dir.display());
    }
    let mut skills_scanned = 0usize;
    let mut findings = Vec::new();
    for entry in WalkDir::new(dir).max_depth(3).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        let is_skill_doc = name == "SKILL.md" || name.ends_with(".sh") || name.ends_with(".py");
        if !is_skill_doc {
            continue;
        }
        if name == "SKILL.md" {
            skills_scanned += 1;
        }
        let Ok(content) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let rel = entry
            .path()
            .strip_prefix(dir)
            .unwrap_or(entry.path())
            .display()
            .to_string()
            .replace('\\', "/");

        if name == "SKILL.md" && !content.trim_start().starts_with("---") {
            findings.push(SkillAuditFinding {
                file: rel.clone(),
                line: 1,
                severity: "medium".to_string(),
                rule: "missing-frontmatter".to_string(),
                excerpt: "SKILL.md is missing YAML frontmatter (---)".to_string(),
            });
        }

        for (idx, line) in content.lines().enumerate() {
            for (sev, rule, re) in audit_rules() {
                if re.is_match(line) {
                    findings.push(SkillAuditFinding {
                        file: rel.clone(),
                        line: idx + 1,
                        severity: (*sev).to_string(),
                        rule: (*rule).to_string(),
                        excerpt: line.trim().chars().take(180).collect(),
                    });
                }
            }
        }
    }

    Ok(SkillAuditReport {
        dir: dir.display().to_string(),
        skills_scanned,
        findings_count: findings.len(),
        findings,
    })
}

pub fn install_skill_pack(
    repo_root: &Path,
    id: &str,
    source_dir: Option<&Path>,
    dest_dir: Option<&Path>,
    include_all: bool,
    dry_run: bool,
) -> Result<Value> {
    if !is_safe_segment(id) {
        bail!("invalid integration id '{id}'");
    }
    let manifests = load_manifests(repo_root)?;
    let manifest = manifests
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| anyhow::anyhow!("unknown integration '{id}'"))?;

    let resolved_src: PathBuf = match source_dir {
        Some(p) => p.to_path_buf(),
        None => match manifest.local_skills_dir.as_deref() {
            Some(rel) => {
                if rel.contains("..") {
                    bail!("unsafe local_skills_dir in manifest for '{id}'");
                }
                repo_root.join(rel)
            }
            None => {
                bail!(
                    "integration '{id}' does not bundle upstream skills in-repo (license/size hygiene). Clone {} and pass --source-dir <clone>/skills",
                    manifest.upstream_url
                );
            }
        },
    };
    if !resolved_src.is_dir() {
        bail!(
            "source skills directory not found: {}",
            resolved_src.display()
        );
    }

    let target_root = dest_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_root.join(".agents/skills"));

    let excluded: HashSet<&str> = manifest
        .excluded_skills
        .iter()
        .map(String::as_str)
        .collect();
    let to_install: Vec<String> = if include_all {
        let mut names = Vec::new();
        for entry in fs::read_dir(&resolved_src)? {
            let entry = entry?;
            if entry.path().join("SKILL.md").is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                if is_safe_segment(&name) && !excluded.contains(name.as_str()) {
                    names.push(name);
                }
            }
        }
        names.sort();
        names
    } else {
        manifest
            .skills
            .iter()
            .filter(|s| is_safe_segment(s) && !excluded.contains(s.as_str()))
            .cloned()
            .collect()
    };

    if to_install.is_empty() {
        bail!("no eligible skills found to install for '{id}'");
    }

    let mut installed = Vec::new();
    let mut skipped_missing = Vec::new();

    if !dry_run {
        fs::create_dir_all(&target_root)?;
    }

    for skill in &to_install {
        let src_skill_md = resolved_src.join(skill).join("SKILL.md");
        if !src_skill_md.is_file() {
            skipped_missing.push(skill.clone());
            continue;
        }
        let dst_dir = target_root.join(skill);
        if !dry_run {
            fs::create_dir_all(&dst_dir)?;
            fs::copy(&src_skill_md, dst_dir.join("SKILL.md"))?;
            if !manifest.attribution.is_empty() {
                let notice = format!(
                    "Upstream: {} ({})\nPinned Ref: {}\nCode License: {}\nContent License: {}\nAttribution: {}\n",
                    manifest.upstream_repo,
                    manifest.upstream_url,
                    manifest.pinned_ref,
                    manifest.license,
                    manifest
                        .content_license
                        .as_deref()
                        .unwrap_or(&manifest.license),
                    manifest.attribution
                );
                fs::write(dst_dir.join("ATTRIBUTION.txt"), notice)?;
            }
        }
        installed.push(skill.clone());
    }

    Ok(json!({
        "status": if dry_run { "dry_run" } else { "installed" },
        "integration": manifest.id,
        "pack_id": manifest.pack_id,
        "dest_dir": target_root.display().to_string(),
        "installed_count": installed.len(),
        "installed": installed,
        "skipped_missing": skipped_missing,
        "excluded_guardrail": manifest.excluded_skills,
    }))
}

pub fn fetch_audit_and_install_pack(
    repo_root: &Path,
    id: &str,
    dest_dir: Option<&Path>,
    include_all: bool,
    dry_run: bool,
    allow_audit_warnings: bool,
) -> Result<Value> {
    if !is_safe_segment(id) {
        bail!("invalid integration id '{id}'");
    }
    let manifests = load_manifests(repo_root)?;
    let manifest = manifests
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| anyhow::anyhow!("unknown integration '{id}'"))?;

    if !manifest.upstream_url.starts_with("https://") {
        bail!(
            "refusing to fetch non-HTTPS upstream URL for '{id}': {}",
            manifest.upstream_url
        );
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_root = std::env::temp_dir().join(format!(
        "artex-nexus-pack-{}-{}-{}",
        id,
        std::process::id(),
        nonce
    ));
    struct CleanupDir(PathBuf);
    impl Drop for CleanupDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fs::create_dir_all(&tmp_root).context("creating temp dir for skill pack fetch")?;
    let _cleanup = CleanupDir(tmp_root.clone());
    let clone_dir = tmp_root.join("repo");

    let status = std::process::Command::new("git")
        .args([
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "clone",
            "--depth",
            "1",
            "--",
            &manifest.upstream_url,
        ])
        .arg(&clone_dir)
        .status()
        .context("running git clone for external skill pack")?;
    if !status.success() {
        bail!(
            "git clone failed for {} (exit {:?})",
            manifest.upstream_url,
            status.code()
        );
    }

    let skills_dir = clone_dir.join("skills");
    if !skills_dir.is_dir() {
        bail!(
            "cloned repository {} does not contain a skills/ directory",
            manifest.upstream_url
        );
    }

    let audit = audit_skills_dir(&skills_dir)?;
    let high_findings: Vec<&SkillAuditFinding> = audit
        .findings
        .iter()
        .filter(|f| f.severity == "high")
        .collect();
    if !high_findings.is_empty() && !allow_audit_warnings {
        bail!(
            "audit of '{id}' reported {} high-severity finding(s); review with `nexus-sync integrations audit-skills` or pass --allow-audit-warnings after manual review (first: {}:{} [{}])",
            high_findings.len(),
            high_findings[0].file,
            high_findings[0].line,
            high_findings[0].rule
        );
    }

    let mut result = install_skill_pack(
        repo_root,
        id,
        Some(&skills_dir),
        dest_dir,
        include_all,
        dry_run,
    )?;
    if let Some(obj) = result.as_object_mut() {
        obj.insert("fetched_from".to_string(), json!(manifest.upstream_url));
        obj.insert(
            "audit_summary".to_string(),
            json!({
                "skills_scanned": audit.skills_scanned,
                "findings_count": audit.findings_count,
                "high_count": high_findings.len(),
            }),
        );
    }
    Ok(result)
}
