use crate::{fetch, ingest, kernel_intel};
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum)]
pub enum McpServerKind {
    #[value(name = "cve-intel-mcp", alias = "cve")]
    CveIntel,
    #[value(name = "patch-diff-mcp", alias = "patch")]
    PatchDiff,
    #[value(name = "scope-guard-mcp", alias = "scope")]
    ScopeGuard,
    #[value(name = "attack-surface-mcp", alias = "surface")]
    AttackSurface,
    #[value(name = "kernel-intel-mcp", alias = "kernel")]
    KernelIntel,
}

impl McpServerKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::CveIntel => "cve-intel-mcp",
            Self::PatchDiff => "patch-diff-mcp",
            Self::ScopeGuard => "scope-guard-mcp",
            Self::AttackSurface => "attack-surface-mcp",
            Self::KernelIntel => "kernel-intel-mcp",
        }
    }

    pub fn repo_rel_path(self) -> &'static str {
        match self {
            Self::CveIntel => "target/release/cve-intel-mcp",
            Self::PatchDiff => "go/bin/patch-diff-mcp",
            Self::ScopeGuard => "go/bin/scope-guard-mcp",
            Self::AttackSurface => "go/bin/attack-surface-mcp",
            Self::KernelIntel => "go/bin/kernel-intel-mcp",
        }
    }

    pub fn parse_token(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cve" | "cve-intel" | "cve-intel-mcp" => Ok(Self::CveIntel),
            "patch" | "patch-diff" | "patch-diff-mcp" => Ok(Self::PatchDiff),
            "scope" | "scope-guard" | "scope-guard-mcp" => Ok(Self::ScopeGuard),
            "surface" | "attack-surface" | "attack-surface-mcp" => Ok(Self::AttackSurface),
            "kernel" | "kernel-intel" | "kernel-intel-mcp" => Ok(Self::KernelIntel),
            other => bail!(
                "unknown MCP server '{other}'; expected cve, patch, scope, surface, or kernel"
            ),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum OnboardProfile {
    /// All 5 MCP servers (35 tools): CVE, patch-diff, scope-guard, attack-surface, kernel-intel
    Full,
    /// Web/API/AppSec core (4 servers, 21 tools): CVE, patch-diff, scope-guard, attack-surface
    #[value(alias = "web-app", alias = "appsec")]
    Core,
    /// Kernel & systems research (4 servers, 31 tools): kernel-intel, CVE, patch-diff, scope-guard
    Kernel,
    /// Minimal offline CVE + scope ledger (2 servers, 15 tools)
    Minimal,
}

impl OnboardProfile {
    pub fn servers(self) -> Vec<McpServerKind> {
        match self {
            Self::Full => vec![
                McpServerKind::CveIntel,
                McpServerKind::PatchDiff,
                McpServerKind::ScopeGuard,
                McpServerKind::AttackSurface,
                McpServerKind::KernelIntel,
            ],
            Self::Core => vec![
                McpServerKind::CveIntel,
                McpServerKind::PatchDiff,
                McpServerKind::ScopeGuard,
                McpServerKind::AttackSurface,
            ],
            Self::Kernel => vec![
                McpServerKind::CveIntel,
                McpServerKind::PatchDiff,
                McpServerKind::ScopeGuard,
                McpServerKind::KernelIntel,
            ],
            Self::Minimal => vec![McpServerKind::CveIntel, McpServerKind::ScopeGuard],
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, ValueEnum)]
pub enum OnboardClient {
    #[value(alias = "agy")]
    Antigravity,
    #[value(name = "claude-desktop", alias = "claude")]
    ClaudeDesktop,
    #[value(name = "claude-code")]
    ClaudeCode,
    Cursor,
    Zcode,
    Freebuff,
    None,
}

impl OnboardClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::ClaudeDesktop => "claude-desktop",
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Zcode => "zcode",
            Self::Freebuff => "freebuff",
            Self::None => "none",
        }
    }

    pub fn parse_token(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "claude-desktop" | "claude" => Ok(Self::ClaudeDesktop),
            "claude-code" | "claudecode" => Ok(Self::ClaudeCode),
            "cursor" => Ok(Self::Cursor),
            "zcode" => Ok(Self::Zcode),
            "freebuff" => Ok(Self::Freebuff),
            "none" | "print" | "skip" => Ok(Self::None),
            other => bail!(
                "unknown client '{other}'; expected antigravity, claude-desktop, claude-code, cursor, zcode, freebuff, or none"
            ),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum DbSetupMode {
    /// Download full nightly Medium+ CVE/OSV/KEV/writeups SQLite DB (SHA-256 verified)
    Full,
    /// Build a fast starter DB from live CISA KEV + FIRST EPSS (~5s)
    Kev,
    /// Skip CVE DB setup for now
    Skip,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ClaudeCodeScope {
    /// Write to ~/.claude.json (available in all projects)
    User,
    /// Write to <workspace>/.mcp.json (project-local)
    Project,
}

pub struct OnboardOptions {
    pub install_dir: PathBuf,
    pub workspace_dir: Option<PathBuf>,
    pub profile: OnboardProfile,
    pub servers: Vec<McpServerKind>,
    pub clients: Vec<OnboardClient>,
    pub claude_code_scope: ClaudeCodeScope,
    pub db_mode: DbSetupMode,
    pub force_db: bool,
    pub db_repo: String,
    pub db_tag: String,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub global_skills: bool,
    pub init_scope: bool,
    pub yes: bool,
    pub dry_run: bool,
    pub json_output: bool,
}

fn clean_abs_path(p: &Path) -> PathBuf {
    let abs = fs::canonicalize(p).unwrap_or_else(|_| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        }
    });
    let s = abs.to_string_lossy();
    PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
}

/// Resolve an MCP server binary path supporting:
/// 1. Self-contained release layout (`<install_dir>/bin/<name>`)
/// 2. Flat unpacked archive (`<install_dir>/<name>`)
/// 3. Source checkout layout (`<install_dir>/target/release/...` or `go/bin/...`)
/// 4. Sibling of the currently running `nexus-sync` binary
pub fn resolve_mcp_binary(install_root: &Path, server: McpServerKind) -> PathBuf {
    let root = clean_abs_path(install_root);
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let bin_name = format!("{}{ext}", server.name());

    let in_bin = root.join("bin").join(&bin_name);
    if in_bin.is_file() {
        return in_bin;
    }
    let in_root = root.join(&bin_name);
    if in_root.is_file() {
        return in_root;
    }
    let in_repo = root.join(format!("{}{ext}", server.repo_rel_path()));
    if in_repo.is_file() {
        return in_repo;
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let sibling = exe_dir.join(&bin_name);
        if sibling.is_file() {
            return clean_abs_path(&sibling);
        }
    }
    if root.join("bin").is_dir() {
        in_bin
    } else {
        in_repo
    }
}

pub fn build_mcp_servers_map(
    install_root: &Path,
    workspace_dir: &Path,
    selected: &[McpServerKind],
) -> Map<String, Value> {
    let root = clean_abs_path(install_root);
    let ws = clean_abs_path(workspace_dir);
    let db_path = root.join("data").join("cve_kb_med_plus.sqlite");
    let cfg_dir = root.join("config");
    let state_dir = root.join("data").join("receipts");
    let auth_dir = root.join("data").join("auth");

    let mut out = Map::new();
    for &srv in selected {
        let bin = resolve_mcp_binary(&root, srv);
        let entry = match srv {
            McpServerKind::CveIntel => json!({
                "command": bin,
                "args": ["--transport", "stdio", "--db-path", db_path]
            }),
            McpServerKind::PatchDiff => json!({
                "command": bin,
                "args": ["--transport", "stdio"]
            }),
            McpServerKind::ScopeGuard => json!({
                "command": bin,
                "args": ["--transport", "stdio", "--config-dir", cfg_dir, "--state-dir", state_dir]
            }),
            McpServerKind::AttackSurface => json!({
                "command": bin,
                "args": ["--transport", "stdio", "--workspace-dir", ws]
            }),
            McpServerKind::KernelIntel => json!({
                "command": bin,
                "args": [
                    "--transport", "stdio",
                    "--config-dir", cfg_dir,
                    "--auth-dir", auth_dir,
                    "--workspace-dir", ws,
                    "--repo-root", root
                ]
            }),
        };
        out.insert(srv.name().to_string(), entry);
    }
    out
}

pub fn build_zcode_servers_map(
    install_root: &Path,
    workspace_dir: &Path,
    selected: &[McpServerKind],
) -> Map<String, Value> {
    let base = build_mcp_servers_map(install_root, workspace_dir, selected);
    let mut out = Map::new();
    for (name, val) in base {
        let mut obj = val.as_object().cloned().unwrap_or_default();
        obj.insert("type".to_string(), json!("stdio"));
        obj.insert("timeoutMs".to_string(), json!(30000));
        out.insert(name, Value::Object(obj));
    }
    out
}

pub fn detect_installed_clients(home: &Path) -> Vec<OnboardClient> {
    let mut found = Vec::new();
    if home.join(".gemini").is_dir() {
        found.push(OnboardClient::Antigravity);
    }
    if claude_desktop_config_path(home)
        .parent()
        .is_some_and(Path::is_dir)
    {
        found.push(OnboardClient::ClaudeDesktop);
    }
    if home.join(".claude").is_dir() || home.join(".claude.json").is_file() {
        found.push(OnboardClient::ClaudeCode);
    }
    if home.join(".cursor").is_dir() {
        found.push(OnboardClient::Cursor);
    }
    if home.join(".zcode").is_dir() {
        found.push(OnboardClient::Zcode);
    }
    if home.join(".freebuff").is_dir() {
        found.push(OnboardClient::Freebuff);
    }
    found
}

fn claude_desktop_config_path(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    } else if cfg!(windows) {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("AppData/Roaming"))
            .join("Claude/claude_desktop_config.json")
    } else {
        home.join(".config/Claude/claude_desktop_config.json")
    }
}

pub fn client_config_paths(
    client: OnboardClient,
    home: &Path,
    workspace: &Path,
    claude_code_scope: ClaudeCodeScope,
) -> Vec<PathBuf> {
    match client {
        OnboardClient::Antigravity => vec![
            home.join(".gemini/antigravity/mcp_config.json"),
            home.join(".gemini/config/mcp_config.json"),
        ],
        OnboardClient::ClaudeDesktop => vec![claude_desktop_config_path(home)],
        OnboardClient::ClaudeCode => match claude_code_scope {
            ClaudeCodeScope::User => vec![home.join(".claude.json")],
            ClaudeCodeScope::Project => vec![workspace.join(".mcp.json")],
        },
        OnboardClient::Cursor => vec![home.join(".cursor/mcp.json")],
        OnboardClient::Zcode => vec![home.join(".zcode/mcp_config.json")],
        OnboardClient::Freebuff => vec![home.join(".freebuff/mcp.json")],
        OnboardClient::None => Vec::new(),
    }
}

pub fn merge_client_config(
    path: &Path,
    client: OnboardClient,
    std_servers: &Map<String, Value>,
    zcode_servers: &Map<String, Value>,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut doc: Value = if path.is_file() {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed reading {}", path.display()))?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if !doc.is_object() {
        doc = json!({});
    }

    if client == OnboardClient::Zcode {
        let root_obj = doc.as_object_mut().expect("object");
        let mcp_val = root_obj
            .entry("mcp".to_string())
            .or_insert_with(|| json!({}));
        if !mcp_val.is_object() {
            *mcp_val = json!({});
        }
        let mcp_obj = mcp_val.as_object_mut().expect("object");
        let srv_val = mcp_obj
            .entry("servers".to_string())
            .or_insert_with(|| json!({}));
        if !srv_val.is_object() {
            *srv_val = json!({});
        }
        if let Some(dst) = srv_val.as_object_mut() {
            for (k, v) in zcode_servers {
                dst.insert(k.clone(), v.clone());
            }
        }
    } else {
        let root_obj = doc.as_object_mut().expect("object");
        let mcp_val = root_obj
            .entry("mcpServers".to_string())
            .or_insert_with(|| json!({}));
        if !mcp_val.is_object() {
            *mcp_val = json!({});
        }
        if let Some(dst) = mcp_val.as_object_mut() {
            for (k, v) in std_servers {
                dst.insert(k.clone(), v.clone());
            }
        }
    }

    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(&doc)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn prompt_line(label: &str, default_val: &str) -> Result<String> {
    if default_val.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default_val}]: ");
    }
    io::stdout().flush()?;
    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line)?;
    if read == 0 {
        return Ok(default_val.to_string());
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default_val.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "Y/n" } else { "y/N" };
    let ans = prompt_line(&format!("{label} ({hint})"), "")?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    match ans.to_ascii_lowercase().as_str() {
        "y" | "yes" | "true" | "1" => Ok(true),
        "n" | "no" | "false" | "0" => Ok(false),
        _ => Ok(default_yes),
    }
}

fn run_interactive_wizard(opts: &mut OnboardOptions, home: Option<&Path>) -> Result<()> {
    println!("\n=== ARTEX-Nexus Onboarding ===");
    println!(
        "Install directory: {}\n",
        clean_abs_path(&opts.install_dir).display()
    );

    // 1. Server profile
    println!("1) Select MCP server profile:");
    println!(
        "   [1] full     - All 5 servers (35 tools: CVE, patch-diff, scope-guard, attack-surface, kernel-intel)"
    );
    println!(
        "   [2] core     - Web/API/AppSec (4 servers, 21 tools: CVE, patch-diff, scope-guard, attack-surface)"
    );
    println!(
        "   [3] kernel   - Kernel & systems research (4 servers, 31 tools: kernel-intel, CVE, patch-diff, scope-guard)"
    );
    println!("   [4] minimal  - Offline CVE KB + scope ledger (2 servers, 15 tools)");
    println!(
        "   [5] custom   - Pick exact servers (comma-separated: cve,patch,scope,surface,kernel)"
    );
    let p_choice = prompt_line("Profile", "1")?;
    match p_choice.to_ascii_lowercase().as_str() {
        "1" | "full" => {
            opts.profile = OnboardProfile::Full;
            opts.servers.clear();
        }
        "2" | "core" | "web-app" => {
            opts.profile = OnboardProfile::Core;
            opts.servers.clear();
        }
        "3" | "kernel" => {
            opts.profile = OnboardProfile::Kernel;
            opts.servers.clear();
        }
        "4" | "minimal" => {
            opts.profile = OnboardProfile::Minimal;
            opts.servers.clear();
        }
        "5" | "custom" => {
            let raw = prompt_line(
                "Enter comma-separated servers (cve,patch,scope,surface,kernel)",
                "cve,patch,scope,surface,kernel",
            )?;
            let mut parsed = Vec::new();
            for tok in raw.split(',').filter(|s| !s.trim().is_empty()) {
                parsed.push(McpServerKind::parse_token(tok)?);
            }
            if parsed.is_empty() {
                bail!("at least one MCP server must be selected");
            }
            opts.servers = parsed;
        }
        other => {
            bail!("unrecognized profile selection '{other}'");
        }
    }

    // 2. AI clients
    let detected = home.map(detect_installed_clients).unwrap_or_default();
    let default_clients = if !opts.clients.is_empty() {
        opts.clients
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",")
    } else if !detected.is_empty() {
        detected
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",")
    } else {
        "antigravity".to_string()
    };
    println!("\n2) AI client(s) to wire automatically:");
    println!("   Options: antigravity, claude-desktop, claude-code, cursor, zcode, freebuff, none");
    if !detected.is_empty() {
        let names: Vec<&str> = detected.iter().map(|c| c.as_str()).collect();
        println!("   Detected on this machine: {}", names.join(", "));
    }
    let c_raw = prompt_line("Clients (comma-separated)", &default_clients)?;
    opts.clients.clear();
    for tok in c_raw.split(',').filter(|s| !s.trim().is_empty()) {
        opts.clients.push(OnboardClient::parse_token(tok)?);
    }
    if opts.clients.contains(&OnboardClient::Antigravity) {
        opts.global_skills = prompt_yes_no(
            "   Install ARTEX-Nexus skills globally into ~/.gemini/skills/?",
            true,
        )?;
    }

    // 3. CVE database
    println!("\n3) Offline CVE/OSV/writeups database:");
    println!("   [1] full - Download nightly Medium+ SQLite DB (~230k CVEs, SHA-256 verified)");
    println!("   [2] kev  - Build fast starter DB from live CISA KEV + FIRST EPSS (~5s)");
    println!("   [3] skip - Skip DB setup for now");
    let db_choice = prompt_line("Database mode", "1")?;
    opts.db_mode = match db_choice.to_ascii_lowercase().as_str() {
        "1" | "full" => DbSetupMode::Full,
        "2" | "kev" => DbSetupMode::Kev,
        "3" | "skip" => DbSetupMode::Skip,
        other => bail!("unrecognized DB mode '{other}'"),
    };

    // 4. Workspace + scope
    let default_ws = opts
        .workspace_dir
        .clone()
        .unwrap_or_else(|| opts.install_dir.join("workspace"));
    let ws_str = prompt_line(
        "\n4) Confined workspace directory (for attack-surface-mcp & kernel-intel-mcp)",
        &default_ws.display().to_string(),
    )?;
    opts.workspace_dir = Some(PathBuf::from(ws_str));
    opts.init_scope = prompt_yes_no(
        "   Create starter config/scope.yaml if not already present?",
        true,
    )?;

    // 5. Sashiko LLM provider (if kernel-intel-mcp selected)
    let active_servers = if opts.servers.is_empty() {
        opts.profile.servers()
    } else {
        opts.servers.clone()
    };
    if active_servers.contains(&McpServerKind::KernelIntel) {
        println!(
            "\n5) Local Sashiko LLM provider (config/sashiko.toml; API keys stay in env vars):"
        );
        println!(
            "   Options: agy-cli (Antigravity), gemini, claude, claude-cli, openai, openai-compatible, ollama, skip"
        );
        let default_prov = opts.provider.as_deref().unwrap_or("agy-cli");
        let prov = prompt_line("Provider", default_prov)?;
        if prov.eq_ignore_ascii_case("skip") || prov.eq_ignore_ascii_case("none") {
            opts.provider = Some("skip".to_string());
        } else {
            opts.provider = Some(prov.clone());
            if prov.eq_ignore_ascii_case("openai-compatible") && opts.base_url.is_none() {
                let bu = prompt_line(
                    "   OpenAI-compatible base URL (e.g. http://127.0.0.1:11434/v1)",
                    "",
                )?;
                if !bu.is_empty() {
                    opts.base_url = Some(bu);
                }
            }
            if opts.model.is_none() {
                let m = prompt_line("   Model override (blank = provider default)", "")?;
                if !m.is_empty() {
                    opts.model = Some(m);
                }
            }
        }
    }

    println!();
    Ok(())
}

pub fn run_onboard(mut opts: OnboardOptions) -> Result<Value> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map(PathBuf::from)
        .ok();

    if !opts.yes && io::stdin().is_terminal() {
        run_interactive_wizard(&mut opts, home.as_deref())?;
    }

    run_onboard_with_home(opts, home.as_deref())
}

pub fn run_onboard_with_home(opts: OnboardOptions, home: Option<&Path>) -> Result<Value> {
    let install_root = clean_abs_path(&opts.install_dir);
    let workspace_dir = opts
        .workspace_dir
        .clone()
        .map(|p| {
            if p.is_absolute() {
                p
            } else {
                install_root.join(p)
            }
        })
        .unwrap_or_else(|| install_root.join("workspace"));

    // Resolve final server set (deduplicated, deterministic order).
    let selected_set: BTreeSet<McpServerKind> = if opts.servers.is_empty() {
        opts.profile.servers().into_iter().collect()
    } else {
        opts.servers.iter().copied().collect()
    };
    let selected: Vec<McpServerKind> = selected_set.into_iter().collect();

    // Resolve final client set.
    let clients: Vec<OnboardClient> = if opts.clients.is_empty() {
        let detected = home.map(detect_installed_clients).unwrap_or_default();
        if detected.is_empty() {
            vec![OnboardClient::Antigravity]
        } else {
            detected
        }
    } else {
        opts.clients.clone()
    };

    let data_dir = install_root.join("data");
    let receipts_dir = data_dir.join("receipts");
    let auth_dir = data_dir.join("auth");
    let sashiko_dir = data_dir.join("sashiko");
    let config_dir = install_root.join("config");
    let db_path = data_dir.join("cve_kb_med_plus.sqlite");

    if !opts.dry_run {
        for d in [
            &install_root,
            &data_dir,
            &receipts_dir,
            &auth_dir,
            &sashiko_dir,
            &config_dir,
            &workspace_dir,
        ] {
            fs::create_dir_all(d)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&auth_dir, fs::Permissions::from_mode(0o700));
        }
    }

    // Optional starter scope policy.
    let scope_path = config_dir.join("scope.yaml");
    let mut scope_created = false;
    if opts.init_scope && !scope_path.is_file() && !opts.dry_run {
        let example = config_dir.join("scope.example.yaml");
        if example.is_file() {
            fs::copy(&example, &scope_path)?;
        } else {
            fs::write(
                &scope_path,
                "program: local-authorized-lab\nnotes: Replace with your authorized scope before testing any live target.\nin_scope:\n  - \"127.0.0.1\"\n  - \"localhost\"\nout_of_scope:\n  - \"prod.example.com\"\n",
            )?;
        }
        scope_created = true;
    }

    // CVE database setup.
    let db_status = if opts.dry_run {
        json!({"mode": format!("{:?}", opts.db_mode).to_lowercase(), "status": "dry_run", "path": db_path})
    } else {
        match opts.db_mode {
            DbSetupMode::Skip => {
                json!({"mode": "skip", "status": "skipped", "path": db_path, "exists": db_path.is_file()})
            }
            DbSetupMode::Full => {
                if db_path.is_file() && !opts.force_db {
                    json!({"mode": "full", "status": "existing", "path": db_path})
                } else {
                    fetch::cmd_fetch(
                        &opts.db_repo,
                        &opts.db_tag,
                        &db_path,
                        opts.force_db,
                        false,
                        None,
                    )?;
                    json!({"mode": "full", "status": "downloaded", "path": db_path})
                }
            }
            DbSetupMode::Kev => {
                if db_path.is_file() && !opts.force_db {
                    json!({"mode": "kev", "status": "existing", "path": db_path})
                } else {
                    let sources_path = config_dir.join("sources.json");
                    ingest::cmd_seed_kev(
                        &db_path,
                        sources_path.exists().then_some(sources_path.as_path()),
                    )?;
                    json!({"mode": "kev", "status": "seeded", "path": db_path})
                }
            }
        }
    };

    // Sashiko LLM provider config (if kernel-intel-mcp enabled or explicitly provided).
    let sashiko_cfg = {
        let effective_provider = match opts.provider.as_deref() {
            Some(p) if p.eq_ignore_ascii_case("skip") || p.eq_ignore_ascii_case("none") => None,
            Some(p) if !p.trim().is_empty() => Some(p.trim().to_string()),
            _ if selected.contains(&McpServerKind::KernelIntel) => Some("agy-cli".to_string()),
            _ => None,
        };
        if let Some(prov) = effective_provider {
            let cfg_opts = kernel_intel::SashikoLlmConfigOpts {
                provider: prov,
                model: opts.model.clone(),
                base_url: opts.base_url.clone(),
                effort: None,
                openai_api: None,
                concurrency: None,
                enable_daemon: false,
                daemon_port: 8080,
                git_repo_path: None,
            };
            if opts.dry_run {
                let (_, summary) = kernel_intel::render_sashiko_toml(&cfg_opts)?;
                Some(summary)
            } else {
                Some(kernel_intel::write_sashiko_config(&config_dir, &cfg_opts)?)
            }
        } else {
            None
        }
    };

    // Build MCP configs and merge into selected clients.
    let std_servers = build_mcp_servers_map(&install_root, &workspace_dir, &selected);
    let zcode_servers = build_zcode_servers_map(&install_root, &workspace_dir, &selected);

    let mut written_configs: Vec<Value> = Vec::new();
    let mut global_skills_installed: Vec<String> = Vec::new();

    for &client in &clients {
        if client == OnboardClient::None {
            continue;
        }
        let Some(home_dir) = home else {
            bail!(
                "HOME / USERPROFILE not set; cannot locate config directory for {}",
                client.as_str()
            );
        };
        for target_path in
            client_config_paths(client, home_dir, &workspace_dir, opts.claude_code_scope)
        {
            if !opts.dry_run {
                merge_client_config(&target_path, client, &std_servers, &zcode_servers)?;
            }
            written_configs.push(json!({
                "client": client.as_str(),
                "path": target_path.display().to_string(),
                "written": !opts.dry_run,
            }));
        }
        if client == OnboardClient::Antigravity && opts.global_skills && !opts.dry_run {
            let installed =
                kernel_intel::install_global_antigravity_skills(&install_root, home_dir)?;
            global_skills_installed = installed;
        }
    }

    // Check binary availability so the user immediately knows if all selected MCP binaries exist.
    let mut binaries_found = Vec::new();
    let mut binaries_missing = Vec::new();
    for &srv in &selected {
        let p = resolve_mcp_binary(&install_root, srv);
        if p.is_file() {
            binaries_found.push(json!({"server": srv.name(), "path": p.display().to_string()}));
        } else {
            binaries_missing
                .push(json!({"server": srv.name(), "expected_path": p.display().to_string()}));
        }
    }

    let summary = json!({
        "status": "ok",
        "dry_run": opts.dry_run,
        "install_dir": install_root.display().to_string(),
        "workspace_dir": workspace_dir.display().to_string(),
        "profile": format!("{:?}", opts.profile).to_lowercase(),
        "servers": selected.iter().map(|s| s.name()).collect::<Vec<_>>(),
        "clients": clients.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        "mcp_configs": written_configs,
        "global_skills_installed": global_skills_installed,
        "scope_policy": {
            "path": scope_path.display().to_string(),
            "created": scope_created,
            "exists": scope_path.is_file()
        },
        "database": db_status,
        "sashiko_config": sashiko_cfg,
        "binaries_found": binaries_found,
        "binaries_missing": binaries_missing,
        "mcpServers": Value::Object(std_servers),
    });

    if opts.json_output {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        print_human_summary(&summary, &install_root);
    }

    Ok(summary)
}

fn print_human_summary(summary: &Value, install_root: &Path) {
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let sync_cmd = if install_root
        .join("bin")
        .join(format!("nexus-sync{ext}"))
        .is_file()
    {
        install_root.join("bin").join(format!("nexus-sync{ext}"))
    } else {
        install_root
            .join("target/release")
            .join(format!("nexus-sync{ext}"))
    };

    println!(
        "[+] ARTEX-Nexus onboarding complete{}",
        if summary["dry_run"].as_bool().unwrap_or(false) {
            " (dry-run)"
        } else {
            ""
        }
    );
    println!(
        "    Install dir : {}",
        summary["install_dir"].as_str().unwrap_or("")
    );
    println!(
        "    Workspace   : {}",
        summary["workspace_dir"].as_str().unwrap_or("")
    );
    if let Some(srvs) = summary["servers"].as_array() {
        let names: Vec<&str> = srvs.iter().filter_map(Value::as_str).collect();
        println!("    MCP servers : {}", names.join(", "));
    }
    if let Some(cfgs) = summary["mcp_configs"].as_array() {
        if cfgs.is_empty() {
            println!(
                "    Client cfg  : none (print-only; run `nexus-sync init-mcp --client <name>`)"
            );
        } else {
            for c in cfgs {
                println!(
                    "    Client cfg  : {} -> {}",
                    c["client"].as_str().unwrap_or(""),
                    c["path"].as_str().unwrap_or("")
                );
            }
        }
    }
    if let Some(skills) = summary["global_skills_installed"].as_array()
        && !skills.is_empty()
    {
        println!(
            "    Skills      : {} installed into ~/.gemini/skills/",
            skills.len()
        );
    }
    println!(
        "    CVE DB      : {} ({})",
        summary["database"]["status"].as_str().unwrap_or(""),
        summary["database"]["path"].as_str().unwrap_or("")
    );
    if let Some(missing) = summary["binaries_missing"].as_array()
        && !missing.is_empty()
    {
        println!(
            "    [!] Missing binaries ({}): build via `make build` or install a prebuilt release",
            missing.len()
        );
    }
    println!("\nNext steps:");
    println!("  - Restart your AI client to pick up the wired MCP servers");
    println!(
        "  - Edit your authorized targets in: {}",
        summary["scope_policy"]["path"]
            .as_str()
            .unwrap_or("config/scope.yaml")
    );
    println!(
        "  - Launch local web console:        {} serve --host 127.0.0.1 --port 8088",
        sync_cmd.display()
    );
    println!(
        "  - Verify CVE DB health:            {} doctor --db {}",
        sync_cmd.display(),
        summary["database"]["path"]
            .as_str()
            .unwrap_or("data/cve_kb_med_plus.sqlite")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolve_mcp_binary_prefers_release_bin_then_flat_then_repo() {
        let dir = tempdir().unwrap();
        let ext = if cfg!(windows) { ".exe" } else { "" };

        // 1. Source checkout fallback when nothing exists yet.
        let p0 = resolve_mcp_binary(dir.path(), McpServerKind::CveIntel);
        assert!(p0.ends_with(format!("target/release/cve-intel-mcp{ext}")));

        // 2. Repo layout found.
        fs::create_dir_all(dir.path().join("target/release")).unwrap();
        fs::write(
            dir.path()
                .join(format!("target/release/cve-intel-mcp{ext}")),
            b"",
        )
        .unwrap();
        let p1 = resolve_mcp_binary(dir.path(), McpServerKind::CveIntel);
        assert!(p1.ends_with(format!("target/release/cve-intel-mcp{ext}")));

        // 3. Release bin/ layout takes priority over repo layout.
        fs::create_dir_all(dir.path().join("bin")).unwrap();
        fs::write(dir.path().join(format!("bin/cve-intel-mcp{ext}")), b"").unwrap();
        let p2 = resolve_mcp_binary(dir.path(), McpServerKind::CveIntel);
        assert!(p2.ends_with(format!("bin/cve-intel-mcp{ext}")));
    }

    #[test]
    fn merge_client_config_preserves_existing_servers_and_supports_zcode() {
        let dir = tempdir().unwrap();
        let std_cfg = dir.path().join("mcp_config.json");
        fs::write(
            &std_cfg,
            json!({
                "theme": "dark",
                "mcpServers": {
                    "existing-tool": {"command": "/usr/bin/existing"}
                }
            })
            .to_string(),
        )
        .unwrap();

        let std_srvs = build_mcp_servers_map(
            dir.path(),
            &dir.path().join("ws"),
            &OnboardProfile::Minimal.servers(),
        );
        let zcode_srvs = build_zcode_servers_map(
            dir.path(),
            &dir.path().join("ws"),
            &OnboardProfile::Minimal.servers(),
        );

        merge_client_config(&std_cfg, OnboardClient::Cursor, &std_srvs, &zcode_srvs).unwrap();
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&std_cfg).unwrap()).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert!(parsed["mcpServers"]["existing-tool"].is_object());
        assert!(parsed["mcpServers"]["cve-intel-mcp"].is_object());
        assert!(parsed["mcpServers"]["scope-guard-mcp"].is_object());
        assert!(parsed["mcpServers"]["kernel-intel-mcp"].is_null());

        let zcode_cfg = dir.path().join("zcode.json");
        merge_client_config(&zcode_cfg, OnboardClient::Zcode, &std_srvs, &zcode_srvs).unwrap();
        let zparsed: Value =
            serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert_eq!(zparsed["mcp"]["servers"]["cve-intel-mcp"]["type"], "stdio");
        assert_eq!(
            zparsed["mcp"]["servers"]["cve-intel-mcp"]["timeoutMs"],
            30000
        );
    }

    #[test]
    fn run_onboard_non_interactive_custom_profile_wires_multiple_clients() {
        let install = tempdir().unwrap();
        let home = tempdir().unwrap();
        let ext = if cfg!(windows) { ".exe" } else { "" };

        // Simulate a self-contained single release directory.
        fs::create_dir_all(install.path().join("bin")).unwrap();
        for srv in OnboardProfile::Full.servers() {
            fs::write(
                install
                    .path()
                    .join("bin")
                    .join(format!("{}{ext}", srv.name())),
                b"",
            )
            .unwrap();
        }
        fs::create_dir_all(install.path().join(".agents/skills/demo-skill")).unwrap();
        fs::write(
            install.path().join(".agents/skills/demo-skill/SKILL.md"),
            "# Demo",
        )
        .unwrap();

        let out = run_onboard_with_home(
            OnboardOptions {
                install_dir: install.path().to_path_buf(),
                workspace_dir: None,
                profile: OnboardProfile::Kernel,
                servers: Vec::new(),
                clients: vec![
                    OnboardClient::Antigravity,
                    OnboardClient::Cursor,
                    OnboardClient::Zcode,
                ],
                claude_code_scope: ClaudeCodeScope::User,
                db_mode: DbSetupMode::Skip,
                force_db: false,
                db_repo: "blah-blah-cell/artex-nexus".to_string(),
                db_tag: "cve-db-latest".to_string(),
                provider: Some("ollama".to_string()),
                model: Some("qwen3-coder".to_string()),
                base_url: None,
                global_skills: true,
                init_scope: true,
                yes: true,
                dry_run: false,
                json_output: true,
            },
            Some(home.path()),
        )
        .unwrap();

        assert_eq!(out["status"], "ok");
        assert_eq!(out["servers"].as_array().unwrap().len(), 4);
        assert!(out["binaries_missing"].as_array().unwrap().is_empty());
        assert!(install.path().join("config/scope.yaml").is_file());
        assert!(install.path().join("config/sashiko.toml").is_file());
        assert!(
            home.path()
                .join(".gemini/antigravity/mcp_config.json")
                .is_file()
        );
        assert!(
            home.path()
                .join(".gemini/skills/demo-skill/SKILL.md")
                .is_file()
        );
        assert!(home.path().join(".cursor/mcp.json").is_file());
        assert!(home.path().join(".zcode/mcp_config.json").is_file());

        // Verify wired command points to bin/ release binary, not target/release/.
        let cursor_json: Value = serde_json::from_str(
            &fs::read_to_string(home.path().join(".cursor/mcp.json")).unwrap(),
        )
        .unwrap();
        let cmd = cursor_json["mcpServers"]["kernel-intel-mcp"]["command"]
            .as_str()
            .unwrap();
        assert!(cmd.contains("bin"), "expected release bin/ path, got {cmd}");
    }
}
