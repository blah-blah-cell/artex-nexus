param(
    [ValidateSet("local", "daemon")]
    [string]$Mode = "local",
    [string]$Provider = "",
    [string]$Model = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

# Upstream sashiko v0.9.11 uses Unix-only APIs (rustix::process, CommandExt::process_group,
# MetadataExt::uid, OpenOptionsExt::mode) and does not compile natively on Windows.
if ($env:OS -eq "Windows_NT") {
    throw "sashiko v0.9.11 requires Unix APIs and cannot compile natively on Windows. Run scripts/build-sashiko.sh inside WSL, Linux, or Kali instead."
}

Push-Location $RepoRoot
try {
    if ((Test-Path ".git") -and -not (Test-Path "vendor\sashiko\Cargo.toml")) {
        Write-Host "[*] Initializing vendor/sashiko git submodule..."
        git submodule update --init --depth 1 vendor/sashiko
        if ($LASTEXITCODE -ne 0) { throw "git submodule update failed" }
    }
    if (-not (Test-Path "vendor\sashiko\Cargo.toml")) {
        throw "Missing vendor/sashiko/Cargo.toml. Run: git submodule update --init vendor/sashiko"
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "Missing required tool: cargo"
    }

    New-Item -ItemType Directory -Force -Path "target\release", "data\sashiko\projects", "config" | Out-Null
    $manifest = Join-Path $RepoRoot "vendor\sashiko\Cargo.toml"
    $targetDir = Join-Path $RepoRoot "target\sashiko-build"

    $SashikoPatched = $false
    $PatchDir = Join-Path $RepoRoot "patches\sashiko"
    if (Test-Path $PatchDir) {
        $patchFiles = Get-ChildItem -Path $PatchDir -Filter "*.patch" | Sort-Object Name
        foreach ($pf in $patchFiles) {
            Write-Host "[*] Applying Sashiko hardening patch: $($pf.Name)"
            git -C (Join-Path $RepoRoot "vendor\sashiko") apply --check $pf.FullName
            if ($LASTEXITCODE -ne 0) { throw "Failed checking patch $($pf.Name)" }
            git -C (Join-Path $RepoRoot "vendor\sashiko") apply $pf.FullName
            if ($LASTEXITCODE -ne 0) { throw "Failed applying patch $($pf.Name)" }
            $SashikoPatched = $true
        }
    }

    Write-Host "[*] Building integrated Sashiko ($Mode mode) from vendor/sashiko..."
    if ($Mode -eq "daemon") {
        cargo build --release --manifest-path $manifest --target-dir $targetDir --bins
        if ($LASTEXITCODE -ne 0) { throw "cargo build sashiko failed" }
        Copy-Item (Join-Path $targetDir "release\sashiko.exe") (Join-Path $RepoRoot "target\release\sashiko.exe") -Force
        Copy-Item (Join-Path $targetDir "release\sashiko-cli.exe") (Join-Path $RepoRoot "target\release\sashiko-cli.exe") -Force
    } else {
        cargo build --release --manifest-path $manifest --target-dir $targetDir --no-default-features --features cache --bin sashiko
        if ($LASTEXITCODE -ne 0) { throw "cargo build sashiko failed" }
        Copy-Item (Join-Path $targetDir "release\sashiko.exe") (Join-Path $RepoRoot "target\release\sashiko.exe") -Force
    }

    Write-Host "[*] Syncing Sashiko prompt bundles into data/sashiko/projects/..."
    foreach ($proj in @("linux", "gcc", "qemu", "zephyr", "llvm", "binutils-gdb", "e2fsprogs", "sashiko")) {
        $src = Join-Path $RepoRoot "vendor\sashiko\projects\$proj\prompts"
        if (Test-Path $src) {
            $dstParent = Join-Path $RepoRoot "data\sashiko\projects\$proj"
            $dst = Join-Path $dstParent "prompts"
            New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
            if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
            Copy-Item -Recurse -Force $src $dst
        }
    }

    $cfgPath = Join-Path $RepoRoot "config\sashiko.toml"
    if (-not (Test-Path $cfgPath) -or $Provider) {
        $chosen = if ($Provider) { $Provider } elseif (Get-Command agy -ErrorAction SilentlyContinue) { "agy-cli" } else { "agy-cli" }
        $syncBin = Join-Path $RepoRoot "target\release\nexus-sync.exe"
        if (Test-Path $syncBin) {
            $argsList = @("sashiko", "configure", "--provider", $chosen, "--config-dir", (Join-Path $RepoRoot "config"))
            if ($Model) { $argsList += @("--model", $Model) }
            if ($Mode -eq "daemon") { $argsList += "--enable-daemon" }
            & $syncBin @argsList
            if ($LASTEXITCODE -ne 0) { throw "nexus-sync sashiko configure failed" }
        } else {
            Copy-Item (Join-Path $RepoRoot "config\sashiko.example.toml") $cfgPath -Force
        }
    }

    Write-Host "[+] Integrated Sashiko ready at: target\release\sashiko.exe"
} finally {
    if ($SashikoPatched) {
        git -C (Join-Path $RepoRoot "vendor\sashiko") checkout -- . 2>$null | Out-Null
        git -C (Join-Path $RepoRoot "vendor\sashiko") clean -fd 2>$null | Out-Null
    }
    Pop-Location
}
