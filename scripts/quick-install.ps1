param(
    [string]$Dir = (Join-Path $env:USERPROFILE ".artex-nexus"),
    [string]$Version = "latest",
    [string]$Repo = "blah-blah-cell/artex-nexus",
    [ValidateSet("full", "core", "kernel", "minimal")]
    [string]$Profile = "full",
    [string]$Servers = "",
    [string]$Clients = "",
    [ValidateSet("full", "kev", "skip")]
    [string]$Db = "full",
    [string]$Provider = "",
    [string]$Model = "",
    [string]$Workspace = "",
    [switch]$Yes,
    [switch]$DryRun,
    [switch]$Json,
    [switch]$NoOnboard
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Archive = "artex-nexus-windows-x86_64.zip"
if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("artex-nexus-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "[*] Downloading ARTEX-Nexus ($Version, windows-x86_64) from $Repo..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match ("\s+\*?" + [Regex]::Escape($Archive) + "$") } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Checksum entry for $Archive not found in SHA256SUMS.txt; aborting."
    }
    $ExpectedSha = ($ExpectedLine.Trim() -split "\s+")[0].ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExpectedSha -ne $ActualSha) {
        throw "SHA-256 mismatch for $Archive! expected=$ExpectedSha actual=$ActualSha"
    }
    Write-Host "[+] SHA-256 verified: $ActualSha"

    $StageParent = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $StageParent -Force
    $Inner = Get-ChildItem -Path $StageParent -Directory | Select-Object -First 1
    $StageDir = if ($Inner) { $Inner.FullName } else { $StageParent }

    foreach ($sub in @("bin", "config", "data\receipts", "data\auth", "data\sashiko", "workspace")) {
        New-Item -ItemType Directory -Force -Path (Join-Path $Dir $sub) | Out-Null
    }

    $StageBin = Join-Path $StageDir "bin"
    if (Test-Path $StageBin) {
        Copy-Item -Path (Join-Path $StageBin "*") -Destination (Join-Path $Dir "bin") -Force
    } else {
        Get-ChildItem -Path $StageDir -Filter "*.exe" | Copy-Item -Destination (Join-Path $Dir "bin") -Force
    }

    foreach ($folder in @("knowledge", "skills", ".agents", "scripts")) {
        $src = Join-Path $StageDir $folder
        if (Test-Path $src) {
            $dst = Join-Path $Dir $folder
            if (Test-Path $dst) { Remove-Item -Recurse -Force $dst }
            Copy-Item -Path $src -Destination $dst -Recurse -Force
        }
    }

    $StageCfg = Join-Path $StageDir "config"
    if (Test-Path $StageCfg) {
        Get-ChildItem -Path $StageCfg -File | ForEach-Object {
            $dst = Join-Path $Dir ("config\" + $_.Name)
            if (($_.Name -eq "scope.yaml" -or $_.Name -eq "sashiko.toml") -and (Test-Path $dst)) {
                return
            }
            Copy-Item -Path $_.FullName -Destination $dst -Force
        }
    }

    foreach ($doc in @("README.md", "SETUP.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "SECURITY.md")) {
        $src = Join-Path $StageDir $doc
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination (Join-Path $Dir $doc) -Force
        }
    }

    Write-Host "[+] Installed ARTEX-Nexus binaries into $Dir\bin"

    if ($NoOnboard) {
        Write-Host "[*] Skipping onboarding (-NoOnboard). Run '$Dir\bin\nexus-sync.exe onboard --install-dir `"$Dir`"' anytime."
        return
    }

    $SyncBin = Join-Path $Dir "bin\nexus-sync.exe"
    $ArgsList = @("onboard", "--install-dir", $Dir, "--profile", $Profile, "--db", $Db)
    if ($Servers) { $ArgsList += @("--servers", $Servers) }
    if ($Clients) { $ArgsList += @("--clients", $Clients) }
    if ($Provider) { $ArgsList += @("--provider", $Provider) }
    if ($Model) { $ArgsList += @("--model", $Model) }
    if ($Workspace) { $ArgsList += @("--workspace", $Workspace) }
    if ($Yes) { $ArgsList += "--yes" }
    if ($DryRun) { $ArgsList += "--dry-run" }
    if ($Json) { $ArgsList += "--json" }

    & $SyncBin @ArgsList
    if ($LASTEXITCODE -ne 0) {
        throw "nexus-sync onboard exited with code $LASTEXITCODE"
    }
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
    }
}
