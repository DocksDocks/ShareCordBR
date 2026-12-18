[CmdletBinding()]
param(
    [switch]$AllowDirty,
    [switch]$SkipTests,
    [switch]$Fast
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-Sha256Hex {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($Path)
        try {
            $hashBytes = $sha.ComputeHash($stream)
            return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
        } finally {
            $stream.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Invoke-CheckedCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Exe,
        [Parameter(Mandatory = $true)]
        [string[]]$Args,
        [Parameter(Mandatory = $true)]
        [string]$Description
    )

    Write-Host "==> $Description"
    & $Exe @Args
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE."
    }
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$CargoTomlPath = Join-Path $RepoRoot 'Cargo.toml'
if (-not (Test-Path -LiteralPath $CargoTomlPath -PathType Leaf)) {
    throw "Cargo.toml not found at $CargoTomlPath."
}

$CargoTomlRaw = [System.IO.File]::ReadAllText($CargoTomlPath)
if ($CargoTomlRaw -notmatch '(?ms)^\[workspace\.package\].*?^\s*version\s*=\s*"(\d+\.\d+\.\d+)"') {
    throw 'Could not parse [workspace.package] version from Cargo.toml.'
}
$Version = $Matches[1]

$DirtyLines = @(git -C $RepoRoot status --porcelain)
if ($LASTEXITCODE -ne 0) {
    throw 'Failed to inspect git working tree status.'
}
$IsDirty = ($DirtyLines.Count -gt 0)
if ($IsDirty -and -not $AllowDirty) {
    throw 'Git working tree is dirty. Commit or stash changes, or re-run with -AllowDirty.'
}
$BuildState = if ($AllowDirty -or $IsDirty) { 'development' } else { 'release' }

$PrepareScript = Join-Path $PSScriptRoot 'prepare-singbox.ps1'
$PsHostExe = (Get-Process -Id $PID).Path
Invoke-CheckedCommand -Exe $PsHostExe -Args @(
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-File', $PrepareScript
) -Description 'Preparing and verifying sing-box runtime'

if (-not $IsDirty -and -not $AllowDirty) {
    $PostPrepareDirty = @(git -C $RepoRoot status --porcelain)
    if ($PostPrepareDirty.Count -gt 0) {
        throw 'prepare-singbox.ps1 modified tracked files in the working tree.'
    }
}

Push-Location $RepoRoot
try {
    if (-not $SkipTests) {
        $NextestCmd = Get-Command 'cargo-nextest' -ErrorAction SilentlyContinue
        if ($null -ne $NextestCmd) {
            Invoke-CheckedCommand -Exe 'cargo' -Args @('nextest', 'run', '--locked', '--workspace') -Description 'Running workspace tests (cargo-nextest)'
        } else {
            Invoke-CheckedCommand -Exe 'cargo' -Args @('test', '--locked', '--workspace') -Description 'Running workspace tests (cargo test)'
        }
    }

    $ProfileArgs = if ($Fast) {
        @('--profile', 'ci-release')
    } else {
        @('--release')
    }
    $BuildLabel = if ($Fast) {
        'Building fast CI standalone ShareCordBR.exe'
    } else {
        'Building standalone ShareCordBR.exe'
    }
    Invoke-CheckedCommand -Exe 'cargo' -Args (@('build', '--locked') + $ProfileArgs + @('-p', 'sharecord-br', '--features', 'embed-runtime')) -Description $BuildLabel
} finally {
    Pop-Location
}

$TargetDir = if (-not [string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    if ([System.IO.Path]::IsPathRooted($env:CARGO_TARGET_DIR)) {
        $env:CARGO_TARGET_DIR
    } else {
        Join-Path $RepoRoot $env:CARGO_TARGET_DIR
    }
} else {
    Join-Path $RepoRoot 'target'
}

$ProfileDir = if ($Fast) { 'ci-release' } else { 'release' }
$ExePath = Join-Path $TargetDir "$ProfileDir\sharecord-br.exe"
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "Required release executable missing: $ExePath"
}

$ReleaseDir = Join-Path $RepoRoot 'release'
if (Test-Path -LiteralPath $ReleaseDir) {
    Get-ChildItem -LiteralPath $ReleaseDir -Force | Remove-Item -Recurse -Force
} else {
    [System.IO.Directory]::CreateDirectory($ReleaseDir) | Out-Null
}

$OutExe = Join-Path $ReleaseDir 'ShareCordBR.exe'
Copy-Item -LiteralPath $ExePath -Destination $OutExe -Force

Write-Host '==> Smoke-testing standalone ShareCordBR.exe (--check-runtime)'
$RuntimeOut = & $OutExe --check-runtime 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    throw "Standalone --check-runtime failed (exit $LASTEXITCODE): $RuntimeOut"
}
Write-Host $RuntimeOut.Trim()

Write-Host '==> Smoke-testing standalone ShareCordBR.exe (--check-discovery)'
$DiscoveryOut = & $OutExe --check-discovery 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    throw "Standalone --check-discovery failed (exit $LASTEXITCODE): $DiscoveryOut"
}
Write-Host $DiscoveryOut.Trim()

$ExeSize = (Get-Item -LiteralPath $OutExe).Length
$ExeHash = Get-Sha256Hex -Path $OutExe
Write-Host ''
Write-Host 'Standalone release executable created and verified:'
Write-Host "  Path:    $OutExe"
Write-Host "  Version: $Version"
Write-Host "  Size:    $ExeSize bytes"
Write-Host "  SHA256:  $ExeHash"
Write-Host "  State:   $BuildState"
