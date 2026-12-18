[CmdletBinding()]
param(
    [switch]$RefreshManifest
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

Add-Type -AssemblyName System.IO.Compression.FileSystem

$Version = "1.14.10"
$ArchiveUrl = "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip"
$ExpectedArchiveSha256 = "d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$VendorDir = Join-Path $RepoRoot "vendor"
$TargetDir = Join-Path $VendorDir "sing-box"
$ManifestPath = Join-Path $VendorDir "singbox-manifest.json"
$CacheZip = Join-Path $env:TEMP "sing-box-$Version-windows-amd64.zip"

function Get-FileSha256Hex {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $bytes = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing reparse point at $Path"
        }
    }
}

function Test-ExistingTarget {
    param([object]$Manifest)
    if ($null -eq $Manifest) { return $false }
    if ($Manifest.version -ne $Version -or $Manifest.archiveSha256 -ne $ExpectedArchiveSha256) {
        return $false
    }
    foreach ($name in @("sing-box.exe", "LICENSE")) {
        $filePath = Join-Path $TargetDir $name
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) { return $false }
        Assert-NoReparsePoint -Path $filePath
        $meta = $Manifest.files.$name
        if ($null -eq $meta) { return $false }
        $item = Get-Item -LiteralPath $filePath -Force
        if ([long]$item.Length -ne [long]$meta.size) { return $false }
        if ((Get-FileSha256Hex -Path $filePath) -ne $meta.sha256) { return $false }
    }
    return $true
}

New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null
Assert-NoReparsePoint -Path $VendorDir
Assert-NoReparsePoint -Path $TargetDir

$existingManifest = $null
if (-not $RefreshManifest -and (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    Assert-NoReparsePoint -Path $ManifestPath
    $existingManifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (Test-ExistingTarget -Manifest $existingManifest) {
        Write-Host "sing-box $Version already verified at $TargetDir"
        exit 0
    }
}

$needDownload = $true
if (Test-Path -LiteralPath $CacheZip -PathType Leaf) {
    if ((Get-FileSha256Hex -Path $CacheZip) -eq $ExpectedArchiveSha256) {
        $needDownload = $false
    } else {
        Remove-Item -LiteralPath $CacheZip -Force
    }
}

if ($needDownload) {
    Write-Host "Downloading sing-box $Version..."
    $tmpDownload = "$CacheZip.tmp.$([Guid]::NewGuid().ToString('N'))"
    try {
        Invoke-WebRequest -Uri $ArchiveUrl -OutFile $tmpDownload -UseBasicParsing
        $actualHash = Get-FileSha256Hex -Path $tmpDownload
        if ($actualHash -ne $ExpectedArchiveSha256) {
            throw "Archive SHA-256 mismatch: expected $ExpectedArchiveSha256, got $actualHash"
        }
        Move-Item -LiteralPath $tmpDownload -Destination $CacheZip -Force
    } finally {
        if (Test-Path -LiteralPath $tmpDownload) { Remove-Item -LiteralPath $tmpDownload -Force }
    }
}

$StageDir = Join-Path $VendorDir (".singbox-stage-" + [Guid]::NewGuid().ToString("N"))
$BackupDir = Join-Path $VendorDir (".singbox-prev-" + [Guid]::NewGuid().ToString("N"))
$extractedMeta = [ordered]@{}

try {
    New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
    $zip = [System.IO.Compression.ZipFile]::OpenRead($CacheZip)
    try {
        foreach ($entry in $zip.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            $normalized = $entry.FullName.Replace("\", "/")
            if ($normalized.Contains("..") -or $normalized.StartsWith("/")) {
                throw "Unsafe archive entry path: $($entry.FullName)"
            }
            $baseName = [System.IO.Path]::GetFileName($normalized)
            if ($baseName -ceq "sing-box.exe" -or $baseName -ceq "LICENSE") {
                if ($extractedMeta.Contains($baseName)) {
                    throw "Duplicate archive entry for $baseName"
                }
                $destFile = Join-Path $StageDir $baseName
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destFile, $false)
                $fileInfo = Get-Item -LiteralPath $destFile -Force
                $extractedMeta[$baseName] = [ordered]@{
                    sha256 = (Get-FileSha256Hex -Path $destFile)
                    size   = [long]$fileInfo.Length
                }
            }
        }
    } finally {
        $zip.Dispose()
    }

    foreach ($required in @("sing-box.exe", "LICENSE")) {
        if (-not $extractedMeta.Contains($required)) {
            throw "Archive did not contain required file: $required"
        }
    }

    if ($null -ne $existingManifest) {
        foreach ($required in @("sing-box.exe", "LICENSE")) {
            $pinned = $existingManifest.files.$required
            if ($null -eq $pinned) {
                throw "Pinned manifest is missing entry for $required"
            }
            if ($extractedMeta[$required].sha256 -ne $pinned.sha256 -or [long]$extractedMeta[$required].size -ne [long]$pinned.size) {
                throw "Extracted $required does not match pinned manifest $ManifestPath"
            }
        }
    }

    if (Test-Path -LiteralPath $TargetDir) {
        Move-Item -LiteralPath $TargetDir -Destination $BackupDir
    }
    try {
        Move-Item -LiteralPath $StageDir -Destination $TargetDir
    } catch {
        if ((Test-Path -LiteralPath $BackupDir) -and -not (Test-Path -LiteralPath $TargetDir)) {
            Move-Item -LiteralPath $BackupDir -Destination $TargetDir
        }
        throw
    }
    if (Test-Path -LiteralPath $BackupDir) {
        Remove-Item -LiteralPath $BackupDir -Recurse -Force
    }

    if ($RefreshManifest -or $null -eq $existingManifest) {
        $manifestObj = [ordered]@{
            version       = $Version
            archiveUrl    = $ArchiveUrl
            archiveSha256 = $ExpectedArchiveSha256
            files         = [ordered]@{
                "sing-box.exe" = $extractedMeta["sing-box.exe"]
                "LICENSE"      = $extractedMeta["LICENSE"]
            }
        }
        $newManifestText = ($manifestObj | ConvertTo-Json -Depth 4) + "`n"
        $writeManifest = $true
        if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
            $oldManifestText = [System.IO.File]::ReadAllText($ManifestPath, [System.Text.Encoding]::UTF8)
            if ($oldManifestText.Replace("`r`n", "`n") -ceq $newManifestText) {
                $writeManifest = $false
            }
        }
        if ($writeManifest) {
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($ManifestPath, $newManifestText, $utf8NoBom)
        }
    }

    Write-Host "Prepared sing-box $Version in $TargetDir"
} finally {
    if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force }
    if (Test-Path -LiteralPath $BackupDir) { Remove-Item -LiteralPath $BackupDir -Recurse -Force }
}
