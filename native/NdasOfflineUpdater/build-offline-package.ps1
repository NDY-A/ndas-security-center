param(
    [string]$SignatureDir = (Join-Path $env:LOCALAPPDATA 'NDAS\signatures\current'),
    [string]$OutDir = '',
    [switch]$NoZip
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

if (-not (Test-Path -LiteralPath (Join-Path $SignatureDir 'manifest.json'))) {
    throw "signature manifest not found under $SignatureDir"
}
$version = 'unknown'
$versionFile = Join-Path $SignatureDir 'version.txt'
if (Test-Path -LiteralPath $versionFile) {
    $version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
}
if (-not $OutDir) {
    $OutDir = Join-Path $PSScriptRoot '..\..\dist'
}

& (Join-Path $PSScriptRoot 'build.ps1') -SignatureDir $SignatureDir -OutDir $OutDir
if ($LASTEXITCODE -ne 0) {
    throw "build.ps1 failed with exit code $LASTEXITCODE"
}

# The intermediate files always exist even when antivirus software locks the
# dist copy of the exe, so prefer them for packaging.
$buildExe = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'build') -Filter 'NDAS-OfflineUpdate-*.exe' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
$buildMsi = Join-Path $PSScriptRoot "build\NDAS-Signatures-$version.msi"
$distExe = Join-Path $OutDir ("NDAS-Update-{0}.exe" -f $version)
$distMsi = Join-Path $OutDir ("NDAS-Signatures-{0}.msi" -f $version)

$exeSource = if (Test-Path -LiteralPath $distExe) { $distExe } elseif ($buildExe) { $buildExe.FullName } else { $null }
if (-not $exeSource) {
    throw 'no updater exe was produced'
}
$msiSource = if (Test-Path -LiteralPath $buildMsi) { $buildMsi } elseif (Test-Path -LiteralPath $distMsi) { $distMsi } else { $null }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$zipPath = Join-Path $OutDir ("NDAS-Offline-Update-{0}-{1}.zip" -f $version, $stamp)
if (-not $NoZip) {
    $stage = Join-Path $env:TEMP ("ndas-offline-package-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        Copy-Item -LiteralPath $exeSource -Destination (Join-Path $stage ("NDAS-Update-{0}.exe" -f $version)) -Force
        if ($msiSource) {
            Copy-Item -LiteralPath $msiSource -Destination (Join-Path $stage ("NDAS-Signatures-{0}.msi" -f $version)) -Force
        }
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force
    }
    finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$exeInfo = Get-Item -LiteralPath $exeSource
"signature version: $version"
"exe: $($exeInfo.FullName) ($($exeInfo.Length) bytes)"
"exe sha256: $((Get-FileHash -LiteralPath $exeSource -Algorithm SHA256).Hash)"
if ($msiSource) {
    $msiInfo = Get-Item -LiteralPath $msiSource
    "msi: $($msiInfo.FullName) ($($msiInfo.Length) bytes)"
    "msi sha256: $((Get-FileHash -LiteralPath $msiSource -Algorithm SHA256).Hash)"
}
if (-not $NoZip -and (Test-Path -LiteralPath $zipPath)) {
    $zipInfo = Get-Item -LiteralPath $zipPath
    "zip: $($zipInfo.FullName) ($($zipInfo.Length) bytes)"
    "zip sha256: $((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash)"
}
