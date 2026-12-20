param(
    [string]$SignatureDir = (Join-Path $env:LOCALAPPDATA 'NDAS\signatures\current'),
    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$manifestPath = Join-Path $SignatureDir 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    throw "signature manifest not found under $SignatureDir"
}
$version = (Get-Content -LiteralPath (Join-Path $SignatureDir 'version.txt') -Raw).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "unexpected signature version: $version"
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

$parts = $version.Split('.')
$msiVersion = '{0}.{1}.{2}.{3}' -f ([int]$parts[0] % 100), $parts[1], $parts[2], $parts[3]
$hashBytes = [System.Security.Cryptography.MD5]::Create().ComputeHash(
    [System.Text.Encoding]::UTF8.GetBytes("NDAS-Signatures-$version"))
$productCode = ([System.Guid]::new([byte[]]$hashBytes)).ToString('B').ToUpper()
$upgradeCode = '{F3C2D9A0-5B7E-4A61-9C3D-2E8F1B6A7D45}'

if (-not $OutDir) {
    $OutDir = Join-Path $PSScriptRoot '..\..\dist'
}
$buildDir = Join-Path $PSScriptRoot 'build'
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

function Escape-Xml([string]$value) {
    $value.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
}

$files = Get-ChildItem -LiteralPath $SignatureDir -Recurse -File | Sort-Object FullName
if ($files.Count -eq 0) {
    throw "no signature files under $SignatureDir"
}

$byDirectory = @{
    CURRENTDIR = New-Object System.Collections.Generic.List[string]
    YARADIR = New-Object System.Collections.Generic.List[string]
    DEFENDERDIR = New-Object System.Collections.Generic.List[string]
    MLDIR = New-Object System.Collections.Generic.List[string]
}
$componentRefs = New-Object System.Collections.Generic.List[string]
$index = 0
foreach ($file in $files) {
    $relative = $file.FullName.Substring($SignatureDir.Length).TrimStart('\')
    $segments = $relative.Split('\')
    if ($segments.Length -le 1) {
        $parent = ''
    } else {
        $parent = ($segments[0..($segments.Length - 2)] -join '\')
    }
    switch ($parent) {
        '' { $dirId = 'CURRENTDIR' }
        'yara' { $dirId = 'YARADIR' }
        'yara\defender' { $dirId = 'DEFENDERDIR' }
        'ml' { $dirId = 'MLDIR' }
        default { throw "unexpected subdirectory: $parent" }
    }
    $componentId = 'cmp{0:D4}' -f $index
    $fileId = 'fil{0:D4}' -f $index
    $componentHash = [System.Security.Cryptography.MD5]::Create().ComputeHash(
        [System.Text.Encoding]::UTF8.GetBytes("NDAS-Signatures-Component-$relative"))
    $componentGuid = ([System.Guid]::new([byte[]]$componentHash)).ToString('B').ToUpper()
    $componentRefs.Add($componentId)
    $byDirectory[$dirId].Add(@"
          <Component Id="$componentId" Guid="$componentGuid" Permanent="yes">
            <File Id="$fileId" Source="$(Escape-Xml $file.FullName)" KeyPath="yes" />
          </Component>
"@)
    $index++
}

$featureRefs = ($componentRefs | ForEach-Object { "      <ComponentRef Id=`"$_`" />" }) -join "`r`n"
$currentComponents = $byDirectory['CURRENTDIR'] -join "`r`n"
$yaraComponents = $byDirectory['YARADIR'] -join "`r`n"
$defenderComponents = $byDirectory['DEFENDERDIR'] -join "`r`n"
$mlComponents = $byDirectory['MLDIR'] -join "`r`n"

$wxs = @"
<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Package Name="NDAS 病毒库 $version"
           Manufacturer="NDY-A"
           Version="$msiVersion"
           ProductCode="$productCode"
           UpgradeCode="$upgradeCode"
           Scope="perMachine"
           Language="2052"
           Codepage="936"
           Compressed="yes">

    <MajorUpgrade AllowDowngrades="yes" />
    <MediaTemplate EmbedCab="yes" CompressionLevel="high" />

    <Icon Id="AppIcon" SourceFile="Assets\Wusa.ico" />
    <Property Id="ARPPRODUCTICON" Value="AppIcon" />

    <StandardDirectory Id="TARGETDIR">
      <Directory Id="SIGROOT" Name="NDAS-Signatures">
        <Directory Id="CURRENTDIR" Name="current">
$currentComponents
          <Directory Id="MLDIR" Name="ml">
$mlComponents
          </Directory>
          <Directory Id="YARADIR" Name="yara">
$yaraComponents
            <Directory Id="DEFENDERDIR" Name="defender">
$defenderComponents
            </Directory>
          </Directory>
        </Directory>
      </Directory>
    </StandardDirectory>

    <Feature Id="MainFeature" Title="NDAS 病毒库" Level="1">
$featureRefs
    </Feature>
  </Package>
</Wix>
"@

$wxsPath = Join-Path $buildDir 'product.wxs'
Set-Content -LiteralPath $wxsPath -Value $wxs -Encoding UTF8

$wix = Join-Path $env:USERPROFILE '.dotnet\tools\wix.exe'
if (-not (Test-Path -LiteralPath $wix)) {
    throw "wix.exe not found: $wix"
}
$msiName = "NDAS-Signatures-$version.msi"
$msiPath = Join-Path $buildDir $msiName
if (Test-Path -LiteralPath $msiPath) {
    Remove-Item -LiteralPath $msiPath -Force
}
& $wix build $wxsPath -arch x64 -o $msiPath
if ($LASTEXITCODE -ne 0) {
    throw "wix build failed with exit code $LASTEXITCODE"
}
Copy-Item -LiteralPath $msiPath -Destination (Join-Path $buildDir 'NDAS-Signatures.msi') -Force

$buildIdPath = Join-Path $buildDir 'build-id.txt'
Set-Content -LiteralPath $buildIdPath -Value ([System.Guid]::NewGuid().ToString()) -Encoding ASCII

$infoPath = Join-Path $buildDir 'info.txt'
$info = @(
    "version=$version",
    "productCode=$productCode",
    "hashes=$($manifest.counts.hashes)",
    "domains=$($manifest.counts.domains)",
    "ips=$($manifest.counts.ips)",
    "msiBytes=$((Get-Item -LiteralPath $msiPath).Length)"
) -join "`r`n"
Set-Content -LiteralPath $infoPath -Value $info -Encoding ASCII

$vcvars = 'G:\Program Files\Microsoft Visual Studio\VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $vcvars)) {
    throw "vcvars64.bat not found: $vcvars"
}

$buildId = (Get-Content -LiteralPath $buildIdPath -Raw).Trim()
$exeName = 'NDAS-OfflineUpdate-{0}.exe' -f $buildId.Substring(0, 8)
$exe = Join-Path $buildDir $exeName
Get-ChildItem -LiteralPath $PSScriptRoot -Filter *.obj -ErrorAction SilentlyContinue |
    Remove-Item -Force

$commands = @(
    ('call "' + $vcvars + '" >nul'),
    'rc /nologo /c 65001 /fo build\app.res resource.rc',
    ('cl.exe /nologo /O2 /MT /EHsc /std:c++17 /utf-8 /DUNICODE /D_UNICODE ' +
        'main.cpp updater.cpp json.cpp build\app.res ' +
        '/link /SUBSYSTEM:WINDOWS /INCREMENTAL:NO user32.lib gdi32.lib ole32.lib ' +
        ('/OUT:build\' + $exeName)),
    ('mt.exe -nologo -manifest app.manifest -outputresource:build\' + $exeName + ';#1')
)
$commandLine = [string]::Join(' && ', $commands)
cmd.exe /c $commandLine
if ($LASTEXITCODE -ne 0) {
    throw "build failed with exit code $LASTEXITCODE"
}

Get-ChildItem -LiteralPath $PSScriptRoot -Filter *.obj -ErrorAction SilentlyContinue |
    Remove-Item -Force

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$final = Join-Path $OutDir ("NDAS-Update-{0}.exe" -f $version)
try {
    Copy-Item -LiteralPath $exe -Destination $final -Force
}
catch {
    Write-Warning ("copy exe to dist failed (antivirus lock?): " + $_.Exception.Message)
    $final = $exe
}
try {
    Copy-Item -LiteralPath $msiPath -Destination (Join-Path $OutDir $msiName) -Force
}
catch {
    Write-Warning ("copy msi to dist failed: " + $_.Exception.Message)
}

$size = (Get-Item -LiteralPath $final).Length
$hash = (Get-FileHash -LiteralPath $final -Algorithm SHA256).Hash
$msiSize = (Get-Item -LiteralPath $msiPath).Length
"signature version: $version (msi $msiVersion, productCode $productCode)"
"built: $final"
"size: $size bytes"
"sha256: $hash"
"msi: $msiPath ($msiSize bytes)"
