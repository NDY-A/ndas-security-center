param(
    [string]$Configuration = 'Release',
    [string]$Version = '0.1.1.0',
    [string]$DisplayVersion = '0.1.1.0-LTSC',
    [string]$PublishFolderName = 'publish',
    [switch]$SkipSandboxPrepare,
    [switch]$SkipAgentPrepare,
    [switch]$WithoutAgent
)

$ErrorActionPreference = 'Stop'

$installerDir = $PSScriptRoot
$root = Split-Path -Parent $installerDir
$publishDir = Join-Path $root "dist\$PublishFolderName"
$servicePublishDir = Join-Path $root 'dist\service'
$sandboxDir = Join-Path $root 'dist\sandbox'
$agentDir = Join-Path $root 'dist\agent'
$includeAgent = -not $WithoutAgent
$msiSuffix = if ($WithoutAgent) { '-noagent' } else { '' }
$msiPath = Join-Path $root "dist\NDAS-$DisplayVersion$msiSuffix-win-x64.msi"

$guardDir = Join-Path $root 'dist\guard'
$amsiDir = Join-Path $root 'dist\amsi'

$python = Get-Command python -ErrorAction SilentlyContinue
if ($python) {
    & $python.Source (Join-Path $root 'tools\verify-seed.py')
    if ($LASTEXITCODE -ne 0) {
        throw 'seed manifest validation failed; update data\seed\manifest.json'
    }
}
else {
    Write-Warning 'python not found; skipping seed manifest validation'
}

$nativeBuild = Join-Path $root 'native\AegisMl\build.ps1'
if (Test-Path -LiteralPath $nativeBuild) {
    & $nativeBuild -Config $Configuration
}

$guardBuild = Join-Path $root 'native\NdasGuard\build.ps1'
if (Test-Path -LiteralPath $guardBuild) {
    & $guardBuild -Config $Configuration
    New-Item -ItemType Directory -Force -Path $guardDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'native\NdasGuard\build\NdasGuard.exe') -Destination $guardDir -Force
}

$amsiBuild = Join-Path $root 'native\NdasAmsi\build.ps1'
if (Test-Path -LiteralPath $amsiBuild) {
    & $amsiBuild -Config $Configuration
    New-Item -ItemType Directory -Force -Path $amsiDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'native\NdasAmsi\build\x64\NdasAmsi.dll') -Destination (Join-Path $amsiDir 'NdasAmsi64.dll') -Force
    Copy-Item -LiteralPath (Join-Path $root 'native\NdasAmsi\build\x86\NdasAmsi.dll') -Destination (Join-Path $amsiDir 'NdasAmsi32.dll') -Force
}

if (-not $SkipSandboxPrepare) {
    & (Join-Path $installerDir 'prepare-sandbox.ps1') -OutputDir $sandboxDir
    if ($LASTEXITCODE -ne 0) {
        throw "prepare-sandbox.ps1 failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath (Join-Path $sandboxDir 'component.json'))) {
    throw "Sandbox components are missing at $sandboxDir. Run prepare-sandbox.ps1 first."
}

if ($includeAgent) {
    if (-not $SkipAgentPrepare) {
        & (Join-Path $installerDir 'prepare-agent.ps1') -OutputDir $agentDir -Version $DisplayVersion
        if ($LASTEXITCODE -ne 0) {
            throw "prepare-agent.ps1 failed with exit code $LASTEXITCODE"
        }
    }

    if (-not (Test-Path -LiteralPath (Join-Path $agentDir 'agent_daemon.py'))) {
        throw "Agent components are missing at $agentDir. Run prepare-agent.ps1 first."
    }
}
else {
    Write-Host 'WithoutAgent: skipping the AI agent component (no Agent folder, smaller MSI).'
}

if (Test-Path -LiteralPath $publishDir) {
    Remove-Item -LiteralPath $publishDir -Recurse -Force
}

if (Test-Path -LiteralPath $servicePublishDir) {
    Remove-Item -LiteralPath $servicePublishDir -Recurse -Force
}

dotnet publish (Join-Path $root 'src\Aegis.App\Aegis.App.csproj') `
    -c $Configuration -p:Platform=x64 -r win-x64 --self-contained true `
    -o $publishDir --nologo
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

dotnet publish (Join-Path $root 'src\Aegis.Service\Aegis.Service.csproj') `
    -c $Configuration -p:Platform=x64 -r win-x64 --self-contained true `
    -o $servicePublishDir --nologo
if ($LASTEXITCODE -ne 0) {
    throw "service publish failed with exit code $LASTEXITCODE"
}

Get-ChildItem -LiteralPath $publishDir -Filter '*.pdb' -Recurse -File | Remove-Item -Force
Get-ChildItem -LiteralPath $servicePublishDir -Filter '*.pdb' -Recurse -File | Remove-Item -Force

$licenseRtf = Join-Path $installerDir 'license.rtf'

wix build (Join-Path $installerDir 'NDAS.wxs') `
    -arch x64 -ext WixToolset.UI.wixext `
    -loc (Join-Path $installerDir 'WixUI_zh-CN.wxl') `
    -d "Version=$Version" `
    -d "PublishDir=$publishDir" `
    -d "ServicePublishDir=$servicePublishDir" `
    -d "SandboxDir=$sandboxDir" `
    -d "AgentDir=$agentDir" `
    -d "IncludeAgent=$([int]$includeAgent)" `
    -d "GuardDir=$guardDir" `
    -d "AmsiDir=$amsiDir" `
    -d "LicenseRtf=$licenseRtf" `
    -pdbtype none `
    -o $msiPath
if ($LASTEXITCODE -ne 0) {
    throw "wix build failed with exit code $LASTEXITCODE"
}

Write-Host "MSI: $msiPath"
