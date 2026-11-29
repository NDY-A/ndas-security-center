param(
    [string]$Config = "Release"
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$buildDir = Join-Path $root "build"
$vsRoot = $env:VS_ROOT
if ([string]::IsNullOrWhiteSpace($vsRoot)) {
    $vsRoot = "G:\Program Files\Microsoft Visual Studio"
    if (-not (Test-Path $vsRoot)) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
        if (Test-Path $vswhere) {
            $vsRoot = & $vswhere -latest -products * `
                -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
                -property installationPath
        }
    }
}

$vcvars = Join-Path $vsRoot "VC\Auxiliary\Build\vcvars64.bat"
$cmake = Join-Path $vsRoot "Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
$ninja = Join-Path $vsRoot "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
if (-not (Test-Path $cmake)) {
    $cmake = (Get-Command cmake.exe -ErrorAction SilentlyContinue)?.Source
}
if (-not (Test-Path $ninja)) {
    $ninja = (Get-Command ninja.exe -ErrorAction SilentlyContinue)?.Source
}

foreach ($tool in @($vcvars, $cmake, $ninja)) {
    if (-not (Test-Path $tool)) { throw "missing build tool: $tool" }
}

$command = "call `"$vcvars`" >nul && `"$cmake`" -S `"$root`" -B `"$buildDir`" -G Ninja -DCMAKE_BUILD_TYPE=$Config -DCMAKE_MAKE_PROGRAM=`"$ninja`" && `"$cmake`" --build `"$buildDir`""
cmd /c $command
if ($LASTEXITCODE -ne 0) { throw "build failed" }

Write-Host "build done: $buildDir"
Get-ChildItem $buildDir -Include "AegisMl*" -Recurse -ErrorAction SilentlyContinue |
    Where-Object { -not $_.PSIsContainer } |
    Format-Table Name, Length -AutoSize
