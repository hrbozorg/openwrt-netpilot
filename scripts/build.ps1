<#
.SYNOPSIS
    Cross-platform NetPilot package builder for Windows (PowerShell).
.DESCRIPTION
    Builds OpenWrt .tar.gz overlay archives, .ipk (opkg) packages, and
    optionally .apk (apk-tools v3) packages via `apk mkpkg` or OpenWrt SDK.
.EXAMPLE
    .\scripts\build.ps1 -Version 2.0.0 -Arch amd64 -Format all
    .\scripts\build.ps1 -Version 2.0.0 -Arch all -Format ipk
    .\scripts\build.ps1 -SdkDir C:\openwrt-sdk
#>
param(
    [string]$Version = "2.0.2",
    [string]$Release = "1",
    [string]$Arch = "all",
    [ValidateSet("all", "tar", "ipk", "apk")]
    [string]$Format = "all",
    [string]$OutDir = "dist",
    [string]$SdkDir = "",
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $py) { throw "Python 3 is required to run build_packages.py" }

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$pyScript = Join-Path $scriptDir "build_packages.py"

$pyArgs = @(
    $pyScript,
    "--version", $Version,
    "--release", $Release,
    "--arch", $Arch,
    "--format", $Format,
    "--out", $OutDir
)
if ($SdkDir) { $pyArgs += @("--sdk", $SdkDir) }
if ($SkipTests) { $pyArgs += "--skip-tests" }

& $py.Source @pyArgs
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
