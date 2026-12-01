<#
.SYNOPSIS
    Install larping on Windows (through WSL).

.DESCRIPTION
    larping speaks ICMP through Unix sockets, so on Windows it runs inside WSL.
    This script builds and installs it in a WSL distribution with install.sh,
    then adds a `larping` command to your Windows PATH that forwards to it,
    so it works from PowerShell and cmd like a native tool.

.PARAMETER Distro
    WSL distribution to use. Defaults to your default distribution.

.PARAMETER Uninstall
    Remove larping from WSL and remove the Windows command.

.EXAMPLE
    .\install.ps1

.EXAMPLE
    .\install.ps1 -Distro Ubuntu-24.04

.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Distro,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host " ok $msg" -ForegroundColor Green }
function Fail($msg)       { Write-Host "error: $msg" -ForegroundColor Red; exit 1 }

$ShimDir  = Join-Path $env:LOCALAPPDATA 'larping\bin'
$ShimPath = Join-Path $ShimDir 'larping.cmd'

# --- WSL checks --------------------------------------------------------------

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Fail "WSL is not installed. Run 'wsl --install' in an elevated PowerShell, reboot, then run this script again."
}

# wsl.exe prints UTF-16 by default; ask for UTF-8 so the output parses cleanly.
$env:WSL_UTF8 = '1'

$distros = @(wsl.exe --list --quiet 2>$null | ForEach-Object { $_.Trim([char]0, ' ') } | Where-Object { $_ })
if ($distros.Count -eq 0) {
    Fail "no WSL distribution found. Install one with 'wsl --install -d Ubuntu'."
}
if ($Distro -and $distros -notcontains $Distro) {
    Fail "WSL distribution '$Distro' not found. Available: $($distros -join ', ')"
}

$wslArgs = @()
if ($Distro) { $wslArgs += @('-d', $Distro) }

function Invoke-Wsl {
    param([string[]]$Arguments)
    & wsl.exe @wslArgs @Arguments
    if ($LASTEXITCODE -ne 0) { Fail "command failed inside WSL: $($Arguments -join ' ')" }
}

# --- uninstall ---------------------------------------------------------------

function Remove-FromUserPath($dir) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { return }
    $parts = $userPath -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ne $dir.TrimEnd('\')) }
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
}

if ($Uninstall) {
    Write-Step 'removing larping from WSL'
    Invoke-Wsl @('--cd', $PSScriptRoot, '--exec', 'sh', './install.sh', '--uninstall')
    if (Test-Path $ShimPath) { Remove-Item $ShimPath -Force }
    if (Test-Path $ShimDir) { Remove-Item $ShimDir -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-FromUserPath $ShimDir
    Write-Ok 'larping removed'
    exit 0
}

# --- install inside WSL ------------------------------------------------------

if (-not (Test-Path (Join-Path $PSScriptRoot 'install.sh'))) {
    Fail 'install.sh not found next to install.ps1; run this script from the larping source tree.'
}

Write-Step 'checking for Rust inside WSL'
& wsl.exe @wslArgs --exec sh -lc 'command -v cargo >/dev/null 2>&1 || [ -x "$HOME/.cargo/bin/cargo" ]'
if ($LASTEXITCODE -ne 0) {
    Fail "Rust is not installed in WSL. Open WSL and run: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
}

Write-Step 'building and installing inside WSL (first build takes a minute)'
# A login shell picks up ~/.cargo/env; install.sh handles capabilities itself.
Invoke-Wsl @('--cd', $PSScriptRoot, '--exec', 'sh', '-lc', '. "$HOME/.cargo/env" 2>/dev/null; sh ./install.sh')

$wslHome = (& wsl.exe @wslArgs --exec sh -c 'printf %s "$HOME"').Trim()
if (-not $wslHome) { Fail 'could not determine your WSL home directory' }
$wslBinary = "$wslHome/.local/bin/larping"

# --- Windows command ---------------------------------------------------------

Write-Step "creating the 'larping' command in $ShimDir"
New-Item -ItemType Directory -Force -Path $ShimDir | Out-Null

$distroFlag = if ($Distro) { "-d `"$Distro`" " } else { '' }
$shim = @"
@echo off
wsl.exe $distroFlag--exec "$wslBinary" %*
exit /b %ERRORLEVEL%
"@
Set-Content -Path $ShimPath -Value $shim -Encoding Ascii

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$inPath = $userPath -and (($userPath -split ';') | Where-Object { $_.TrimEnd('\') -eq $ShimDir.TrimEnd('\') })
if (-not $inPath) {
    $newPath = if ($userPath) { "$userPath;$ShimDir" } else { $ShimDir }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    Write-Ok "added $ShimDir to your user PATH (open a new terminal to pick it up)"
}
$env:Path = "$env:Path;$ShimDir"

# --- check -------------------------------------------------------------------

& $ShimPath -q -c 1 -W 1 127.0.0.1 *> $null
if ($LASTEXITCODE -eq 0) {
    Write-Ok 'self-test passed'
} else {
    Write-Host "warning: self-test failed; try: larping -v 127.0.0.1" -ForegroundColor Yellow
}

Write-Step 'done. Try: larping -c 3 example.com'
