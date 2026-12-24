#Requires -RunAsAdministrator
# One-time installer: downloads Microsoft Sysinternals Sysmon and registers it
# with the minimal FileGuardian config. Run from an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File tools\install_sysmon.ps1
$ErrorActionPreference = "Stop"

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfg = Join-Path $here "sysmon-config.xml"
if (-not (Test-Path $cfg)) { Write-Host "[fail] missing config: $cfg"; exit 1 }

$work = Join-Path $env:TEMP "fileguardian-sysmon"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$zip = Join-Path $work "Sysmon.zip"

Write-Host "[1/3] downloading Sysmon from Microsoft (download.sysinternals.com) ..."
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
Expand-Archive -Path $zip -DestinationPath $work -Force

$exe = Join-Path $work "Sysmon64.exe"
if (-not (Test-Path $exe)) { Write-Host "[fail] Sysmon64.exe not found in downloaded zip"; exit 1 }

$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "[2/3] Sysmon64 already installed -> applying config"
    & $exe -accepteula -c $cfg
} else {
    Write-Host "[2/3] installing Sysmon64 service"
    & $exe -accepteula -i $cfg
}

$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq "Running") {
    Write-Host "[ok] Sysmon64 is running"
} else {
    Write-Host "[fail] Sysmon64 is not running after install"
    exit 1
}

Write-Host "[3/3] done."
Write-Host "      next: python guardian.py sysmon        (should say the channel is readable)"
Write-Host "      then: python guardian.py watch        (file events will be upgraded to confidence 'confirmed')"
Write-Host "      to uninstall later: & '$exe' -u"
