param(
  [Parameter(Mandatory = $true)][string]$Config,
  [string]$InstallDir = "C:\names",
  [string]$SourceDir = "$PSScriptRoot\..\bin"
)

$ErrorActionPreference = "Stop"
$ServiceName = "names"

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script as Administrator."
}

New-Item -ItemType Directory -Force -Path $InstallDir, "$InstallDir\bin", "$InstallDir\config" | Out-Null
Copy-Item "$SourceDir\namesd.exe", "$SourceDir\namesctl.exe", "$SourceDir\names-probe.exe" "$InstallDir\bin\" -Force
# $Config is the runtime file (names.school.json), not the policy file.
Copy-Item "$PSScriptRoot\..\config\*" "$InstallDir\config\" -Force
$Cfg = "$InstallDir\config\names.json"
Copy-Item $Config $Cfg -Force

& "$InstallDir\bin\namesd.exe" -config $Cfg -check
if ($LASTEXITCODE -ne 0) { throw "policy validation failed" }

# Remove a previous installation without deleting data.
sc.exe stop $ServiceName 2>$null | Out-Null
sc.exe delete $ServiceName 2>$null | Out-Null
Start-Sleep -Seconds 1

& "$InstallDir\bin\namesd.exe" -service install -config $Cfg
if ($LASTEXITCODE -ne 0) { throw "service install failed" }

# Recovery: restart on crash, then every day reset the failure counter.
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null

New-NetFirewallRule -DisplayName "NAMES DHCP" -Direction Inbound -Protocol UDP -LocalPort 67 -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName "NAMES DNS UDP" -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName "NAMES DNS TCP" -Direction Inbound -Protocol TCP -LocalPort 53 -Action Allow -ErrorAction SilentlyContinue | Out-Null

Start-Sleep -Seconds 2
Get-Service $ServiceName | Format-Table -AutoSize
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8080/healthz | Select-Object -ExpandProperty Content
Write-Host "Installed. API is local-only at http://127.0.0.1:8080 (token in $Cfg)."
