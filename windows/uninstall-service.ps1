param(
  [string]$InstallDir = "C:\names",
  [switch]$RemoveData
)

$ErrorActionPreference = "Stop"
$ServiceName = "names"

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script as Administrator."
}

if (Test-Path "$InstallDir\bin\namesd.exe") {
  & "$InstallDir\bin\namesd.exe" -service uninstall
} else {
  sc.exe stop $ServiceName 2>$null | Out-Null
  sc.exe delete $ServiceName 2>$null | Out-Null
}

Remove-NetFirewallRule -DisplayName "NAMES DHCP" -ErrorAction SilentlyContinue | Out-Null
Remove-NetFirewallRule -DisplayName "NAMES DNS UDP" -ErrorAction SilentlyContinue | Out-Null
Remove-NetFirewallRule -DisplayName "NAMES DNS TCP" -ErrorAction SilentlyContinue | Out-Null

if ($RemoveData) {
  Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
  Write-Host "Removed $InstallDir"
} else {
  Write-Host "Service removed. Data kept in $InstallDir (use -RemoveData to delete)."
}
Write-Host "Remember to re-enable DHCP on the ZTE router."
