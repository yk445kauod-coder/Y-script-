param(
  [string]$ServiceName = "names",
  [switch]$KeepServiceStopped
)

$ErrorActionPreference = "Continue"

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script as Administrator."
}

Write-Host "1/4 Stopping NAMES..."
Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue

Write-Host "2/4 Removing NetNat..."
Get-NetNat -Name "NAMES" -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue

Write-Host "3/4 Stopping WinDivert driver (if loaded)..."
sc.exe stop WinDivert 2>$null | Out-Null

Write-Host "4/4 Restoring Windows firewall defaults for this host..."
# NAMES only added allow rules; they are harmless when the service is stopped.
# Remove them so a later start does not silently re-open ports.
Remove-NetFirewallRule -DisplayName "NAMES DHCP" -ErrorAction SilentlyContinue | Out-Null
Remove-NetFirewallRule -DisplayName "NAMES DNS UDP" -ErrorAction SilentlyContinue | Out-Null
Remove-NetFirewallRule -DisplayName "NAMES DNS TCP" -ErrorAction SilentlyContinue | Out-Null

if (-not $KeepServiceStopped) {
  Write-Host "NAMES service remains stopped. It will start again on reboot unless you disable it:"
  Write-Host "  sc.exe config $ServiceName start= disabled"
}

Write-Host ""
Write-Host "MANUAL STEP (required): enable DHCP on the ZTE router:"
Write-Host "  ZTE admin -> LAN -> DHCP Server -> Enable"
Write-Host "Then renew clients:  ipconfig /release ; ipconfig /renew"
Write-Host "If clients still have gateway .2, restart the Wi-Fi AP or wait for lease expiry."
