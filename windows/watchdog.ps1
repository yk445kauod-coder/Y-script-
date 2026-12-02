param(
  [string]$ServiceName = "names",
  [string]$HealthUrl = "http://127.0.0.1:8080/healthz",
  [int]$FailuresBeforeRestart = 3,
  [string]$LogFile = "C:\names\watchdog.log"
)

$ErrorActionPreference = "SilentlyContinue"

function Log($msg) {
  $line = "$(Get-Date -Format o) $msg"
  Add-Content -Path $LogFile -Value $line
}

$svc = Get-Service -Name $ServiceName
if ($null -eq $svc) {
  Log "service $ServiceName not found"
  exit 1
}

if ($svc.Status -ne "Running") {
  Log "service is $($svc.Status); starting"
  Start-Service -Name $ServiceName
  Start-Sleep -Seconds 5
}

$ok = $false
for ($i = 1; $i -le $FailuresBeforeRestart; $i++) {
  try {
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 $HealthUrl
    if ($r.StatusCode -eq 200) { $ok = $true; break }
  } catch {
    Log "health check $i failed: $($_.Exception.Message)"
  }
  Start-Sleep -Seconds 2
}

if (-not $ok) {
  Log "health checks failed; restarting service"
  Restart-Service -Name $ServiceName -Force
  Start-Sleep -Seconds 5
  try {
    $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 $HealthUrl
    Log "after restart: $($r.StatusCode)"
  } catch {
    Log "after restart still failing: $($_.Exception.Message)"
    exit 1
  }
}
