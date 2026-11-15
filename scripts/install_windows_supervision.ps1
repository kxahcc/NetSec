param(
    [string]$TaskName = "NetSec DVWA Tunnel",
    [string]$TunnelScript = ""
)

$ErrorActionPreference = "Stop"

if (-not $TunnelScript) {
    $TunnelScript = Join-Path $PSScriptRoot "start_dvwa_tunnel.ps1"
}
$TunnelScript = (Resolve-Path -LiteralPath $TunnelScript -ErrorAction Stop).Path

$command = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$TunnelScript`""
& schtasks.exe /Create /F /SC MINUTE /MO 1 /TN $TaskName /TR $command | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "failed to register scheduled task $TaskName"
}

Start-ScheduledTask -TaskName $TaskName
Write-Host "scheduled task installed: $TaskName"
