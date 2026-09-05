$ErrorActionPreference = "Stop"

$base = "http://127.0.0.1:18000"

function Fail($message) {
    Write-Host "DVWA PRECHECK FAIL: $message"
    exit 1
}

$health = Invoke-RestMethod -UseBasicParsing "$base/health"
if ($health.status -ne "ok") { Fail "control-plane health is not ok" }

$daemon = Invoke-RestMethod -UseBasicParsing "$base/agent-runtime/daemon"
if ($daemon.active_run_count -ne 0) { Fail "active_run_count=$($daemon.active_run_count)" }
if ($daemon.active_lane_count -ne 0) { Fail "active_lane_count=$($daemon.active_lane_count)" }
if ($daemon.has_ready) { Fail "daemon has_ready is true" }
if ($daemon.claimed_task_ids.Count -gt 0) { Fail "daemon has claimed tasks: $($daemon.claimed_task_ids -join ',')" }

$engagements = Invoke-RestMethod -UseBasicParsing "$base/engagements"
$activeLeases = 0
$runningTerminalMismatch = @()
foreach ($eng in $engagements.engagements) {
    $runtime = Invoke-RestMethod -UseBasicParsing "$base/engagements/$($eng.engagement_id)/agent-runtime"
    foreach ($task in $runtime.tasks) {
        if ($task.lease.status -eq "active") {
            $activeLeases++
        }
    }
}
if ($activeLeases -ne 0) { Fail "active lease count=$activeLeases" }

Write-Host "DVWA PRECHECK OK"
Write-Host "health=ok active_run_count=$($daemon.active_run_count) active_lane_count=$($daemon.active_lane_count) has_ready=$($daemon.has_ready) active_leases=$activeLeases"
