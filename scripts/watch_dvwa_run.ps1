param(
    [Parameter(Mandatory=$true)][string]$EngagementId,
    [int]$NoProgressSeconds = 300,
    [int]$PollSeconds = 30
)

$ErrorActionPreference = "Stop"
$base = "http://127.0.0.1:18000"
$progressEventTypes = @(
    "agent_runtime.model_call_started",
    "agent_runtime.tool_call_started",
    "agent_runtime.tool_call_completed",
    "agent_runtime.host_stage_node_executed",
    "agent_runtime.worker_reported",
    "agent_runtime.task_released",
    "agent_runtime.task_leased",
    "agent_runtime.model_call_failed",
    "agent_runtime.tool_call_failed"
)

function Get-LastProgressEpoch {
    try {
        $events = Invoke-RestMethod -UseBasicParsing "$base/engagements/$EngagementId/events"
        $last = $events.events | Where-Object { $progressEventTypes -contains $_.event_type } | Select-Object -Last 1
        if ($null -eq $last) { return 0 }
        return [DateTimeOffset]::Parse($last.created_at).ToUnixTimeSeconds()
    } catch {
        return 0
    }
}

$lastProgress = Get-LastProgressEpoch
if ($lastProgress -eq 0) { $lastProgress = [DateTimeOffset]::Now.ToUnixTimeSeconds() }

while ($true) {
    Start-Sleep -Seconds $PollSeconds
    $now = [DateTimeOffset]::Now.ToUnixTimeSeconds()
    $idle = $now - $lastProgress
    Write-Host ("[{0}] idle={1}s" -f (Get-Date -Format HH:mm:ss), $idle)

    if ($idle -ge $NoProgressSeconds) {
        Write-Host "NO-PROGRESS threshold reached; stopping engagement $EngagementId"
        $poolBody = @{ actor_id="operator"; enabled=$false; paused=$true; notes="watchdog no-progress"; reason="watchdog stop" } | ConvertTo-Json
        try { Invoke-RestMethod -UseBasicParsing -Method Put -Uri "$base/engagements/$EngagementId/agent-runtime/worker-pool" -ContentType "application/json" -Body $poolBody | Out-Null } catch {}
        $rt = Invoke-RestMethod -UseBasicParsing "$base/engagements/$EngagementId/agent-runtime"
        $tasks = $rt.tasks | Where-Object { $_.lease.status -eq "active" -or $_.status -notin @("completed","failed","cancelled") }
        foreach ($t in $tasks) {
            $body = @{ actor_id="operator"; reason="watchdog no-progress"; metadata=@{watchdog_stop=$true} } | ConvertTo-Json
            try { Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$EngagementId/agent-runtime/tasks/$($t.task_id):cancel" -ContentType "application/json" -Body $body | Out-Null } catch {}
        }
        exit 2
    }

    $latest = Get-LastProgressEpoch
    if ($latest -gt $lastProgress) { $lastProgress = $latest }
}
