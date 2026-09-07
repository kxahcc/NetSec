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

function Get-LatestProgressEpoch {
    try {
        $maxEpoch = 0
        $cursor = $null
        do {
            $url = "$base/engagements/$EngagementId/events?limit=5000"
            if ($cursor) { $url += "&after_event_id=$([uri]::EscapeDataString($cursor))" }
            $resp = Invoke-RestMethod -UseBasicParsing $url
            foreach ($e in $resp.events) {
                if ($progressEventTypes -contains $e.event_type) {
                    $ts = [DateTimeOffset]::Parse($e.created_at).ToUnixTimeSeconds()
                    if ($ts -gt $maxEpoch) { $maxEpoch = $ts }
                }
            }
            $cursor = $resp.next_cursor
        } while ($resp.has_more)
        return $maxEpoch
    } catch {
        return 0
    }
}

$lastProgress = Get-LatestProgressEpoch
if ($lastProgress -eq 0) { $lastProgress = [DateTimeOffset]::Now.ToUnixTimeSeconds() }

while ($true) {
    Start-Sleep -Seconds $PollSeconds
    $now = [DateTimeOffset]::Now.ToUnixTimeSeconds()
    $idle = $now - $lastProgress
    Write-Host ("[{0}] idle={1}s" -f (Get-Date -Format HH:mm:ss), $idle)

    if ($idle -ge $NoProgressSeconds) {
        Write-Host "NO-PROGRESS threshold reached; pausing engagement $EngagementId (resumable)"
        # Pause only (resumable). Never cancel tasks: a benign watchdog stop must
        # not destroy the run-agent / node tasks, otherwise resume is broken.
        # Host run follows the worker pool via _sync_host_runs_with_pool_state.
        $poolBody = @{ actor_id="operator"; enabled=$false; paused=$true; notes="watchdog no-progress pause"; reason="watchdog pause (resumable)" } | ConvertTo-Json
        try { Invoke-RestMethod -UseBasicParsing -Method Put -Uri "$base/engagements/$EngagementId/agent-runtime/worker-pool" -ContentType "application/json" -Body $poolBody | Out-Null } catch {}
        exit 2
    }

    $latest = Get-LatestProgressEpoch
    if ($latest -gt $lastProgress) { $lastProgress = $latest }
}
