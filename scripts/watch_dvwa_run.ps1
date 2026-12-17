param(
    [Parameter(Mandatory=$true)][string]$RunId,
    [string]$BaseUrl = "http://127.0.0.1:18000",
    [int]$NoProgressSeconds = 300,
    [int]$PollSeconds = 30
)

$ErrorActionPreference = "Stop"
$base = $BaseUrl.TrimEnd("/")
$encodedRun = [uri]::EscapeDataString($RunId)
$runUri = "$base/runtime-v3/runs/$encodedRun"
$terminalStatuses = @("succeeded", "partial", "failed", "cancelled")

function Get-V3Run {
    Invoke-RestMethod -UseBasicParsing -Method Get -Uri $runUri
}

$view = Get-V3Run
$summary = $view.summary
$lastRevision = [int64]$summary.revision
$lastEvents = @($view.timeline).Count
$lastProgress = [DateTimeOffset]::Now

while ($true) {
    $status = [string]$summary.status
    if ($terminalStatuses -contains $status) {
        Write-Host ("terminal status={0} reason={1} report={2} turns={3}" -f `
            $status, $summary.terminal_reason, $view.report.status, $summary.turn_count)
        if ($status -eq "succeeded") { exit 0 }
        exit 1
    }

    Start-Sleep -Seconds $PollSeconds
    $view = Get-V3Run
    $summary = $view.summary
    $revision = [int64]$summary.revision
    $events = @($view.timeline).Count
    if ($revision -gt $lastRevision -or $events -gt $lastEvents) {
        $lastRevision = $revision
        $lastEvents = $events
        $lastProgress = [DateTimeOffset]::Now
    }

    $idle = [int]([DateTimeOffset]::Now - $lastProgress).TotalSeconds
    Write-Host ("[{0}] status={1} revision={2} turns={3} evidence={4} idle={5}s" -f `
        (Get-Date -Format HH:mm:ss), $summary.status, $revision, `
        $summary.turn_count, $summary.evidence_count, $idle)

    if ($idle -ge $NoProgressSeconds) {
        $pauseUri = $runUri + ":pause"
        $body = @{ reason = "watchdog_no_progress" } | ConvertTo-Json
        try {
            Invoke-RestMethod -UseBasicParsing -Method Post -Uri $pauseUri `
                -ContentType "application/json" -Body $body | Out-Null
        } catch {
            Write-Host "watchdog pause request failed: $($_.Exception.Message)"
        }
        Write-Host "NO-PROGRESS threshold reached; Runtime V3 run $RunId paused."
        exit 2
    }
}
