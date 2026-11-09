param(
    [string]$BaseUrl = "http://127.0.0.1:18000",
    [string]$LabBase = "http://192.168.78.1:9100",
    [string]$LabUser = "admin",
    [string]$LabPassword = "password",
    [string]$ScratchEngagement = "eng_preflight_dvwa"
)

$ErrorActionPreference = "Stop"

$base = $BaseUrl.TrimEnd("/")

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

# The target's own state is part of "ready to run".  Measured 2026-09-19: the platform's
# form login drives the page's own CSRF token correctly and still cannot get in, because the
# DVWA instance has no account with the documented password (its setup page offers
# "Create / Reset Database", which also restores admin // password).  A run against such a
# target can only ever end with five auth-walled modules and needs_evidence, so the check
# belongs here and not in the first run's post-mortem.
$probe = Invoke-WebRequest -UseBasicParsing -Uri "$LabBase/login.php" -TimeoutSec 15
if ($probe.Content -notmatch 'name=["'']user_token["'']') {
    Fail "no CSRF token on $LabBase/login.php -- is this the expected DVWA build?"
}

try {
    Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements" -ContentType "application/json" `
        -Body (@{ engagement_id = $ScratchEngagement; root_urls = @($LabBase.TrimEnd('/') + '/'); risk_mode = "open_mode" } | ConvertTo-Json) | Out-Null
    $ingested = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$ScratchEngagement/assets:ingest" `
        -ContentType "application/json" `
        -Body (@{ discoveries = @(@{ asset_type = "url"; value = "$LabBase/"; source_id = "preflight"; source_type = "operator_manual" }) } | ConvertTo-Json -Depth 4)
    $assetId = $ingested.assets[0].asset_id
    Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$ScratchEngagement/assets:approve" `
        -ContentType "application/json" -Body (@{ asset_ids = @($assetId); actor_id = "operator" } | ConvertTo-Json) | Out-Null
    $login = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$ScratchEngagement/web-login:attempt" `
        -ContentType "application/json" `
        -Body (@{ target = "$LabBase/login.php"; username = $LabUser; password = $LabPassword; reason = "preflight credential check"; actor_id = "operator" } | ConvertTo-Json)
    if ($login.outcome -ne "established") {
        Fail ("the lab login did not establish a session: outcome=$($login.outcome) reason=$($login.reason). " +
            "Open $LabBase/setup.php and press 'Create / Reset Database' (it restores admin // password), " +
            "or re-run this check with -LabUser/-LabPassword for the credentials this instance actually uses.")
    }
    Write-Host "lab login: established session=$($login.session_id) cookies=$($login.cookie_names -join ',')"
} finally {
    try {
        Invoke-RestMethod -UseBasicParsing -Method Delete `
            -Uri "$base/engagements/$ScratchEngagement`?actor_id=operator&reason=preflight" | Out-Null
    } catch {
        Write-Host "warning: scratch project $ScratchEngagement was not deleted: $($_.Exception.Message)"
    }
}

Write-Host "DVWA PRECHECK OK"
Write-Host "health=ok active_run_count=$($daemon.active_run_count) active_lane_count=$($daemon.active_lane_count) has_ready=$($daemon.has_ready) active_leases=$activeLeases"
