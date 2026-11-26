param(
    [string]$BaseUrl = "http://127.0.0.1:18000",
    [string]$LabBase = "http://127.0.0.1:9100",
    [string]$LabUser = "admin",
    [string]$LabPassword = "password",
    [string]$ScratchEngagement = "eng_preflight_dvwa",
    [string]$KaliHost = "kali@10.134.86.80",
    [string]$ControlPlaneBase = "http://127.0.0.1:9100",
    [string]$ControlPlaneTarget = "",
    [switch]$AllowNonCanonicalTarget
)

$ErrorActionPreference = "Stop"

$base = $BaseUrl.TrimEnd("/")
$controlPlaneBase = $ControlPlaneBase.TrimEnd("/")
if (-not $ControlPlaneTarget) {
    $ControlPlaneTarget = "$controlPlaneBase/login.php"
}

if (-not $AllowNonCanonicalTarget) {
    $targetUri = [Uri]::new($ControlPlaneTarget)
    if ($targetUri.Port -ne 9100) {
        Fail "canonical DVWA acceptance target must use Kali 127.0.0.1:9100; got $ControlPlaneTarget. Use -AllowNonCanonicalTarget only for an explicitly isolated experiment."
    }
}

function Fail($message) {
    Write-Host "DVWA PRECHECK FAIL: $message"
    exit 1
}

function Get-LabCookie($cookieContainer, [string]$name) {
    $uri = [Uri]::new($LabBase)
    return $cookieContainer.GetCookies($uri) | Where-Object { $_.Name -eq $name } | Select-Object -First 1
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

# The Agent tools run on Kali, not on this Windows host. Checking only the LAN
# target path above can pass while the reverse tunnel used by the control plane is
# down -- the exact condition that ended R102 as target_unreachable.
if ($KaliHost) {
    $controlPlaneCode = [string](& ssh -o BatchMode=yes -o ConnectTimeout=8 $KaliHost "curl -sS -o /dev/null -w '%{http_code}' --max-time 15 '$ControlPlaneTarget'")
    $controlPlaneCode = $controlPlaneCode.Trim()
    if ($LASTEXITCODE -ne 0 -or $controlPlaneCode -ne "200") {
        Fail "control-plane target path is unavailable at $KaliHost $ControlPlaneTarget (http=$controlPlaneCode); run scripts/start_dvwa_tunnel.ps1"
    }
    $controlPlaneMarker = [string](& ssh -o BatchMode=yes -o ConnectTimeout=8 $KaliHost "curl -fsS --max-time 15 '$ControlPlaneTarget' | grep -qi 'Damn Vulnerable Web Application' && printf ok")
    if ($LASTEXITCODE -ne 0 -or $controlPlaneMarker.Trim() -ne "ok") {
        Fail "Kali target path returned HTTP 200 without the expected DVWA login marker: $ControlPlaneTarget"
    }
    Write-Host "control-plane target path: $ControlPlaneTarget via $KaliHost -> $controlPlaneCode"
}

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

# The benchmark oracle assumes one fixed security level. R145 accepted a
# tokenless CSRF change while R148 received CSRF-token failures against the same
# nominal lab; that is an environment regression, not an Agent reasoning result.
# Pin security=low through the target's own authenticated UI before every run.
$securitySession = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$loginPage = Invoke-WebRequest -UseBasicParsing -Uri "$LabBase/login.php" `
    -TimeoutSec 15 -WebSession $securitySession
$loginTokenMatch = [regex]::Match(
    $loginPage.Content,
    'name=["'']user_token["''][^>]*value=["'']([^"'']+)["'']',
    [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
)
if (-not $loginTokenMatch.Success) {
    Fail "unable to parse the lab login user_token for security-level pinning"
}
Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$LabBase/login.php" `
    -TimeoutSec 15 -WebSession $securitySession -Body @{
        username = $LabUser
        password = $LabPassword
        Login = "Login"
        user_token = [System.Net.WebUtility]::HtmlDecode($loginTokenMatch.Groups[1].Value)
    } | Out-Null
$securityPage = Invoke-WebRequest -UseBasicParsing -Uri "$LabBase/security.php" `
    -TimeoutSec 15 -WebSession $securitySession
$securityTokenMatch = [regex]::Match(
    $securityPage.Content,
    'name=["'']user_token["''][^>]*value=["'']([^"'']+)["'']',
    [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
)
$securityCookie = Get-LabCookie $securitySession.Cookies "security"
$selectedSecurity = [regex]::Match(
    $securityPage.Content,
    'name=["'']security["''][\s\S]*?<option[^>]*value=["'']([^"'']+)["''][^>]*selected',
    [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
)
if (-not $securityTokenMatch.Success) {
    Fail "unable to parse the lab security.php user_token"
}
if (
    (-not $securityCookie -or $securityCookie.Value -ne "low") -and
    (-not $selectedSecurity.Success -or $selectedSecurity.Groups[1].Value -ne "low")
) {
    Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$LabBase/security.php" `
        -TimeoutSec 15 -WebSession $securitySession -Body @{
            security = "low"
            seclev_submit = "Submit"
            user_token = [System.Net.WebUtility]::HtmlDecode($securityTokenMatch.Groups[1].Value)
        } | Out-Null
    $securityCookie = Get-LabCookie $securitySession.Cookies "security"
    $securityPage = Invoke-WebRequest -UseBasicParsing -Uri "$LabBase/security.php" `
        -TimeoutSec 15 -WebSession $securitySession
    $selectedSecurity = [regex]::Match(
        $securityPage.Content,
        'name=["'']security["''][\s\S]*?<option[^>]*value=["'']([^"'']+)["''][^>]*selected',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
}
if (
    (-not $securityCookie -or $securityCookie.Value -ne "low") -and
    (-not $selectedSecurity.Success -or $selectedSecurity.Groups[1].Value -ne "low")
) {
    Fail "DVWA security level could not be pinned to low"
}
Write-Host "lab security level: low"

# Uploaded PoCs and prior-run artefacts change both the target's attack surface
# and the acceptance oracle (for example, /hackable/uploads/ becomes non-empty).
# Require a clean authenticated autoindex before every acceptance run.
$uploadsPage = Invoke-WebRequest -UseBasicParsing -Uri "$LabBase/hackable/uploads/" `
    -TimeoutSec 15 -WebSession $securitySession
if ($uploadsPage.Content -notmatch '<title>\s*Index of /hackable/uploads\s*</title>') {
    Fail "the DVWA uploads directory is not an exposed autoindex"
}
$uploadsEntries = @(
    foreach ($match in [regex]::Matches(
        $uploadsPage.Content,
        '<a href=["'']([^"'']+)["'']>([^<]+)</a>',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )) {
        $href = [System.Net.WebUtility]::HtmlDecode($match.Groups[1].Value)
        $name = [System.Net.WebUtility]::HtmlDecode($match.Groups[2].Value).Trim()
        if ($href -match '^\?' -or $href -in @('../', '..', '/hackable/')) {
            continue
        }
        $name
    }
)
if ($uploadsEntries.Count -gt 0) {
    Fail "the DVWA uploads directory is not clean: $($uploadsEntries -join ', ')"
}
Write-Host "lab uploads directory: empty"

try {
    Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements" -ContentType "application/json" `
        -Body (@{ engagement_id = $ScratchEngagement; root_urls = @($controlPlaneBase + '/'); risk_mode = "open_mode" } | ConvertTo-Json) | Out-Null
    $ingested = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$ScratchEngagement/assets:ingest" `
        -ContentType "application/json" `
        -Body (@{ discoveries = @(@{ asset_type = "url"; value = "$controlPlaneBase/"; source_id = "preflight"; source_type = "operator_manual" }) } | ConvertTo-Json -Depth 4)
    $assetId = $ingested.assets[0].asset_id
    Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$ScratchEngagement/assets:approve" `
        -ContentType "application/json" -Body (@{ asset_ids = @($assetId); actor_id = "operator" } | ConvertTo-Json) | Out-Null
    $login = Invoke-RestMethod -UseBasicParsing -Method Post -Uri "$base/engagements/$ScratchEngagement/web-login:attempt" `
        -ContentType "application/json" `
        -Body (@{ target = "$controlPlaneBase/login.php"; username = $LabUser; password = $LabPassword; reason = "preflight credential check"; actor_id = "operator" } | ConvertTo-Json)
    if ($login.outcome -ne "established") {
        Fail ("the lab login did not establish a session: outcome=$($login.outcome) reason=$($login.reason). " +
            "Open $LabBase/setup.php and press 'Create / Reset Database' (it restores admin // password), " +
            "or re-run this check with -LabUser/-LabPassword for the credentials this instance actually uses.")
    }
    Write-Host "lab login: established session=$($login.session_id) cookies=$($login.cookie_names -join ',')"
} finally {
    try {
        # Never delete a scratch engagement while its generic lane future is still
        # running: the in-memory daemon future would no longer be polled for cleanup
        # and could keep active_lane_count above zero until a process restart.
        try {
            $scratchRuntime = Invoke-RestMethod -UseBasicParsing -Uri "$base/engagements/$ScratchEngagement/agent-runtime"
            foreach ($task in $scratchRuntime.tasks) {
                if ($task.status -in @("planned", "ready", "running", "waiting_user", "deferred", "blocked")) {
                    $taskId = [uri]::EscapeDataString($task.task_id)
                    Invoke-RestMethod -UseBasicParsing -Method Post `
                        -Uri "$base/engagements/$ScratchEngagement/agent-runtime/tasks/$taskId`:cancel" `
                        -ContentType "application/json" `
                        -Body (@{ actor_id = "operator"; reason = "preflight cleanup" } | ConvertTo-Json) | Out-Null
                }
            }
        } catch {
            Write-Host "warning: scratch runtime cleanup failed: $($_.Exception.Message)"
        }
        try {
            $scratchRuns = Invoke-RestMethod -UseBasicParsing -Uri "$base/engagements/$ScratchEngagement/host-runs"
            foreach ($run in $scratchRuns.host_runs) {
                if ($run.status -in @("prepared", "running", "paused")) {
                    $runId = [uri]::EscapeDataString($run.run_id)
                    Invoke-RestMethod -UseBasicParsing -Method Post `
                        -Uri "$base/engagements/$ScratchEngagement/host-runs/$runId`:cancel" `
                        -ContentType "application/json" `
                        -Body (@{ actor_id = "operator"; reason = "preflight cleanup"; terminate_process = $true } | ConvertTo-Json) | Out-Null
                }
            }
        } catch {
            Write-Host "warning: scratch Host-run cleanup failed: $($_.Exception.Message)"
        }
        Start-Sleep -Milliseconds 500
        Invoke-RestMethod -UseBasicParsing -Method Delete `
            -Uri "$base/engagements/$ScratchEngagement`?actor_id=operator&reason=preflight" | Out-Null
    } catch {
        Write-Host "warning: scratch project $ScratchEngagement was not deleted: $($_.Exception.Message)"
    }
}

Write-Host "DVWA PRECHECK OK"
Write-Host "health=ok active_run_count=$($daemon.active_run_count) active_lane_count=$($daemon.active_lane_count) has_ready=$($daemon.has_ready) active_leases=$activeLeases"
