param(
    [string]$BaseUrl = "http://127.0.0.1:18000",
    [string]$LabBase = "http://127.0.0.1:9100",
    [string]$LabUser = "admin",
    [string]$LabPassword = "password",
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

$v3Runs = @(Invoke-RestMethod -UseBasicParsing "$base/runtime-v3/runs?limit=500")
$activeV3Runs = @($v3Runs | Where-Object {
    $_.status -in @("planned", "running")
})
if ($activeV3Runs.Count -ne 0) {
    $ids = @($activeV3Runs | ForEach-Object { "$($_.run_id):$($_.status)" }) -join ", "
    Fail "active Runtime V3 execution must be closed before acceptance: $ids"
}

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

$labSessionCookie = Get-LabCookie $securitySession.Cookies "PHPSESSID"
if (-not $labSessionCookie) {
    Fail ("the lab login did not establish a session. Open $LabBase/setup.php and press " +
        "'Create / Reset Database' (it restores admin // password), or re-run this check with " +
        "-LabUser/-LabPassword for the credentials this instance actually uses.")
}
Write-Host "lab login: established session cookie=$($labSessionCookie.Name)"

Write-Host "DVWA PRECHECK OK"
Write-Host "health=ok active_runtime_v3_runs=0"
