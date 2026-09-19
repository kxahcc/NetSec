$ErrorActionPreference = "Stop"

Write-Output "[*] Checking containers..."
docker compose -f (Join-Path $PSScriptRoot "docker-compose.yml") ps

# The ports this lab publishes, and the service each one is.  A listening socket is not
# enough on its own: Docker's port forwarding has been seen accepting a connection and
# never answering it, so each port also gets one HTTP request that must return a status.
$targets = @(
    @{ Port = 9100; Path = "/login.php"; What = "DVWA" },
    @{ Port = 9101; Path = "/";          What = "WordPress" },
    @{ Port = 8800; Path = "/";          What = "vulnpy" }
)

Write-Output "[*] Local port listeners and one HTTP request each..."
foreach ($target in $targets) {
    $listening = Get-NetTCPConnection -LocalPort $target.Port -State Listen -ErrorAction SilentlyContinue
    if (-not $listening) {
        Write-Output ("  MISS {0} :{1} ({2} may still be starting)" -f $target.What, $target.Port, $target.What)
        continue
    }
    try {
        $response = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Uri ("http://127.0.0.1:{0}{1}" -f $target.Port, $target.Path)
        Write-Output ("  OK   {0} :{1} -> HTTP {2}" -f $target.What, $target.Port, $response.StatusCode)
    } catch {
        Write-Output ("  WARN {0} :{1} listens but did not answer: {2}" -f $target.What, $target.Port, $_.Exception.Message)
    }
}

Write-Output "[*] Host LAN IPs (use one Kali can reach):"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
    Select-Object -ExpandProperty IPAddress

Write-Output "[*] From Kali run:"
Write-Output "  HOST_IP=<one of the IPs above>"
Write-Output '  nc -vz $HOST_IP 9100 && nc -vz $HOST_IP 9101 && nc -vz $HOST_IP 8800'
Write-Output "  curl -fsS -o /dev/null -w '%{http_code}\n' http://`$HOST_IP:9100/login.php"

Write-Output "[*] Then, from the repo root, the platform's own gate:"
Write-Output "  powershell -ExecutionPolicy Bypass -File scripts/check_dvwa_preflight.ps1"
