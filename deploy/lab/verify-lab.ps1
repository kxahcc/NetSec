$ErrorActionPreference = "Stop"

Write-Output "[*] Checking containers..."
docker compose -f (Join-Path $PSScriptRoot "docker-compose.yml") ps

$ports = 3000, 8081, 8080, 9090, 1445
Write-Output "[*] Local port listeners..."
foreach ($port in $ports) {
    $listening = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($listening) {
        Write-Output "  OK  :$port"
    } else {
        Write-Output "  MISS:$port (container may still be starting)"
    }
}

Write-Output "[*] Host LAN IPs (use one Kali can reach):"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
    Select-Object -ExpandProperty IPAddress

Write-Output "[*] From Kali run:"
Write-Output "  HOST_IP=<one of the IPs above>"
Write-Output '  nc -vz $HOST_IP 3000 && nc -vz $HOST_IP 8081 && nc -vz $HOST_IP 8080 && nc -vz $HOST_IP 1445'
