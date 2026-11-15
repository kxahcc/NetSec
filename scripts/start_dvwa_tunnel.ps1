param(
    [string]$KaliHost = "kali@10.134.86.80",
    [int]$Port = 9100
)

$ErrorActionPreference = "Stop"

$mapping = "127.0.0.1:{0}:127.0.0.1:{0}" -f $Port
$existing = Get-CimInstance Win32_Process |
    Where-Object {
        $_.Name -eq "ssh.exe" -and
        $_.CommandLine -and
        $_.CommandLine.Contains($mapping)
    } |
    Select-Object -First 1

if (-not $existing) {
    $process = Start-Process -FilePath "ssh.exe" -ArgumentList @(
        "-N",
        "-T",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-R", $mapping,
        $KaliHost
    ) -WindowStyle Hidden -PassThru
} else {
    $process = Get-Process -Id $existing.ProcessId -ErrorAction Stop
}

$url = "http://127.0.0.1:$Port/login.php"
for ($attempt = 1; $attempt -le 10; $attempt++) {
    Start-Sleep -Seconds 1
    $code = [string](& ssh -o BatchMode=yes -o ConnectTimeout=3 $KaliHost "curl -sS -o /dev/null -w '%{http_code}' --max-time 3 '$url'")
    $code = $code.Trim()
    if ($LASTEXITCODE -eq 0 -and $code -eq "200") {
        Write-Host "DVWA tunnel OK: Windows 127.0.0.1:$Port -> $KaliHost PID=$($process.Id)"
        exit 0
    }
}

throw "DVWA tunnel did not become ready at $KaliHost $url"
