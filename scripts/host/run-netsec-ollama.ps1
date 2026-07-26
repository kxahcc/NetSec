$ErrorActionPreference = "Stop"

$containerName = "netsec-ollama-deephat"
$volumeName = "netsec-ollama-deephat"
$imageName = "ollama/ollama:latest"
$hostPort = "11435"
$containerPort = "11434"

Write-Host "[*] Checking Docker..."
docker version | Out-Null

Write-Host "[*] Ensuring isolated volume exists: $volumeName"
$existingVolume = docker volume ls --format "{{.Name}}" | Where-Object { $_ -eq $volumeName }
if (-not $existingVolume) {
  docker volume create $volumeName | Out-Null
  Write-Host "[+] Created volume $volumeName"
} else {
  Write-Host "[=] Volume already exists: $volumeName"
}

$existingContainer = docker ps -a --format "{{.Names}}" | Where-Object { $_ -eq $containerName }
if ($existingContainer) {
  Write-Host "[=] Container already exists: $containerName"
  $runningContainer = docker ps --format "{{.Names}}" | Where-Object { $_ -eq $containerName }
  if (-not $runningContainer) {
    Write-Host "[*] Starting existing container..."
    docker start $containerName | Out-Null
  }
} else {
  Write-Host "[*] Creating isolated Ollama container: $containerName"
  docker run -d `
    --name $containerName `
    --restart unless-stopped `
    --gpus all `
    -v "${volumeName}:/root/.ollama" `
    -p "${hostPort}:${containerPort}" `
    $imageName | Out-Null
}

Write-Host "[*] Current container status:"
docker ps --filter "name=$containerName" --format "table {{.Names}}`t{{.Image}}`t{{.Status}}`t{{.Ports}}"

Write-Host ""
Write-Host "[+] Isolated Ollama should be available on:"
Write-Host "    Host: http://127.0.0.1:$hostPort"
Write-Host "    Kali: http://192.168.78.1:$hostPort"
Write-Host ""
Write-Host "[*] Pull DeepHat with:"
Write-Host "    docker exec -it $containerName ollama pull DeepHat/DeepHat-V1-7B"
