$ErrorActionPreference = "Stop"

$baseUrl = if ($env:OLLAMA_BASE_URL) { $env:OLLAMA_BASE_URL } else { "http://127.0.0.1:11435" }
$model = if ($env:OLLAMA_MODEL) { $env:OLLAMA_MODEL } else { "DeepHat/DeepHat-V1-7B" }

Write-Host "[*] Checking Ollama at $baseUrl"
Invoke-RestMethod -Uri "$baseUrl/api/tags" -Method Get | ConvertTo-Json -Depth 8

Write-Host "[*] Testing model $model"
$body = @{
  model = $model
  messages = @(
    @{
      role = "user"
      content = "Reply with exactly: ollama-ok"
    }
  )
  stream = $false
} | ConvertTo-Json -Depth 8

Invoke-RestMethod -Uri "$baseUrl/api/chat" -Method Post -ContentType "application/json" -Body $body | ConvertTo-Json -Depth 8
