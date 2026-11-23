param(
    [string]$CandidateOracle = "",
    [string]$CandidateReplay = "",
    [string]$CandidateScorecard = "",
    [string]$CandidateMaturityOutput = ""
)

$ErrorActionPreference = "Stop"

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Step exited with code $LASTEXITCODE"
    }
}

Write-Host "== backend acceptance =="
python -m pytest `
  tests/unit/test_agent_framework.py `
  tests/unit/test_host_stage_attack_channels.py `
  tests/unit/test_host_stage_next_action_codes.py `
  tests/unit/test_worker_daemon_scheduling.py `
  tests/unit/test_contract_audit.py `
  tests/unit/test_v2_contract_fixes.py `
  tests/unit/test_create_app_smoke.py `
  tests/unit/test_historical_capability_floor.py `
  tests/unit/test_acceptance_oracle_regression.py `
  tests/unit/test_host_contract_replay.py `
  -q
Assert-LastExitCode "backend acceptance tests"

Write-Host "== ruff =="
python -m ruff check `
  --config pyproject.toml `
  --select E4,E7,E9,F `
  services/api/netsec_control_plane
Assert-LastExitCode "ruff"

$maturityInputs = @($CandidateOracle, $CandidateReplay, $CandidateScorecard) | Where-Object { $_ }
if ($maturityInputs.Count -gt 0 -and $maturityInputs.Count -lt 3) {
  throw "CandidateOracle, CandidateReplay and CandidateScorecard must be supplied together"
}

if ($CandidateOracle -and -not $CandidateReplay) {
  Write-Host "== historical capability high-watermark gate =="
  python scripts/capability_release_gate.py $CandidateOracle
  if ($LASTEXITCODE -ne 0) {
    throw "candidate capability oracle regressed below R124/R145 high-watermarks"
  }
}

if ($CandidateOracle -and $CandidateReplay -and $CandidateScorecard) {
  Write-Host "== capability, replay, behavior and scorecard maturity gate =="
  $maturityArgs = @(
    "scripts/capability_maturity_gate.py",
    $CandidateOracle,
    "--replay", $CandidateReplay,
    "--scorecard", $CandidateScorecard
  )
  if ($CandidateMaturityOutput) {
    $maturityArgs += @("--output", $CandidateMaturityOutput)
  }
  python @maturityArgs
  Assert-LastExitCode "capability maturity gate"
}

Write-Host "== frontend typecheck/build =="
Push-Location apps/web
npm run typecheck
Assert-LastExitCode "frontend typecheck"
npm run build
Assert-LastExitCode "frontend build"
Pop-Location
