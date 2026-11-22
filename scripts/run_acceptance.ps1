param(
    [string]$CandidateOracle = ""
)

$ErrorActionPreference = "Stop"

Write-Host "== backend acceptance =="
python -m pytest `
  tests/unit/test_agent_framework.py `
  tests/unit/test_host_stage_status_contract.py `
  tests/unit/test_host_stage_golden_smoke.py `
  tests/unit/test_worker_daemon_scheduling.py `
  tests/unit/test_contract_audit.py `
  tests/unit/test_v2_contract_fixes.py `
  tests/unit/test_create_app_smoke.py `
  tests/unit/test_host_stage_wait_map.py `
  tests/unit/test_host_stage_no_unbounded_deferred.py `
  tests/unit/test_historical_capability_floor.py `
  tests/unit/test_acceptance_oracle_regression.py `
  tests/unit/test_host_contract_replay.py `
  -q

Write-Host "== ruff =="
python -m ruff check `
  --config pyproject.toml `
  --select E4,E7,E9,F `
  services/api/netsec_control_plane

if ($CandidateOracle) {
  Write-Host "== historical capability high-watermark gate =="
  python scripts/capability_release_gate.py $CandidateOracle
  if ($LASTEXITCODE -ne 0) {
    throw "candidate capability oracle regressed below R124/R145 high-watermarks"
  }
}

Write-Host "== frontend typecheck/build =="
Push-Location apps/web
npm run typecheck
npm run build
Pop-Location
