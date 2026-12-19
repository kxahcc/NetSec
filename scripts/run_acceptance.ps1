param(
    [string]$CandidateOracle = "",
    [string]$CandidateReplay = "",
    [string]$CandidateScorecard = "",
    [string]$CandidateMaturityOutput = "",
    [string]$ClosureLedger = "",
    [string]$CapabilityBaseline = "",
    [string]$RequirementLedger = "docs/runtime-v3-contracts/requirement-ledger.json",
    [string]$RuntimeOwnershipManifest = "docs/gates/runtime-ownership.json",
    [string]$CandidateProvenance = "",
    [string]$RuntimeBaseline = "tests/fixtures/runtime-v3/metrics-baseline.json",
    [string]$HoldoutReport = "artifacts/release-holdout-gate.json",
    [string]$RegressionReport = "artifacts/release-regression-gate.json",
    [string]$RegressionBaseline = "docs/gates/release-regression-baseline.json",
    [ValidateSet("pre-run", "post-run")]
    [string]$ReleaseMode = "pre-run",
    [switch]$AdmitLiveRun
)

$ErrorActionPreference = "Stop"

function Assert-LastExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Step exited with code $LASTEXITCODE"
    }
}

Write-Host "== backend acceptance =="
python -m pytest `
  tests/unit/test_runtime_v3_kernel.py `
  tests/unit/test_host_stage_attack_channels.py `
  tests/unit/test_host_stage_next_action_codes.py `
  tests/unit/test_runtime_v3_execution.py `
  tests/unit/test_runtime_v3_acceptance_report.py `
  tests/unit/test_capability_maturity_gate.py `
  tests/unit/test_contract_audit.py `
  tests/unit/test_v2_contract_fixes.py `
  tests/unit/test_create_app_smoke.py `
  tests/unit/test_historical_capability_floor.py `
  tests/unit/test_acceptance_oracle_regression.py `
  tests/unit/test_host_contract_replay.py `
  tests/unit/test_runtime_ratchet_gate.py `
  tests/unit/test_holdout_gate.py `
  tests/unit/test_release_regression_gate.py `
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
    "--scorecard", $CandidateScorecard,
    "--runtime-baseline", $RuntimeBaseline
  )
  if ($CandidateMaturityOutput) {
    $maturityArgs += @("--output", $CandidateMaturityOutput)
  }
  python @maturityArgs
  Assert-LastExitCode "capability maturity gate"
}

if ($ClosureLedger -or $CapabilityBaseline -or $AdmitLiveRun) {
  if (-not $ClosureLedger -or -not $CapabilityBaseline) {
    throw "ClosureLedger and CapabilityBaseline are required for release admission"
  }
  if ($ReleaseMode -eq "post-run" -and (-not $CandidateOracle -or -not $CandidateReplay -or -not $CandidateScorecard)) {
    throw "CandidateOracle, CandidateReplay and CandidateScorecard are required for release admission"
  }
  Write-Host "== fail-closed release admission gate =="
  if ($ReleaseMode -eq "post-run" -or $AdmitLiveRun) {
    python scripts/release_regression_gate.py `
      --baseline $RegressionBaseline `
      --output $RegressionReport
    Assert-LastExitCode "full unit, guard and deterministic replay gate"
    python scripts/holdout_gate.py --output $HoldoutReport
    Assert-LastExitCode "holdout and anti-overfit gate"
  }
  $releaseArgs = @(
    "scripts/release_gate.py",
    "--ledger", $ClosureLedger,
    "--requirements", $RequirementLedger,
    "--baseline", $CapabilityBaseline,
    "--runtime-ownership", $RuntimeOwnershipManifest,
    "--mode", $ReleaseMode
  )
  if ($CandidateOracle) {
    $releaseArgs += @("--candidate", $CandidateOracle)
  }
  if ($CandidateReplay) {
    $releaseArgs += @("--replay", $CandidateReplay)
  }
  if ($CandidateScorecard) {
    $releaseArgs += @("--scorecard", $CandidateScorecard)
  }
  if ($CandidateProvenance) {
    $releaseArgs += @("--provenance", $CandidateProvenance)
  }
  if ($RuntimeBaseline) {
    $releaseArgs += @("--runtime-baseline", $RuntimeBaseline)
  }
  if ($HoldoutReport) {
    $releaseArgs += @("--holdout-report", $HoldoutReport)
  }
  if ($RegressionReport) {
    $releaseArgs += @("--regression-report", $RegressionReport)
  }
  if ($RegressionBaseline) {
    $releaseArgs += @("--regression-baseline", $RegressionBaseline)
  }
  if ($AdmitLiveRun) {
    $releaseArgs += "--admit-live-run"
  }
  python @releaseArgs
  Assert-LastExitCode "release admission gate"
}
