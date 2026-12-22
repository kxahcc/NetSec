from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "tests" / "fixtures" / "runtime-v3" / "g53b-pressure-baseline.json"
GATE = ROOT / "tests" / "gates" / "runtime_v3_g53b_gate.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _baseline() -> dict:
    payload = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _cases(nodes: tuple[str, ...]) -> list[dict[str, str]]:
    return [
        {
            "key": f"{Path(node.split('::')[0]).stem}::{node.split('::', 1)[1]}",
            "status": "passed",
        }
        for node in nodes
    ]


def _observations(baseline: dict) -> dict:
    workloads = copy.deepcopy(baseline["workloads"])
    timing = {
        "scheduler_tick_p95_ms": 100.0,
        "restart_takeover_ms": 50.0,
        "retention_scan_ms": 10.0,
        "admission_blocked_calls": 6,
    }
    return {
        "workloads": copy.deepcopy(workloads),
        "iteration_workloads": [copy.deepcopy(workloads) for _ in range(3)],
        "iteration_timings": [copy.deepcopy(timing) for _ in range(3)],
        "timing_reference": copy.deepcopy(baseline["timing_reference"]),
    }


def _evaluate(
    module,
    baseline: dict,
    observations: dict,
    *,
    cases: list[dict[str, str]] | None = None,
    counts: dict[str, int] | None = None,
    returncode: int = 0,
    dirty: bool = False,
):
    nodes = module.required_tests(baseline)
    return module.evaluate_g53b_gate(
        baseline,
        observations,
        tests_run=nodes,
        cases=cases if cases is not None else _cases(nodes),
        junit_counts=counts or {"passed": len(nodes), "failed": 0, "skipped": 0},
        returncode=returncode,
        commit="a" * 40,
        dirty=dirty,
    )


def test_g53b_gate_passes_only_clean_complete_measured_pressure_baseline() -> None:
    module = _load_module("runtime_v3_g53b_gate_clean", GATE)
    baseline = _baseline()
    assert baseline["schema_version"] == "netsec.runtime_v3_g53b_pressure_baseline/1"
    assert baseline["baseline_kind"] == "measured_offline_sustained_pressure_baseline"
    assert baseline["generated_from"]["iterations"] == 3
    assert baseline["timing_reference"]["measurement_count"] == 3
    assert baseline["hard_contract"]["active_limit_global"] == 3
    assert baseline["hard_contract"]["active_overcommit_count_ceiling"] == 0

    report = _evaluate(module, baseline, _observations(baseline))
    assert report["passed"] is True
    assert report["failures"] == []
    assert report["schema_version"] == "netsec.runtime_v3_g53b_gate/1"
    assert report["mode"] == "offline_only"
    assert report["pytest"]["skipped_count"] == 0


def test_g53b_gate_fails_on_overcommit_duplicate_cross_scope_or_retention_regression() -> None:
    module = _load_module("runtime_v3_g53b_gate_regression", GATE)
    baseline = _baseline()
    observations = _observations(baseline)
    altered = copy.deepcopy(observations["iteration_workloads"][0])
    altered["multi_project"]["peak_active_global"] = 4
    altered["multi_project"]["active_overcommit_count"] = 1
    altered["multi_project"]["duplicate_run_ids"] = 1
    altered["multi_project"]["cross_project_link_count"] = 1
    altered["background_cancel"]["cancelled_operation_future_runs"] = 1
    altered["restart_takeover"]["missed_recoverable_runs"] = 1
    altered["retention_history"]["missed_old_terminal_files"] = 1
    observations["iteration_workloads"][0] = altered
    observations["workloads"] = copy.deepcopy(altered)
    observations["iteration_timings"][0]["admission_blocked_calls"] = 0
    observations["iteration_timings"][0]["scheduler_tick_p95_ms"] = 6000.0

    report = _evaluate(module, baseline, observations)
    kinds = {item["kind"] for item in report["failures"]}
    assert report["passed"] is False
    assert "metric_mismatch" in kinds
    assert "admission_pressure_not_observed" in kinds
    assert "scheduler_tick_p95_ms_regressed" in kinds


def test_g53b_gate_rejects_loosened_contracts_and_g53a_ratchet_regressions(
    tmp_path: Path,
) -> None:
    module = _load_module("runtime_v3_g53b_gate_contracts", GATE)
    baseline = _baseline()
    loosened = copy.deepcopy(baseline)
    loosened["hard_contract"]["active_overcommit_count_ceiling"] = 1
    loosened["hard_contract"]["minimum_admission_blocked_calls"] = 0
    loosened["hard_contract"]["scheduler_tick_p95_ms_ceiling"] = 10000.0
    loosened["prior_ratchet"]["steady_state_cache_hit_rate_floor_min"] = 0.80

    report = _evaluate(module, loosened, _observations(baseline))
    assert report["passed"] is False
    fields = {
        item.get("field")
        for item in report["failures"]
        if item["kind"] in {"hard_contract_loosened", "prior_ratchet_declaration_loosened"}
    }
    assert {
        "active_overcommit_count_ceiling",
        "minimum_admission_blocked_calls",
        "scheduler_tick_p95_ms_ceiling",
        "steady_state_cache_hit_rate_floor_min",
    } <= fields

    fake_root = tmp_path / "repo"
    prior_path = fake_root / "tests" / "fixtures" / "runtime-v3" / "g53a-metrics-baseline.json"
    prior_path.parent.mkdir(parents=True, exist_ok=True)
    prior = json.loads(
        (ROOT / "tests" / "fixtures" / "runtime-v3" / "g53a-metrics-baseline.json").read_text(
            encoding="utf-8"
        )
    )
    prior["hard_contract"]["steady_state_cache_hit_rate_floor"] = 0.80
    prior["hard_contract"]["max_compaction_retained_ratio_ceiling"] = 0.50
    prior_path.write_text(json.dumps(prior), encoding="utf-8")
    original_root = module.ROOT
    try:
        module.ROOT = fake_root
        prior_report = _evaluate(module, baseline, _observations(baseline))
    finally:
        module.ROOT = original_root
    assert prior_report["passed"] is False
    prior_kinds = {item["kind"] for item in prior_report["failures"]}
    assert "prior_g53a_contract_loosened" in prior_kinds


def test_g53b_gate_fails_closed_for_dirty_skipped_missing_or_failed_tests() -> None:
    module = _load_module("runtime_v3_g53b_gate_fail_closed", GATE)
    baseline = _baseline()
    observations = _observations(baseline)
    nodes = module.required_tests(baseline)

    dirty = _evaluate(module, baseline, observations, dirty=True)
    assert dirty["passed"] is False
    assert any(item["kind"] == "source_worktree_dirty" for item in dirty["failures"])

    skipped_cases = _cases(nodes)
    skipped_cases[-1]["status"] = "skipped"
    skipped = _evaluate(
        module,
        baseline,
        observations,
        cases=skipped_cases,
        counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 1},
    )
    assert skipped["passed"] is False
    assert any(
        item["kind"] == "g53b_required_tests_skipped"
        for item in skipped["failures"]
    )

    missing_cases = _cases(nodes)[:-1]
    missing = _evaluate(
        module,
        baseline,
        observations,
        cases=missing_cases,
        counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 0},
    )
    assert missing["passed"] is False
    assert any(
        item["kind"] == "required_test_not_passed" and item["status"] == "missing"
        for item in missing["failures"]
    )

    failed_cases = _cases(nodes)
    failed_cases[-1]["status"] = "failed"
    failed = _evaluate(
        module,
        baseline,
        observations,
        cases=failed_cases,
        counts={"passed": len(nodes) - 1, "failed": 1, "skipped": 0},
        returncode=1,
    )
    assert failed["passed"] is False
    assert any(item["kind"] == "g53b_pytest_failed" for item in failed["failures"])
