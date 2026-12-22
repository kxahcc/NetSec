from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "g51a-golden-traces.json"
SCRIPT = ROOT / "tests" / "gates" / "runtime_v3_g51a_gate.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _manifest() -> dict:
    payload = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _test_functions(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    }


def test_g51a_manifest_covers_all_cross_domain_scenarios_and_nodes() -> None:
    module = _load_module("runtime_v3_g51a_gate_manifest", SCRIPT)
    manifest = _manifest()
    assert manifest["schema_version"] == "netsec.runtime_v3_g51a_golden_trace_manifest/1"
    assert manifest["mode"] == "offline_only"
    assert set(module.REQUIRED_OUTCOMES) <= set(manifest["required_outcomes"])
    scenarios = manifest["scenarios"]
    assert tuple(item["scenario_id"] for item in scenarios) == module.REQUIRED_SCENARIOS
    nodes = module.scenario_node_ids(manifest)
    assert len(nodes) >= 8
    for scenario in scenarios:
        assert scenario["domains"], scenario["scenario_id"]
        assert scenario["golden_tests"], scenario["scenario_id"]
        assert scenario["fault_tests"], scenario["scenario_id"]
        for node_id in (*scenario["golden_tests"], *scenario["fault_tests"]):
            relative, separator, function_name = node_id.partition("::")
            assert separator and relative.startswith("tests/unit/test_runtime_v3_"), node_id
            path = ROOT / relative
            assert path.is_file(), node_id
            assert function_name in _test_functions(path), node_id


def test_g51a_gate_evaluator_fails_closed_for_skip_dirty_and_scenario_gaps() -> None:
    module = _load_module("runtime_v3_g51a_gate_evaluator", SCRIPT)
    manifest = _manifest()
    nodes = module.scenario_node_ids(manifest)
    cases = [
        {"key": f"{Path(node.split('::')[0]).stem}::{node.split('::')[1]}", "status": "passed"}
        for node in nodes
    ]
    scenarios = module.scenario_results(manifest, cases)

    passed = module.evaluate_g51a_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        scenarios=scenarios,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert passed["passed"] is True

    skipped = module.evaluate_g51a_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 1},
        scenarios=scenarios,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert skipped["passed"] is False
    assert any(item["kind"] == "g51a_required_tests_skipped" for item in skipped["failures"])

    dirty = module.evaluate_g51a_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        scenarios=scenarios,
        returncode=0,
        commit="a" * 40,
        dirty=True,
    )
    assert dirty["passed"] is False
    assert any(item["kind"] == "source_worktree_dirty" for item in dirty["failures"])

    missing_scenario = module.evaluate_g51a_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        scenarios=scenarios[:-1],
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert missing_scenario["passed"] is False
    assert any(
        item["kind"] == "scenario_coverage_mismatch"
        for item in missing_scenario["failures"]
    )

    missing_outcomes = copy.deepcopy(manifest)
    missing_outcomes["required_outcomes"] = missing_outcomes["required_outcomes"][:-1]
    outcome_report = module.evaluate_g51a_gate(
        missing_outcomes,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        scenarios=scenarios,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert outcome_report["passed"] is False
    assert any(
        item["kind"] == "required_outcomes_missing"
        for item in outcome_report["failures"]
    )

    drifted_scenarios = copy.deepcopy(list(scenarios))
    drifted_scenarios[0]["domains"] = ["recon", "web"]
    domain_report = module.evaluate_g51a_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        scenarios=drifted_scenarios,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert domain_report["passed"] is False
    assert any(
        item["kind"] == "scenario_domains_mismatch"
        for item in domain_report["failures"]
    )
