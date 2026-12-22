from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = (
    ROOT
    / "tests"
    / "fixtures"
    / "runtime-v3"
    / "g52b-concurrency-staging-boundaries.json"
)
SCRIPT = ROOT / "tests" / "gates" / "runtime_v3_g52b_gate.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _manifest() -> dict[str, Any]:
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


def _cases(nodes: tuple[str, ...]) -> list[dict[str, str]]:
    return [
        {
            "key": f"{Path(node.split('::')[0]).stem}::{node.split('::', 1)[1]}",
            "status": "passed",
        }
        for node in nodes
    ]


def test_g52b_manifest_covers_all_groups_and_real_test_nodes() -> None:
    module = _load_module("runtime_v3_g52b_gate_manifest", SCRIPT)
    manifest = _manifest()
    assert (
        manifest["schema_version"]
        == "netsec.runtime_v3_g52b_concurrency_staging_manifest/1"
    )
    assert manifest["mode"] == "offline_only"
    assert (
        tuple(item["control_group_id"] for item in manifest["control_groups"])
        == module.REQUIRED_CONTROL_GROUPS
    )
    assert len(manifest["control_groups"]) == 5
    assert set(module.REQUIRED_OUTCOMES) <= set(manifest["required_outcomes"])
    nodes = module.manifest_node_ids(manifest)
    assert len(nodes) >= 45
    for node_id in nodes:
        relative, separator, function_name = node_id.partition("::")
        assert separator and relative.startswith("tests/unit/test_"), node_id
        path = ROOT / relative
        assert path.is_file(), node_id
        assert function_name.split("[", 1)[0] in _test_functions(path), node_id
    for group in manifest["control_groups"]:
        assert group["golden_tests"], group["control_group_id"]
        assert group["negative_tests"], group["control_group_id"]


def test_g52b_gate_passes_only_clean_complete_matrix() -> None:
    module = _load_module("runtime_v3_g52b_gate_evaluator", SCRIPT)
    manifest = _manifest()
    nodes = module.manifest_node_ids(manifest)
    cases = _cases(nodes)
    global_results = module.golden_results(
        cases,
        [str(item) for item in manifest["global_contract_tests"]],
    )
    groups = module.group_results(manifest, cases)
    passed = module.evaluate_g52b_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        global_results=global_results,
        groups=groups,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert passed["passed"] is True
    assert passed["failures"] == []

    dirty = module.evaluate_g52b_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        global_results=global_results,
        groups=groups,
        returncode=0,
        commit="a" * 40,
        dirty=True,
    )
    assert dirty["passed"] is False
    assert any(item["kind"] == "source_worktree_dirty" for item in dirty["failures"])

    skipped_cases = copy.deepcopy(cases)
    skipped_cases[-1]["status"] = "skipped"
    skipped_groups = module.group_results(manifest, skipped_cases)
    skipped = module.evaluate_g52b_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 1},
        global_results=global_results,
        groups=skipped_groups,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert skipped["passed"] is False
    assert any(
        item["kind"] == "g52b_required_tests_skipped"
        for item in skipped["failures"]
    )


def test_g52b_gate_fails_closed_for_missing_group_or_outcome() -> None:
    module = _load_module("runtime_v3_g52b_gate_coverage", SCRIPT)
    manifest = _manifest()
    missing = copy.deepcopy(manifest)
    missing["control_groups"] = missing["control_groups"][:-1]
    nodes = module.manifest_node_ids(missing)
    cases = _cases(nodes)
    report = module.evaluate_g52b_gate(
        missing,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        global_results=module.golden_results(
            cases,
            missing["global_contract_tests"],
        ),
        groups=module.group_results(missing, cases),
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert report["passed"] is False
    assert any(
        item["kind"] == "control_group_coverage_mismatch"
        for item in report["failures"]
    )

    missing_outcome = copy.deepcopy(manifest)
    missing_outcome["required_outcomes"] = missing_outcome["required_outcomes"][:-1]
    nodes = module.manifest_node_ids(missing_outcome)
    cases = _cases(nodes)
    outcome_report = module.evaluate_g52b_gate(
        missing_outcome,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        global_results=module.golden_results(
            cases,
            missing_outcome["global_contract_tests"],
        ),
        groups=module.group_results(missing_outcome, cases),
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert outcome_report["passed"] is False
    assert any(
        item["kind"] == "required_outcomes_missing"
        for item in outcome_report["failures"]
    )
