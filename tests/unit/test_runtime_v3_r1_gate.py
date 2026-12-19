from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "r1-gate.json"
SCRIPT = ROOT / "scripts" / "runtime_v3_r1_gate.py"
FAST_GATE = ROOT / "scripts" / "runtime_v3_fast_gate.py"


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


def test_r1_manifest_covers_every_harness_phase_and_existing_golden_fault_nodes() -> None:
    module = _load_module("runtime_v3_r1_gate_manifest", SCRIPT)
    manifest = _manifest()
    assert manifest["schema_version"] == "netsec.runtime_v3_r1_gate_manifest/1"
    assert manifest["mode"] == "offline_only"
    assert set(manifest["phases"]) == {
        "H1.1",
        "H1.2",
        "H1.3",
        "H2.1",
        "H2.2",
        "H2.3",
        "H3.1",
        "H3.2",
        "H4.1",
        "H4.2",
        "H5.1",
        "H5.2",
        "H6.1",
        "H6.2",
    }
    required = module.required_tests(manifest)
    assert len(required) >= 30
    for relative in required:
        assert relative.startswith("tests/unit/test_runtime_v3_")
        assert (ROOT / relative).is_file(), relative
    golden = module.golden_node_ids(manifest)
    assert len(golden) >= 15
    for node_id in golden:
        relative, _separator, function_name = node_id.partition("::")
        assert relative in required, node_id
        assert function_name in _test_functions(ROOT / relative), node_id


def test_runtime_v3_fast_gate_selects_every_r1_required_test() -> None:
    manifest_module = _load_module("runtime_v3_r1_gate_for_fast_gate", SCRIPT)
    fast_gate = _load_module("runtime_v3_fast_gate_for_r1", FAST_GATE)
    manifest = _manifest()
    selected = set(
        fast_gate.select_tests([
            "services/agent-framework/netsec_agent_framework/runtime_v3/kernel.py"
        ])
    )
    required = set(manifest_module.required_tests(manifest))
    missing = sorted(required - selected)
    assert missing == [], "R1 required tests are not selected by fast gate: " + ",".join(missing)


def test_r1_gate_parser_and_fail_closed_evaluator(tmp_path: Path) -> None:
    module = _load_module("runtime_v3_r1_gate_evaluator", SCRIPT)
    junit = tmp_path / "junit.xml"
    junit.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="pytest" tests="2">
  <testcase classname="tests.unit.test_good" name="test_good"/>
  <testcase classname="tests.unit.test_bad" name="test_bad"><failure message="boom"/></testcase>
</testsuite></testsuites>
""",
        encoding="utf-8",
    )
    cases, counts = module.parse_junit(junit)
    assert counts == {"passed": 1, "failed": 1, "skipped": 0}
    golden = module.golden_results(
        cases,
        (
            "tests/unit/test_good.py::test_good",
            "tests/unit/test_bad.py::test_bad",
            "tests/unit/test_missing.py::test_missing",
        ),
    )
    assert [item["status"] for item in golden] == ["passed", "failed", "missing"]

    manifest = {
        "schema_version": module.MANIFEST_SCHEMA,
        "mode": "offline_only",
        "phases": {"H6.2": ["tests/unit/test_good.py"]},
        "golden_fault_tests": ["tests/unit/test_good.py::test_good"],
    }
    passed = module.evaluate_r1_gate(
        manifest,
        tests_run=("tests/unit/test_good.py",),
        junit_counts={"passed": 1, "failed": 0, "skipped": 0},
        golden_fault_results=[
            {"node_id": "tests/unit/test_good.py::test_good", "status": "passed"}
        ],
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert passed["passed"] is True
    failed = module.evaluate_r1_gate(
        manifest,
        tests_run=("tests/unit/test_good.py",),
        junit_counts={"passed": 1, "failed": 0, "skipped": 0},
        golden_fault_results=[
            {"node_id": "tests/unit/test_good.py::test_good", "status": "missing"}
        ],
        returncode=0,
        commit="a" * 40,
        dirty=True,
    )
    assert failed["passed"] is False
    assert {item["kind"] for item in failed["failures"]} >= {
        "source_worktree_dirty",
        "golden_fault_not_passed",
    }
    skipped = module.evaluate_r1_gate(
        manifest,
        tests_run=("tests/unit/test_good.py",),
        junit_counts={"passed": 0, "failed": 0, "skipped": 1},
        golden_fault_results=[
            {"node_id": "tests/unit/test_good.py::test_good", "status": "skipped"}
        ],
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert skipped["passed"] is False
    assert {item["kind"] for item in skipped["failures"]} >= {
        "r1_required_tests_skipped",
        "golden_fault_not_passed",
    }
