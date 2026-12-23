from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "g51b-domain-holdouts.json"
SCRIPT = ROOT / "tests" / "gates" / "runtime_v3_g51b_gate.py"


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


def _cases(nodes: tuple[str, ...]) -> list[dict[str, str]]:
    return [
        {
            "key": f"{Path(node.split('::')[0]).stem}::{node.split('::', 1)[1]}",
            "status": "passed",
        }
        for node in nodes
    ]


def test_g51b_manifest_binds_fourteen_domains_nineteen_roles_and_real_nodes() -> None:
    module = _load_module("runtime_v3_g51b_gate_manifest", SCRIPT)
    manifest = _manifest()
    assert manifest["schema_version"] == "netsec.runtime_v3_g51b_domain_holdout_manifest/1"
    assert manifest["mode"] == "offline_only"
    assert tuple(item["domain_id"] for item in manifest["domains"]) == module.REQUIRED_DOMAIN_IDS
    assert len(manifest["domains"]) == 14
    assert tuple(item["role_id"] for item in manifest["role_surfaces"]) == module.REQUIRED_ROLE_IDS
    assert len(manifest["role_surfaces"]) == 19

    nodes = module.manifest_node_ids(manifest)
    assert len(nodes) >= 30
    for node_id in nodes:
        relative, separator, function_name = node_id.partition("::")
        assert separator and relative.startswith("tests/unit/test_runtime_v3_"), node_id
        path = ROOT / relative
        assert path.is_file(), node_id
        base_function = function_name.split("[", 1)[0]
        assert base_function in _test_functions(path), node_id

    for domain in manifest["domains"]:
        for key in ("pack_ids", "holdout_capability_ids", "handler_tests", "normalizer_tests", "agent_path_tests", "negative_tests"):
            assert domain[key], (domain["domain_id"], key)
    for role in manifest["role_surfaces"]:
        assert role["agent_path_test"].endswith(f"[{role['role_id']}]")


def test_g51b_gate_passes_only_for_complete_clean_matrix() -> None:
    module = _load_module("runtime_v3_g51b_gate_evaluator", SCRIPT)
    manifest = _manifest()
    nodes = module.manifest_node_ids(manifest)
    matrix = module.matrix_results(manifest, _cases(nodes))

    passed = module.evaluate_g51b_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        matrix=matrix,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert passed["passed"] is True
    assert passed["failures"] == []
    assert len(passed["domains"]) == 14
    assert len(passed["roles"]) == 19

    dirty = module.evaluate_g51b_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes), "failed": 0, "skipped": 0},
        matrix=matrix,
        returncode=0,
        commit="a" * 40,
        dirty=True,
    )
    assert dirty["passed"] is False
    assert any(item["kind"] == "source_worktree_dirty" for item in dirty["failures"])

    skipped_cases = copy.deepcopy(_cases(nodes))
    skipped_cases[-1]["status"] = "skipped"
    skipped_matrix = module.matrix_results(manifest, skipped_cases)
    skipped = module.evaluate_g51b_gate(
        manifest,
        tests_run=nodes,
        junit_counts={"passed": len(nodes) - 1, "failed": 0, "skipped": 1},
        matrix=skipped_matrix,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert skipped["passed"] is False
    assert any(item["kind"] == "g51b_required_tests_skipped" for item in skipped["failures"])


def test_g51b_gate_forces_utf8_child_process_output() -> None:
    module = _load_module("runtime_v3_g51b_gate_encoding", SCRIPT)
    env = module.child_process_env()
    assert env["PYTHONUTF8"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"


def test_g51b_gate_fails_closed_for_missing_domain_or_role_coverage() -> None:
    module = _load_module("runtime_v3_g51b_gate_coverage", SCRIPT)
    manifest = _manifest()

    missing_domain = copy.deepcopy(manifest)
    missing_domain["domains"] = missing_domain["domains"][:-1]
    missing_domain_nodes = module.manifest_node_ids(missing_domain)
    missing_domain_matrix = module.matrix_results(
        missing_domain,
        _cases(missing_domain_nodes),
    )
    domain_report = module.evaluate_g51b_gate(
        missing_domain,
        tests_run=missing_domain_nodes,
        junit_counts={"passed": len(missing_domain_nodes), "failed": 0, "skipped": 0},
        matrix=missing_domain_matrix,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert domain_report["passed"] is False
    assert any(item["kind"] == "domain_coverage_mismatch" for item in domain_report["failures"])

    missing_role = copy.deepcopy(manifest)
    missing_role["role_surfaces"] = missing_role["role_surfaces"][:-1]
    missing_role_nodes = module.manifest_node_ids(missing_role)
    missing_role_matrix = module.matrix_results(
        missing_role,
        _cases(missing_role_nodes),
    )
    role_report = module.evaluate_g51b_gate(
        missing_role,
        tests_run=missing_role_nodes,
        junit_counts={"passed": len(missing_role_nodes), "failed": 0, "skipped": 0},
        matrix=missing_role_matrix,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert role_report["passed"] is False
    assert any(item["kind"] == "role_surface_coverage_mismatch" for item in role_report["failures"])

    missing_boundary = copy.deepcopy(manifest)
    missing_boundary["domains"][0]["known_boundary"] = ""
    missing_boundary_nodes = module.manifest_node_ids(missing_boundary)
    missing_boundary_matrix = module.matrix_results(
        missing_boundary,
        _cases(missing_boundary_nodes),
    )
    boundary_report = module.evaluate_g51b_gate(
        missing_boundary,
        tests_run=missing_boundary_nodes,
        junit_counts={
            "passed": len(missing_boundary_nodes),
            "failed": 0,
            "skipped": 0,
        },
        matrix=missing_boundary_matrix,
        returncode=0,
        commit="a" * 40,
        dirty=False,
    )
    assert boundary_report["passed"] is False
    assert any(
        item["kind"] == "domain_matrix_field_missing"
        and item["field"] == "known_boundary"
        for item in boundary_report["failures"]
    )
