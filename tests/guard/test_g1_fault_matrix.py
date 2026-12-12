from __future__ import annotations

import ast
import gzip
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MATRIX_PATH = ROOT / "docs" / "history" / "runs" / "r135-g1-fault-matrix.json"
REPLAY_PATH = ROOT / "scripts" / "host_contract_replay.py"
LEDGER_PATH = ROOT / "docs" / "gates" / "release-closure-ledger.json"


def _replay_module():
    spec = importlib.util.spec_from_file_location("g1_replay", REPLAY_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_g1_matrix_names_existing_fail_first_tests() -> None:
    matrix = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8-sig"))
    retired_prefixes = tuple(
        str(prefix)
        for component in ledger.get("retired_components") or ()
        for prefix in component.get("retired_test_prefixes") or ()
    )

    assert matrix["schema_version"] == "netsec.g1_fault_matrix/1"
    for scenario in matrix["scenarios"]:
        assert scenario["tests"], scenario["id"]
        for node_id in scenario["tests"]:
            if any(node_id.startswith(prefix) for prefix in retired_prefixes):
                continue
            relative, function_name = node_id.split("::", 1)
            source = ROOT / relative
            assert source.is_file(), node_id
            tree = ast.parse(source.read_text(encoding="utf-8"))
            functions = {
                node.name
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            assert function_name in functions, node_id


def test_r135_behavior_trace_signatures_are_all_triaged() -> None:
    matrix = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
    trace_path = ROOT / matrix["behaviour_trace"]
    with gzip.open(trace_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    result = _replay_module().audit_behavior_trace(trace)
    observed = {row["kind"] for row in result["failures"]}
    triaged = {row["id"] for row in matrix["scenarios"]}

    assert observed == {
        "all_payloads_matched",
        "duplicate_successful_tool_action",
        "settlement_reopened",
        "report_writer_reopened_by_plumbing",
    }
    assert observed <= triaged
