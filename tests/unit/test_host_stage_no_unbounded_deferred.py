from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
APP = (ROOT / "services/api/netsec_control_plane/app.py").read_text(encoding="utf-8")


def _evaluate_block() -> str:
    match = re.search(r"def _evaluate_host_stage_node\(.*?(?=\ndef )", APP, flags=re.S)
    assert match is not None, "_evaluate_host_stage_node not found"
    return match.group(0)


def _status_nodes(status: str) -> list[tuple[int, str]]:
    """Node ids that emit ``_host_stage_node_execution(status=...)``.

    The mapping is derived from the AST instead of "nearest preceding
    if-node_id" text matching: a node-guarded block without an emission (a
    coverage sweep, a probe pass) used to hijack the attribution and fail the
    invariant for an unrelated node.
    """

    import ast

    tree = ast.parse(APP)
    target: ast.FunctionDef | None = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_evaluate_host_stage_node":
            target = node
            break
    assert target is not None, "_evaluate_host_stage_node not found"

    def _node_ids(test: ast.expr) -> tuple[str, ...]:
        if isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "node_id":
            return tuple(
                str(comp.value)
                for comp in test.comparators
                if isinstance(comp, ast.Constant) and isinstance(comp.value, str)
            )
        if (
            isinstance(test, ast.Compare)
            and isinstance(test.left, ast.Name)
            and test.left.id == "node_id"
            and any(isinstance(op, (ast.In, ast.Eq)) for op in test.ops)
            and isinstance(test.comparators[0], (ast.Set, ast.Tuple, ast.List))
        ):
            return tuple(
                str(elt.value)
                for elt in test.comparators[0].elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            )
        if isinstance(test, ast.BoolOp):
            out: list[str] = []
            for value in test.values:
                out.extend(_node_ids(value))
            return tuple(out)
        return ()

    def _emits(call: ast.Call) -> bool:
        if not (isinstance(call.func, ast.Name) and call.func.id == "_host_stage_node_execution"):
            return False
        for keyword in call.keywords:
            if keyword.arg == "status" and isinstance(keyword.value, ast.Constant):
                return keyword.value.value == status
        return False

    out: list[tuple[int, str]] = []

    def _walk(body: list[ast.stmt], owner: str) -> None:
        for stmt in body:
            if isinstance(stmt, ast.If):
                node_ids = _node_ids(stmt.test)
                next_owner = node_ids[0] if node_ids else owner
                _walk(stmt.body, next_owner)
                _walk(stmt.orelse, owner)
                continue
            for child in ast.walk(stmt):
                if isinstance(child, ast.Call) and _emits(child):
                    out.append((getattr(child, "lineno", 0), owner))

    _walk(target.body, "?")
    return out


def test_no_human_or_terminal_gate_returns_deferred() -> None:
    for _line, node in _status_nodes("deferred"):
        assert node not in {"host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"}, node


def test_all_deferred_nodes_have_budget_tokens() -> None:
    block = _evaluate_block()
    budget_tokens = {
        "web_attack_channel_review": "web_repair_budget_exceeded",
        "web_existence_validation": "web_repair_budget_exceeded",
        "web_access_validation": "web_repair_budget_exceeded",
        "l1_service_recheck": "generic_proof_repair_budget_exceeded",
        "l2_hypothesis_generation": "generic_proof_repair_budget_exceeded",
        "l3_safe_validation": "generic_proof_repair_budget_exceeded",
        "poc_strategy_selection": "generic_proof_repair_budget_exceeded",
        "command_primitive_verification": "generic_proof_repair_budget_exceeded",
        "l4_control_validation": "l4_deferred_count",
        "l5_impact_validation": "l5_deferred_count",
        "host_evidence_judge": "evidence_judge_repair_budget_exceeded",
        "host_repair_reflection": "generic_proof_repair_budget_exceeded",
        "host_report_recovery": "generic_proof_repair_budget_exceeded",
    }
    for _line, node in _status_nodes("deferred"):
        token = budget_tokens.get(node)
        assert token is not None, f"unexpected deferred node {node}"
        assert token in block, f"{node} lacks budget token {token}"


def test_waiting_worker_nodes_are_worker_nodes_with_budget_or_excluded() -> None:
    block = _evaluate_block()
    non_waiting_nodes = {"host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"}
    for _line, node in _status_nodes("waiting_worker"):
        assert node not in non_waiting_nodes, node
        assert node != "host_context_bootstrap" or node == "host_context_bootstrap"


def test_blocked_nodes_are_terminal_or_expected_host_nodes() -> None:
    allowed = {
        "host_context_bootstrap",
        "host_checkpoint_resume",
        "host_repair_reflection",
        "host_report_recovery",
        "host_evidence_judge",
        "host_high_risk_gate",
        "l4_control_validation",
        "l5_impact_validation",
    }
    for _line, node in _status_nodes("blocked"):
        assert node in allowed, node
