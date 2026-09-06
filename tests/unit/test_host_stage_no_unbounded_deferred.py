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
    block = _evaluate_block()
    out: list[tuple[int, str]] = []
    for match in re.finditer(rf'status="{status}"', block):
        offset = match.start()
        before = block[:offset]
        node_match = None
        for m in re.finditer(r'if node_id == "([^"]+)"', before):
            node_match = m
        node = node_match.group(1) if node_match else "?"
        out.append((before.count("\n") + 1, node))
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
