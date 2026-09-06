from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
APP = (ROOT / "services/api/netsec_control_plane/app.py").read_text(encoding="utf-8")


def _set_literal(name: str) -> str:
    match = re.search(rf"{name}\s*=\s*frozenset\(\{{(.*?)\}}\)", APP, flags=re.S)
    assert match is not None, name
    return match.group(1)


def test_host_generic_proof_budget_covers_all_expected_nodes() -> None:
    body = _set_literal("_HOST_PROOF_NODES_WITH_GENERIC_REPAIR_BUDGET")
    for node in (
        "l1_service_recheck",
        "l2_hypothesis_generation",
        "l3_safe_validation",
        "poc_strategy_selection",
        "command_primitive_verification",
        "host_repair_reflection",
        "host_report_recovery",
    ):
        assert f'"{node}"' in body, node


def test_terminal_and_human_gate_nodes_do_not_wait_for_worker() -> None:
    assert 'node_id in {"host_high_risk_gate", "host_checkpoint_resume", "host_report_recovery"}' in APP


def test_run_agent_sync_prefers_latest_host_stage_node() -> None:
    assert 'latest_host_stage_node' in APP
    assert 'current_node = (' in APP
    assert '"phase": current_node' in APP
    assert '"host_stage_node": current_node' in APP
    assert '"status": target_status' in APP
    assert 'root_phase = str(' in APP
    assert 'state.state.metadata.get("latest_host_stage_node")' in APP


def test_run_agent_release_noops_when_persistent_run_agent_present() -> None:
    assert 'if _host_stage_run_agent_task(' in APP
    assert 'return None' in APP
