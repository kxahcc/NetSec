"""r11: the Host graph re-entered completed nodes for ~50 minutes.

Root cause: ``_host_stage_run_entrypoint`` fell back to the projected phase,
which still named the *last completed* node (``web_attack_channel_review``), so
every ``graph:run`` replayed it and never reached the node whose worker task was
actually pending.  These tests pin the resolution order and the visit backstop.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_stage_graph import (  # noqa: E402
    HostPentestStageState,
    build_host_pentest_graph_spec,
    host_stage_successor_node,
)
from netsec_control_plane.app import (  # noqa: E402
    _host_stage_node_last_output_signature,
    _host_stage_node_output_signature,
    _host_stage_node_visit_count,
    _host_stage_run_entrypoint,
)


def _state(**patch) -> HostPentestStageState:
    base = dict(
        engagement_id="eng-loop",
        mission_id="mission-loop",
        conversation_id="session-loop",
        graph_run_id="graph-loop",
        host_run_id="host-loop",
        handoff_id="handoff-loop",
        target_asset_id="asset-web-1",
        target="http://example.test/",
        phase="web_attack_channel_review",
        status="running",
        risk_mode="open_mode",
        autonomy_mode="lab_expansive",
        attack_channels=(),
        service_finding_refs=(),
        hypothesis_refs=(),
        work_order_refs=(),
        web_existence_refs=(),
        web_access_refs=(),
        l3_candidate_refs=(),
        poc_strategy_refs=(),
        command_primitive_refs=(),
        l4_control_refs=(),
        l5_impact_refs=(),
        evidence_refs=(),
        pending_gate_ids=(),
        blockers=(),
    )
    base.update(patch)
    return HostPentestStageState(**base)


def test_completed_node_is_never_re_entered() -> None:
    state = _state(
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
        }
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "host_context_bootstrap": "completed",
            "web_attack_channel_review": "completed",
        },
    )
    assert entry != "web_attack_channel_review"


def test_pending_node_task_wins_over_the_projected_phase() -> None:
    state = _state(
        phase="web_attack_channel_review",
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
            "recovery_latest_phase": "web_access_validation",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={
            "web_attack_channel_review": "completed",
            "web_existence_validation": "completed",
            "web_access_validation": "waiting_worker",
        },
    )
    assert entry == "web_access_validation"


def test_completed_node_resumes_at_its_deterministic_successor() -> None:
    state = _state(
        work_order_refs=("wo-1",),
        metadata={
            "latest_host_stage_node": "web_attack_channel_review",
            "latest_host_stage_node_status": "completed",
        },
    )
    entry = _host_stage_run_entrypoint(
        build_host_pentest_graph_spec(),
        state,
        requested="auto",
        node_task_statuses={"web_attack_channel_review": "completed"},
    )
    assert entry == "web_existence_validation"


def test_successor_map_matches_the_graph_edges() -> None:
    assert host_stage_successor_node(
        "web_attack_channel_review", {"work_order_refs": ["x"], "status": "running"}
    ) == "web_existence_validation"
    assert host_stage_successor_node(
        "web_attack_channel_review", {"work_order_refs": [], "status": "running"}
    ) == "host_evidence_judge"
    assert host_stage_successor_node(
        "web_existence_validation", {"web_existence_refs": ["x"], "status": "running"}
    ) == "web_access_validation"
    assert host_stage_successor_node(
        "web_access_validation", {"web_access_refs": ["x"], "status": "running"}
    ) == "poc_strategy_selection"


def test_visit_and_output_signature_helpers() -> None:
    from types import SimpleNamespace

    events = (
        SimpleNamespace(
            event_type="agent_runtime.host_stage_node_executed",
            run_id="host-loop",
            payload={
                "node_id": "web_attack_channel_review",
                "status": "completed",
                "metadata": {"output_signature": [1, 2, 0, 0, 0, 0, 0, 3, 0, 0, 4]},
            },
        ),
        SimpleNamespace(
            event_type="agent_runtime.host_stage_node_executed",
            run_id="host-loop",
            payload={"node_id": "web_attack_channel_review", "status": "waiting_worker"},
        ),
        SimpleNamespace(
            event_type="agent_runtime.host_stage_node_executed",
            run_id="other-run",
            payload={"node_id": "web_attack_channel_review", "status": "completed"},
        ),
    )
    assert _host_stage_node_visit_count(
        events, run_id="host-loop", node_id="web_attack_channel_review"
    ) == 2
    assert _host_stage_node_last_output_signature(
        events, run_id="host-loop", node_id="web_attack_channel_review"
    ) == (1, 2, 0, 0, 0, 0, 0, 3, 0, 0, 4)
    assert _host_stage_node_output_signature(
        _state(work_order_refs=("a",), evidence_refs=("e",))
    )[:2] == (1, 0)
