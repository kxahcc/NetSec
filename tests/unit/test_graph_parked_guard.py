"""A graph run parked on an operator gate must not re-execute nodes.

Recorded on a real run: the engagement was waiting for the operator at
``target_selection`` and every non-resuming ``graph:run`` replayed
``stage1_summary`` -> ``target_selection`` -- 23 times in 22 minutes.  The Host
stage already applies this rule (``_host_stage_run_entrypoint``: "replayed it
forever (280 checkpoints). A completed terminal node means the run is done: no
entry point."), but the product graph had no equivalent.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_control_plane.agent_framework_bridge import (  # noqa: E402
    EngagementAgentGraphRunRequest,
    _engagement_parked_on_operator_gate,
    _earliest_unfinished_node,
)


def _handler_event(node_id: str):
    return SimpleNamespace(
        event_id=f"e-{node_id}",
        created_at="2026-09-13T00:00:00Z",
        event_type="agent_framework.service_handler_executed",
        actor="runtime",
        payload={"node_id": node_id},
    )


def test_entry_never_skips_an_unfinished_predecessor() -> None:
    """Entering at a later node silently skips everything before it.

    Observed: a run entered at ``web_surface_assessment`` and therefore never ran
    ``web_asset_discovery``, ``asset_review`` or ``asm_depth_assessment``.
    """

    assert _earliest_unfinished_node("web_surface_assessment", ()) == "web_asset_discovery"
    # Once discovery/asset_review/asm_depth have run, the candidate stands.
    events = tuple(_handler_event(node) for node in ("web_asset_discovery", "asset_review", "asm_depth_assessment"))
    assert _earliest_unfinished_node("web_surface_assessment", events) == "web_surface_assessment"
    # A candidate that exists in the graph but whose predecessor is pending is
    # pulled back to that predecessor.
    assert _earliest_unfinished_node("host_pentest", ()) == "web_asset_discovery"
    # Operator gates are not "unfinished work" the graph must run first.
    assert _earliest_unfinished_node("web_asset_discovery", ()) == "web_asset_discovery"


def test_direct_host_runs_are_exempt_from_the_pull_back() -> None:
    """A direct-host scope is meant to skip the Web/ASM chain.

    ``graph_spec`` declares ``scope_confirmation -> target_selection`` for
    ``supervisor_direct_host``, so pulling an IP/service run back to
    ``web_asset_discovery`` would force a Web mapping pass onto a target that
    deliberately has none.
    """

    from netsec_control_plane.agent_framework_bridge import _intake_start_phase

    def _intake(phase: str):
        return SimpleNamespace(
            event_id="e-intake",
            created_at="2026-09-13T00:00:00Z",
            event_type="operator_intake.committed",
            actor="operator",
            payload={"start_phase": phase},
        )

    assert _intake_start_phase((_intake("host_pentest_direct_review"),)) == "host_pentest_direct_review"
    assert _intake_start_phase((_intake("web_surface_assessment"),)) == "web_surface_assessment"
    assert _intake_start_phase(()) == ""
    # And the guard itself is still applied for the Web path.
    assert _earliest_unfinished_node("target_selection", (_intake("web_surface_assessment"),)) == "web_asset_discovery"


def _run_event(run_id: str, status: str, pending: tuple[str, ...], created: str, event_id: str):
    return SimpleNamespace(
        event_id=event_id,
        created_at=created,
        event_type="agent_framework.graph_run",
        actor="embedded_agent_worker",
        payload={
            "run_id": run_id,
            "status": status,
            "pending_interrupt_ids": list(pending),
        },
    )


class _Store:
    def __init__(self, events) -> None:
        self._events = tuple(events)

    def list_recent_events(self, engagement_id: str, limit: int = 200):
        return self._events


def _request(**overrides) -> EngagementAgentGraphRunRequest:
    return EngagementAgentGraphRunRequest(actor_id="operator", reason="poll", **overrides)


def test_parked_when_latest_run_is_interrupted_with_pending_interrupts() -> None:
    store = _Store([_run_event("r1", "interrupted", ("asset_approval",), "2026-09-13T00:00:00Z", "e1")])
    reason = _engagement_parked_on_operator_gate(store, "eng-1", _request())
    assert reason.startswith("pending_interrupts:")
    assert "asset_approval" in reason


def test_not_parked_when_the_run_completed_or_has_no_pending_interrupt() -> None:
    completed = _Store([_run_event("r1", "completed", (), "2026-09-13T00:00:00Z", "e1")])
    assert _engagement_parked_on_operator_gate(completed, "eng-1", _request()) == ""
    interrupted_without_gate = _Store([_run_event("r1", "interrupted", (), "2026-09-13T00:00:00Z", "e1")])
    assert _engagement_parked_on_operator_gate(interrupted_without_gate, "eng-1", _request()) == ""


def test_resume_and_fork_calls_are_exempt() -> None:
    """Answering the gate is the operator's way out; those calls must proceed."""

    store = _Store([_run_event("r1", "interrupted", ("asset_approval",), "2026-09-13T00:00:00Z", "e1")])
    assert _engagement_parked_on_operator_gate(store, "eng-1", _request(approved_interrupt_ids=("asset_approval",))) == ""
    assert _engagement_parked_on_operator_gate(store, "eng-1", _request(resume_from_checkpoint_id="ckpt-1")) == ""
    assert _engagement_parked_on_operator_gate(store, "eng-1", _request(resume_payload={"approve": True})) == ""
    assert _engagement_parked_on_operator_gate(store, "eng-1", _request(materialize_fork_only=True)) == ""


def test_parked_run_executes_zero_nodes_and_says_so() -> None:
    from netsec_agent_framework.runtime import AgentGraphRunRequest, NetSecGraphExecutionRuntime
    from netsec_agent_framework.state import NetSecAgentGlobalState

    runtime = NetSecGraphExecutionRuntime()
    state = NetSecAgentGlobalState()
    response = runtime.parked_run(
        AgentGraphRunRequest(initial_state=state, dry_run=False),
        reason="pending_interrupts:asset_approval",
    )
    assert response.status == "interrupted"
    assert response.final_state.current_node == state.current_node
    assert any("no graph nodes were executed" in note for note in response.notes)
