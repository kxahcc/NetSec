"""Four pins from the fourth acceptance run's result, each of which fails without its fix.

The result: the Host stage executed 4 of its 16 nodes, skipped the whole validation spine,
left 155 of 232 obligations undecided, and still read "completed".  Working back, the chain
was: the subgraph was parked (fixed elsewhere) -> each node's worker report sat unconsumed
past the 600s stall threshold -> the framework labelled the node "stalled without observable
progress; downgrading coverage" -> the router took `no_work_orders` -> the spine's nodes were
closed with `keep_node_planned_for_prerequisites` still on them -> the completed run said
nothing about the nodes it skipped or the ledger it left owed.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from netsec_control_plane.app import (
    _host_run_skipped_node_ids,
    _host_stage_node_unmet_contract_fields,
    _host_stage_node_stalled_seconds,
    _host_stage_run_agent_report,
)
from netsec_control_plane.agent_worker_daemon import AgentWorkerDaemon, AgentWorkerDaemonConfig

_THRESHOLD = 600.0


class _Event:
    def __init__(self, event_type: str, *, minutes_ago: float, run_id: str, payload: dict) -> None:
        self.event_type = event_type
        self.run_id = run_id
        self.payload = payload
        self.created_at = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)


def test_an_unconsumed_worker_report_is_waiting_not_stalled() -> None:
    """Pin 1: the run agent reported; no pass has consumed it; the clock must read zero."""

    now = datetime.now(timezone.utc)
    events = (
        _Event(
            "agent_runtime.host_stage_node_executed",
            minutes_ago=12,
            run_id="run-1",
            payload={"node_id": "host_context_bootstrap", "status": "waiting_worker"},
        ),
        _Event(
            "agent_runtime.worker_reported",
            minutes_ago=11,
            run_id="run-1",
            payload={"task_id": "host_stage.eng-x.run.host_context_bootstrap.run_agent"},
        ),
    )

    stalled = _host_stage_node_stalled_seconds(
        events, run_id="run-1", node_id="host_context_bootstrap", now=now
    )

    assert stalled == 0.0, (
        "a node whose worker already reported was measured as stalled; the pass that could "
        "consume the report had not run yet"
    )
    assert stalled < _THRESHOLD


def test_run_agent_model_and_tool_progress_resets_the_node_clock() -> None:
    """Production progress is observable even when event metadata omits the node.

    The run agent's current node is already carried by task updates.  Using it
    prevents a graph pass from downgrading L1 while nmap/curl/model calls are
    still arriving for that same node.
    """

    now = datetime.now(timezone.utc)
    events = (
        _Event(
            "agent_runtime.host_stage_node_executed",
            minutes_ago=12,
            run_id="run-1",
            payload={"node_id": "l1_service_recheck", "status": "waiting_worker"},
        ),
        _Event(
            "agent_runtime.task_updated",
            minutes_ago=11,
            run_id="run-1",
            payload={
                "update": {
                    "metadata": {"host_stage_node": "l1_service_recheck"}
                }
            },
        ),
        _Event(
            "agent_runtime.model_call_completed",
            minutes_ago=1,
            run_id="run-1",
            payload={"metadata": {}},
        ),
    )

    stalled = _host_stage_node_stalled_seconds(
        events, run_id="run-1", node_id="l1_service_recheck", now=now
    )

    assert stalled < _THRESHOLD


def test_an_in_flight_model_call_is_not_a_stale_node() -> None:
    """A resumed claim can still be inside its first model call.

    The wall clock since the *previous* completed call may exceed the stall
    threshold while the current call has only just started.  Counting starts as
    progress keeps the graph from closing the node before the worker reports.
    """

    now = datetime.now(timezone.utc)
    events = (
        _Event(
            "agent_runtime.host_stage_node_executed",
            minutes_ago=12,
            run_id="run-1",
            payload={"node_id": "host_evidence_judge", "status": "waiting_worker"},
        ),
        _Event(
            "agent_runtime.task_updated",
            minutes_ago=11,
            run_id="run-1",
            payload={"update": {"metadata": {"host_stage_node": "host_evidence_judge"}}},
        ),
        _Event(
            "agent_runtime.model_call_started",
            minutes_ago=0.1,
            run_id="run-1",
            payload={"metadata": {}},
        ),
    )

    stalled = _host_stage_node_stalled_seconds(
        events, run_id="run-1", node_id="host_evidence_judge", now=now
    )

    assert stalled < _THRESHOLD


def test_a_consumed_report_still_counts_time() -> None:
    """Pin 1, other direction: once the pass ran, the clock is real again."""

    now = datetime.now(timezone.utc)
    events = (
        _Event(
            "agent_runtime.worker_reported",
            minutes_ago=30,
            run_id="run-1",
            payload={"task_id": "host_stage.eng-x.run.l3_safe_validation.run_agent"},
        ),
        _Event(
            "agent_runtime.host_stage_node_executed",
            minutes_ago=25,
            run_id="run-1",
            payload={"node_id": "l3_safe_validation", "status": "waiting_worker"},
        ),
    )

    stalled = _host_stage_node_stalled_seconds(
        events, run_id="run-1", node_id="l3_safe_validation", now=now
    )

    assert stalled >= _THRESHOLD


def test_only_the_run_agents_own_report_counts() -> None:
    assert _host_stage_run_agent_report({"task_id": "host_stage.eng-x.run.node.run_agent"})
    assert not _host_stage_run_agent_report({"task_id": "task.web.safe_validation.eng-x"})
    assert not _host_stage_run_agent_report({})


def test_a_run_that_reported_long_ago_still_advances_while_nodes_are_open() -> None:
    """Pin 2: age alone must not make a run with open nodes look finished."""

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    old = (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat()
    client = _ParkedSubgraphClient(
        rows=[
            {
                "task_id": "host_stage.eng-x.run.host_context_bootstrap.run_agent",
                "status": "completed",
                "host_run_id": "run-1",
                "updated_at": old,
                "metadata": {"host_stage_run_agent": True},
            },
            {
                "task_id": "host_stage.eng-x.run.l3_safe_validation",
                "status": "planned",
                "host_run_id": "run-1",
                "updated_at": old,
                "metadata": {"host_stage_node": True, "execution_owner": "projection_only"},
            },
        ]
    )

    daemon._continue_idle_host_graph(client, engagement_id="eng-x")

    assert client.host_advances, (
        "the run was skipped for 900s of age while one of its nodes was still open"
    )


def test_a_run_with_every_node_terminal_is_left_alone() -> None:
    """Pin 2, other direction: a genuinely finished run is not re-advanced."""

    daemon = AgentWorkerDaemon(AgentWorkerDaemonConfig(control_plane_url="http://127.0.0.1:8000"))
    old = (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat()
    client = _ParkedSubgraphClient(
        rows=[
            {
                "task_id": "host_stage.eng-x.run.host_report_recovery.run_agent",
                "status": "completed",
                "host_run_id": "run-1",
                "updated_at": old,
                "metadata": {"host_stage_run_agent": True},
            },
            {
                "task_id": "host_stage.eng-x.run.host_report_recovery",
                "status": "completed",
                "host_run_id": "run-1",
                "updated_at": old,
                "metadata": {"host_stage_node": True},
            },
        ]
    )

    daemon._continue_idle_host_graph(client, engagement_id="eng-x")

    assert client.host_advances == []


def test_the_run_reads_back_what_it_skipped() -> None:
    """Pin 3: the completion reading names the nodes that never ran."""

    skipped = _host_run_skipped_node_ids(
        engagement_id="eng-x",
        run_id="run-1",
        executed_node_ids=("host_context_bootstrap", "web_attack_channel_review"),
    )

    assert "l3_safe_validation" in skipped and "command_primitive_verification" in skipped
    assert "host_context_bootstrap" not in skipped


def test_a_closed_row_does_not_keep_its_waiting_next_action() -> None:
    """Pin 4: a superseded row must not still read "waiting for prerequisites"."""

    from netsec_control_plane.agent_worker_daemon import _close_payload_next_action

    assert _close_payload_next_action() == "superseded_before_execution"


def test_a_downgraded_node_still_owes_its_contract() -> None:
    """Pin 5: the downgrade path must name the field the node never produced.

    The strict contract only runs in the tool-loop projection.  The stall downgrade builds
    its own completed row, so without this the router reads "no work orders" and skips the
    spine while the run reports a clean completion (measured, fourth acceptance run).
    """

    class _State:
        work_order_refs: tuple[str, ...] = ()
        l3_candidate_refs: tuple[str, ...] = ("ch_1",)

    assert _host_stage_node_unmet_contract_fields("web_attack_channel_review", _State()) == (
        "work_order_refs_missing",
    )
    assert _host_stage_node_unmet_contract_fields("l3_safe_validation", _State()) == ()
    assert _host_stage_node_unmet_contract_fields("host_report_recovery", _State()) == ()


class _ParkedSubgraphClient:
    def __init__(self, *, rows: list[dict]) -> None:
        self.rows = rows
        self.host_advances: list[str] = []

    def get_json(self, path: str):
        return {"tasks": self.rows}

    def post_json(self, path: str, payload: dict):
        if "agent-framework:run" in path:
            self.host_advances.append(path)
        return {"status": "completed", "metrics": {"executed_node_count": 1}}
