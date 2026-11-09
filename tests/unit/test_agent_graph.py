from __future__ import annotations

from datetime import datetime, timezone

from netsec_v2_contracts import AgentEvent

from netsec_control_plane.agent_graph import (
    build_agent_graph_snapshot,
    render_graph_text,
)
from netsec_control_plane.agent_runtime import (
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskClaimRequest,
    AgentRuntimeTaskLeaseRequest,
    MAX_TARGET_PHASE_LEASES,
    claimable_task_from_snapshot,
    task_with_lease,
)
from netsec_control_plane.agent_worker_runner import (
    AGENT_GRAPH_TOOL_IDS,
    AgentWorkerRunnerConfig,
    _TaskToolRuntime,
    _agent_graph_current_agent_id,
)
from netsec_control_plane.route_engagements_agent_graph import (
    _deliver_host_target_subagent_message,
)


def _event(
    event_id: str,
    event_type: str,
    payload: dict[str, object],
    *,
    actor: str = "test",
) -> AgentEvent:
    return AgentEvent(
        event_id=event_id,
        engagement_id="eng-graph",
        event_type=event_type,
        actor=actor,
        payload=payload,
        created_at=datetime.now(timezone.utc),
    )


def _runtime_task(
    *,
    task_id: str,
    status: str,
    metadata: dict[str, object] | None = None,
) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id=task_id,
        engagement_id="eng-graph",
        mission_id="",
        conversation_id=f"conv-{task_id}",
        graph_run_id="",
        agent_role="web_asset_intelligence",
        title=task_id,
        objective="test objective",
        status=status,
        phase="subagent",
        worker_kind="subagent",
        session_id=f"conv-{task_id}",
        metadata=dict(metadata or {}),
    )


def _runtime_snapshot(tasks: tuple[AgentRuntimeTask, ...]) -> AgentRuntimeSnapshot:
    return AgentRuntimeSnapshot(
        engagement_id="eng-graph",
        current_phase="subagent",
        current_task_id=tasks[0].task_id if tasks else "",
        sessions=(),
        tasks=tasks,
        workers=(),
        context_window=AgentRuntimeContextWindow(strategy="test"),
        metrics={},
        warnings=(),
        recommended_actions=(),
    )


def test_agent_graph_projection_tracks_spawn_message_finish_and_stop() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "SQLi Validator",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
                "skills": ["sql_injection"],
                "objective": "validate candidate SQLi channels",
            },
        ),
        _event(
            "e2",
            "agent_graph.completed",
            {
                "agent_id": "subagent_abc",
                "task_id": "task.sub",
                "success": True,
                "result_summary": "Confirmed one reflected SQLi channel on /search?id=",
                "findings": ["/search?id= param is injectable"],
                "final_recommendations": ["hand off to Stage 2 validation"],
                "report_to_parent": True,
            },
        ),
        _event(
            "e3",
            "agent_graph.stopped",
            {"agent_id": "subagent_abc", "cascade": True, "reason": "already completed"},
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    agents_by_id = {agent.agent_id: agent for agent in snapshot.agents}
    assert "subagent_abc" in agents_by_id
    assert agents_by_id["subagent_abc"].parent_id == "task.parent"
    assert agents_by_id["subagent_abc"].status == "stopped"
    assert agents_by_id["subagent_abc"].message_count == 1
    assert agents_by_id["subagent_abc"].pending_message_count == 0
    assert agents_by_id["subagent_abc"].metadata.get("completion_summary", "").startswith(
        "Confirmed one reflected"
    )
    assert snapshot.summary["total"] == 1
    assert "subagent_abc" in render_graph_text(snapshot)


def test_agent_graph_status_is_synced_from_runtime_task_terminal_state() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "Child",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
            },
        ),
        _event(
            "e2",
            "agent_graph.completed",
            {
                "agent_id": "subagent_abc",
                "task_id": "task.sub",
                "success": True,
                "result_summary": "reported complete",
                "report_to_parent": True,
            },
        ),
        _event(
            "e3",
            "agent_graph.status_changed",
            {
                "agent_id": "subagent_abc",
                "status": "failed",
                "reason": "runtime task terminal state failed",
            },
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    agent = next(item for item in snapshot.agents if item.agent_id == "subagent_abc")
    # The graph must converge on the runtime task's terminal state: a failed
    # worker report overrides the premature completion marked by agent_finish.
    assert agent.status == "failed"


def test_agent_finish_delivers_exactly_one_completion_message_to_parent() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "task.parent",
                "name": "Supervisor",
                "role": "supervisor",
                "worker_kind": "supervisor",
                "task_id": "task.parent",
            },
        ),
        _event(
            "e2",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "Child",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
            },
        ),
        _event(
            "e3",
            "agent_graph.completed",
            {
                "agent_id": "subagent_abc",
                "task_id": "task.sub",
                "success": True,
                "result_summary": "done",
                "report_to_parent": True,
            },
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    parent = next(item for item in snapshot.agents if item.agent_id == "task.parent")
    child = next(item for item in snapshot.agents if item.agent_id == "subagent_abc")
    assert parent.pending_message_count == 1
    assert child.status == "completed"
    assert len(snapshot.messages) == 1
    assert snapshot.messages[0].target_agent_id == "task.parent"
    assert snapshot.messages[0].message_type == "completion"


def test_agent_finish_completion_message_uses_stable_message_id() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "task.parent",
                "name": "Supervisor",
                "role": "supervisor",
                "worker_kind": "supervisor",
                "task_id": "task.parent",
            },
        ),
        _event(
            "e2",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "Child",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
            },
        ),
        _event(
            "e3",
            "agent_graph.completed",
            {
                "agent_id": "subagent_abc",
                "task_id": "task.sub",
                "message_id": "msg_completion_123",
                "success": True,
                "result_summary": "done",
                "report_to_parent": True,
            },
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    assert len(snapshot.messages) == 1
    assert snapshot.messages[0].message_id == "msg_completion_123"
    assert snapshot.messages[0].consumed_at is None


def test_subagent_completion_updates_the_parked_host_target_state() -> None:
    from types import SimpleNamespace

    from netsec_agent_framework.host_target_loop import HostTargetLoopState

    state = HostTargetLoopState(
        engagement_id="eng-graph",
        host_run_id="host-run",
        target="http://target.test/",
        loop_condition="waiting_subagent",
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "pending",
            }
        },
        subagents={
            "subagent_abc": {
                "agent_id": "subagent_abc",
                "obligation_id": "obligation:custom",
                "status": "running",
            }
        },
    )

    class _Store:
        def __init__(self) -> None:
            self.state = state.model_dump(mode="json")
            self.events = (
                _event(
                    "e-evidence",
                    "agent_runtime.tool_loop_turn_recorded",
                    {
                        "tool_result_envelopes": [
                            {
                                "evidence_refs": [
                                    {
                                        "evidence_id": "ev_tool_ev-child",
                                        "artifact_uri": "/tmp/ev-child.json",
                                        "artifact_hash": "sha256:child",
                                        "target_binding": {
                                            "url": "http://target.test/item"
                                        },
                                    }
                                ]
                            }
                        ]
                    },
                ),
            )

        def get_host_target_state(self, _engagement_id: str, _run_id: str):
            return dict(self.state)

        def save_host_target_state(
            self,
            _engagement_id: str,
            _run_id: str,
            value: dict,
        ) -> None:
            self.state = dict(value)

        def list_events(self, _engagement_id: str):
            return self.events

    store = _Store()
    updated = _deliver_host_target_subagent_message(
        store,
        engagement_id="eng-graph",
        parent_task=SimpleNamespace(
            metadata={"host_target_loop": True},
            host_run_id="host-run",
        ),
        message={
            "agent_id": "subagent_abc",
            "status": "completed",
            "message": "custom effect reproduced",
            "result": {"summary": "custom effect reproduced"},
            "evidence_refs": ["ev-child"],
        },
    )

    assert updated is not None
    assert updated.loop_condition == ""
    assert updated.subagents["subagent_abc"]["status"] == "completed"
    assert updated.evidence_refs == ["ev-child"]
    assert updated.evidence_index["ev-child"]["artifact_hash"] == "sha256:child"


def test_clear_agent_inbox_acks_recorded_message_ids() -> None:
    from netsec_control_plane.agent_worker_runner import (
        AgentWorkerRunnerConfig,
        _clear_agent_inbox,
    )

    class _FakeClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict[str, object]]] = []

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            self.posts.append((path, payload))
            return {}

        def get_json(self, path: str) -> dict[str, object]:
            return {}

    client = _FakeClient()
    _clear_agent_inbox(
        client,
        AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-test",
            actor_id="test",
        ),
        task_path="/engagements/eng-test/agent-runtime/tasks/task.sub",
        task={
            "task_id": "task.sub",
            "metadata": {
                "agent_graph_agent_id": "subagent_abc",
                "agent_inbox_message_ids": ["msg_completion_123"],
                "agent_inbox_messages": ["report"],
            },
        },
    )
    assert any(path.endswith("/agents/subagent_abc:ack") for path, _payload in client.posts)
    ack_payload = next(
        payload
        for path, payload in client.posts
        if path.endswith("/agents/subagent_abc:ack")
    )
    assert ack_payload["message_ids"] == ["msg_completion_123"]
    assert any(path.endswith(":update") for path, _payload in client.posts)


def test_agent_message_delivery_marks_pending_and_consumption_clears_it() -> None:
    events = (
        _event(
            "e1",
            "agent_graph.registered",
            {
                "agent_id": "subagent_abc",
                "parent_id": "task.parent",
                "name": "Child",
                "role": "subagent",
                "worker_kind": "subagent",
                "task_id": "task.sub",
            },
        ),
        _event(
            "e2",
            "agent_graph.message_delivered",
            {
                "message_id": "msg_1",
                "target_agent_id": "subagent_abc",
                "from_agent_id": "task.parent",
                "message_type": "instruction",
                "priority": "high",
                "content": "Please also check the JSON body channel.",
            },
        ),
    )
    snapshot = build_agent_graph_snapshot(engagement_id="eng-graph", events=events)
    agent = next(item for item in snapshot.agents if item.agent_id == "subagent_abc")
    assert agent.pending_message_count == 1
    assert snapshot.messages[0].message_type == "instruction"

    consumed = build_agent_graph_snapshot(
        engagement_id="eng-graph",
        events=(
            *events,
            _event(
                "e3",
                "agent_graph.message_consumed",
                {"message_id": "msg_1", "target_agent_id": "subagent_abc"},
            ),
        ),
    )
    agent = next(item for item in consumed.agents if item.agent_id == "subagent_abc")
    assert agent.pending_message_count == 0
    assert consumed.messages[0].consumed_at is not None


def test_waiting_agent_task_is_claimable_only_when_inbox_has_messages() -> None:
    parked_empty = _runtime_task(
        task_id="task.parent",
        status="waiting_agent",
        metadata={"agent_wait_state": "parked", "agent_pending_messages": 0},
    )
    claim = AgentRuntimeTaskClaimRequest(
        agent_role="web_asset_intelligence",
        worker_kind="subagent",
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )
    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((parked_empty,)),
        claim,
    )
    assert claimed is None
    assert skipped == ("task.parent",)
    assert "no ready runtime task" in reason

    parked_with_inbox = _runtime_task(
        task_id="task.parent",
        status="waiting_agent",
        metadata={
            "agent_wait_state": "parked",
            "agent_pending_messages": 1,
            "agent_inbox_messages": ["[Message msg_1 | from subagent_abc | type=completion]"],
        },
    )
    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((parked_with_inbox,)),
        claim,
    )
    assert claimed is not None
    assert claimed.task_id == "task.parent"
    assert skipped == ()


def test_exhausted_contract_repair_is_not_claimable() -> None:
    task = _runtime_task(
        task_id="task.repair",
        status="ready",
        metadata={
            "contract_retry_summary": "command_primitive_refs_missing",
            "contract_retries_exhausted": True,
        },
    )
    claim = AgentRuntimeTaskClaimRequest(
        agent_role="web_asset_intelligence",
        worker_kind="subagent",
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )

    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((task,)),
        claim,
    )
    assert claimed is None
    assert skipped == ("task.repair",)
    assert "no ready runtime task" in reason

    task.metadata["contract_retries_exhausted"] = False
    claimed, _skipped, _reason = claimable_task_from_snapshot(
        _runtime_snapshot((task,)),
        claim,
    )
    assert claimed is not None
    assert claimed.task_id == "task.repair"


def test_target_phase_lease_budget_is_persistent_and_blocks_reclaim() -> None:
    task = _runtime_task(
        task_id="task.host-run",
        status="ready",
        metadata={
            "execution_owner": "agent_worker",
            "target_agent_task": True,
            "host_target_loop": True,
            "agent_loop": "host_target_session_v1",
            "target_phase": "l4_control_validation",
        },
    )
    lease_request = AgentRuntimeTaskLeaseRequest(
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
        note="lease budget test",
    )
    for _ in range(MAX_TARGET_PHASE_LEASES):
        task = task_with_lease(task, lease_request)
        task = task.model_copy(
            update={
                "status": "ready",
                "lease": None,
                "metadata": {
                    **task.metadata,
                    "lease_status": "released",
                },
            }
        )

    assert task.metadata["target_phase_lease_counts"] == {
        "l4_control_validation": MAX_TARGET_PHASE_LEASES
    }

    claim = AgentRuntimeTaskClaimRequest(
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )
    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((task,)),
        claim,
    )
    assert claimed is None
    assert skipped == ("task.host-run",)
    assert "no ready runtime task" in reason


def test_prepared_host_run_is_not_claimable_until_start() -> None:
    task = _runtime_task(
        task_id="task.host",
        status="ready",
        metadata={"execution_owner": "agent_worker"},
    ).model_copy(update={"host_run_id": "run-prepared"})
    claim = AgentRuntimeTaskClaimRequest(
        agent_role="web_asset_intelligence",
        worker_kind="subagent",
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )

    claimed, skipped, reason = claimable_task_from_snapshot(
        _runtime_snapshot((task,)),
        claim,
        unstarted_host_run_ids={"run-prepared"},
    )

    assert claimed is None
    assert skipped == ("task.host",)
    assert "no ready runtime task" in reason


def test_agent_spawn_task_keeps_parent_lineage_and_normal_claimability() -> None:
    child = _runtime_task(task_id="task.sub", status="ready")
    child = child.model_copy(
        update={
            "parent_task_id": "task.parent",
            "metadata": {
                "source": "agent_spawn",
                "agent_graph_parent": "task.parent",
                "skills": ["sql_injection"],
            },
        }
    )
    claim = AgentRuntimeTaskClaimRequest(
        agent_role="web_asset_intelligence",
        worker_kind="subagent",
        execution_owner="agent_worker",
        worker_id="worker-1",
        holder_id="holder-1",
        ttl_seconds=1800,
        actor_id="test",
    )
    claimed, _skipped, _reason = claimable_task_from_snapshot(
        _runtime_snapshot((child,)),
        claim,
    )
    assert claimed is not None
    assert claimed.parent_task_id == "task.parent"


def test_agent_graph_current_agent_id_prefers_spawned_agent_id() -> None:
    assert (
        _agent_graph_current_agent_id(
            {"task_id": "task.sub", "metadata": {"agent_graph_agent_id": "subagent_abc"}}
        )
        == "subagent_abc"
    )
    assert _agent_graph_current_agent_id({"task_id": "task.parent"}) == "task.parent"
    assert {"agent_view_graph", "agent_spawn", "agent_send_message", "agent_wait", "agent_finish", "agent_stop"} <= AGENT_GRAPH_TOOL_IDS


def test_agent_graph_tools_dispatch_via_nested_tool_call_and_resolve_agent_id() -> None:
    class _FakeClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict[str, object]]] = []

        def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
            self.posts.append((path, payload))
            return {"result": {"wait_outcome": "waiting", "agent_id": "subagent_abc"}, "snapshot": {}}

        def get_json(self, path: str) -> dict[str, object]:
            return {
                "engagement_id": "eng-graph",
                "generated_at": "2026-01-01T00:00:00Z",
                "agents": [],
                "messages": [],
                "roots": [],
                "summary": {"total": 0},
            }

    client = _FakeClient()
    runtime = _TaskToolRuntime(
        client=client,
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-graph",
            actor_id="test",
        ),
        task={
            "task_id": "task.sub",
            "metadata": {"agent_graph_agent_id": "subagent_abc"},
            "agent_role": "subagent",
            "worker_kind": "subagent",
        },
        envelope={"risk_mode": "safe_mode", "scope_snapshot_id": "ss-1"},
    )

    # Direct dispatch.
    runtime._call_tool_runtime("agent_wait", {"reason": "waiting", "timeout_seconds": 60})
    assert client.posts[-1][0].endswith("/agents/subagent_abc:wait")

    # Nested tool_call dispatch (the stable bootstrap path).
    runtime._call_tool_runtime(
        "tool_call",
            {
                "tool_id": "agent_finish",
                "arguments": {
                    "reason": "finish after completion",
                    "result_summary": "done",
                    "report_to_parent": True,
                },
            },
    )
    assert client.posts[-1][0].endswith("/agents/subagent_abc:finish")


def test_a_blocked_subagent_reports_to_its_parent_and_stops() -> None:
    """S6: 'blocked' is a subagent's final answer, not an open-ended state.

    A subagent that reported ``blocked`` used to leave its graph node open and
    never report to the parent (the sync mapped completed/failed/cancelled only),
    so its blocker stayed on a child task nobody owned -- the state r10 was found
    in: one blocked and one cancelled subagent on a finished run.
    """

    from netsec_control_plane.app import _sync_subagent_graph_status_from_task
    from netsec_control_plane.engagements import EngagementCreateRequest
    from netsec_control_plane.store import InMemoryControlPlaneStore
    from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults

    # Hermetic: never read the developer machine's real model config.
    model_store = LocalModelConfigStore(ModelProviderDefaults(), environ={})
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-subagent-blocked", root_domains=("t.test",))
    )
    store.append_event(
        engagement.engagement_id,
        event_type="agent_graph.registered",
        actor="system",
        payload={
            "agent_id": "subagent_x",
            "parent_id": "task.parent",
            "name": "xss-validator",
            "role": "subagent",
            "worker_kind": "subagent",
            "task_id": "task.sub",
        },
    )
    store.append_event(
        engagement.engagement_id,
        event_type="agent_graph.registered",
        actor="system",
        payload={
            "agent_id": "parent_agent",
            "parent_id": "",
            "name": "parent",
            "role": "supervisor",
            "worker_kind": "supervisor",
            "task_id": "task.parent",
        },
    )
    task = AgentRuntimeTask(
        task_id="task.sub",
        engagement_id=engagement.engagement_id,
        agent_role="web_asset_intelligence",
        title="xss-validator",
        objective="validate the xss channel",
        status="blocked",
        phase="subagent",
        worker_kind="safe_validation",
        blockers=("needs_browser", "re_dispatch_channel_validation"),
        metadata={
            "agent_graph_agent_id": "subagent_x",
            "agent_graph_parent": "parent_agent",
            "summary": "could not open a browser",
        },
    )

    events = _sync_subagent_graph_status_from_task(
        engagement_id=engagement.engagement_id,
        task=task,
        actor_id="embedded_agent_worker",
        active_model_config_store=model_store,
        active_store=store,
    )
    kinds = [event.event_type for event in events]
    assert "agent_graph.completed" in kinds, "the parent must receive a completion report"
    assert "agent_graph.status_changed" in kinds

    completion = next(event for event in events if event.event_type == "agent_graph.completed")
    assert completion.payload["success"] is False
    assert completion.payload["failure_meta"]["status"] == "blocked"
    assert "needs_browser" in str(completion.payload["failure_meta"]["blockers"])

    closed = [
        event
        for event in events
        if event.event_type == "agent_runtime.task_updated"
        and (event.payload.get("update") or {}).get("status") == "failed"
    ]
    assert closed, "a blocked subagent task must not stay open"
    update = closed[0].payload["update"]
    assert update["metadata"]["failure_category"] == "blocked"
    assert update["metadata"]["closed_because"] == "subagent_blocked_reported"
    assert update["metadata"]["preserved_blockers"] == [
        "needs_browser",
        "re_dispatch_channel_validation",
    ]


def test_a_generation_that_spends_its_step_budget_says_so_instead_of_blocked() -> None:
    """C.120 (r26, 2026-09-20): the step budget running out is not "blocked".

    ``blocked`` reads as "something is in the way"; the fact is "this advance used its
    whole step budget while work remained".  A reader -- this session's own monitor was
    one -- took the old word for "stuck" and mis-diagnosed a working budget gate.  The
    machine reading stays in the blocker (``max_nodes_reached``); the status gets its own
    word.

    The second half is the one that would fail silently: ``missions._graph_event_status``
    falls back to ``PLANNED`` for anything it does not know, so a new status without a
    mapping entry would file "unfinished, parked" as "not started" and nothing would
    raise.
    """

    import sys
    from pathlib import Path
    from typing import get_args

    from netsec_agent_framework.runtime import GraphRunStatus as GraphRunStatusLiteral
    from netsec_v2_contracts.models import GraphRunStatus as MissionGraphRunStatus

    assert "step_budget_reached" in get_args(GraphRunStatusLiteral), (
        "the vocabulary one advance can end in must name the step-budget case"
    )

    sources_root = Path(__file__).resolve().parents[2] / "services" / "api"
    if str(sources_root) not in sys.path:
        sys.path.insert(0, str(sources_root))
    from netsec_control_plane import missions  # noqa: PLC0415

    mapped = missions._graph_event_status("step_budget_reached")
    assert mapped is MissionGraphRunStatus.PAUSED, (
        "an advance that spent its budget is unfinished, not stuck"
    )
    assert mapped is not MissionGraphRunStatus.PLANNED, (
        "the dict's default would file it as not-started; that is the silent failure"
    )
