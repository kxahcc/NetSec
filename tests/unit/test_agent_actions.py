from __future__ import annotations

from datetime import datetime, timezone

from netsec_v2_contracts import AgentActionCandidate, AgentActionCandidateStatus, AgentEvent

from netsec_control_plane.agent_actions import (
    MAX_RUNTIME_AUTO_RETRIES,
    append_runtime_worker_report_action_candidates,
    collect_agent_action_candidates,
)
from netsec_control_plane.agent_runtime import AgentRuntimeTask


class _FakeStore:
    def __init__(self) -> None:
        self.events: list[AgentEvent] = []
        self.appended: list[AgentEvent] = []

    def list_events(self, engagement_id: str) -> tuple[AgentEvent, ...]:
        return tuple(self.events)

    def append_event(
        self,
        engagement_id: str,
        event_type: str,
        actor: str,
        *,
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        payload: dict[str, object] | None = None,
    ) -> AgentEvent:
        event = AgentEvent(
            event_id=f"ev-{len(self.appended) + 1}",
            engagement_id=engagement_id,
            event_type=event_type,
            actor=actor,
            run_id=run_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            payload=payload or {},
            created_at=datetime.now(timezone.utc),
        )
        self.events.append(event)
        self.appended.append(event)
        return event


def _task(*, worker_kind: str, status: str, metadata: dict[str, object] | None = None) -> AgentRuntimeTask:
    return AgentRuntimeTask(
        task_id="task.web",
        engagement_id="eng-test",
        mission_id="",
        conversation_id="conv-web",
        graph_run_id="",
        agent_role="web_asset_intelligence",
        title="Web surface assessment",
        objective="assess web surface",
        status=status,
        phase="web_enumeration",
        worker_kind=worker_kind,
        session_id="conv-web",
        metadata=dict(metadata or {}),
    )


def _report(
    *,
    status: str,
    summary: str,
    blockers: tuple[str, ...] = (),
    metadata: dict[str, object] | None = None,
) -> AgentEvent:
    return AgentEvent(
        event_id="ev-report",
        engagement_id="eng-test",
        event_type="agent_runtime.worker_reported",
        actor="agent_worker",
        payload={
            "report_id": "report-1",
            "task_id": "task.web",
            "status": status,
            "summary": summary,
            "blockers": list(blockers),
            "metadata": dict(metadata or {}),
        },
        created_at=datetime.now(timezone.utc),
    )


def _candidate_from_event(event: AgentEvent) -> AgentActionCandidate:
    raw = event.payload["candidates"][0]
    return AgentActionCandidate.model_validate(raw)


def test_output_contract_rejection_never_creates_human_card_while_auto_retrying() -> None:
    store = _FakeStore()
    task = _task(
        worker_kind="technology_waf",
        status="ready",
        metadata={
            "contract_failure_count": 1,
            "contract_retry_summary": "web_assessment missing coverage",
            "web_output_contract_rejected": True,
        },
    )
    report = _report(
        status="completed",
        summary="web_output_contract_rejected: missing coverage",
        blockers=("web_output_contract_rejected",),
        metadata={
            "failure_attribution": {"category": "web_output_contract_rejected"},
            "contract_failure_count": 1,
        },
    )
    event = append_runtime_worker_report_action_candidates(
        store,
        "eng-test",
        task,
        report,
        actor="agent_action_planner",
    )
    # Platform contract auto-retry already requeued this task to ready, so the
    # failure must not produce a human repair card.
    assert event is None
    assert collect_agent_action_candidates(store.list_events("eng-test")) == ()


def test_knowledge_skill_category_auto_requeues_then_exposes_retry_candidate() -> None:
    store = _FakeStore()
    task = _task(
        worker_kind="web_surface",
        status="blocked",
        metadata={"failure_category": "knowledge_skill", "auto_retry_count": 0},
    )
    report = _report(
        status="blocked",
        summary="Knowledge/Skill context insufficient",
        blockers=("knowledge_skill",),
        metadata={"failure_category": "knowledge_skill"},
    )
    event = append_runtime_worker_report_action_candidates(
        store,
        "eng-test",
        task,
        report,
        actor="agent_action_planner",
    )
    assert event is not None
    assert event.event_type == "agent_runtime.task_updated"
    update = event.payload["update"]
    assert update["status"] == "ready"
    assert update["blockers"] == []
    assert update["metadata"]["auto_retry_count"] == 1
    assert update["metadata"]["auto_continue_reason"] == "platform_auto_retry"
    assert collect_agent_action_candidates(store.list_events("eng-test")) == ()

    exhausted_task = _task(
        worker_kind="web_surface",
        status="blocked",
        metadata={
            "failure_category": "knowledge_skill",
            "auto_retry_count": MAX_RUNTIME_AUTO_RETRIES,
        },
    )
    exhausted_event = append_runtime_worker_report_action_candidates(
        store,
        "eng-test",
        exhausted_task,
        report,
        actor="agent_action_planner",
    )
    assert exhausted_event is not None
    assert exhausted_event.event_type == "agent_action.candidates_created"
    candidate = _candidate_from_event(exhausted_event)
    assert candidate.status == AgentActionCandidateStatus.READY_FOR_RETRY
    assert candidate.requires_user_confirmation is False
    assert candidate.auto_retry_eligible is True
    assert candidate.suggested_profile_updates["runtime.blocker_category"] == "knowledge_skill"


def test_waiting_user_and_local_environment_keep_human_boundary() -> None:
    store = _FakeStore()
    waiting = _task(
        worker_kind="web_surface",
        status="waiting_user",
        metadata={"failure_category": "knowledge_skill"},
    )
    waiting_event = append_runtime_worker_report_action_candidates(
        store,
        "eng-test",
        waiting,
        _report(status="waiting_user", summary="gate", blockers=("operator_gate",)),
        actor="agent_action_planner",
    )
    assert waiting_event is not None
    assert waiting_event.event_type == "agent_action.candidates_created"
    candidate = _candidate_from_event(waiting_event)
    assert candidate.status == AgentActionCandidateStatus.AWAITING_USER
    assert candidate.requires_user_confirmation is True

    env_task = _task(
        worker_kind="web_surface",
        status="blocked",
        metadata={"failure_category": "local_environment"},
    )
    env_event = append_runtime_worker_report_action_candidates(
        store,
        "eng-test",
        env_task,
        _report(status="blocked", summary="binary missing", blockers=("dependency_missing",)),
        actor="agent_action_planner",
    )
    assert env_event is not None
    assert env_event.event_type == "agent_action.candidates_created"
    candidate = _candidate_from_event(env_event)
    assert candidate.status == AgentActionCandidateStatus.AWAITING_USER
    assert candidate.requires_user_confirmation is True


def test_find_reusable_scope_amendment_matches_by_candidate_asset_ids() -> None:
    from netsec_v2_contracts import ActionRequest, ActionRequestStatus

    from netsec_control_plane.app_helpers import _find_reusable_action_request

    action_request = ActionRequest(
        action_request_id="ar-1",
        engagement_id="eng-1",
        mission_id="m",
        conversation_id="conv-1",
        graph_run_id="g",
        gate_type="scope_amendment",
        risk="operator_gate",
        title="t",
        proposed_action="p",
        status=ActionRequestStatus.WAITING_USER,
        resume_payload={
            "candidate_asset_ids": ["asset-a", "asset-b"],
            "scope_roots": ["example.net"],
        },
    )
    found = _find_reusable_action_request(
        (action_request,),
        gate_type="scope_amendment",
        asset_ids=("asset-a", "asset-b"),
        conversation_id="conv-1",
    )
    assert found is not None


def test_host_knowledge_skill_failure_retries_automatically_not_awaiting_user() -> None:
    from netsec_control_plane.agent_actions import _runtime_requires_user_confirmation, _runtime_retry_after_action, _runtime_auto_retry_eligible

    metadata = {
        "failure_category": "knowledge_skill",
        "repair_actions": ["emit_structured_hypothesis_refs"],
    }
    task = AgentRuntimeTask(
        task_id="task.host.l2",
        engagement_id="eng-test",
        mission_id="",
        conversation_id="conv-host",
        graph_run_id="",
        agent_role="host_pentest",
        title="Host L2 hypothesis generation",
        objective="Generate hypotheses",
        worker_kind="host_pentest",
        status="deferred",
        phase="l2_hypothesis_generation",
        metadata=metadata,
    )
    assert _runtime_requires_user_confirmation(task, "knowledge_skill", "deferred", metadata) is False
    assert _runtime_retry_after_action(task, "knowledge_skill", metadata) is True
    assert _runtime_auto_retry_eligible(task, "knowledge_skill", metadata, False, True) is True


def test_host_operator_gate_still_requires_user() -> None:
    from netsec_control_plane.agent_actions import _runtime_requires_user_confirmation

    task = AgentRuntimeTask(
        task_id="task.host.gate",
        engagement_id="eng-test",
        mission_id="",
        conversation_id="conv-host",
        graph_run_id="",
        agent_role="host_pentest",
        title="Host gate",
        objective="Gate",
        worker_kind="host_pentest",
        status="blocked",
        phase="host_high_risk_gate",
        metadata={"failure_category": "operator_gate"},
    )
    assert _runtime_requires_user_confirmation(task, "operator_gate", "blocked", {"failure_category": "operator_gate"}) is True


def test_retry_failures_on_one_host_run_render_as_one_current_action() -> None:
    from netsec_control_plane.app_helpers import _actionable_agent_action_candidates

    store = _FakeStore()
    for index in (1, 2):
        task = AgentRuntimeTask(
            task_id=f"resume.host.{index}",
            engagement_id="eng-test",
            mission_id="mission-1",
            conversation_id="conversation-host",
            graph_run_id="graph-host",
            agent_role="host_pentest",
            title="Resume Host target session",
            objective="continue",
            worker_kind="host_pentest",
            status="failed",
            phase="observe",
            host_run_id="host-run-1",
            metadata={
                "failure_category": f"host_target_loop_failed:error-{index}",
                "failure_attribution": {
                    "category": f"host_target_loop_failed:error-{index}"
                },
            },
        )
        report = _report(
            status="failed",
            summary=f"attempt {index} failed",
            blockers=("inspect_host_target_checkpoint",),
            metadata={
                    "failure_category": f"host_target_loop_failed:error-{index}",
                "failure_attribution": {
                        "category": f"host_target_loop_failed:error-{index}"
                },
            },
        ).model_copy(
            update={
                "event_id": f"ev-report-{index}",
                "payload": {
                    **_report(
                        status="failed",
                        summary=f"attempt {index} failed",
                        blockers=("inspect_host_target_checkpoint",),
                        metadata={
                            "failure_category": "host_target_loop_failed",
                            "failure_attribution": {
                                "category": "host_target_loop_failed"
                            },
                        },
                    ).payload,
                    "report_id": f"report-{index}",
                    "task_id": task.task_id,
                },
            }
        )
        append_runtime_worker_report_action_candidates(
            store,
            "eng-test",
            task,
            report,
            actor="agent_action_planner",
        )

    candidates = _actionable_agent_action_candidates(
        "eng-test",
        collect_agent_action_candidates(store.list_events("eng-test")),
    )

    assert len(candidates) == 1
    assert candidates[0].source_run_id == "host-run-1"


def test_a_later_completed_report_supersedes_old_report_retry_cards() -> None:
    from types import SimpleNamespace

    from netsec_control_plane.app_helpers import _actionable_agent_action_candidates

    failed_at = datetime(2026, 11, 2, 18, 40, tzinfo=timezone.utc)
    completed_at = datetime(2026, 11, 2, 19, 45, tzinfo=timezone.utc)
    candidate = AgentActionCandidate(
        action_id="agent_action_old_report_retry",
        engagement_id="eng-report-actions",
        agent_role="report_writer",
        action_type="retry_runtime_task",
        title="Retry report writer",
        status=AgentActionCandidateStatus.PROPOSED,
        operator_action="Retry the old report task.",
        agent_instruction="Retry the old report task.",
        suggested_profile_updates={
            "runtime.task_id": "retry.report.writer.old",
            "runtime.worker_kind": "report_writer",
        },
        created_at=failed_at,
    )
    snapshot = SimpleNamespace(
        tasks=(
            SimpleNamespace(
                task_id="retry.report.writer.old",
                worker_kind="report_writer",
                status="failed",
                updated_at=failed_at,
                blockers=(),
            ),
            SimpleNamespace(
                task_id="task.report.writer.current",
                worker_kind="report_writer",
                status="completed",
                updated_at=completed_at,
                blockers=(),
            ),
        )
    )

    kept = _actionable_agent_action_candidates(
        "eng-report-actions",
        (candidate,),
        runtime_snapshot_builder=lambda *args, **kwargs: snapshot,
    )

    assert kept == ()
