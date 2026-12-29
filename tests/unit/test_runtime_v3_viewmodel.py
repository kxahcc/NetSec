from __future__ import annotations

import hashlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    EvidenceLedger,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    EvaluatorFeedback,
    EvidenceRef,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    ReportView,
    RunEventType,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        return self.actions.pop(0)


class EvidenceTools:
    def __init__(self) -> None:
        self.artifact = ArtifactRef(
            artifact_id="artifact-1",
            uri="artifact://run-1/output.txt",
            sha256="a" * 64,
            media_type="text/plain",
            size=12,
            summary="target output token=super-secret",
        )
        self.evidence = EvidenceRef(
            evidence_id="evidence-1",
            observation_id="obs-1",
            artifact=self.artifact,
            target="http://target.test",
            kind="http_response",
            summary="authorization=Bearer super-secret",
        )

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        return Observation(
            observation_id="obs-1",
            run_id=run_id,
            step=step,
            kind="tool",
            source_capability="web.http",
            summary="response token=super-secret",
            target=task.target,
            artifact_refs=(self.artifact,),
            evidence_refs=(self.evidence,),
        )


class AcceptedVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


def test_viewmodel_is_a_deterministic_safe_projection(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id="task-1",
        objective="Inspect target cookie=super-secret",
        task_type="web",
    )
    result = AgentKernel(
        model=QueueModel(
            [
                AgentAction(kind=ActionKind.TOOL, tool_id="web.http"),
                AgentAction(kind=ActionKind.FINISH, finish_reason="verified"),
            ]
        ),
        tools=EvidenceTools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="web.http",
                domains=("web",),
                description="HTTP",
            ),
        ),
        verifier=AcceptedVerifier(),
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-1")

    view = RuntimeV3ViewModelProjector().project("run-1", store)
    projected_again = RuntimeV3ViewModelProjector().project("run-1", store)

    assert result.status == RunStatus.SUCCEEDED
    assert view.summary.status == RunStatus.SUCCEEDED
    assert view.summary.turn_count == 2
    assert len(view.actions) == 2
    assert view.summary.evidence_count == 1
    assert view.report.status == "final"
    assert len(view.capability_calls) == 1
    assert view.capability_calls[0].status == "completed"
    assert view.artifacts[0].artifact_id == "artifact-1"
    assert view.evidence[0].evidence_id == "evidence-1"
    assert "super-secret" not in view.summary.objective
    assert "super-secret" not in view.observations[0].summary
    assert "super-secret" not in view.evidence[0].summary
    assert "super-secret" not in view.report.markdown
    assert view.summary.revision == view.timeline[-1].sequence
    assert projected_again.evidence[0].observed_at == view.evidence[0].observed_at


def test_viewmodel_exposes_accepted_result_and_normalizes_raw_evidence(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id="task-accepted-result",
        objective="Recover the flag for the accepted-result fixture.",
        task_type="ctf",
    )
    store.create_run("run-accepted-result", task)
    raw_bytes_summary = "b'" + ("A" * 1800) + "\\nfrom Crypto.Cipher import AES\\nprint(flag)\\n'"
    observation = Observation(
        observation_id="obs-raw-bytes",
        run_id="run-accepted-result",
        step=0,
        kind="shell_result",
        trust_level="capability",
        summary=raw_bytes_summary,
        target="workspace:///home/kali/netsec/runtime/runtime-v3-workspaces/task-accepted-result",
    )
    store.append_event(
        "run-accepted-result",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="obs-raw-bytes",
    )
    accepted_answer = "HTB{accepted_result_view}"
    store.append_event(
        "run-accepted-result",
        RunEventType.RUN_FINISHED,
        {
            "status": "succeeded",
            "reason": "evaluator_accepted",
            "answer": accepted_answer,
        },
        idempotency_key="finish-accepted-result",
    )
    accepted_sequence = store.events("run-accepted-result")[-1].sequence

    view = RuntimeV3ViewModelProjector().project("run-accepted-result", store)
    assert view.summary.accepted_result_present is True
    assert view.summary.accepted_result == accepted_answer
    assert view.summary.accepted_result_sha256 == hashlib.sha256(
        accepted_answer.encode("utf-8")
    ).hexdigest()
    assert view.summary.accepted_result_sequence == accepted_sequence
    assert view.summary.accepted_result_source == "evaluator_accepted"
    assert len(view.observations[0].summary) <= 320
    assert "b'" not in view.observations[0].summary
    assert "A" * 300 not in view.observations[0].summary
    assert view.observations[0].target == "workspace://"

    rejected_task = task.model_copy(update={"task_id": "task-rejected-result"})
    store.create_run("run-rejected-result", rejected_task)
    rejected_answer = "HTB{candidate_must_not_be_verified}"
    store.append_event(
        "run-rejected-result",
        RunEventType.RUN_FINISHED,
        {
            "status": "partial",
            "reason": "evaluator_rejected",
            "answer": rejected_answer,
        },
        idempotency_key="finish-rejected-result",
    )
    rejected = RuntimeV3ViewModelProjector().project(
        "run-rejected-result", store
    )
    assert rejected.summary.accepted_result_present is False
    assert rejected.summary.accepted_result == ""
    assert rejected.summary.accepted_result_sha256 == ""
    assert rejected.summary.accepted_result_sequence == 0
    assert rejected.summary.accepted_result_source == ""
    assert rejected_answer not in rejected.model_dump_json()


def test_evaluator_feedback_view_preserves_downloadable_raw_artifact(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-evaluator",
        TaskSpec(task_id="task-evaluator", objective="Submit proof.", task_type="ctf"),
    )
    artifact = ArtifactRef(
        artifact_id="artifact-evaluator-1",
        uri="artifact://run-evaluator/evaluator.json",
        sha256="b" * 64,
        media_type="application/json",
        size=24,
        summary="official evaluator response",
    )
    store.append_event(
        "run-evaluator",
        RunEventType.EVALUATOR_FEEDBACK,
        {
            "feedback": EvaluatorFeedback(
                status="rejected",
                message="wrong answer",
                submission_id="submission-1",
                score=0,
                raw_artifact=artifact,
            ).model_dump(mode="json")
        },
        idempotency_key="evaluator-artifact",
    )
    view = RuntimeV3ViewModelProjector().project("run-evaluator", store)
    feedback = view.evaluator_feedback[0]
    assert feedback.artifact_id == "artifact-evaluator-1"
    assert feedback.download_uri == (
        "/runtime-v3/runs/run-evaluator/artifacts/artifact-evaluator-1"
    )
    assert any(item.artifact_id == "artifact-evaluator-1" for item in view.artifacts)


def test_unfinished_report_is_explicit(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id="task-1",
        objective="Wait for report.",
        task_type="general",
    )
    store.create_run("run-1", task)
    store.append_event(
        "run-1",
        RunEventType.REPORT_STARTED,
        {"report_id": "report-run-1"},
        idempotency_key="report-start",
    )

    view = RuntimeV3ViewModelProjector().project("run-1", store)

    assert view.report.status == "pending"
    assert view.report.markdown == ""


def test_terminal_rejects_a_report_from_a_different_snapshot(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Bind settlement to one snapshot."),
    )
    report = ReportView(
        report_id="report-run-1",
        status="final",
        markdown="# Final",
        source_sha256="a" * 64,
    )
    store.append_event(
        "run-1",
        RunEventType.REPORT_COMPLETED,
        {"report": report.model_dump(mode="json")},
        idempotency_key="report-complete",
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {
            "status": "failed",
            "reason": "provider_failed",
            "report_id": "report-run-1",
            "source_sha256": "b" * 64,
        },
        idempotency_key="run-finished",
    )

    with pytest.raises(RuntimeError, match="source snapshot"):
        RuntimeV3ViewModelProjector().project("run-1", store)


def test_terminal_rejects_a_report_with_a_different_content_digest(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Bind report content."),
    )
    report = ReportView(
        report_id="report-run-1",
        status="final",
        markdown="# Final",
        source_sha256="a" * 64,
        content_sha256="c" * 64,
    )
    store.append_event(
        "run-1",
        RunEventType.REPORT_COMPLETED,
        {
            "report": report.model_dump(mode="json"),
            "source_sha256": "a" * 64,
            "report_sha256": "c" * 64,
        },
        idempotency_key="report-complete",
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {
            "status": "failed",
            "reason": "provider_failed",
            "report_id": "report-run-1",
            "source_sha256": "a" * 64,
            "report_sha256": "d" * 64,
        },
        idempotency_key="run-finished",
    )

    with pytest.raises(RuntimeError, match="report digest"):
        RuntimeV3ViewModelProjector().project("run-1", store)


def test_terminal_rejects_reordered_report_source_lineage(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Bind report lineage order."),
    )
    report = ReportView(
        report_id="report-run-1",
        status="final",
        markdown="# Final",
        source_sha256="a" * 64,
        source_event_ids=("event-b", "event-a"),
    )
    store.append_event(
        "run-1",
        RunEventType.REPORT_COMPLETED,
        {"report": report.model_dump(mode="json")},
        idempotency_key="report-complete",
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {
            "status": "failed",
            "reason": "provider_failed",
            "report_id": "report-run-1",
            "source_sha256": "a" * 64,
            "source_event_ids": ["event-a", "event-b"],
        },
        idempotency_key="run-finished",
    )

    with pytest.raises(RuntimeError, match="event lineage"):
        RuntimeV3ViewModelProjector().project("run-1", store)


def test_resume_marks_the_historical_report_pending(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Resume a completed run."),
    )
    report = ReportView(
        report_id="report-run-1",
        status="final",
        markdown="# Previous terminal",
        source_sha256="a" * 64,
    )
    store.append_event(
        "run-1",
        RunEventType.REPORT_COMPLETED,
        {"report": report.model_dump(mode="json")},
        idempotency_key="report-complete",
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_FINISHED,
        {
            "status": "partial",
            "reason": "model_protocol_failed",
            "report_id": "report-run-1",
            "source_sha256": "a" * 64,
        },
        idempotency_key="run-finished",
    )
    store.append_event(
        "run-1",
        RunEventType.RUN_RESUMED,
        {"previous_terminal_reason": "model_protocol_failed"},
        actor="operator",
        idempotency_key="run-resumed",
    )

    view = RuntimeV3ViewModelProjector().project("run-1", store)

    assert view.summary.status == RunStatus.RUNNING
    assert view.report.status == "pending"
    assert view.report.markdown == ""


def test_run_row_cannot_override_the_event_derived_status(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Detect a status side channel."),
    )
    store.set_run_status("run-1", RunStatus.SUCCEEDED, "objective_verified")

    with pytest.raises(RuntimeError, match="durable event projection"):
        RuntimeV3ViewModelProjector().project("run-1", store)


def test_approval_decision_is_projected_without_internal_ledger_types(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(
            task_id="task-1",
            objective="Approve a bounded action.",
            task_type="general",
        ),
    )
    store.append_event(
        "run-1",
        RunEventType.APPROVAL_REQUESTED,
        {
            "approval_id": "approval-1",
            "action_id": "action-1",
            "action_sha256": "c" * 64,
            "scope_hash": "d" * 64,
        },
        idempotency_key="approval-request",
    )
    store.append_event(
        "run-1",
        RunEventType.APPROVAL_DECIDED,
        {"approval_id": "approval-1", "decision": "approved"},
        idempotency_key="approval-decision",
    )

    view = RuntimeV3ViewModelProjector().project("run-1", store)

    assert view.approvals[0].approval_id == "approval-1"
    assert view.approvals[0].status == "approved"


def test_pending_approval_expires_in_the_projection(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-1",
        TaskSpec(task_id="task-1", objective="Expire a bounded action."),
    )
    store.append_event(
        "run-1",
        RunEventType.APPROVAL_REQUESTED,
        {
            "approval_id": "approval-expired",
            "action_id": "action-1",
            "action_sha256": "a" * 64,
            "target": "https://target.test",
            "risk": "high",
            "scope_hash": "b" * 64,
            "expires_at": (
                datetime.now(timezone.utc) - timedelta(seconds=1)
            ).isoformat(),
        },
        idempotency_key="approval-request",
    )

    approval = RuntimeV3ViewModelProjector().project("run-1", store).approvals[0]

    assert approval.status == "expired"
    assert approval.action_id == "action-1"
    assert approval.target == "https://target.test"
    assert approval.risk == "high"


def test_summary_aggregates_all_model_usage_and_runtime_quality_metrics(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-metrics",
        TaskSpec(
            task_id="task-metrics",
            objective="Measure runtime quality without projecting secrets.",
            task_type="web",
        ),
    )
    planner_action = AgentAction(
        kind=ActionKind.TOOL,
        tool_id="web.http",
        arguments={"url": "https://target.test"},
    ).model_dump(mode="json")
    for step, action_id in ((1, "action-1"), (2, "action-2")):
        store.append_event(
            "run-metrics",
            RunEventType.MODEL_DECISION,
            {
                "action": planner_action,
                "action_id": action_id,
                "usage": {
                    "provider": "fixture",
                    "model": "fixture-model",
                    "prompt_tokens": 100,
                    "cached_prompt_tokens": 25,
                    "uncached_prompt_tokens": 75,
                    "completion_tokens": 10,
                    "estimated_cost_usd": 0.001,
                },
            },
            idempotency_key=f"model-{step}",
        )
        store.append_event(
            "run-metrics",
            RunEventType.ACTION_ACCEPTED,
            {
                "action_id": action_id,
                "kind": "tool",
                "tool_id": "web.http",
            },
            idempotency_key=f"accepted-{step}",
        )
    metric_observation = Observation(
        observation_id="obs-metric",
        run_id="run-metrics",
        step=1,
        kind="http_response",
        target="https://target.test",
        summary="metric evidence",
        evidence_refs=(
            EvidenceRef(
                evidence_id="evidence-metric",
                observation_id="obs-metric",
                target="https://target.test",
                kind="http_response",
                summary="metric evidence",
            ),
        ),
    )
    store.append_event(
        "run-metrics",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": metric_observation.model_dump(mode="json")},
        idempotency_key="metric-observation",
    )
    metric_ledger = EvidenceLedger()
    metric_ledger.record_observation(metric_observation)
    metric_claim = metric_ledger.submit_claim(
        run_id="run-metrics",
        step=2,
        summary="The metric evidence exists.",
        evidence_refs=("evidence-metric",),
    )
    metric_decision = JudgeDecision(
        status="accepted",
        evidence_refs=metric_claim.evidence_refs,
        judge_id="judge-metric",
    )
    metric_verdict = metric_ledger.ingest_judge_decision(
        metric_claim,
        metric_decision,
    )
    store.append_event(
        "run-metrics",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": metric_claim.model_dump(mode="json")},
        idempotency_key="metric-claim",
    )
    store.append_event(
        "run-metrics",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": metric_claim.model_dump(mode="json"),
            "decision": metric_decision.model_dump(mode="json"),
            "verdict": metric_verdict.model_dump(mode="json"),
            "usage": {
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 40,
                "cached_prompt_tokens": 10,
                "uncached_prompt_tokens": 30,
                "completion_tokens": 5,
                "estimated_cost_usd": 0.0005,
            },
        },
        idempotency_key="verdict-usage",
    )
    invalid = Observation(
        observation_id="obs-invalid",
        run_id="run-metrics",
        step=2,
        kind="tool_error",
        status="error",
        error_code="invalid_argument",
        source_capability="web.http",
        summary="invalid tool arguments",
    )
    store.append_event(
        "run-metrics",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": invalid.model_dump(mode="json")},
        idempotency_key="invalid-observation",
    )

    summary = RuntimeV3ViewModelProjector().project("run-metrics", store).summary

    assert summary.provider_identity == "fixture"
    assert summary.model_identity == "fixture-model"
    assert summary.model_calls == 3
    assert summary.prompt_tokens == 240
    assert summary.cached_prompt_tokens == 60
    assert summary.uncached_prompt_tokens == 180
    assert summary.completion_tokens == 25
    assert summary.cache_hit_rate == 0.25
    assert summary.estimated_cost_usd == 0.0025
    assert summary.contract_failure_count == 1
    assert summary.duplicate_action_count == 1


def test_summary_counts_outcome_verifier_usage(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    store.create_run(
        "run-verifier-usage",
        TaskSpec(
            task_id="task-verifier-usage",
            objective="Measure outcome verifier calls.",
        ),
    )
    store.append_event(
        "run-verifier-usage",
        RunEventType.RUN_FINISHED,
        {
            "status": "failed",
            "reason": "provider_failed",
            "verifier_usage": {
                "provider": "judge-provider",
                "model": "objective-verifier",
                "prompt_tokens": 100,
                "cached_prompt_tokens": 80,
                "uncached_prompt_tokens": 20,
                "completion_tokens": 5,
                "estimated_cost_usd": 0.001,
            },
        },
        idempotency_key="run-finished",
    )

    summary = RuntimeV3ViewModelProjector().project(
        "run-verifier-usage", store
    ).summary

    assert summary.model_calls == 1
    assert summary.prompt_tokens == 100
    assert summary.cached_prompt_tokens == 80
    assert summary.completion_tokens == 5
    assert summary.cache_hit_rate == 0.8
    assert summary.estimated_cost_usd == 0.001
    assert summary.provider_identity == "judge-provider"
    assert summary.model_identity == "objective-verifier"


def test_viewmodel_projects_workspace_sync_status_and_redacts_errors(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-sync.sqlite3")
    store.create_run(
        "run-workspace-view",
        TaskSpec(
            task_id="task-workspace-view",
            objective="Mirror remote workspace changes.",
        ),
    )
    store.append_event(
        "run-workspace-view",
        RunEventType.WORKSPACE_SYNCED,
        {
            "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
            "status": "completed",
            "verified": True,
            "sync_mode": "incremental",
            "revision": 2,
            "added": ["out/finding.txt"],
            "modified": ["out/report.md"],
            "deleted": [],
            "conflicts": [],
            "counts": {
                "added": 1,
                "modified": 1,
                "deleted": 0,
                "conflicts": 0,
            },
            "remote_tree_sha256": "a" * 64,
        },
        idempotency_key="workspace-sync-view-2",
    )
    synced = RuntimeV3ViewModelProjector().project(
        "run-workspace-view",
        store,
    ).workspace_sync
    assert synced is not None
    assert synced.status == "synced"
    assert synced.verified is True
    assert synced.revision == 2
    assert synced.added_paths == ("out/finding.txt",)

    store.append_event(
        "run-workspace-view",
        RunEventType.WORKSPACE_SYNC_FAILED,
        {
            "status": "failed",
            "verified": False,
            "error": "connect failed token=super-secret-value",
        },
        idempotency_key="workspace-sync-view-failed",
    )
    failed = RuntimeV3ViewModelProjector().project(
        "run-workspace-view",
        store,
    ).workspace_sync
    assert failed is not None
    assert failed.status == "failed"
    assert failed.verified is False
    assert "super-secret-value" not in failed.error


def test_viewmodel_projects_effective_budget_ceilings_and_tool_usage(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    task = TaskSpec(
        task_id="task-budget-view",
        objective="Show the effective frozen budget.",
        task_type="general",
        metadata={
            "max_steps": 77,
            "run_budget_policy": {
                "max_cost_usd": 0.3,
                "max_uncached_tokens": 2_000,
                "max_tool_calls": 10,
            },
            "execution_budget": {
                "run_limits": {
                    "max_cost_usd": 0.5,
                    "max_uncached_tokens": 2_000,
                    "max_tool_calls": 10,
                },
                "root_role": "main_agent",
                "agent_limits_by_role": {
                    "main_agent": {
                        "max_cost_usd": 0.4,
                        "max_total_tokens": 1_000,
                        "max_tool_calls": 20,
                    }
                },
            },
        },
    )
    store.create_run("run-budget-view", task)
    store.append_event("run-budget-view", RunEventType.RUN_STARTED, {})
    store.append_event(
        "run-budget-view",
        RunEventType.TOOL_STARTED,
        {"call_id": "call-1", "capability_id": "exec.process.run", "provider": "local"},
    )

    summary = RuntimeV3ViewModelProjector().project("run-budget-view", store).summary

    assert summary.max_steps == 77
    assert summary.max_cost_usd == 0.3
    assert summary.max_uncached_tokens == 2_000
    assert summary.max_tool_calls == 10
    assert summary.max_total_tokens == 1_000
    assert summary.tool_call_count == 1


def test_viewmodel_presents_human_evidence_and_sanitizes_internal_refs(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "ui-presentation.sqlite3")
    task = TaskSpec(
        task_id="task-ui-presentation",
        objective="分析源码并提交答案。",
        response_language="zh-CN",
        task_type="ctf",
    )
    store.create_run("run-ui-presentation", task)
    artifact = ArtifactRef(
        artifact_id="artifact-76ab334cfed897aadd2f1866",
        uri="artifact://ui/shell-output.txt",
        media_type="text/plain",
        size=3273,
        sha256="a" * 64,
        summary="from Crypto.Cipher import AES · from Crypto.Util.Padding import pad · +73 lines",
    )
    code_summary = (
        "from Crypto.Cipher import AES · from Crypto.Util.Padding import pad · "
        "from Crypto.Util.number import long_to_bytes · +73 lines"
    )
    evidence_id = "evidence-abcdef0123456789abcdef01"
    shell_observation = Observation(
        observation_id="obs-shell-human",
        run_id="run-ui-presentation",
        step=0,
        kind="shell_result",
        status="ok",
        source_capability="shell.exec",
        trust_level="capability",
        summary=code_summary,
        target="workspace:///home/kali/netsec/runtime/runtime-v3-workspaces/task-ui",
        payload={"exit_code": 0, "duration_ms": 16},
        artifact_refs=(artifact,),
        evidence_refs=(
            EvidenceRef(
                evidence_id=evidence_id,
                observation_id="obs-shell-human",
                target="workspace://",
                kind="shell_result",
                summary=code_summary,
                artifact=artifact,
            ),
        ),
    )
    store.append_event(
        "run-ui-presentation",
        RunEventType.MODEL_DECISION,
        {
            "step": 0,
            "action_id": "action-shell-human",
            "action": {
                "kind": "tool",
                "tool_id": "shell.exec",
                "arguments": {
                    "command": "python3 work/decode.py --token=super-secret",
                },
            },
        },
        idempotency_key="decision-shell-human",
    )
    store.append_event(
        "run-ui-presentation",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": shell_observation.model_dump(mode="json")},
        idempotency_key="obs-shell-human",
    )
    ledger = EvidenceLedger()
    ledger.record_observation(shell_observation)
    claim = ledger.submit_claim(
        run_id="run-ui-presentation",
        step=1,
        summary=(
            "Decryption of c (artifact-76ab334cfed897aadd2f1866) yields "
            "plaintext b'[REDACTED]' plus padding. [REDACTED]"
        ),
        evidence_refs=(evidence_id,),
    )
    decision = JudgeDecision(
        status="accepted",
        reason=f"验证已确认。 [REDACTED] {evidence_id}",
        evidence_refs=claim.evidence_refs,
        judge_id="judge-ui",
    )
    verdict = ledger.ingest_judge_decision(claim, decision)
    store.append_event(
        "run-ui-presentation",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-human",
    )
    store.append_event(
        "run-ui-presentation",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": decision.model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
        },
        idempotency_key="verdict-human",
    )

    view = RuntimeV3ViewModelProjector().project("run-ui-presentation", store)
    assert view.observations[0].action_summary == "python3 work/decode.py"
    assert view.evidence[0].action_summary == "python3 work/decode.py"
    assert view.observations[0].summary == "Shell 命令执行成功（退出码 0） · 输出已收起到关联产物"
    assert view.evidence[0].summary == "Shell 命令执行成功（退出码 0） · 输出已收起到关联产物"
    assert view.artifacts[0].summary == "任务产物 · 可下载查看原始内容"
    assert view.findings[0].summary == "Decryption of c yields plaintext plus padding."
    assert "artifact-" not in view.findings[0].summary
    assert "[REDACTED]" not in view.findings[0].summary
    assert evidence_id not in view.findings[0].summary
    assert view.claims[0].summary == "Decryption of c yields plaintext plus padding."
    assert "b'" not in view.claims[0].summary
    assert view.verdicts[0].reason == "验证已确认。"
    english = RuntimeV3ViewModelProjector().project(
        "run-ui-presentation",
        store,
        language="en-US",
    )
    assert english.evidence[0].summary == (
        "Shell command succeeded (exit 0) · output stored in the linked artifact"
    )
    assert english.artifacts[0].summary == (
        "Task artifact · download to inspect raw content"
    )


def test_viewmodel_exposes_effective_run_approval_policy(tmp_path: Path) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "ui-approval.sqlite3")
    task = TaskSpec(
        task_id="task-auto-approval",
        objective="Complete an isolated competition challenge autonomously.",
        response_language="en-US",
        task_type="ctf",
        metadata={
            "environment": {
                "environment_id": "runtime-v3-isolated-container",
                "kind": "container",
                "limits": {"approval_policy": "auto"},
            },
        },
    )
    store.create_run("run-auto-approval", task)
    view = RuntimeV3ViewModelProjector().project("run-auto-approval", store)
    assert view.summary.effective_approval_policy == "auto"


def test_viewmodel_preserves_markdown_and_math_in_finding_summary(
    tmp_path: Path,
) -> None:
    store = RuntimeV3SQLiteStore(tmp_path / "ui-markdown.sqlite3")
    task = TaskSpec(
        task_id="task-markdown-summary",
        objective="Explain the verified derivation.",
        response_language="zh-CN",
        task_type="ctf",
    )
    store.create_run("run-markdown-summary", task)
    observation = Observation(
        observation_id="obs-markdown-summary",
        run_id="run-markdown-summary",
        step=0,
        kind="crypto_result",
        status="ok",
        summary="Verified group relation.",
        target="workspace://",
        evidence_refs=(
            EvidenceRef(
                evidence_id="evidence-markdown-summary",
                observation_id="obs-markdown-summary",
                target="workspace://",
                kind="crypto_result",
                summary="Verified group relation.",
            ),
        ),
    )
    store.append_event(
        "run-markdown-summary",
        RunEventType.OBSERVATION_RECORDED,
        {"observation": observation.model_dump(mode="json")},
        idempotency_key="obs-markdown-summary",
    )
    ledger = EvidenceLedger()
    ledger.record_observation(observation)
    summary = (
        "## 结论\n\n"
        "已验证 $g^a = A$ 且 $g^{ab} = C$。\n\n"
        "- 复现步骤一\n"
        "- 复现步骤二\n\n"
        + ("补充分析。" * 500)
    )
    claim = ledger.submit_claim(
        run_id="run-markdown-summary",
        step=1,
        summary=summary,
        evidence_refs=("evidence-markdown-summary",),
    )
    decision = JudgeDecision(
        status="accepted",
        reason="证据支持该结论。",
        evidence_refs=claim.evidence_refs,
        judge_id="judge-markdown-summary",
    )
    verdict = ledger.ingest_judge_decision(claim, decision)
    store.append_event(
        "run-markdown-summary",
        RunEventType.CLAIM_SUBMITTED,
        {"claim": claim.model_dump(mode="json")},
        idempotency_key="claim-markdown-summary",
    )
    store.append_event(
        "run-markdown-summary",
        RunEventType.VERDICT_RECORDED,
        {
            "claim": claim.model_dump(mode="json"),
            "decision": decision.model_dump(mode="json"),
            "verdict": verdict.model_dump(mode="json"),
        },
        idempotency_key="verdict-markdown-summary",
    )

    view = RuntimeV3ViewModelProjector().project("run-markdown-summary", store)
    assert view.findings[0].summary == summary
    assert "$g^a = A$" in view.findings[0].summary
    assert "## 结论\n\n" in view.findings[0].summary
