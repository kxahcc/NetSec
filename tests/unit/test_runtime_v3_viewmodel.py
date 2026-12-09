from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    EvidenceRef,
    ModelVisibleContext,
    Observation,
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
