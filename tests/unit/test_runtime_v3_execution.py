from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    EvidenceLedger,
    InMemoryApprovalGate,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_agent_framework.runtime_v3.errors import ModelProtocolError  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
    _parse_json_object,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EvidenceRef,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TerminationReason,
    VerificationResult,
)


class QueueModel:
    def __init__(self) -> None:
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
            AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="fixture returned a stable marker",
                evidence_refs=("evidence-fixture",),
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="evidence captured"),
        ]

    def decide(self, context: ModelVisibleContext, capabilities) -> AgentAction:
        del context, capabilities
        return self.actions.pop(0)


class FixtureTools:
    def capabilities_for_task(self, task):
        del task
        return (
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture evidence.",
                scope_type="none",
                requires_scope=False,
            ),
        )

    def execute(self, run_id, step, action, task) -> Observation:
        del action
        evidence = EvidenceRef(
            evidence_id="evidence-fixture",
            observation_id=f"obs-{run_id}-fixture",
            target=task.target,
            kind="fixture",
            summary="stable marker",
        )
        return Observation(
            observation_id=evidence.observation_id,
            run_id=run_id,
            step=step,
            kind="fixture",
            summary="stable marker",
            target=task.target,
            evidence_refs=(evidence,),
            payload={"marker": "stable"},
        )


class FixtureVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(
            status="accepted",
            evidence_refs=("evidence-fixture",),
        )


class FixtureJudge:
    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="fixture evidence supports the exact claim",
            evidence_refs=claim.evidence_refs,
            judge_id="fixture-judge",
        )


def _bundle() -> RuntimeV3ExecutionBundle:
    return RuntimeV3ExecutionBundle(
        model=QueueModel(),
        tools=FixtureTools(),
        capabilities=FixtureTools().capabilities_for_task(None),
        verifier=FixtureVerifier(),
        judge=FixtureJudge(),
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(),
    )


def test_default_v3_manager_runs_same_kernel_bundle_to_terminal_report(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        engagement_id="eng-1",
        objective="Read the fixture and report only what the evidence proves.",
        target="https://target.test",
        task_type="web",
        scope_targets=("https://target.test",),
    )

    outcome = manager.run_sync(
        request,
        run_id="v3-default",
        bundle_factory=lambda task, run: _bundle(),
    )

    assert outcome.status == RunStatus.SUCCEEDED
    assert outcome.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert outcome.evidence_count == 1
    assert outcome.report_status == "final"
    view = RuntimeV3ViewModelProjector().project("v3-default", manager.store)
    assert view.summary.status == RunStatus.SUCCEEDED
    assert view.report.status == "final"
    manager.store.close()


def test_model_json_parser_accepts_fenced_action_and_rejects_plain_text() -> None:
    assert _parse_json_object(
        '```json\n{"kind":"finish","finish_reason":"ok"}\n```'
    ) == {"kind": "finish", "finish_reason": "ok"}

    with pytest.raises(ModelProtocolError, match="JSON"):
        _parse_json_object("not json")


def test_background_start_creates_the_run_before_returning_and_reports_completion(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    completed = threading.Event()
    outcomes = []
    request = RuntimeV3RunRequest(
        objective="Read the fixture.",
        target="https://target.test",
    )

    run_id = manager.start(
        request,
        run_id="v3-background",
        bundle_factory=lambda task, run: _bundle(),
        on_finished=lambda outcome: (outcomes.append(outcome), completed.set()),
    )

    assert run_id == "v3-background"
    assert RunEventType.RUN_CREATED in {
        event.event_type for event in manager.store.events("v3-background")
    }
    assert completed.wait(timeout=5)
    assert outcomes[0].status == RunStatus.SUCCEEDED
    manager.store.close()
