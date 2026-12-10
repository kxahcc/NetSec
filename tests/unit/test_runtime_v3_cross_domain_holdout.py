from __future__ import annotations

import sys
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
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    EvidenceRef,
    JudgeDecision,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class DomainModel:
    def __init__(self, capability_id: str) -> None:
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id=capability_id),
            AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="domain evidence was observed",
                evidence_refs=("evidence-domain",),
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="domain evidence verified"),
        ]

    def decide(self, context, capabilities):
        del context, capabilities
        return self.actions.pop(0)


class DomainTools:
    def __init__(self, capability) -> None:
        self.capability = capability

    def capabilities_for_task(self, task):
        del task
        return (self.capability,)

    def execute(self, run_id, step, action, task) -> Observation:
        del action
        evidence = EvidenceRef(
            evidence_id="evidence-domain",
            observation_id=f"obs-{run_id}-domain",
            target=task.target,
            kind="domain_evidence",
            summary="domain evidence",
        )
        return Observation(
            observation_id=evidence.observation_id,
            run_id=run_id,
            step=step,
            kind="domain_evidence",
            summary="domain evidence",
            target=task.target,
            evidence_refs=(evidence,),
        )


class DomainVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted", evidence_refs=("evidence-domain",))


class DomainJudge:
    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="the observed domain evidence supports the exact claim",
            evidence_refs=claim.evidence_refs,
            judge_id="domain-holdout-judge",
        )


@pytest.mark.parametrize(
    ("task_type", "pack_id", "capability_id", "target"),
    [
        ("web", "web-api", "web.http.request", "https://example.test"),
        ("api", "web-api", "api.http.request", "https://api.example.test"),
        ("whitebox", "exec-whitebox", "whitebox.file.read", "/workspace/app.py"),
        ("cryptography", "crypto", "crypto.transform", ""),
        ("reverse", "binary-re", "binary.inspect", "/workspace/challenge.bin"),
        ("forensics", "forensics", "forensics.inspect", "/workspace/evidence.img"),
        ("host", "host-ad", "host.process.run", "10.10.10.5:22"),
    ],
)
def test_same_v3_manager_completes_domain_holdout_without_core_edits(
    tmp_path: Path,
    task_type: str,
    pack_id: str,
    capability_id: str,
    target: str,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path / "workspace")
    task = TaskSpec(
        task_id=f"task-{task_type}",
        objective=f"Complete the authorized {task_type} holdout.",
        task_type=task_type,
        target=target,
        capability_packs=(pack_id,),
    )
    capability = next(
        item
        for item in registry.capabilities_for_task(task)
        if item.capability_id == capability_id
    )
    store = RuntimeV3SQLiteStore(tmp_path / f"{task_type}.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )

    outcome = manager.run_sync(
        RuntimeV3RunRequest(
            objective=task.objective,
            target=target,
            task_type=task_type,
            capability_packs=(pack_id,),
            scope_targets=(target,) if target else (),
        ),
        run_id=f"v3-{task_type}",
        bundle_factory=lambda compiled_task, request: RuntimeV3ExecutionBundle(
            model=DomainModel(capability_id),
            tools=DomainTools(capability),
            capabilities=(capability,),
            verifier=DomainVerifier(),
            judge=DomainJudge(),
            evidence_ledger=EvidenceLedger(),
            approval_gate=InMemoryApprovalGate(),
        ),
    )

    assert outcome.status == RunStatus.SUCCEEDED
    assert outcome.reason == TerminationReason.OBJECTIVE_VERIFIED
    assert outcome.evidence_count == 1
    assert outcome.report_status == "final"
    view = RuntimeV3ViewModelProjector().project(f"v3-{task_type}", store)
    assert view.summary.task_type == task_type
    assert view.report.status == "final"
    store.close()
