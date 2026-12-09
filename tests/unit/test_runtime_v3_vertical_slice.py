from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    CapabilityRegistry,
    CapabilityToolAdapter,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ArtifactRef,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EvidenceRef,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    ToolInvocation,
    VerificationResult,
)


class SliceModel:
    def __init__(self) -> None:
        self.actions = [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"path": "challenge.txt"},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="evidence verified"),
        ]

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        return self.actions.pop(0)


class SliceVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        evidence = tuple(
            item.evidence_id
            for observation in observations
            for item in observation.evidence_refs
        )
        return VerificationResult(status="accepted", evidence_refs=evidence)


def test_fake_provider_end_to_end_vertical_slice(tmp_path: Path) -> None:
    selected_providers: list[CapabilityProviderKind] = []
    artifact = ArtifactRef(
        artifact_id="artifact-slice",
        uri="artifact://slice/challenge.out",
        sha256="b" * 64,
        media_type="text/plain",
        summary="fixture output",
    )
    evidence = EvidenceRef(
        evidence_id="evidence-slice",
        observation_id="obs-slice",
        artifact=artifact,
        target="fixture://challenge",
        kind="fixture_output",
        summary="observed verifier input",
    )

    def handler(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Observation:
        selected_providers.append(provider)
        return Observation(
            observation_id="obs-slice",
            run_id="placeholder",
            step=0,
            kind="fixture_result",
            summary=f"read {arguments['path']}",
            target="fixture://challenge",
            artifact_refs=(artifact,),
            evidence_refs=(evidence,),
        )

    capability = CapabilityDescriptor(
        capability_id="fixture.read",
        domains=("fixture",),
        description="Read a fixture.",
        input_schema={"path": {"type": "string"}},
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PLATFORM_API,
            CapabilityProviderKind.REMOTE_MCP,
        ),
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.NATIVE_PROCESS: handler,
            CapabilityProviderKind.PLATFORM_API: handler,
            CapabilityProviderKind.REMOTE_MCP: handler,
        },
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="sandbox-1",
        kind=ExecutionEnvironmentKind.REMOTE_MCP,
    )
    store = RuntimeV3SQLiteStore(tmp_path / "slice.sqlite3")
    task = TaskSpec(
        task_id="task-slice",
        objective="Read the fixture and verify the result.",
        task_type="general",
        capability_ids=("fixture.read",),
    )

    result = AgentKernel(
        model=SliceModel(),
        tools=CapabilityToolAdapter(registry, environment),
        capabilities=registry.capabilities_for_task(task),
        verifier=SliceVerifier(),
        event_store=store,
        max_steps=2,
    ).run(task, run_id="run-slice")
    view = RuntimeV3ViewModelProjector().project("run-slice", store)

    assert selected_providers == [CapabilityProviderKind.REMOTE_MCP]
    assert result.status == RunStatus.SUCCEEDED
    assert view.summary.status == RunStatus.SUCCEEDED
    assert view.artifacts[0].artifact_id == artifact.artifact_id
    assert view.evidence[0].artifact_id == artifact.artifact_id
    assert view.report.status == "final"
    assert len(result.steps) == 2
    event_types = [event.event_type for event in store.events("run-slice")]
    for required in (
        RunEventType.RUN_CREATED,
        RunEventType.RUN_STARTED,
        RunEventType.MODEL_DECISION,
        RunEventType.ACTION_ACCEPTED,
        RunEventType.TOOL_STARTED,
        RunEventType.TOOL_COMPLETED,
        RunEventType.ARTIFACT_CREATED,
        RunEventType.EVIDENCE_BOUND,
        RunEventType.OBSERVATION_RECORDED,
        RunEventType.REPORT_STARTED,
        RunEventType.REPORT_COMPLETED,
        RunEventType.RUN_FINISHED,
    ):
        assert required in event_types
    tool_started = next(
        event
        for event in store.events("run-slice")
        if event.event_type == RunEventType.TOOL_STARTED
    )
    tool_completed = next(
        event
        for event in store.events("run-slice")
        if event.event_type == RunEventType.TOOL_COMPLETED
    )
    assert ToolInvocation.model_validate(
        tool_started.payload["invocation"]
    ).status == "running"
    assert ToolInvocation.model_validate(
        tool_completed.payload["invocation"]
    ).status == "completed"
