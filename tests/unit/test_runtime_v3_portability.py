from __future__ import annotations

import sys
import subprocess
from pathlib import Path
from typing import Any, Mapping

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    AgentKernel,
    CapabilityRegistry,
    CapabilityToolAdapter,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EvaluatorFeedback,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class DomainModel:
    def __init__(self, evaluator_required: bool) -> None:
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.inspect"),
            (
                AgentAction(kind=ActionKind.SUBMIT_SOLUTION, solution="answer")
                if evaluator_required
                else AgentAction(kind=ActionKind.FINISH, finish_reason="verified")
            ),
        ]

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        return self.actions.pop(0)


class DomainVerifier:
    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return VerificationResult(status="accepted")


class DomainEvaluator:
    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        return EvaluatorFeedback(status="accepted")


def _handler(
    arguments: Mapping[str, Any],
    task: TaskSpec,
    provider: CapabilityProviderKind,
) -> Observation:
    return Observation(
        observation_id=f"obs-{task.task_id}",
        run_id="placeholder",
        step=0,
        kind="fixture_result",
        summary=f"observed through {provider.value}",
        trust_level="capability",
        payload={"arguments": dict(arguments)},
    )


def test_runtime_v3_import_does_not_require_v2_langchain_stack() -> None:
    script = f"""
import sys
sys.path.insert(0, {str(ROOT / 'packages' / 'contracts')!r})
sys.path.insert(0, {str(ROOT / 'services' / 'agent-framework')!r})

class BlockOptionalV2:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.startswith(('langchain', 'langgraph')):
            raise ModuleNotFoundError(fullname)
        return None

sys.meta_path.insert(0, BlockOptionalV2())
from netsec_agent_framework.runtime_v3 import AgentKernel
assert AgentKernel is not None
"""
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr


def test_lazy_framework_exports_preserve_the_historical_public_api() -> None:
    import netsec_agent_framework as framework

    unresolved = []
    for name in framework.__all__:
        try:
            getattr(framework, name)
        except Exception as exc:  # noqa: BLE001 - report every broken public export
            unresolved.append((name, type(exc).__name__, str(exc)))

    assert unresolved == []


@pytest.mark.parametrize(
    ("task_type", "evaluator_required"),
    [
        ("web", False),
        ("api", False),
        ("whitebox", False),
        ("cryptography", False),
        ("reverse", False),
        ("forensics", False),
        ("general", False),
        ("ctf", True),
        ("benchmark", True),
    ],
)
def test_same_kernel_runs_unseen_domains_without_core_edits(
    task_type: str,
    evaluator_required: bool,
) -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.inspect",
        domains=("fixture",),
        description="Fixture capability.",
        provider_chain=(
            CapabilityProviderKind.NATIVE_PROCESS,
            CapabilityProviderKind.PLATFORM_API,
            CapabilityProviderKind.REMOTE_MCP,
        ),
    )
    registry = CapabilityRegistry(
        (capability,),
        {
            CapabilityProviderKind.NATIVE_PROCESS: _handler,
            CapabilityProviderKind.PLATFORM_API: _handler,
            CapabilityProviderKind.REMOTE_MCP: _handler,
        },
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="platform-sandbox",
        kind=ExecutionEnvironmentKind.PLATFORM_SANDBOX,
    )
    task = TaskSpec(
        task_id=f"task-{task_type}",
        objective="Solve the authorized challenge.",
        task_type=task_type,
        capability_ids=("fixture.inspect",),
    )

    result = AgentKernel(
        model=DomainModel(evaluator_required),
        tools=CapabilityToolAdapter(registry, environment),
        capabilities=registry.capabilities_for_task(task),
        verifier=DomainVerifier(),
        evaluator=DomainEvaluator() if evaluator_required else None,
        max_steps=2,
    ).run(task, run_id=f"run-{task_type}")

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason == (
        TerminationReason.EVALUATOR_ACCEPTED
        if evaluator_required
        else TerminationReason.OBJECTIVE_VERIFIED
    )


def test_missing_provider_is_an_observation_and_not_a_crash() -> None:
    capability = CapabilityDescriptor(
        capability_id="fixture.inspect",
        domains=("fixture",),
        description="Fixture capability.",
        provider_chain=(CapabilityProviderKind.NATIVE_PROCESS,),
    )
    registry = CapabilityRegistry(
        (capability,),
        {CapabilityProviderKind.NATIVE_PROCESS: _handler},
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="mcp-only",
        kind=ExecutionEnvironmentKind.REMOTE_MCP,
        limits={"available_providers": ["remote_mcp"]},
    )
    task = TaskSpec(
        task_id="task-missing",
        objective="Run without a native toolchain.",
        task_type="general",
        capability_ids=("fixture.inspect",),
    )

    observation = registry.execute(
        run_id="run-missing",
        step=0,
        task=task,
        environment=environment,
        capability_id="fixture.inspect",
        arguments={},
    )

    assert observation.status == "blocked"
    assert observation.error_code is not None
