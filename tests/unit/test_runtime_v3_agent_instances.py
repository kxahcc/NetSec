from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentInstanceEventStore,
    AgentKernel,
    InProcessDelegationPort,
    RuntimeV3SQLiteStore,
    RuntimeV3AgentInstanceResolver,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
    native_action_tools,
)
from agent.kernel import kernel as kernel_module  # noqa: E402
from agent.kernel.execution_budget import (  # noqa: E402
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)
from agent.kernel.delegation_dispatch import (  # noqa: E402
    _delegation_contribution,
)
from agent.verification.evidence import EvidenceLedger  # noqa: E402
from agent.harness.context_compaction import context_window_tokens  # noqa: E402
from agent.providers.model_tools import (  # noqa: E402
    ProviderToolInvocation,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    AgentProfileSpec,
    ArtifactRef,
    ContinuityMode,
    DelegationBudget,
    DelegationPolicy,
    DelegationRequest,
    DelegationResult,
    EvidenceRef,
    Observation,
    RunEventType,
    RunStatus,
    TargetContext,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class _AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _parent_task(registry):
    return registry.apply_task(
        TaskSpec(
            task_id="parent-task",
            objective="Coordinate an authorized assessment.",
            task_type="web",
        ),
        agent_role="web_security_analyst",
        preset_id="assessment",
        target_context="live",
        continuity_mode="sustained",
    ).model_copy(update={"agent_instance_id": "run-1-root"})


def test_agent_instance_resolution_freezes_dimensions_budget_and_provenance() -> None:
    registry = default_runtime_v3_harness_registry()
    parent = _parent_task(registry)
    resolver = RuntimeV3AgentInstanceResolver(registry)

    root = resolver.resolve_root(
        task=parent,
        run_id="run-1",
        max_steps=96,
    )
    assert root.agent_instance_id == "run-1-root"
    assert root.preset_id == "assessment"
    assert root.role == "web_security_analyst"
    assert root.target_context is TargetContext.LIVE
    assert root.continuity_mode is ContinuityMode.SUSTAINED
    assert root.effective_profile_hash == parent.agent_profile.profile_hash

    request = DelegationRequest(
        role="cryptography_analyst",
        objective="Analyze the supplied cryptographic material.",
        context="Only use the evidence already attached to this task.",
        preset_id="assessment",
        reasoning_effort="high",
        max_steps=50,
    )
    budget = DelegationBudget(max_steps=12, remaining_parent_steps=5)
    first = resolver.resolve_child(
        parent_task=parent,
        request=request,
        run_id="run-1",
        step=2,
        depth=1,
        budget=budget,
        parent_instance_id="run-1-root",
    )
    second = resolver.resolve_child(
        parent_task=parent,
        request=request,
        run_id="run-1",
        step=2,
        depth=1,
        budget=budget,
        parent_instance_id="run-1-root",
    )

    assert first.spec.agent_instance_id == second.spec.agent_instance_id
    assert first.spec.agent_instance_id.startswith("run-1-agent-")
    assert first.spec.parent_agent_instance_id == "run-1-root"
    assert first.spec.preset_id == "assessment"
    assert first.spec.role == "cryptography_analyst"
    assert first.spec.target_context is TargetContext.LIVE
    assert first.spec.continuity_mode is ContinuityMode.SUSTAINED
    assert first.spec.max_steps == 5
    assert first.spec.reasoning_effort == "high"
    assert first.task.task_type == "cryptography"
    assert first.task.agent_instance_id == first.spec.agent_instance_id
    assert first.task.parent_agent_instance_id == "run-1-root"
    assert first.task.agent_profile is not None
    assert first.task.agent_profile.preset_id == "assessment"
    assert ActionKind.SUBMIT_SOLUTION not in first.task.allowed_actions
    assert ActionKind.ASK not in first.task.allowed_actions


def test_child_resolution_fails_closed_outside_parent_policy() -> None:
    registry = default_runtime_v3_harness_registry()
    parent = _parent_task(registry)
    assert parent.agent_profile is not None
    restricted_profile = parent.agent_profile.model_copy(
        update={
            "delegation_policy": DelegationPolicy(
                enabled=True,
                allowed_roles=("cryptography_analyst",),
                allowed_presets=("ctf",),
                max_depth=1,
                max_delegations=2,
                max_steps_per_delegation=8,
            )
        }
    )
    restricted_parent = parent.model_copy(
        update={"agent_profile": restricted_profile}
    )
    resolver = RuntimeV3AgentInstanceResolver(registry)
    budget = DelegationBudget(max_steps=12, remaining_parent_steps=3)

    with pytest.raises(ValueError, match="not allowed by the parent"):
        resolver.resolve_child(
            parent_task=restricted_parent,
            request=DelegationRequest(role="web_security_analyst", objective="x"),
            run_id="run-1",
            step=0,
            depth=1,
            budget=budget,
        )
    with pytest.raises(ValueError, match="delegation preset"):
        resolver.resolve_child(
            parent_task=restricted_parent,
            request=DelegationRequest(
                role="cryptography_analyst",
                objective="x",
                preset_id="assessment",
            ),
            run_id="run-1",
            step=0,
            depth=1,
            budget=budget,
        )
    with pytest.raises(ValueError, match="max_depth"):
        resolver.resolve_child(
            parent_task=restricted_parent,
            request=DelegationRequest(
                role="cryptography_analyst",
                objective="x",
                preset_id="ctf",
            ),
            run_id="run-1",
            step=0,
            depth=2,
            budget=budget,
        )

    bounded = resolver.resolve_child(
        parent_task=restricted_parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="x",
            preset_id="ctf",
            max_steps=50,
        ),
        run_id="run-1",
        step=0,
        depth=1,
        budget=budget,
    )
    assert bounded.spec.max_steps == 3


def test_child_inherits_frozen_role_binding_and_context_window() -> None:
    registry = default_runtime_v3_harness_registry()
    parent = _parent_task(registry)
    bindings = {
        "primary_role": "web_security_analyst",
        "planner": {
            "role": "planner",
            "provider": "provider-web",
            "model": "model-web",
            "max_context_tokens": 900_000,
            "context_window_tokens": 1_000_000,
        },
        "judge": {
            "role": "judge",
            "provider": "provider-judge",
            "model": "model-judge",
        },
        "objective_verifier": {
            "role": "objective_verifier",
            "provider": "provider-verifier",
            "model": "model-verifier",
        },
        "roles": {
            "web_security_analyst": {
                "role": "web_security_analyst",
                "provider": "provider-web",
                "model": "model-web",
                "max_context_tokens": 900_000,
                "context_window_tokens": 1_000_000,
            },
            "cryptography_analyst": {
                "role": "cryptography_analyst",
                "provider": "provider-crypto",
                "model": "model-crypto",
                "max_context_tokens": 400_000,
                "context_window_tokens": 500_000,
            },
        },
    }
    compaction = {"trigger_entries": 48, "retain_entries": 24}
    parent = parent.model_copy(
        update={
            "metadata": {
                **parent.metadata,
                "model_bindings": bindings,
                "max_context_tokens": 900_000,
                "context_window_tokens": 900_000,
                "context_compaction": compaction,
            }
        }
    )
    resolver = RuntimeV3AgentInstanceResolver(registry)
    child = resolver.resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Analyze the frozen cryptographic context.",
            preset_id="assessment",
        ),
        run_id="run-1",
        step=1,
        depth=1,
        budget=DelegationBudget(max_steps=8, remaining_parent_steps=4),
    )

    assert child.spec.provider_identity == "provider-crypto"
    assert child.spec.model_identity == "model-crypto"
    assert child.task.metadata["model_bindings"]["planner"]["model"] == "model-crypto"
    assert (
        child.task.metadata["model_bindings"]["roles"]["cryptography_analyst"][
            "provider"
        ]
        == "provider-crypto"
    )
    assert child.task.metadata["max_context_tokens"] == 400_000
    assert child.task.metadata["context_window_tokens"] == 400_000
    assert child.task.metadata["context_compaction"] == compaction
    assert context_window_tokens(parent) == 900_000
    assert context_window_tokens(child.task) == 400_000


def test_in_process_delegation_returns_frozen_provenance_and_truthful_gaps() -> None:
    class ChildModel:
        def __init__(self) -> None:
            self.actions = [
                AgentAction(
                    kind=ActionKind.REFLECT,
                    reflection="A bounded specialist result is ready.",
                ),
                AgentAction(
                    kind=ActionKind.FINISH,
                    finish_reason="specialist result ready",
                ),
            ]

        def decide(self, context, capabilities):
            del context, capabilities
            return self.actions.pop(0)

    harness = default_runtime_v3_harness_registry()
    domain_agents = default_runtime_v3_domain_agents()
    port = InProcessDelegationPort(
        model=ChildModel(),
        tools=None,
        capabilities=(),
        domain_agents=domain_agents,
        harness_registry=harness,
    )
    parent = _parent_task(harness)
    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the supplied ciphertext.",
            context="Return a concise evidence-bound conclusion.",
        ),
        task=parent,
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=4),
        observations=(),
    )

    assert result.status == "completed"
    assert result.role == "cryptography_analyst"
    assert result.parent_agent_instance_id == "run-1-root"
    assert result.agent_instance_id.startswith("run-1-agent-")
    assert result.preset_id == "assessment"
    assert result.target_context is TargetContext.LIVE
    assert result.continuity_mode is ContinuityMode.SUSTAINED
    assert len(result.effective_profile_hash) == 64
    assert result.unresolved_gaps == ()
    assert result.blocking_reason == ""
    assert result.parent_budget_remaining_steps <= 4


def test_in_process_delegation_reports_partial_when_child_budget_is_exhausted() -> None:
    class ExhaustedChildModel:
        def decide(self, context, capabilities):
            del context, capabilities
            return AgentAction(
                kind=ActionKind.REFLECT,
                reflection="more bounded analysis is still required",
            )

    harness = default_runtime_v3_harness_registry()
    port = InProcessDelegationPort(
        model=ExhaustedChildModel(),
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=harness,
    )
    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Continue analysis beyond the delegated budget.",
        ),
        task=_parent_task(harness),
        run_id="run-budget",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=2, remaining_parent_steps=2),
        observations=(),
    )

    assert result.status == "partial"
    assert result.unresolved_gaps
    assert result.blocking_reason == "budget_exhausted"


def test_in_process_delegation_passes_frozen_instance_to_model_selector() -> None:
    class ChildModel:
        def __init__(self) -> None:
            self.actions = [
                AgentAction(kind=ActionKind.FINISH, finish_reason="done")
            ]

        def decide(self, context, capabilities):
            del context, capabilities
            return self.actions.pop(0)

    model = ChildModel()
    captured = []
    harness = default_runtime_v3_harness_registry()
    port = InProcessDelegationPort(
        model=model,
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=harness,
        model_for_instance=lambda spec: captured.append(spec) or model,
    )
    parent = _parent_task(harness)
    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the fixture.",
            reasoning_effort="high",
        ),
        task=parent,
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=3),
        observations=(),
    )

    assert len(captured) == 1
    assert captured[0].agent_instance_id == result.agent_instance_id
    assert captured[0].reasoning_effort == "high"
    assert captured[0].preset_id == "assessment"


def test_in_process_delegation_returns_evidence_and_artifact_references(
    monkeypatch,
) -> None:
    class ChildModel:
        def decide(self, context, capabilities):
            del context, capabilities
            raise AssertionError("patched child run should not invoke the model")

    observation = Observation(
        observation_id="child-observation",
        run_id="run-1-child",
        step=0,
        kind="verdict",
        summary="Child produced evidence.",
        evidence_refs=(EvidenceRef(evidence_id="evidence-1", observation_id="child-observation"),),
        artifact_refs=(ArtifactRef(artifact_id="artifact-1", uri="artifact://artifact-1"),),
    )

    def fake_run(self, task, *, run_id):
        del self, task, run_id
        return SimpleNamespace(
            status=RunStatus.SUCCEEDED,
            reason=TerminationReason.OBJECTIVE_VERIFIED,
            step=1,
            observations=(observation,),
            answer="evidence-bound result",
        )

    monkeypatch.setattr(kernel_module.AgentKernel, "run", fake_run)
    harness = default_runtime_v3_harness_registry()
    port = InProcessDelegationPort(
        model=ChildModel(),
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=harness,
    )
    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the fixture.",
        ),
        task=_parent_task(harness),
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=3),
        observations=(),
    )

    assert result.status == "completed"
    assert result.evidence_refs == ("evidence-1",)
    assert result.artifact_refs == ("artifact-1",)
    assert result.unresolved_gaps == ()


def test_in_process_delegation_preserves_cancelled_child_status(monkeypatch) -> None:
    class ChildModel:
        def decide(self, context, capabilities):
            del context, capabilities
            raise AssertionError("patched child run should not invoke the model")

    def fake_run(self, task, *, run_id):
        del self, task, run_id
        return SimpleNamespace(
            status=RunStatus.CANCELLED,
            reason=TerminationReason.CANCELLED,
            step=0,
            observations=(),
            answer="",
        )

    monkeypatch.setattr(kernel_module.AgentKernel, "run", fake_run)
    harness = default_runtime_v3_harness_registry()
    port = InProcessDelegationPort(
        model=ChildModel(),
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=harness,
    )
    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the fixture.",
        ),
        task=_parent_task(harness),
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=3, remaining_parent_steps=3),
        observations=(),
    )

    assert result.status == "cancelled"
    assert result.blocking_reason == "cancelled"
    assert result.unresolved_gaps
    assert result.agent_instance_id.startswith("run-1-agent-")


class _RecordingDelegationPort:
    def __init__(self) -> None:
        self.calls = []

    def delegate(self, **kwargs):
        self.calls.append(kwargs)
        return DelegationResult(status="completed", summary="specialist done")


def test_kernel_passes_optional_delegation_configuration_and_enforces_policy() -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            allowed_presets=("assessment",),
            max_depth=1,
            max_delegations=2,
            max_steps_per_delegation=6,
        ),
    )
    task = TaskSpec(
        task_id="delegation-options",
        objective="Delegate with explicit options.",
        agent_profile=profile,
    )
    port = _RecordingDelegationPort()

    actions = [
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="web_specialist",
            objective="Inspect the fixture.",
            preset_id="assessment",
            reasoning_effort="high",
            max_steps=99,
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
    ]

    class SequenceModel:
        def decide(self, context, capabilities):
            del context, capabilities
            return actions.pop(0)

    result = AgentKernel(
        model=SequenceModel(),
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        delegation_port=port,
        max_steps=3,
    ).run(task, run_id="run-delegation-options")

    assert result.status == RunStatus.SUCCEEDED
    assert len(port.calls) == 1
    request = port.calls[0]["request"]
    assert request.preset_id == "assessment"
    assert request.reasoning_effort == "high"
    assert request.max_steps == 6

    blocked_actions = [
        AgentAction(
            kind=ActionKind.DELEGATE,
            role="web_specialist",
            objective="Try a forbidden preset.",
            preset_id="benchmark",
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="policy observed"),
    ]

    class BlockedModel:
        def decide(self, context, capabilities):
            del context, capabilities
            return blocked_actions.pop(0)

    blocked_port = _RecordingDelegationPort()
    blocked = AgentKernel(
        model=BlockedModel(),
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        delegation_port=blocked_port,
        max_steps=3,
    ).run(task, run_id="run-delegation-preset-block")
    assert blocked_port.calls == []
    assert any(
        item.kind == "delegation_policy_blocked"
        and "preset" in item.summary
        for item in blocked.observations
    )


def test_native_delegate_tool_exposes_optional_policy_bounded_configuration() -> None:
    catalog = native_action_tools((ActionKind.DELEGATE,), ())
    tool = next(
        item for item in catalog.tools if item["function"]["name"] == "delegate"
    )
    properties = tool["function"]["parameters"]["properties"]
    assert {"role", "objective", "context", "preset", "reasoning_effort", "max_steps"} <= set(
        properties
    )
    action = catalog.action_from_call(
        ProviderToolInvocation(
            name="delegate",
            arguments={
                "role": "cryptography_analyst",
                "objective": "Analyze the fixture.",
                "preset": "assessment",
                "reasoning_effort": "high",
                "max_steps": 4,
            },
        )
    )
    assert action["preset_id"] == "assessment"
    assert action["reasoning_effort"] == "high"
    assert action["max_steps"] == 4
    assert "tasks" in properties

    batch = catalog.action_from_call(
        ProviderToolInvocation(
            name="delegate",
            arguments={
                "tasks": [
                    {
                        "role": "cryptography_analyst",
                        "objective": "Check mechanism A.",
                        "max_steps": 3,
                    },
                    {
                        "role": "reverse_engineer",
                        "objective": "Check mechanism B.",
                        "reasoning_effort": "high",
                    },
                ]
            },
        )
    )
    assert batch["kind"] == "delegate"
    assert [item["role"] for item in batch["delegations"]] == [
        "cryptography_analyst",
        "reverse_engineer",
    ]


def test_kernel_batch_delegate_uses_parallel_port_and_returns_each_receipt() -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist", "crypto_specialist"),
            allowed_presets=("assessment",),
            max_depth=1,
            max_delegations=4,
            max_steps_per_delegation=6,
        ),
    )
    task = TaskSpec(
        task_id="delegation-batch",
        objective="Delegate two independent checks.",
        agent_profile=profile,
    )

    class BatchPort(_RecordingDelegationPort):
        def __init__(self) -> None:
            super().__init__()
            self.batch_calls = []

        def delegate_many(self, **kwargs):
            self.batch_calls.append(kwargs)
            return tuple(
                DelegationResult(
                    status="completed",
                    summary=f"result {index}",
                    role=request.role,
                    agent_instance_id=f"child-{index}",
                )
                for index, request in enumerate(kwargs["requests"])
            )

    port = BatchPort()
    actions = [
        AgentAction(
            kind=ActionKind.DELEGATE,
            delegations=(
                DelegationRequest(
                    role="web_specialist",
                    objective="Check the web path.",
                ),
                DelegationRequest(
                    role="crypto_specialist",
                    objective="Check the crypto path.",
                ),
            ),
        ),
        AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
    ]

    class SequenceModel:
        def decide(self, context, capabilities):
            del context, capabilities
            return actions.pop(0)

    result = AgentKernel(
        model=SequenceModel(),
        tools=None,
        capabilities=(),
        verifier=_AcceptedVerifier(),
        delegation_port=port,
        max_steps=4,
    ).run(task, run_id="run-delegation-batch")

    assert result.status == RunStatus.SUCCEEDED
    assert len(port.batch_calls) == 1
    assert len(port.batch_calls[0]["requests"]) == 2
    assert len(port.batch_calls[0]["budgets"]) == 2
    delegation_observations = [
        item for item in result.observations if item.kind == "delegation_result"
    ]
    assert [item.payload["agent_instance_id"] for item in delegation_observations] == [
        "child-0",
        "child-1",
    ]


def test_budget_resume_triggers_one_bounded_auto_delegation(tmp_path: Path) -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            allowed_presets=("assessment",),
            max_depth=1,
            max_delegations=4,
            max_steps_per_delegation=6,
        ),
    )
    task = TaskSpec(
        task_id="auto-delegation",
        objective="Independently solve the current challenge.",
        agent_instance_id="run-auto-root",
        agent_profile=profile,
        metadata={"auto_delegate_role": "web_specialist"},
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    try:
        store.create_run("run-auto", task)
        store.append_event(
            "run-auto",
            RunEventType.RUN_RESUMED,
            {
                "event_cursor": 0,
                "budget_extension": {
                    "previous": {"max_cost_usd": 0.10},
                    "effective": {"max_cost_usd": 0.15},
                },
            },
            idempotency_key="budget-resume-auto",
        )
        store.append_event(
            "run-auto",
            RunEventType.EVALUATOR_FEEDBACK,
            {
                "feedback": {
                    "status": "rejected",
                    "message": "official submission rejected",
                }
            },
            idempotency_key="auto-delegation-rejected",
        )
        port = _RecordingDelegationPort()
        ledger = ExecutionBudgetLedger(
            run_limits=ExecutionBudgetLimits(
                max_total_tokens=10_000,
                max_cost_usd=1.0,
            ),
            root_instance_id="run-auto-root",
        )
        ledger.register_instance("run-auto-root")

        class FinishModel:
            def decide(self, context, capabilities):
                del context, capabilities
                return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

        result = AgentKernel(
            model=FinishModel(),
            tools=None,
            capabilities=(),
            verifier=_AcceptedVerifier(),
            delegation_port=port,
            event_store=store,
            execution_budget=ledger,
            max_steps=4,
        ).run(task, run_id="run-auto")
    finally:
        store.close()

    assert result.status == RunStatus.SUCCEEDED
    assert len(port.calls) == 1
    assert port.calls[0]["request"].role == "web_specialist"
    delegation = next(
        item for item in result.observations if item.kind == "delegation_result"
    )
    assert delegation.payload["delegation_origin"] == "budget_resume_policy"
    assert port.calls[0]["request"].max_tokens == 1_200
    assert port.calls[0]["request"].max_cost_usd == pytest.approx(0.12)
    assert "marginal_contribution" in delegation.payload


def test_budget_resume_without_failure_or_competing_signal_skips_auto_delegation(
    tmp_path: Path,
) -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            allowed_presets=("assessment",),
            max_depth=1,
            max_delegations=4,
            max_steps_per_delegation=6,
        ),
    )
    task = TaskSpec(
        task_id="auto-delegation-no-signal",
        objective="Continue the current approach without unnecessary delegation.",
        agent_profile=profile,
        metadata={"auto_delegate_role": "web_specialist"},
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    try:
        store.create_run("run-auto-no-signal", task)
        store.append_event(
            "run-auto-no-signal",
            RunEventType.RUN_RESUMED,
            {
                "event_cursor": 0,
                "budget_extension": {
                    "previous": {"max_cost_usd": 0.10},
                    "effective": {"max_cost_usd": 0.15},
                },
            },
            idempotency_key="budget-resume-no-signal",
        )
        port = _RecordingDelegationPort()

        class FinishModel:
            def decide(self, context, capabilities):
                del context, capabilities
                return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

        result = AgentKernel(
            model=FinishModel(),
            tools=None,
            capabilities=(),
            verifier=_AcceptedVerifier(),
            delegation_port=port,
            event_store=store,
            max_steps=4,
        ).run(task, run_id="run-auto-no-signal")
    finally:
        store.close()

    assert result.status == RunStatus.SUCCEEDED
    assert port.calls == []
    assert not any(
        item.kind == "delegation_result" for item in result.observations
    )


def test_budget_resume_does_not_refund_unproductive_auto_delegation(
    tmp_path: Path,
) -> None:
    profile = AgentProfileSpec(
        profile_id="lead",
        role="lead_security_agent",
        delegation_policy=DelegationPolicy(
            enabled=True,
            allowed_roles=("web_specialist",),
            allowed_presets=("assessment",),
            max_depth=1,
            max_delegations=4,
            max_steps_per_delegation=6,
        ),
    )
    task = TaskSpec(
        task_id="auto-delegation-unproductive",
        objective="Avoid repeating an unproductive specialist.",
        agent_profile=profile,
        metadata={"auto_delegate_role": "web_specialist"},
    )
    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    try:
        store.create_run("run-auto-unproductive", task)
        store.append_event(
            "run-auto-unproductive",
            RunEventType.OBSERVATION_RECORDED,
            {
                "observation": {
                    "observation_id": "obs-prior-auto",
                    "run_id": "run-auto-unproductive",
                    "step": 0,
                    "kind": "delegation_result",
                    "status": "ok",
                    "source_capability": "delegation",
                    "trust_level": "platform",
                    "summary": "previous specialist produced no novel evidence",
                    "payload": {
                        "delegation_attempt": True,
                        "delegation_origin": "budget_resume_policy",
                        "marginal_contribution": {
                            "productive": False,
                            "novel_evidence_count": 0,
                            "novel_artifact_count": 0,
                        },
                    },
                }
            },
            idempotency_key="prior-auto-unproductive",
        )
        store.append_event(
            "run-auto-unproductive",
            RunEventType.EVALUATOR_FEEDBACK,
            {
                "feedback": {
                    "status": "rejected",
                    "message": "official submission rejected",
                }
            },
            idempotency_key="unproductive-rejected",
        )
        store.append_event(
            "run-auto-unproductive",
            RunEventType.RUN_RESUMED,
            {
                "event_cursor": 0,
                "budget_extension": {
                    "previous": {"max_cost_usd": 0.10},
                    "effective": {"max_cost_usd": 0.15},
                },
            },
            idempotency_key="budget-resume-unproductive",
        )
        port = _RecordingDelegationPort()

        class FinishModel:
            def decide(self, context, capabilities):
                del context, capabilities
                return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

        AgentKernel(
            model=FinishModel(),
            tools=None,
            capabilities=(),
            verifier=_AcceptedVerifier(),
            delegation_port=port,
            event_store=store,
            max_steps=4,
        ).run(task, run_id="run-auto-unproductive")
    finally:
        store.close()

    assert port.calls == []


def test_delegation_contribution_tracks_novel_evidence_and_marginal_cost() -> None:
    ledger = EvidenceLedger()
    record = ledger.record_observation(
        Observation(
            observation_id="obs-child-artifact",
            run_id="run-child",
            step=1,
            kind="tool_result",
            status="ok",
            summary="new response",
            evidence_refs=(
                EvidenceRef(
                    evidence_id="evidence-child-new",
                    observation_id="obs-child-artifact",
                    artifact=ArtifactRef(
                        artifact_id="artifact-child",
                        uri="artifact://child",
                        sha256="b" * 64,
                    ),
                ),
            ),
        )
    )[0]
    owner = SimpleNamespace(
        evidence_ledger=ledger,
        execution_budget=SimpleNamespace(
            snapshot=lambda _instance_id: {
                "agents": {
                    "child-instance": {
                        "usage": {"estimated_cost_usd": 0.03},
                    }
                }
            }
        ),
    )
    result = DelegationResult(
        status="completed",
        summary="found one new artifact",
        evidence_refs=(record.evidence_id,),
        artifact_refs=("artifact-child",),
        agent_instance_id="child-instance",
        steps_used=2,
    )
    seen_evidence: set[str] = set()
    seen_artifacts: set[str] = set()
    contribution = _delegation_contribution(
        owner,
        result,
        seen_evidence=seen_evidence,
        seen_artifacts=seen_artifacts,
    )
    assert contribution["productive"] is True
    assert contribution["novel_evidence_count"] == 1
    assert contribution["novel_artifact_count"] == 1
    assert contribution["estimated_cost_usd"] == pytest.approx(0.03)
    assert contribution["cost_per_novel_evidence_usd"] == pytest.approx(0.03)

    duplicate = _delegation_contribution(
        owner,
        result,
        seen_evidence=seen_evidence,
        seen_artifacts=seen_artifacts,
    )
    assert duplicate["productive"] is False
    assert duplicate["novel_evidence_count"] == 0


def test_child_agent_instance_inherits_project_and_work_session_scope() -> None:
    registry = default_runtime_v3_harness_registry()
    parent = _parent_task(registry).model_copy(
        update={
            "metadata": {
                "project_id": "project-memory",
                "work_session_id": "session-memory",
                "work_session_version": 3,
                "config_snapshot_id": "projcfg-parent",
                "scope_snapshot_id": "scope-parent",
                "policy_sha256": "a" * 64,
                "project_resource_policy": {"schema_version": "policy/1"},
                "project_allowed_pack_ids": ["web-api"],
                "project_allowed_skill_ids": [],
                "project_allowed_mcp_connector_ids": [],
                "project_allowed_knowledge_collection_ids": [],
                "capability_packs_explicit": True,
                "source_kind": "professional_task",
                "environment": {
                    "environment_id": "fixture-env",
                    "kind": "local_vm",
                },
                "environment_profile": "fixture-env",
                "cross_run_memory": True,
            }
        }
    )
    resolver = RuntimeV3AgentInstanceResolver(registry)
    resolved = resolver.resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the supplied ciphertext.",
            preset_id="ctf",
            reasoning_effort="high",
            max_steps=3,
        ),
        run_id="run-1",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=4),
    )

    assert resolved.task.agent_instance_id != parent.agent_instance_id
    assert resolved.task.metadata["project_id"] == "project-memory"
    assert resolved.task.metadata["work_session_id"] == "session-memory"
    assert resolved.task.metadata["work_session_version"] == 3
    assert resolved.task.metadata["config_snapshot_id"] == "projcfg-parent"
    assert resolved.task.metadata["project_allowed_pack_ids"] == ["web-api"]
    assert resolved.task.metadata["project_allowed_skill_ids"] == []
    assert resolved.task.metadata["project_allowed_mcp_connector_ids"] == []
    assert resolved.task.metadata[
        "project_allowed_knowledge_collection_ids"
    ] == []
    assert resolved.task.metadata["capability_packs_explicit"] is True
    assert resolved.task.metadata["environment"]["environment_id"] == "fixture-env"
    assert resolved.task.metadata["max_steps"] == 3
    assert resolved.task.metadata["reasoning_effort"] == "high"
    assert resolved.task.metadata["cross_run_memory"] is True


def test_child_lifecycle_event_projects_agent_tree_metadata(
    tmp_path: Path,
) -> None:
    registry = default_runtime_v3_harness_registry()
    parent = _parent_task(registry)
    resolved = RuntimeV3AgentInstanceResolver(registry).resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Inspect the assigned binary.",
            preset_id="assessment",
            reasoning_effort="medium",
            max_steps=6,
        ),
        run_id="run-projection",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=8, remaining_parent_steps=8),
    )
    store = RuntimeV3SQLiteStore(tmp_path / "agent-tree.sqlite3")
    store.create_run("run-projection", parent)
    scoped = AgentInstanceEventStore(
        parent_store=store,
        parent_run_id="run-projection",
        agent_instance_id=resolved.spec.agent_instance_id,
        parent_agent_instance_id=resolved.spec.parent_agent_instance_id,
    )
    scoped.create_run(resolved.spec.agent_instance_id, resolved.task)
    scoped.append_event(
        resolved.spec.agent_instance_id,
        RunEventType.RUN_STARTED,
        {"task_id": resolved.task.task_id},
        idempotency_key="child-start",
    )
    started = next(
        event
        for event in store.events("run-projection")
        if event.event_type is RunEventType.AGENT_INSTANCE_STARTED
    )
    assert started.payload["objective"] == "Inspect the assigned binary."
    assert started.payload["task_type"] == resolved.task.task_type
    assert started.payload["max_steps"] == 6
    assert started.payload["reasoning_effort"] == "medium"
    store.close()


def test_child_agent_receives_bounded_model_assignment_and_narrows_descendants() -> None:
    registry = default_runtime_v3_harness_registry()
    route_a = {
        "role": "planner",
        "configured": True,
        "provider": "deepseek_official",
        "model": "model-a",
        "backend": "litellm",
        "base_url": "http://127.0.0.1:9/v1",
        "api_path": "/chat/completions",
        "auth_env": "DEEPSEEK_API_KEY",
        "route_id": "model-a-id",
    }
    route_b = {
        **route_a,
        "provider": "openai",
        "model": "model-b",
        "base_url": "http://127.0.0.1:10/v1",
        "auth_env": "OPENAI_API_KEY",
        "route_id": "model-b-id",
    }
    parent = _parent_task(registry).model_copy(
        update={
            "metadata": {
                "model_bindings": {
                    "primary_role": "web_security_analyst",
                    "planner": route_a,
                    "roles": {"web_security_analyst": route_a},
                },
                "allowed_model_bindings": {
                    "model-a-id": route_a,
                    "model-b-id": route_b,
                },
                "available_model_routes": [
                    {
                        "route_id": "model-a-id",
                        "label": "model-a",
                        "provider": "deepseek_official",
                        "model": "model-a",
                    },
                    {
                        "route_id": "model-b-id",
                        "label": "model-b",
                        "provider": "openai",
                        "model": "model-b",
                    },
                ],
            }
        }
    )
    resolver = RuntimeV3AgentInstanceResolver(registry)
    resolved = resolver.resolve_child(
        parent_task=parent,
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Analyze assigned crypto material.",
            model_route_id="model-b-id",
            reasoning_effort="high",
            max_steps=8,
            max_tokens=500,
            max_cost_usd=0.2,
        ),
        run_id="run-model-assignment",
        step=1,
        depth=1,
        budget=DelegationBudget(
            max_steps=10,
            remaining_parent_steps=6,
            model_route_id="model-b-id",
            max_tokens=800,
            max_cost_usd=0.5,
        ),
        parent_instance_id="run-model-assignment-root",
    )
    assert resolved.spec.model_route_id == "model-b-id"
    assert resolved.spec.model_identity == "model-b"
    assert resolved.spec.provider_identity == "openai"
    assert resolved.spec.reasoning_effort == "high"
    assert resolved.budget.max_tokens == 500
    assert resolved.budget.max_cost_usd == 0.2
    assert set(resolved.task.metadata["allowed_model_bindings"]) == {"model-b-id"}
    assert (
        resolved.task.metadata["model_bindings"]["roles"][
            "cryptography_analyst"
        ]["route_id"]
        == "model-b-id"
    )
    assert [item["route_id"] for item in resolved.task.metadata["available_model_routes"]] == ["model-b-id"]

    with pytest.raises(ValueError, match="outside the Run model boundary"):
        resolver.resolve_child(
            parent_task=parent,
            request=DelegationRequest(
                role="cryptography_analyst",
                objective="Try an unapproved model.",
                model_route_id="model-outside",
            ),
            run_id="run-model-assignment",
            step=2,
            depth=1,
            budget=DelegationBudget(max_steps=8, remaining_parent_steps=4),
            parent_instance_id="run-model-assignment-root",
        )


def test_in_process_delegation_binding_charges_child_usage_to_shared_budget() -> None:
    class UsageChildModel:
        def __init__(self) -> None:
            self.calls = 0
            self.last_usage: dict[str, int | float] = {}

        def decide(self, context, capabilities):
            del context, capabilities
            self.calls += 1
            self.last_usage = {
                "prompt_tokens": 100,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 100,
                "completion_tokens": 20,
                "estimated_cost_usd": 0.05,
            }
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="child still working",
            )

    harness = default_runtime_v3_harness_registry()
    child_model = UsageChildModel()
    port = InProcessDelegationPort(
        model=child_model,
        tools=None,
        capabilities=(),
        domain_agents=default_runtime_v3_domain_agents(),
        harness_registry=harness,
    )
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_cost_usd=0.01,
            max_uncached_tokens=10_000,
        ),
        root_instance_id="run-1-root",
    )
    ledger.register_instance("run-1-root")
    port.bind_execution_budget(ledger)

    result = port.delegate(
        request=DelegationRequest(
            role="cryptography_analyst",
            objective="Analyze within the shared Run budget.",
        ),
        task=_parent_task(harness),
        run_id="run-budget-binding",
        step=0,
        depth=1,
        budget=DelegationBudget(max_steps=4, remaining_parent_steps=4),
        observations=(),
    )

    assert result.status == "partial"
    assert result.blocking_reason == "budget_exhausted"
    assert child_model.calls == 1
    snapshot = ledger.snapshot("run-1-root")
    assert snapshot["run"]["usage"]["model_calls"] == 1
    assert snapshot["run"]["usage"]["estimated_cost_usd"] == pytest.approx(0.05)
    assert snapshot["agents"][result.agent_instance_id]["usage"]["model_calls"] == 1
    assert snapshot["agents"][result.agent_instance_id]["usage"][
        "estimated_cost_usd"
    ] == pytest.approx(0.05)
