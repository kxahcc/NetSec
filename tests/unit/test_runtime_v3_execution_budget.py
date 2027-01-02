from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    EvidenceLedger,
    InMemoryApprovalGate,
    ProviderNativeModelCall,
    RuntimeV3SQLiteStore,
)
from agent.kernel.errors import (  # noqa: E402
    ModelBudgetExhaustedError,
    ProviderUnavailableError,
)
from agent.kernel.execution_budget import (  # noqa: E402
    BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD,
    BUDGET_PROJECTION_HEADROOM_RATIO,
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
    bounded_completion_tokens,
    execution_budget_guidance,
    record_budget_model_usage,
    record_model_context_usage,
)
from netsec_control_plane.runtime_v3_budget_policy import (  # noqa: E402
    build_execution_budget_ledger,
    freeze_execution_budget_manifest,
)
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3RunManager,
    RuntimeV3RunRequest,
)
from netsec_control_plane.runtime_v3_verification import (  # noqa: E402
    ModelBackedJudge,
    ModelBackedOutcomeVerifier,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    Claim,
    EvidenceRef,
    JudgeDecision,
    ModelVisibleContext,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


class RecordingTools:
    def __init__(self) -> None:
        self.executions = 0

    def capabilities_for_task(self, task: TaskSpec) -> tuple[CapabilityDescriptor, ...]:
        del task
        return (
            CapabilityDescriptor(
                capability_id="fixture.read",
                domains=("fixture",),
                description="Read fixture data.",
                scope_type="none",
                requires_scope=False,
            ),
        )

    def execute(self, run_id, step, action, task) -> Observation:
        del action
        self.executions += 1
        evidence = EvidenceRef(
            evidence_id="evidence-fixture",
            observation_id=f"obs-{run_id}-fixture",
            target=task.target,
            kind="fixture",
            summary="fixture evidence",
        )
        return Observation(
            observation_id=f"obs-{run_id}-fixture",
            run_id=run_id,
            step=step,
            kind="fixture",
            status="ok",
            summary="fixture evidence",
            target=task.target,
            evidence_refs=(evidence,),
        )


class QueueModel:
    def __init__(
        self,
        actions: list[AgentAction],
        *,
        usage: dict[str, int | float] | None = None,
    ) -> None:
        self.actions = list(actions)
        self.usage = dict(usage or {})
        self.last_usage: dict[str, int | float] = {}
        self.calls = 0

    def decide(self, context, capabilities) -> AgentAction:
        del context, capabilities
        self.calls += 1
        self.last_usage = dict(self.usage)
        return self.actions.pop(0)


class QuietVerifier:
    def __init__(self, usage: dict[str, int] | None = None) -> None:
        self.last_usage: dict[str, int] = {}
        self._usage = dict(usage or {})

    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        self.last_usage = dict(self._usage)
        return VerificationResult(
            status="accepted",
            evidence_refs=("evidence-fixture",),
        )


class QuietJudge:
    def __init__(self, usage: dict[str, int] | None = None) -> None:
        self.last_usage: dict[str, int] = {}
        self._usage = dict(usage or {})

    def judge(self, claim, evidence) -> JudgeDecision:
        del evidence
        self.last_usage = dict(self._usage)
        return JudgeDecision(
            status="accepted",
            reason="evidence supports the claim",
            evidence_refs=claim.evidence_refs,
            judge_id="fixture-judge",
        )


def _task_with_budget(
    *,
    run_limits: dict[str, int | float] | None = None,
    agent_limits: dict[str, int | float] | None = None,
) -> TaskSpec:
    return TaskSpec(
        task_id="task-budget",
        objective="Inspect the fixture without exceeding budget.",
        task_type="general",
        target="https://target.test",
        agent_instance_id="run-budget-root",
        metadata={
            "execution_budget": {
                "schema_version": "netsec.runtime_v3_execution_budget/1",
                "run_id": "run-budget",
                "root_instance_id": "run-budget-root",
                "root_role": "main_agent",
                "run_limits": run_limits or {},
                "agent_limits_by_role": {
                    "main_agent": agent_limits or {},
                },
            }
        },
    )


def test_budget_ledger_aggregates_descendants_and_applies_local_limits() -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_uncached_tokens=1_000,
            max_cost_usd=0.5,
            max_tool_calls=2,
        ),
        root_instance_id="root",
        instance_limits={
            "root": ExecutionBudgetLimits(max_total_tokens=10_000),
            "child": ExecutionBudgetLimits(
                max_total_tokens=500,
                max_tool_calls=1,
            ),
        },
    )
    ledger.record_model_usage(
        "root",
        {
            "prompt_tokens": 300,
            "cached_prompt_tokens": 100,
            "uncached_prompt_tokens": 200,
            "completion_tokens": 50,
            "estimated_cost_usd": 0.1,
        },
    )
    ledger.record_model_usage(
        "child",
        {
            "prompt_tokens": 400,
            "uncached_prompt_tokens": 350,
            "completion_tokens": 100,
            "estimated_cost_usd": 0.2,
        },
    )
    ledger.record_tool_call("child")

    assert ledger.usage("root")["total_tokens"] == 350
    assert ledger.usage("child")["total_tokens"] == 500
    assert ledger.snapshot("root")["run"]["usage"]["uncached_tokens"] == 700
    assert ledger.check("child").metric == "total_tokens"
    assert ledger.check("child").scope == "agent"

    ledger.record_tool_call("root")
    violation = ledger.check("root")
    assert violation is not None
    assert violation.scope == "run"
    assert violation.metric == "tool_calls"
    assert violation.used == 2


def test_budget_projection_checks_without_mutating_usage() -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_cost_usd=1.0,
            max_uncached_tokens=1_000,
        ),
        root_instance_id="root",
        instance_limits={
            "root": ExecutionBudgetLimits(max_total_tokens=2_000),
        },
    )
    ledger.record_model_usage(
        "root",
        {
            "prompt_tokens": 800,
            "cached_prompt_tokens": 400,
            "uncached_prompt_tokens": 400,
            "completion_tokens": 100,
            "estimated_cost_usd": 0.8,
        },
    )

    violation = ledger.check_projection(
        "root",
        {
            "prompt_tokens": 100,
            "cached_prompt_tokens": 0,
            "completion_tokens": 100,
            "estimated_cost_usd": 0.25,
        },
    )

    assert violation is not None
    assert violation.metric == "cost_usd"
    assert violation.used == 1.05
    assert ledger.usage("root")["total_tokens"] == 900
    assert ledger.usage("root")["estimated_cost_usd"] == 0.8


def test_provider_planner_caps_completion_to_remaining_cost_budget() -> None:
    def estimate_cost(
        _provider: str,
        _model: str,
        prompt: int,
        completion: int,
        cached: int,
    ) -> float:
        return completion * 0.001 + (prompt - cached) * 0.00001 + cached * 0.000001

    model = ProviderNativeModelCall(
        object(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        cost_estimator=estimate_cost,
        max_output_tokens=1_000,
    )
    plan = model.plan_invocation(
        ModelVisibleContext(
            run_id="run-provider-plan",
            step=0,
            objective="Keep the response within the remaining budget.",
        ),
        (),
        remaining_budget={"cost_usd": 0.25},
    )

    assert 32 <= plan["max_tokens"] < 1_000
    assert plan["projected_usage"]["completion_tokens"] == plan["max_tokens"]
    assert plan["projected_usage"]["estimated_cost_usd"] <= 0.25 + 1e-6


def test_unreported_provider_usage_still_counts_the_model_call() -> None:
    ledger = ExecutionBudgetLedger(root_instance_id="run-unreported-usage")
    ledger.register_instance("run-unreported-usage")
    ledger.record_model_usage("run-unreported-usage", None)
    usage = ledger.snapshot("run-unreported-usage")["run"]["usage"]
    assert usage["model_calls"] == 1
    assert usage["usage_reported_calls"] == 0
    assert usage["usage_unavailable_calls"] == 1
    assert usage["cost_estimate_calls"] == 0
    assert usage["cost_unavailable_calls"] == 1
    assert usage["total_tokens"] == 0


def test_hydrate_preserves_unmetered_model_attempt_without_inventing_cost() -> None:
    ledger = ExecutionBudgetLedger(root_instance_id="root")
    ledger.hydrate(
        (
            SimpleNamespace(
                event_id="provider-failure-1",
                event_type="observation.recorded",
                payload={
                    "observation": {
                        "kind": "provider_error",
                        "payload": {
                            "model_invocation_attempted": True,
                        },
                    }
                },
            ),
        ),
        root_instance_id="root",
    )

    usage = ledger.snapshot("root")["run"]["usage"]
    assert usage["model_calls"] == 1
    assert usage["usage_reported_calls"] == 0
    assert usage["usage_estimated_calls"] == 0
    assert usage["usage_unavailable_calls"] == 1
    assert usage["estimated_cost_usd"] == 0.0
    assert usage["cost_estimate_calls"] == 0
    assert usage["cost_unavailable_calls"] == 1


def test_provider_free_pending_action_does_not_invent_model_call() -> None:
    ledger = ExecutionBudgetLedger(root_instance_id="root")
    task = TaskSpec(
        task_id="pending-action",
        objective="Drain a queued provider-native batch.",
        task_type="general",
    )
    promoted = SimpleNamespace(last_model_invocation=False, last_usage={})
    prompt_samples: dict[str, int] = {}

    record_model_context_usage(
        ledger,
        promoted,
        task=task,
        run_id="run-pending",
        prompt_samples=prompt_samples,
    )
    pending_usage = ledger.snapshot("root")["run"]["usage"]
    assert pending_usage["model_calls"] == 0
    assert pending_usage["usage_unavailable_calls"] == 0

    promoted.last_model_invocation = True
    promoted.last_usage = {
        "prompt_tokens": 100,
        "cached_prompt_tokens": 90,
        "uncached_prompt_tokens": 10,
        "completion_tokens": 5,
        "estimated_cost_usd": 0.001,
        "usage_estimated": False,
    }
    record_model_context_usage(
        ledger,
        promoted,
        task=task,
        run_id="run-pending",
        prompt_samples=prompt_samples,
    )
    provider_usage = ledger.snapshot("root")["run"]["usage"]
    assert provider_usage["model_calls"] == 1
    assert provider_usage["usage_reported_calls"] == 1
    assert provider_usage["cost_estimate_calls"] == 1


def test_component_without_model_invocation_does_not_invent_model_call() -> None:
    ledger = ExecutionBudgetLedger(root_instance_id="root")
    task = TaskSpec(
        task_id="deterministic-verifier",
        objective="Verify without a model.",
        task_type="general",
    )
    verifier = SimpleNamespace(last_model_invocation=False)

    record_budget_model_usage(
        ledger,
        task=task,
        run_id="run-deterministic",
        usage={},
        model=verifier,
    )
    assert ledger.snapshot("root")["run"]["usage"]["model_calls"] == 0

    verifier.last_model_invocation = True
    record_budget_model_usage(
        ledger,
        task=task,
        run_id="run-deterministic",
        usage={},
        model=verifier,
    )
    usage = ledger.snapshot("root")["run"]["usage"]
    assert usage["model_calls"] == 1
    assert usage["usage_unavailable_calls"] == 1
    assert usage["cost_unavailable_calls"] == 1


def test_resumed_provider_plan_prices_first_call_as_uncached() -> None:
    def estimate_cost(
        _provider: str,
        _model: str,
        prompt: int,
        completion: int,
        cached: int,
    ) -> float:
        return completion * 0.001 + (prompt - cached) * 0.00001

    model = ProviderNativeModelCall(
        object(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        cost_estimator=estimate_cost,
        max_output_tokens=1_000,
    )
    model.last_usage = {
        "prompt_tokens": 40_000,
        "cached_prompt_tokens": 38_000,
        "completion_tokens": 100,
    }
    context = ModelVisibleContext(
        run_id="run-resumed-cache",
        step=9,
        objective="Price the resumed call conservatively.",
    )
    first = model.plan_invocation(
        context,
        (),
        remaining_budget={"cost_usd": 1.0},
    )
    assert first["projected_usage"]["cached_prompt_tokens"] == 0
    assert first["projected_usage"]["uncached_prompt_tokens"] == (
        first["projected_usage"]["prompt_tokens"]
    )

    model._live_calls.add(context.run_id)
    warmed = model.plan_invocation(
        context,
        (),
        remaining_budget={"cost_usd": 1.0},
    )
    assert warmed["projected_usage"]["cached_prompt_tokens"] == 38_000
    assert warmed["projected_usage"]["uncached_prompt_tokens"] > 0


def test_kernel_stops_before_model_call_when_budget_cannot_fund_invocation() -> None:
    class BudgetPlannerModel:
        def __init__(self) -> None:
            self.calls = 0

        def plan_invocation(self, context, capabilities, *, remaining_budget):
            del context, capabilities, remaining_budget
            raise ModelBudgetExhaustedError("remaining budget cannot fund a response")

        def decide(self, context, capabilities):
            del context, capabilities
            self.calls += 1
            raise AssertionError("model must not be invoked after reserve denial")

    model = BudgetPlannerModel()
    task = _task_with_budget(
        run_limits={"max_cost_usd": 0.01},
        agent_limits={"max_total_tokens": 1_000},
    )
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_cost_usd=0.01),
        root_instance_id="run-budget-root",
        instance_limits={
            "run-budget-root": ExecutionBudgetLimits(max_total_tokens=1_000),
        },
    )
    result = AgentKernel(
        model=model,
        tools=RecordingTools(),
        capabilities=(),
        max_steps=2,
        execution_budget=ledger,
    ).run(task, run_id="run-budget")

    assert model.calls == 0
    assert result.status is RunStatus.PARTIAL
    assert result.reason is TerminationReason.BUDGET_EXHAUSTED
    assert any(item.payload.get("projected_budget") is True for item in result.observations)


def test_budget_ledger_hydrates_durable_event_usage_without_double_counting() -> None:
    events = (
        SimpleNamespace(
            event_id="e1",
            event_type="model.decision",
            payload={
                "usage": {
                    "prompt_tokens": 100,
                    "uncached_prompt_tokens": 70,
                    "completion_tokens": 20,
                    "estimated_cost_usd": 0.01,
                }
            },
        ),
        SimpleNamespace(
            event_id="e2",
            event_type="observation.recorded",
            payload={
                "observation": {
                    "kind": "provider_error",
                    "payload": {
                        "usage": {
                            "prompt_tokens": 50,
                            "uncached_prompt_tokens": 50,
                            "completion_tokens": 0,
                        }
                    },
                }
            },
        ),
        SimpleNamespace(
            event_id="e3",
            event_type="tool.started",
            payload={"agent_instance_id": "child-1"},
        ),
        SimpleNamespace(
            event_id="e3",
            event_type="tool.started",
            payload={"agent_instance_id": "child-1"},
        ),
        SimpleNamespace(
            event_id="e4",
            event_type="verdict.recorded",
            payload={
                "agent_instance_id": "child-1",
                "usage": {"prompt_tokens": 30, "completion_tokens": 10},
            },
        ),
    )
    ledger = ExecutionBudgetLedger(root_instance_id="root")
    ledger.hydrate(events, root_instance_id="root")

    usage = ledger.snapshot("root")["run"]["usage"]
    assert usage["total_tokens"] == 210
    assert usage["uncached_tokens"] == 180
    assert usage["tool_calls"] == 1
    assert ledger.usage("child-1")["total_tokens"] == 40


def test_kernel_stops_before_tool_when_model_call_crosses_uncached_budget() -> None:
    ledger = ExecutionBudgetLedger.from_manifest(
        {
            "run_limits": {"max_uncached_tokens": 500},
            "agent_limits_by_role": {"main_agent": {"max_total_tokens": 10_000}},
            "root_instance_id": "run-budget-root",
            "root_role": "main_agent",
        }
    )
    tools = RecordingTools()
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ],
        usage={
            "prompt_tokens": 450,
            "cached_prompt_tokens": 50,
            "uncached_prompt_tokens": 400,
            "completion_tokens": 150,
            "estimated_cost_usd": 0.05,
        },
    )
    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=tools.capabilities_for_task(_task_with_budget()),
        max_steps=4,
        execution_budget=ledger,
    ).run(_task_with_budget(), run_id="run-budget")

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.BUDGET_EXHAUSTED
    assert tools.executions == 0
    assert any(item.kind == "budget_exhausted" for item in result.observations)
    assert ledger.snapshot("run-budget-root")["run"]["usage"]["uncached_tokens"] == 550


def test_execution_budget_guidance_warns_then_reserves_headroom() -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(
            max_uncached_tokens=1_000,
            max_cost_usd=10.0,
            max_tool_calls=10,
        ),
        root_instance_id="run-guidance-root",
    )
    ledger.register_instance("run-guidance-root")
    ledger.record_model_usage(
        "run-guidance-root",
        {"prompt_tokens": 800, "uncached_prompt_tokens": 800},
    )
    warning = execution_budget_guidance(
        ledger.snapshot("run-guidance-root"),
        max_steps=20,
        remaining_steps=7,
    )
    assert any("Budget convergence warning" in item for item in warning)
    assert any("run uncached_tokens" in item for item in warning)
    assert any("steps" in item for item in warning)
    assert not any("FINALIZATION RESERVE" in item for item in warning)

    ledger.record_model_usage(
        "run-guidance-root",
        {"prompt_tokens": 160, "uncached_prompt_tokens": 160},
    )
    reserve = execution_budget_guidance(
        ledger.snapshot("run-guidance-root"),
        max_steps=20,
        remaining_steps=2,
    )
    assert any("FINALIZATION RESERVE" in item for item in reserve)
    assert any("uncached_tokens" in item for item in reserve)
    assert any("steps" in item for item in reserve)
    assert ledger.check("run-guidance-root") is None


def test_kernel_counts_judge_and_verifier_usage_in_the_shared_ledger() -> None:
    task = _task_with_budget(
        run_limits={"max_tool_calls": 10},
        agent_limits={"max_total_tokens": 10_000, "max_tool_calls": 2},
    )
    ledger = build_execution_budget_ledger(task.metadata["execution_budget"])
    assert ledger is not None
    tools = RecordingTools()
    model = QueueModel(
        [
            AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read"),
            AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="fixture evidence supports the claim",
                evidence_refs=("evidence-fixture",),
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ],
        usage={"prompt_tokens": 5, "completion_tokens": 5},
    )
    judge = QuietJudge(usage={"prompt_tokens": 20, "completion_tokens": 10})
    verifier = QuietVerifier(usage={"prompt_tokens": 15, "completion_tokens": 5})
    result = AgentKernel(
        model=model,
        tools=tools,
        capabilities=tools.capabilities_for_task(task),
        judge=judge,
        verifier=verifier,
        evidence_ledger=EvidenceLedger(),
        max_steps=6,
        execution_budget=ledger,
    ).run(task, run_id="run-budget")

    assert result.status == RunStatus.SUCCEEDED
    assert tools.executions == 1
    usage = ledger.snapshot("run-budget-root")["run"]["usage"]
    assert usage["model_calls"] == 5
    assert usage["total_tokens"] == 80
    assert usage["tool_calls"] == 1
    assert ledger.check("run-budget-root") is None


def test_freeze_budget_manifest_uses_global_run_caps_and_role_caps() -> None:
    statuses = {
        "main_agent": SimpleNamespace(
            global_uncached_token_budget=900_000,
            global_cost_budget_usd=2.5,
            global_tool_call_budget=2_000,
            per_run_token_budget=120_000,
            max_tool_calls=80,
            config_path="runtime/config/model-provider.json",
        ),
        "recon_agent": SimpleNamespace(
            global_uncached_token_budget=900_000,
            global_cost_budget_usd=2.5,
            global_tool_call_budget=2_000,
            per_run_token_budget=60_000,
            max_tool_calls=0,
            config_path="runtime/config/model-provider.json",
        ),
    }

    manifest = freeze_execution_budget_manifest(
        status_provider=lambda role: statuses[role],
        primary_role="main_agent",
        roles=("recon_agent",),
        run_id="run-frozen",
        root_instance_id="run-frozen-root",
    )

    assert manifest["run_limits"] == {
        "max_uncached_tokens": 900_000,
        "max_cost_usd": 2.5,
        "max_tool_calls": 2_000,
    }
    assert manifest["agent_limits_by_role"]["main_agent"] == {
        "max_total_tokens": 120_000,
        "max_cost_usd": 0.0,
        "max_tool_calls": 80,
    }
    assert manifest["agent_limits_by_role"]["recon_agent"] == {
        "max_total_tokens": 60_000,
        "max_cost_usd": 0.0,
        "max_tool_calls": 0,
    }


def test_run_manager_freezes_saved_model_budget_before_execution(tmp_path: Path) -> None:
    status = {
        "configured": True,
        "provider": "fixture-provider",
        "model": "fixture-model",
        "base_url": "",
        "api_path": "/chat/completions",
        "auth_env": "",
        "backend": "auto",
        "global_uncached_token_budget": 1_000_000,
        "global_cost_budget_usd": 5.0,
        "global_tool_call_budget": 1,
        "per_run_token_budget": 50_000,
        "max_tool_calls": 0,
    }
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
    )
    tools = RecordingTools()
    model = QueueModel(
        [AgentAction(kind=ActionKind.TOOL, tool_id="fixture.read")]
    )
    request = RuntimeV3RunRequest(
        project_id="project-budget",
        objective="Stop after the frozen Run tool-call ceiling.",
        target="https://target.test",
        task_type="general",
        scope_targets=("https://target.test",),
        metadata={"project_id": "project-budget"},
        max_steps=4,
    )
    outcome = manager.run_sync(
        request,
        run_id="v3-manager-budget",
        bundle_factory=lambda _task, _request: RuntimeV3ExecutionBundle(
            model=model,
            tools=tools,
            capabilities=tools.capabilities_for_task(_task_with_budget()),
            verifier=None,
            judge=None,
            evidence_ledger=EvidenceLedger(),
            approval_gate=InMemoryApprovalGate(),
        ),
    )

    assert outcome.status == RunStatus.PARTIAL
    assert outcome.reason == TerminationReason.BUDGET_EXHAUSTED
    assert model.calls == 1
    assert tools.executions == 1
    stored = manager.store.task("v3-manager-budget")
    manifest = stored.metadata["execution_budget"]
    assert manifest["run_limits"] == {
        "max_uncached_tokens": 1_000_000,
        "max_cost_usd": 5.0,
        "max_tool_calls": 1,
    }
    assert manifest["agent_limits_by_role"]["main_agent"] == {
        "max_total_tokens": 50_000,
        "max_cost_usd": 0.0,
        "max_tool_calls": 0,
    }
    manager.store.close()


def test_bounded_completion_tokens_reserves_cost_projection_headroom() -> None:
    cap, projected_cost = bounded_completion_tokens(
        remaining_budget={"cost_usd": 0.12},
        prompt_tokens=0,
        cached_prompt_tokens=0,
        maximum_completion_tokens=1_000,
        estimated_cost=lambda completion: completion * 0.001,
    )

    assert 32 <= cap < 1_000
    assert cap in {108, 109, 110}
    assert projected_cost <= (
        0.12 * (1.0 - BUDGET_PROJECTION_HEADROOM_RATIO)
        - BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD
        + 1e-6
    )
    with pytest.raises(ModelBudgetExhaustedError, match="projection headroom"):
        bounded_completion_tokens(
            remaining_budget={"cost_usd": 0.12},
            prompt_tokens=12_000,
            cached_prompt_tokens=0,
            maximum_completion_tokens=1_000,
            estimated_cost=lambda completion: (
                12_000 * 0.00001 + completion * 0.001
            ),
        )


def test_provider_planner_uses_most_expensive_configured_fallback_route() -> None:
    class Route:
        def __init__(self, provider_name: str, model: str) -> None:
            self.provider_name = provider_name
            self.model = model
            self.configured = True

    provider = SimpleNamespace(
        routes=(
            Route("cheap-provider", "cheap-model"),
            Route("expensive-provider", "expensive-model"),
        )
    )
    observed: list[str] = []

    def estimator(
        provider_name: str,
        _model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cached_tokens: int,
    ) -> float:
        observed.append(provider_name)
        del cached_tokens
        if provider_name == "expensive-provider":
            return prompt_tokens * 0.00001 + completion_tokens * 0.001
        return 0.0

    model = ProviderNativeModelCall(
        provider,
        provider_identity="cheap-provider",
        model_identity="cheap-model",
        cost_estimator=estimator,
        max_output_tokens=1_000,
    )
    plan = model.plan_invocation(
        ModelVisibleContext(
            run_id="run-fallback-plan",
            step=0,
            objective="Plan against the most expensive route.",
        ),
        (),
        remaining_budget={"cost_usd": 0.25},
    )

    assert "expensive-provider" in observed
    assert 32 <= plan["max_tokens"] < 1_000
    assert plan["projected_usage"]["estimated_cost_usd"] <= (
        0.25 * (1.0 - BUDGET_PROJECTION_HEADROOM_RATIO)
        - BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD
        + 1e-6
    )


def test_model_backed_judge_plans_and_passes_dynamic_max_tokens() -> None:
    captured: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del messages
            captured.append(dict(kwargs))
            return SimpleNamespace(
                message={
                    "content": '{"status":"accepted","reason":"evidence supports claim"}'
                },
                usage={
                    "prompt_tokens": 200,
                    "completion_tokens": 80,
                    "cached_prompt_tokens": 0,
                },
            )

    judge = ModelBackedJudge(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-judge",
        cost_estimator=lambda _provider, _model, prompt, completion, _cached: (
            prompt * 0.00001 + completion * 0.0001
        ),
        max_output_tokens=4_096,
    )
    claim = Claim(
        claim_id="claim-budgeted-judge",
        run_id="run-budgeted-judge",
        step=1,
        summary="The observed response contains the marker.",
        evidence_refs=("evidence-budgeted-judge",),
    )
    evidence = ({"evidence_id": "evidence-budgeted-judge", "summary": "marker"},)
    plan = judge.plan_invocation(
        claim,
        evidence,
        remaining_budget={"cost_usd": 0.05},
    )

    assert 32 <= plan["max_tokens"] < 4_096
    assert plan["projected_usage"]["estimated_cost_usd"] <= (
        0.05 * (1.0 - BUDGET_PROJECTION_HEADROOM_RATIO)
        - BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD
        + 1e-6
    )
    decision = judge.judge(claim, evidence)
    assert decision.status == "accepted"
    assert captured[0]["max_tokens"] == plan["max_tokens"]


def test_model_backed_verifier_plans_and_passes_dynamic_max_tokens() -> None:
    captured: list[dict[str, object]] = []

    class Provider:
        def chat(self, messages, **kwargs):
            del messages
            captured.append(dict(kwargs))
            return SimpleNamespace(
                message={
                    "content": '{"status":"accepted","reason":"objective satisfied"}'
                },
                usage={
                    "prompt_tokens": 200,
                    "completion_tokens": 80,
                    "cached_prompt_tokens": 0,
                },
            )

    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-budgeted-verifier",
        observation_id="obs-budgeted-verifier",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-budgeted-verifier",
            run_id="run-budgeted-verifier",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    claim = ledger.submit_claim(
        run_id="run-budgeted-verifier",
        step=1,
        summary="The response is evidence-bound.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        claim,
        JudgeDecision(
            status="accepted",
            reason="supported",
            evidence_refs=(evidence.evidence_id,),
            judge_id="fixture-judge",
        ),
    )
    verifier = ModelBackedOutcomeVerifier(
        ledger,
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-verifier",
        cost_estimator=lambda _provider, _model, prompt, completion, _cached: (
            prompt * 0.00001 + completion * 0.0001
        ),
        max_output_tokens=4_096,
    )
    task = TaskSpec(
        task_id="task-budgeted-verifier",
        objective="Verify the observed evidence.",
    )
    action = AgentAction(kind=ActionKind.FINISH, finish_reason="done")
    plan = verifier.plan_verification(
        task,
        action,
        (),
        remaining_budget={"cost_usd": 0.05},
    )

    assert 32 <= plan["max_tokens"] < 4_096
    assert plan["projected_usage"]["estimated_cost_usd"] <= (
        0.05 * (1.0 - BUDGET_PROJECTION_HEADROOM_RATIO)
        - BUDGET_PROJECTION_ABSOLUTE_HEADROOM_USD
        + 1e-6
    )
    result = verifier.verify(task, action, ())
    assert result.status == "accepted"
    assert captured[0]["max_tokens"] == plan["max_tokens"]


def test_small_remaining_budget_reserves_absolute_last_call_headroom() -> None:
    with pytest.raises(ModelBudgetExhaustedError, match="projection headroom|bounded model"):
        bounded_completion_tokens(
            remaining_budget={"cost_usd": 0.0014},
            prompt_tokens=0,
            cached_prompt_tokens=0,
            maximum_completion_tokens=1_000,
            estimated_cost=lambda completion: completion * 0.001,
        )


def test_provider_call_without_usage_uses_conservative_projection() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            tool_call = {
                "id": "call_finish",
                "type": "function",
                "function": {"name": "finish", "arguments": '{"message":"done"}'},
            }
            return SimpleNamespace(
                message={"content": "", "tool_calls": [tool_call]},
                tool_calls=(tool_call,),
                usage={},
            )

    model = ProviderNativeModelCall(
        Provider(),
        provider_identity="fixture",
        model_identity="no-usage",
        cost_estimator=lambda _provider, _model, prompt, completion, _cached: (
            prompt * 0.000001 + completion * 0.00001
        ),
        max_output_tokens=512,
    )
    context = ModelVisibleContext(
        run_id="run-no-usage",
        step=0,
        objective="Use projected usage when the provider omits usage.",
    )
    plan = model.plan_invocation(
        context,
        (),
        remaining_budget={"cost_usd": 1.0, "total_tokens": 100_000},
    )
    model(context, ())
    usage = model.last_usage
    assert usage["usage_estimated"] is True
    assert usage["prompt_tokens"] == plan["projected_usage"]["prompt_tokens"]
    assert usage["completion_tokens"] == plan["projected_usage"]["completion_tokens"]
    assert usage["estimated_cost_usd"] > 0

    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_cost_usd=1.0),
        root_instance_id="run-no-usage",
    )
    ledger.record_model_usage("run-no-usage", usage)
    snapshot = ledger.usage("run-no-usage")
    assert snapshot["usage_estimated_calls"] == 1
    assert snapshot["usage_reported_calls"] == 0
    assert snapshot["usage_unavailable_calls"] == 0
    assert snapshot["cost_estimate_calls"] == 1
    assert snapshot["cost_unavailable_calls"] == 0


def test_failed_provider_retry_does_not_reuse_previous_usage() -> None:
    calls = 0

    class Provider:
        def chat(self, messages, **kwargs):
            nonlocal calls
            del messages, kwargs
            calls += 1
            if calls == 1:
                tool_call = {
                    "id": "call_finish",
                    "type": "function",
                    "function": {"name": "finish", "arguments": '{"message":"done"}'},
                }
                return SimpleNamespace(
                    message={"content": "", "tool_calls": [tool_call]},
                    tool_calls=(tool_call,),
                    usage={"prompt_tokens": 100, "completion_tokens": 5},
                )
            raise ProviderUnavailableError(
                "provider offline",
                retryable=False,
                status_code=503,
                failure_kind="server",
            )

    model = ProviderNativeModelCall(
        Provider(),
        provider_identity="fixture",
        model_identity="usage-reset",
    )
    context = ModelVisibleContext(
        run_id="run-usage-reset",
        step=0,
        objective="Do not bill stale usage after a failure.",
    )
    model(context, ())
    assert model.last_usage["prompt_tokens"] == 100
    with pytest.raises(ProviderUnavailableError):
        model(context, ())
    assert model.last_usage == {}


def test_model_backed_judge_and_verifier_propagate_provider_failures() -> None:
    class Provider:
        def chat(self, messages, **kwargs):
            del messages, kwargs
            raise ProviderUnavailableError(
                "provider unavailable",
                retryable=True,
                status_code=503,
                failure_kind="server",
            )

    judge = ModelBackedJudge(
        Provider(),
        provider_identity="fixture",
        model_identity="judge",
    )
    claim = Claim(
        claim_id="claim-provider-failure",
        run_id="run-provider-failure",
        step=1,
        summary="Evidence supports the claim.",
        evidence_refs=("evidence-provider-failure",),
    )
    with pytest.raises(ProviderUnavailableError) as judge_error:
        judge.judge(claim, ({"evidence_id": "evidence-provider-failure"},))
    assert judge_error.value.status_code == 503

    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-provider-failure",
        observation_id="obs-provider-failure",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-provider-failure",
            run_id="run-provider-failure",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    accepted_claim = ledger.submit_claim(
        run_id="run-provider-failure",
        step=1,
        summary="Evidence supports the claim.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        accepted_claim,
        JudgeDecision(
            status="accepted",
            reason="supported",
            evidence_refs=(evidence.evidence_id,),
            judge_id="fixture-judge",
        ),
    )
    verifier = ModelBackedOutcomeVerifier(
        ledger,
        Provider(),
        provider_identity="fixture",
        model_identity="verifier",
    )
    task = TaskSpec(
        task_id="task-provider-verifier",
        objective="Verify the observed evidence.",
    )
    with pytest.raises(ProviderUnavailableError) as verifier_error:
        verifier.verify(
            task,
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            (),
        )
    assert verifier_error.value.status_code == 503


def test_unfundable_judge_and_verifier_calls_never_reach_provider() -> None:
    class ForbiddenProvider:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, **kwargs):
            del messages, kwargs
            self.calls += 1
            raise AssertionError("provider must not be called without budget")

    squared_estimator = lambda _provider, _model, prompt, completion, _cached: (  # noqa: E731
        prompt * 0.001 + completion * 0.01
    )
    judge_provider = ForbiddenProvider()
    judge = ModelBackedJudge(
        judge_provider,
        provider_identity="fixture-provider",
        model_identity="fixture-judge",
        cost_estimator=squared_estimator,
    )
    claim = Claim(
        claim_id="claim-no-budget",
        run_id="run-no-budget",
        step=1,
        summary="Evidence claim.",
        evidence_refs=("evidence-no-budget",),
    )
    with pytest.raises(ModelBudgetExhaustedError):
        judge.plan_invocation(
            claim,
            ({"evidence_id": "evidence-no-budget"},),
            remaining_budget={"cost_usd": 0.0001},
        )
    assert judge_provider.calls == 0

    ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-no-budget",
        observation_id="obs-no-budget",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    ledger.record_observation(
        Observation(
            observation_id="obs-no-budget",
            run_id="run-no-budget",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    accepted_claim = ledger.submit_claim(
        run_id="run-no-budget",
        step=1,
        summary="The response is evidence-bound.",
        evidence_refs=(evidence.evidence_id,),
    )
    ledger.ingest_judge_decision(
        accepted_claim,
        JudgeDecision(
            status="accepted",
            reason="supported",
            evidence_refs=(evidence.evidence_id,),
            judge_id="fixture-judge",
        ),
    )
    verifier_provider = ForbiddenProvider()
    verifier = ModelBackedOutcomeVerifier(
        ledger,
        verifier_provider,
        provider_identity="fixture-provider",
        model_identity="fixture-verifier",
        cost_estimator=squared_estimator,
    )
    task = TaskSpec(task_id="task-no-budget", objective="Verify evidence.")
    action = AgentAction(kind=ActionKind.FINISH, finish_reason="done")
    with pytest.raises(ModelBudgetExhaustedError):
        verifier.plan_verification(
            task,
            action,
            (),
            remaining_budget={"cost_usd": 0.0001},
        )
    assert verifier_provider.calls == 0


def test_kernel_blocks_judge_and_verifier_before_provider_call() -> None:
    class ClaimModel:
        last_usage: dict[str, object] = {}

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            return AgentAction(
                kind=ActionKind.OBSERVATION,
                observation="The response contains the required marker.",
                evidence_refs=("evidence-kernel-budget",),
            )

    class FinishModel:
        last_usage: dict[str, object] = {}

        def decide(self, context, capabilities) -> AgentAction:
            del context, capabilities
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    class ForbiddenProvider:
        def __init__(self) -> None:
            self.calls = 0

        def chat(self, messages, **kwargs):
            del messages, kwargs
            self.calls += 1
            raise AssertionError("provider call must be budget-gated")

    expensive = lambda _provider, _model, prompt, completion, _cached: (  # noqa: E731
        prompt * 0.001 + completion * 0.001
    )

    def budget_ledger() -> ExecutionBudgetLedger:
        ledger = ExecutionBudgetLedger(
            run_limits=ExecutionBudgetLimits(max_cost_usd=0.01),
            root_instance_id="run-budget-root",
            instance_limits={
                "run-budget-root": ExecutionBudgetLimits(max_total_tokens=100_000)
            },
        )
        ledger.record_model_usage(
            "run-budget-root",
            {"estimated_cost_usd": 0.0099},
        )
        return ledger

    judge_ledger = EvidenceLedger()
    evidence = EvidenceRef(
        evidence_id="evidence-kernel-budget",
        observation_id="obs-kernel-budget",
        target="https://target.test",
        kind="http_response",
        summary="response observed",
    )
    judge_ledger.record_observation(
        Observation(
            observation_id="obs-kernel-budget",
            run_id="run-budget",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(evidence,),
        )
    )
    judge_provider = ForbiddenProvider()
    judge_execution_budget = budget_ledger()
    judge_result = AgentKernel(
        model=ClaimModel(),
        tools=RecordingTools(),
        capabilities=(),
        judge=ModelBackedJudge(
            judge_provider,
            provider_identity="fixture-provider",
            model_identity="fixture-judge",
            cost_estimator=expensive,
        ),
        evidence_ledger=judge_ledger,
        execution_budget=judge_execution_budget,
        max_steps=3,
    ).run(_task_with_budget(run_limits={"max_cost_usd": 0.01}), run_id="run-budget")

    assert judge_provider.calls == 0
    assert judge_result.status == RunStatus.PARTIAL
    assert judge_result.reason == TerminationReason.BUDGET_EXHAUSTED
    assert judge_execution_budget.usage("run-budget-root")[
        "estimated_cost_usd"
    ] == 0.0099

    verifier_ledger = EvidenceLedger()
    verifier_evidence = evidence.model_copy(update={"evidence_id": "evidence-verify-budget"})
    verifier_ledger.record_observation(
        Observation(
            observation_id="obs-verify-budget",
            run_id="run-budget",
            step=0,
            kind="http_response",
            status="ok",
            target="https://target.test",
            evidence_refs=(verifier_evidence,),
        )
    )
    accepted_claim = verifier_ledger.submit_claim(
        run_id="run-budget",
        step=1,
        summary="The response is evidence-bound.",
        evidence_refs=(verifier_evidence.evidence_id,),
    )
    verifier_ledger.ingest_judge_decision(
        accepted_claim,
        JudgeDecision(
            status="accepted",
            reason="supported",
            evidence_refs=(verifier_evidence.evidence_id,),
            judge_id="fixture-judge",
        ),
    )
    verifier_provider = ForbiddenProvider()
    verifier_execution_budget = budget_ledger()
    verifier_result = AgentKernel(
        model=FinishModel(),
        tools=RecordingTools(),
        capabilities=(),
        verifier=ModelBackedOutcomeVerifier(
            verifier_ledger,
            verifier_provider,
            provider_identity="fixture-provider",
            model_identity="fixture-verifier",
            cost_estimator=expensive,
        ),
        evidence_ledger=verifier_ledger,
        execution_budget=verifier_execution_budget,
        max_steps=2,
    ).run(_task_with_budget(run_limits={"max_cost_usd": 0.01}), run_id="run-budget")

    assert verifier_provider.calls == 0
    assert verifier_result.status == RunStatus.PARTIAL
    assert verifier_result.reason == TerminationReason.BUDGET_EXHAUSTED
    assert verifier_execution_budget.usage("run-budget-root")[
        "estimated_cost_usd"
    ] == 0.0099
