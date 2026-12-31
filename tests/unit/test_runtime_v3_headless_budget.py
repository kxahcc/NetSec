from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.kernel.execution_budget import (  # noqa: E402
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)
from agent.runtime import (  # noqa: E402
    InProcessDelegationPort,
    RuntimeV3SQLiteStore,
    default_runtime_v3_domain_agents,
    default_runtime_v3_harness_registry,
)
from netsec_runtime_v3_cli.cli import build_parser  # noqa: E402
from netsec_runtime_v3_cli.headless import (  # noqa: E402
    HeadlessRunner,
    ProviderBundle,
    load_challenge,
)
from netsec_runtime_v3_cli.headless_providers import (  # noqa: E402
    ConstantVerifier,
    DeadlineModel,
    portable_cost_estimator,
)
from netsec_runtime_v3_cli.portable_model import (  # noqa: E402
    PortableObjectiveVerifier,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    EvidenceRef,
    Observation,
    OutcomeContract,
    OutcomeKind,
    RunEventType,
    RunStatus,
    TaskAdapterSpec,
    TerminationReason,
)


class NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool execution is not configured")


class MeteredModel:
    def __init__(
        self,
        *,
        prompt_tokens: int = 1000,
        completion_tokens: int = 1000,
        estimated_cost_usd: float = 0.0,
        finish: bool = False,
    ) -> None:
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.estimated_cost_usd = estimated_cost_usd
        self.finish = finish
        self.calls = 0
        self.last_usage: dict[str, int | float] = {}

    def decide(self, context, capabilities):
        del context, capabilities
        self.calls += 1
        self.last_usage = {
            "prompt_tokens": self.prompt_tokens,
            "cached_prompt_tokens": 0,
            "uncached_prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
        }
        if self.finish:
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")
        return AgentAction(
            kind=ActionKind.OBSERVATION,
            observation=f"working {self.calls}",
        )


def _write_challenge(
    tmp_path: Path,
    *,
    limits: dict[str, object],
) -> Path:
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-budget-run",
        "task": {
            "adapter_id": "headless-budget-fixture",
            "task_type": "general",
            "objective": "Exercise headless execution budgets.",
            "outcome_contract": {
                "outcome_id": "headless-budget-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
                "cleanup_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "provider": {"type": "scripted", "actions": []},
        "limits": limits,
    }
    path = tmp_path / "challenge.yaml"
    path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
    return path


def _builder(model: MeteredModel):
    def build(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=ConstantVerifier("accepted"),
        )

    return build


def test_headless_cost_budget_stops_truthfully_before_next_model_call(
    tmp_path: Path,
) -> None:
    path = _write_challenge(
        tmp_path,
        limits={"max_steps": 10, "wall_time_seconds": 30, "max_cost_usd": 0.02},
    )
    model = MeteredModel(estimated_cost_usd=0.02)

    result = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(model),
    )

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.BUDGET_EXHAUSTED
    assert result.exit_code == 10
    assert model.calls == 1
    payload = json.loads(Path(result.result_path).read_text(encoding="utf-8"))
    assert payload["execution_budget"]["run"]["limits"]["max_cost_usd"] == 0.02
    assert payload["execution_budget"]["run"]["usage"]["estimated_cost_usd"] == 0.02


def test_headless_runner_binds_budget_and_deadline_to_delegation_port(
    tmp_path: Path,
) -> None:
    path = _write_challenge(
        tmp_path,
        limits={"max_steps": 3, "wall_time_seconds": 30, "max_cost_usd": 0.10},
    )
    raw_model = MeteredModel(estimated_cost_usd=0.01, finish=True)
    captured: dict[str, InProcessDelegationPort] = {}

    def build(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        port = InProcessDelegationPort(
            model=raw_model,
            tools=NoTools(),
            capabilities=(),
            domain_agents=default_runtime_v3_domain_agents(),
            harness_registry=default_runtime_v3_harness_registry(),
        )
        captured["port"] = port
        return ProviderBundle(
            model=raw_model,
            tools=NoTools(),
            verifier=ConstantVerifier("accepted"),
            delegation_port=port,
        )

    result = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=build,
    )

    assert result.status == RunStatus.SUCCEEDED
    port = captured["port"]
    assert port.execution_budget is not None
    assert isinstance(port.model, DeadlineModel)
    assert port.model.model is raw_model
    assert (
        port.execution_budget.snapshot("")["run"]["usage"]["estimated_cost_usd"]
        == 0.01
    )


def test_headless_max_step_exhaustion_resumes_at_exact_next_step(
    tmp_path: Path,
) -> None:
    path = _write_challenge(
        tmp_path,
        limits={"max_steps": 1, "wall_time_seconds": 30},
    )
    first_model = MeteredModel()
    first = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(first_model),
    )
    assert first.status == RunStatus.PARTIAL
    assert first.reason == TerminationReason.BUDGET_EXHAUSTED
    assert first_model.calls == 1

    store = RuntimeV3SQLiteStore(Path(first.database_path))
    try:
        checkpoint = store.load_checkpoint(first.run_id)
    finally:
        store.close()
    assert checkpoint is not None
    assert checkpoint.state["next_step"] == 1

    second_model = MeteredModel(finish=True)
    resumed = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(second_model),
        resume=True,
        max_steps_override=2,
    )
    assert resumed.status == RunStatus.SUCCEEDED
    assert second_model.calls == 1

    store = RuntimeV3SQLiteStore(Path(resumed.database_path))
    try:
        decisions = [
            event
            for event in store.events(resumed.run_id)
            if event.event_type is RunEventType.MODEL_DECISION
        ]
    finally:
        store.close()
    assert [event.payload["step"] for event in decisions] == [0, 1]


def test_headless_run_total_token_budget_applies_across_run_usage(
    tmp_path: Path,
) -> None:
    path = _write_challenge(
        tmp_path,
        limits={"max_steps": 10, "wall_time_seconds": 30, "max_total_tokens": 1000},
    )
    model = MeteredModel(prompt_tokens=600, completion_tokens=600)

    result = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(model),
    )

    assert result.status == RunStatus.PARTIAL
    assert result.reason == TerminationReason.BUDGET_EXHAUSTED
    assert model.calls == 1


def test_headless_budget_exhaustion_can_be_extended_on_same_run(tmp_path: Path) -> None:
    path = _write_challenge(
        tmp_path,
        limits={"max_steps": 10, "wall_time_seconds": 30, "max_cost_usd": 0.02},
    )
    first_model = MeteredModel(estimated_cost_usd=0.02)
    first = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(first_model),
    )
    assert first.status == RunStatus.PARTIAL
    assert first_model.calls == 1

    challenge = yaml.safe_load(path.read_text(encoding="utf-8"))
    challenge["limits"]["max_cost_usd"] = 0.05
    path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
    second_model = MeteredModel(estimated_cost_usd=0.02, finish=True)
    resumed = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(second_model),
        resume=True,
    )

    assert resumed.status == RunStatus.SUCCEEDED
    assert resumed.exit_code == 0
    assert second_model.calls == 1
    store = RuntimeV3SQLiteStore(resumed.database_path)
    try:
        events = store.events(resumed.run_id)
        resume_event = next(
            event
            for event in reversed(events)
            if event.event_type == RunEventType.RUN_RESUMED
        )
        task = store.task(resumed.run_id)
    finally:
        store.close()
    assert resume_event.payload["budget_extension"]["previous"]["max_cost_usd"] == 0.02
    assert resume_event.payload["budget_extension"]["effective"]["max_cost_usd"] == 0.05
    assert task.metadata["execution_budget"]["run_limits"]["max_cost_usd"] == 0.05
    final_payload = json.loads(Path(resumed.result_path).read_text(encoding="utf-8"))
    assert final_payload["execution_budget"]["run"]["usage"]["estimated_cost_usd"] == 0.04


def test_headless_resume_accepts_explicit_budget_overrides(tmp_path: Path) -> None:
    path = _write_challenge(
        tmp_path,
        limits={"max_steps": 10, "wall_time_seconds": 30, "max_cost_usd": 0.02},
    )
    first_model = MeteredModel(estimated_cost_usd=0.02)
    first = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(first_model),
    )
    assert first.status == RunStatus.PARTIAL

    second_model = MeteredModel(estimated_cost_usd=0.02, finish=True)
    resumed = HeadlessRunner().run(
        load_challenge(path),
        provider_builder=_builder(second_model),
        resume=True,
        limit_overrides={"max_cost_usd": 0.05},
    )

    assert resumed.status == RunStatus.SUCCEEDED
    store = RuntimeV3SQLiteStore(resumed.database_path)
    try:
        event = next(
            event
            for event in reversed(store.events(resumed.run_id))
            if event.event_type is RunEventType.RUN_RESUMED
        )
        task = store.task(resumed.run_id)
    finally:
        store.close()
    assert event.payload["budget_extension"]["previous"]["max_cost_usd"] == 0.02
    assert event.payload["budget_extension"]["effective"]["max_cost_usd"] == 0.05
    assert (
        task.metadata["execution_budget"]["run_limits"]["max_cost_usd"]
        == 0.05
    )


def test_cli_exposes_budget_overrides_for_resume_and_competition() -> None:
    parser = build_parser()

    run_args = parser.parse_args(
        [
            "run",
            "--task",
            "challenge.yaml",
            "--resume",
            "--max-cost-usd",
            "0.05",
            "--max-uncached-tokens",
            "120000",
            "--max-total-tokens",
            "240000",
            "--max-tool-calls",
            "32",
        ]
    )
    assert run_args.max_cost_usd == 0.05
    assert run_args.max_uncached_tokens == 120000
    assert run_args.max_total_tokens == 240000
    assert run_args.max_tool_calls == 32

    competition_args = parser.parse_args(
        [
            "competition",
            "--task",
            "task.yaml",
            "--session-id",
            "benchmark-session",
            "--resume",
            "--max-steps",
            "120",
            "--max-cost-usd",
            "4.72",
            "--max-uncached-tokens",
            "2096000",
            "--max-tool-calls",
            "3866",
        ]
    )
    assert competition_args.max_steps == 120
    assert competition_args.max_cost_usd == 4.72
    assert competition_args.max_uncached_tokens == 2096000
    assert competition_args.max_tool_calls == 3866


def test_ledger_enforces_run_total_tokens_in_projection() -> None:
    ledger = ExecutionBudgetLedger(
        run_limits=ExecutionBudgetLimits(max_total_tokens=1000),
        root_instance_id="root",
    )
    ledger.record_model_usage(
        "root",
        {
            "prompt_tokens": 550,
            "completion_tokens": 400,
            "estimated_cost_usd": 0.1,
        },
    )

    violation = ledger.check_projection(
        "root",
        {"prompt_tokens": 60, "completion_tokens": 50, "estimated_cost_usd": 0.1},
    )

    assert violation is not None
    assert violation.scope == "run"
    assert violation.metric == "total_tokens"
    assert violation.used == 1060


def test_portable_cost_estimator_uses_explicit_and_reviewed_prices() -> None:
    explicit = portable_cost_estimator(
        {
            "type": "openai_compatible",
            "model": "custom-model",
            "pricing": {
                "input_usd_per_million": 2.0,
                "output_usd_per_million": 8.0,
                "cached_input_usd_per_million": 0.5,
            },
        },
        require_known_price=True,
    )
    assert explicit("custom", "custom-model", 400_000, 100_000, 100_000) == 1.45

    reviewed = portable_cost_estimator(
        {
            "type": "openai_compatible",
            "provider_name": "deepseek_official",
            "model": "deepseek-flash",
        },
        require_known_price=True,
    )
    assert reviewed("deepseek_official", "deepseek-flash", 1_000_000, 1_000_000, 0) == 1.5

    with pytest.raises(ValueError, match="provider.pricing"):
        portable_cost_estimator(
            {
                "type": "openai_compatible",
                "model": "unknown-private-model",
            },
            require_known_price=True,
        )


def test_portable_verifier_plans_and_meters_cost_before_provider_call() -> None:
    class FakeProvider:
        provider_identity = "fixture-provider"
        model = "fixture-model"

        def __init__(self) -> None:
            self.kwargs: dict[str, object] = {}

        def chat(self, messages, **kwargs):
            del messages
            self.kwargs = dict(kwargs)
            return SimpleNamespace(
                message={"content": '{"status":"accepted","reason":"verified"}'},
                usage={
                    "prompt_tokens": 100,
                    "cached_prompt_tokens": 0,
                    "completion_tokens": 20,
                },
            )

    provider = FakeProvider()
    verifier = PortableObjectiveVerifier(
        provider,
        cost_estimator=lambda _provider, _model, prompt, completion, _cached: (
            prompt + completion
        )
        * 0.00001,
    )
    task = TaskAdapterSpec(
        adapter_id="portable-verifier-fixture",
        task_type="general",
        objective="Verify bounded execution.",
        outcome_contract=OutcomeContract(
            outcome_id="portable-verifier-outcome",
            kind=OutcomeKind.OPEN_ENDED,
            evaluator_required=False,
        ),
    ).compile_task(task_id="task-portable-verifier")
    action = AgentAction(kind=ActionKind.FINISH, finish_reason="done")
    observation = Observation(
        observation_id="obs-portable-verifier",
        run_id="run-portable-verifier",
        step=0,
        kind="target_observation",
        summary="observed result",
        evidence_refs=(
            EvidenceRef(
                evidence_id="evidence-portable-verifier",
                observation_id="obs-portable-verifier",
                summary="observed result",
            ),
        ),
    )

    plan = verifier.plan_verification(
        task,
        action,
        (observation,),
        remaining_budget={
            "cost_usd": 1.0,
            "total_tokens": 100_000,
            "uncached_tokens": 100_000,
        },
    )
    result = verifier.verify(task, action, (observation,))

    assert plan["max_tokens"] > 0
    assert provider.kwargs["max_tokens"] == plan["max_tokens"]
    assert result.status == "accepted"
    assert (
        verifier.last_usage["prompt_tokens"]
        + verifier.last_usage["completion_tokens"]
        == 120
    )
    assert verifier.last_usage["estimated_cost_usd"] == 0.0012
