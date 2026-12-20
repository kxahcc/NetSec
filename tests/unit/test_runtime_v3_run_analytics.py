from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import AgentKernel, RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane.runtime_v3_project_analytics import (  # noqa: E402
    build_project_run_analytics,
)
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectRiskMode,
    ProjectScopeSnapshot,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_resource_inventory import (  # noqa: E402
    ResourceInventory,
    default_project_resource_policy,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    Observation,
    RunEventType,
    TaskSpec,
    VerificationResult,
)


PROJECT_ID = "proj-v42-analytics"


class _Model:
    def __init__(self) -> None:
        self.actions = [
            AgentAction(kind=ActionKind.TOOL, tool_id="inspect", arguments={"n": 1}),
            AgentAction(kind=ActionKind.TOOL, tool_id="inspect", arguments={"n": 2}),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
        ]

    def decide(self, context, capabilities):
        del context, capabilities
        self.last_usage = {
            "provider": "fixture",
            "model": "fixture-model",
            "prompt_tokens": 1_000,
            "cached_prompt_tokens": 100,
            "uncached_prompt_tokens": 900,
            "completion_tokens": 5,
            "estimated_cost_usd": 0.001,
            "cache_telemetry_reported": True,
        }
        self.last_model_invocation = True
        return self.actions.pop(0)


class _Tools:
    def execute(self, run_id: str, step: int, action: AgentAction, task: TaskSpec) -> Observation:
        return Observation(
            observation_id=f"obs-{run_id}-{step}",
            run_id=run_id,
            step=step,
            kind="tool",
            status="ok",
            target=task.target,
            source_capability=action.tool_id,
            summary="fixture tool completed",
        )


class _Verifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action, observations
        return VerificationResult(status="accepted")


def _project(tmp_path: Path) -> tuple[RuntimeV3ProductStore, RuntimeV3SQLiteStore]:
    store_path = tmp_path / "runtime.sqlite3"
    product_store = RuntimeV3ProductStore(store_path)
    runtime_store = RuntimeV3SQLiteStore(store_path)
    inventory = ResourceInventory(
        capability_packs=("web-api", "recon"),
        environment_profiles=("kali-full",),
        default_capability_packs=("web-api", "recon"),
        default_environment_profile="kali-full",
    )
    product_store.create_project(
        PROJECT_ID,
        ProjectScopeSnapshot(
            snapshot_id="scope-v42",
            project_id=PROJECT_ID,
            title="V4.2 analytics",
            allowed_roots=("example.test",),
            risk_mode=ProjectRiskMode.MANUAL_REVIEW,
        ),
        owner_user_id=None,
        resource_policy=default_project_resource_policy(inventory),
    )
    return product_store, runtime_store


def test_project_analytics_keeps_missing_telemetry_as_missing(tmp_path: Path) -> None:
    product_store, runtime_store = _project(tmp_path)
    task = TaskSpec(
        task_id="task-missing",
        objective="No model telemetry.",
        task_type="recon",
        target="example.test",
        metadata={
            "project_id": PROJECT_ID,
            "title": "No telemetry",
            "model_bindings": {
                "planner": {"provider": "fixture", "model": "fixture-model"}
            },
        },
    )
    runtime_store.create_run("run-missing", task)
    runtime_store.append_event("run-missing", RunEventType.RUN_STARTED, {})
    runtime_store.append_event(
        "run-missing",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
    )

    view = build_project_run_analytics(
        PROJECT_ID,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert view.scope.run_count == 1
    assert view.scope.completed_run_count == 1
    assert view.model_usage.measured_runs == 0
    assert view.model_usage.missing_telemetry_runs == 1
    assert view.harness.overall_cache_hit_rate is None
    assert view.runs[0].cache_hit_rate is None
    assert "cache_below_floor" not in {item.kind.value for item in view.anomalies}


def test_project_analytics_aggregates_real_harness_and_cache_anomaly(tmp_path: Path) -> None:
    product_store, runtime_store = _project(tmp_path)
    task = TaskSpec(
        task_id="task-cache",
        objective="Low cache fixture.",
        task_type="recon",
        target="example.test",
        metadata={"project_id": PROJECT_ID, "title": "Low cache"},
    )
    result = AgentKernel(
        model=_Model(),
        tools=_Tools(),
        capabilities=(
            CapabilityDescriptor(
                capability_id="inspect",
                domains=("general",),
                description="Read-only fixture.",
            ),
        ),
        verifier=_Verifier(),
        event_store=runtime_store,
        max_steps=4,
    ).run(task, run_id="run-low-cache")

    assert result.status.value == "succeeded"
    view = build_project_run_analytics(
        PROJECT_ID,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert view.model_usage.measured_runs == 1
    assert view.harness.cache_measured_samples == 3
    assert view.harness.overall_cache_hit_rate == 0.1
    assert view.harness.steady_state_cache_hit_rate == 0.1
    assert view.harness.context_samples == 3
    assert view.harness.delegation_requests == 0
    assert view.runs[0].harness_status == "failed"
    kinds = {item.kind.value for item in view.anomalies}
    assert "cache_below_floor" in kinds
    assert "harness_gate_failed" in kinds
    cache_anomaly = next(
        item for item in view.anomalies if item.kind.value == "cache_below_floor"
    )
    assert cache_anomaly.observed == 0.1
    assert cache_anomaly.threshold == 0.9


def test_project_analytics_uses_only_measured_cache_tokens(tmp_path: Path) -> None:
    product_store, runtime_store = _project(tmp_path)
    task = TaskSpec(
        task_id="task-mixed-cache",
        objective="Mixed cache telemetry fixture.",
        task_type="recon",
        target="example.test",
        metadata={"project_id": PROJECT_ID, "title": "Mixed cache"},
    )
    runtime_store.create_run("run-mixed-cache", task)
    runtime_store.append_event("run-mixed-cache", RunEventType.RUN_STARTED, {})
    runtime_store.append_event(
        "run-mixed-cache",
        RunEventType.MODEL_DECISION,
        {
            "step": 0,
            "action_id": "mixed-1",
            "action": {"kind": "finish", "finish_reason": "done"},
            "model_invocation": True,
            "usage": {
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 100,
                "cached_prompt_tokens": 50,
                "uncached_prompt_tokens": 50,
                "completion_tokens": 1,
                "cache_telemetry_reported": True,
            },
        },
    )
    runtime_store.append_event(
        "run-mixed-cache",
        RunEventType.MODEL_DECISION,
        {
            "step": 1,
            "action_id": "mixed-2",
            "action": {"kind": "finish", "finish_reason": "done"},
            "model_invocation": True,
            "usage": {
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 900,
                "completion_tokens": 1,
                "cache_telemetry_reported": False,
            },
        },
    )
    runtime_store.append_event(
        "run-mixed-cache",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
    )

    view = build_project_run_analytics(
        PROJECT_ID,
        runtime_store=runtime_store,
        product_store=product_store,
    )
    assert view.harness.cache_measured_samples == 1
    assert view.harness.cache_missing_samples == 1
    assert view.harness.overall_cache_hit_rate == 0.5
    row = view.runs[0]
    assert row.cache_hit_rate == 0.5
    assert row.cache_measured_samples == 1
    assert row.cache_missing_samples == 1
    assert row.prompt_tokens == 1000
