from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    EvidenceLedger,
    RunIdentityConflict,
    RuntimeV3SQLiteStore,
    ToolRuntimeAdapter,
)
from netsec_agent_framework.runtime_v3.operation_run_view import (  # noqa: E402
    pending_mutation_ids,
)
from netsec_agent_framework.runtime_v3.sustained_operation import (  # noqa: E402
    OperationStatus,
    SustainedOperationPolicy,
)
from netsec_control_plane.roe import RoECreateRequest, RoEStore  # noqa: E402
from netsec_control_plane.runtime_v3_api_models import RuntimeV3RunRequest  # noqa: E402
from netsec_control_plane.runtime_v3_bundle import RuntimeV3ExecutionBundle  # noqa: E402
from netsec_control_plane.runtime_v3_execution import RuntimeV3RunManager  # noqa: E402
from netsec_control_plane.runtime_v3_live_policy import (  # noqa: E402
    live_context_policy_for_engagement,
    live_context_policy_from_roe,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    LiveMutationMode,
    LiveRawExecutionMode,
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
)
from tests.unit.live_context_h52_support import (  # noqa: E402
    AcceptedVerifier,
    CountingHandlers,
    QueueModel,
    _policy,
    _runtime,
)
def test_project_roe_and_risk_mode_map_to_frozen_live_policy(tmp_path: Path) -> None:
    roe_store = RoEStore(tmp_path / "roe.json")
    start = datetime.now(timezone.utc) + timedelta(minutes=1)
    end = start + timedelta(hours=2)
    created = roe_store.upsert(
        "eng-live",
        RoECreateRequest(
            scope_roots=("app.example.test",),
            denied_patterns=("https://app.example.test/admin",),
            allowed_methods=("GET", "POST"),
            destructive_max_score=3,
            allow_authenticated=False,
            time_window_start=start,
            time_window_end=end,
            notes="project RoE notes",
        ),
    )
    scope = SimpleNamespace(
        snapshot_id="scope-live-1",
        allowed_roots=("app.example.test",),
        denied_patterns=("https://app.example.test/admin",),
        risk_mode="manual_review",
        time_window=None,
        roe_notes="ignored when active RoE exists",
    )
    engagement = SimpleNamespace(
        engagement_id="eng-live",
        scope_snapshot=scope,
    )
    active_store = SimpleNamespace(get_engagement=lambda _id: engagement)
    policy = live_context_policy_for_engagement(
        "eng-live",
        active_store=active_store,
        roe_store=roe_store,
    )
    assert policy.policy_id == created.roe_id
    assert policy.engagement_id == "eng-live"
    assert policy.scope_targets == ("app.example.test", "*.app.example.test")
    assert policy.denied_patterns == ("https://app.example.test/admin",)
    assert policy.allowed_http_methods == ("GET", "POST")
    assert policy.mutation_mode is LiveMutationMode.APPROVAL_REQUIRED
    assert policy.raw_execution_mode is LiveRawExecutionMode.APPROVAL_REQUIRED
    assert policy.destructive_max_score == 3
    assert policy.allow_authenticated is False
    assert policy.time_window_start == start
    assert policy.time_window_end == end
    assert policy.notes == "project RoE notes"

    safe_scope = SimpleNamespace(
        snapshot_id="scope-safe",
        allowed_roots=("https://safe.example.test",),
        denied_patterns=(),
        risk_mode="safe_mode",
        time_window=None,
        roe_notes="safe fallback",
    )
    safe = live_context_policy_from_roe(
        SimpleNamespace(engagement_id="eng-safe", scope_snapshot=safe_scope)
    )
    assert safe.mutation_mode is LiveMutationMode.READ_ONLY
    assert safe.raw_execution_mode is LiveRawExecutionMode.BLOCKED
    assert safe.allowed_http_methods == ("GET", "HEAD", "OPTIONS")
    assert safe.destructive_max_score == 1
    assert safe.allow_authenticated is False

    open_scope = SimpleNamespace(
        snapshot_id="scope-open",
        allowed_roots=("https://open.example.test",),
        denied_patterns=("https://open.example.test/danger",),
        risk_mode="open_mode",
        time_window=None,
        roe_notes="open fallback",
    )
    opened = live_context_policy_from_roe(
        SimpleNamespace(engagement_id="eng-open", scope_snapshot=open_scope)
    )
    assert opened.mutation_mode is LiveMutationMode.AUTHORIZED
    assert opened.raw_execution_mode is LiveRawExecutionMode.BLOCKED
    assert opened.destructive_max_score == 4
    assert opened.allow_authenticated is True
    assert "POST" in opened.allowed_http_methods


def _wait_until(predicate, *, timeout: float = 8.0, diagnostic=None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    suffix = ""
    if diagnostic is not None:
        suffix = f": {diagnostic()}"
    raise AssertionError("timed out waiting for live sustained condition" + suffix)


def _approval_ids(store: RuntimeV3SQLiteStore, run_id: str) -> tuple[str, ...]:
    return tuple(
        str(event.payload.get("approval_id") or "")
        for event in store.events(run_id)
        if event.event_type is RunEventType.APPROVAL_REQUESTED
    )


def test_live_sustained_operation_golden_approval_cleanup_and_continuation(
    tmp_path: Path,
) -> None:
    target = "https://app.example.test"
    policy = _policy(
        policy_id="policy-sustained-live",
        mutation=LiveMutationMode.APPROVAL_REQUIRED,
        raw=LiveRawExecutionMode.BLOCKED,
    )
    shared_handlers = CountingHandlers()
    phase = {1: 0, 2: 0}
    actions = {
        (1, 0): [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.write",
                arguments={"url": target},
            ),
        ],
        (1, 1): [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.write",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.rollback",
                arguments={"url": target},
            ),
        ],
        (1, 2): [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.rollback",
                arguments={"url": target},
            ),
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="cleaned and verified"),
        ],
        (2, 0): [
            AgentAction(
                kind=ActionKind.TOOL,
                tool_id="fixture.read",
                arguments={"url": target},
            ),
            AgentAction(kind=ActionKind.FINISH, finish_reason="follow-up read complete"),
        ],
    }

    def bundle_factory(task: TaskSpec, request: RuntimeV3RunRequest):
        del request
        sequence = int(task.metadata.get("sustained_run_sequence") or 1)
        assert task.live_context_policy == policy
        runtime, _handlers = _runtime(
            tmp_path,
            auto_approve=True,
            handlers=shared_handlers,
        )
        return RuntimeV3ExecutionBundle(
            model=QueueModel(list(actions[(sequence, phase[sequence])])),
            tools=ToolRuntimeAdapter(runtime),
            capabilities=runtime.registry.capabilities_for_task(task),
            verifier=AcceptedVerifier(),
            judge=None,
            evidence_ledger=EvidenceLedger(),
            approval_gate=runtime.approvals,
        )

    store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    manager = RuntimeV3RunManager(
        store=store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    request = RuntimeV3RunRequest(
        engagement_id="eng-live",
        objective="Perform a bounded live assessment and clean every change.",
        target=target,
        task_type="web",
        scope_targets=(target,),
        capability_packs=("fixture",),
        preset_id="assessment",
        agent_role="web_security_analyst",
        target_context="live",
        continuity_mode="sustained",
        live_context_policy=policy,
        environment=ExecutionEnvironmentSpec(
            environment_id="live-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            supports_persistent_workspace=True,
        ),
        max_steps=12,
    )
    operation_id = "live-sustained-op"
    run1 = f"{operation_id}-run-001"
    run2 = f"{operation_id}-run-002"
    operation = manager.start_sustained(
        request,
        operation_id=operation_id,
        project_id="project-live",
        work_session_id="session-live",
        policy=SustainedOperationPolicy(
            max_runs=2,
            max_total_steps=64,
            max_duration_seconds=3600,
            retry_backoff_seconds=0,
            continue_after_statuses=(RunStatus.SUCCEEDED,),
            continue_after_reasons=(TerminationReason.OBJECTIVE_VERIFIED,),
        ),
        bundle_factory=bundle_factory,
    )
    assert operation.state.current_run_id == run1

    _wait_until(
        lambda: store.run_row(run1)["status"] == RunStatus.PAUSED.value
        and len(_approval_ids(store, run1)) == 1,
        diagnostic=lambda: {
            "row": store.run_row(run1),
            "approval_ids": len(_approval_ids(store, run1)),
            "events": [
                (event.event_type.value, event.payload.get("summary") or event.payload.get("reason") or "")
                for event in store.events(run1)[-8:]
            ],
            "operation": {
                "status": manager.sustained_operation(operation_id).state.status.value,
                "wait": manager.sustained_operation(operation_id).state.wait.model_dump(mode="json"),
            },
        },
    )
    # Reopen the same durable stores and re-register the test provider bundle as
    # a new process would after its configured provider factory is rehydrated.
    restarted_store = RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3")
    restarted = RuntimeV3RunManager(
        store=restarted_store,
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    restarted._bundle_factories[run1] = bundle_factory
    restarted._operation_bundle_factories[operation_id] = bundle_factory
    store.close()
    store = restarted_store
    manager = restarted

    waiting = manager.tick_sustained_operations()[0]
    assert waiting.state.status is OperationStatus.WAITING
    assert waiting.state.wait.signal == "approval_decided"
    changed_policy = policy.model_copy(
        update={"mutation_mode": LiveMutationMode.AUTHORIZED}
    )
    with pytest.raises(RunIdentityConflict, match="live_context_policy"):
        manager._task_for(
            run1,
            request.model_copy(update={"live_context_policy": changed_policy}),
        )

    first_approval = _approval_ids(store, run1)[0]
    assert manager.decide_approval(run1, first_approval, approved=True).status == "approved"
    phase[1] = 1
    manager.tick_sustained_operations()
    _wait_until(
        lambda: len(_approval_ids(store, run1)) >= 2
        and store.run_row(run1)["status"] == RunStatus.PAUSED.value
    )
    waiting = manager.tick_sustained_operations()[0]
    assert waiting.state.status is OperationStatus.WAITING

    second_approval = _approval_ids(store, run1)[1]
    assert manager.decide_approval(run1, second_approval, approved=True).status == "approved"
    phase[1] = 2
    manager.tick_sustained_operations()
    _wait_until(
        lambda: store.run_row(run1)["status"] == RunStatus.SUCCEEDED.value
    )

    run1_events = store.events(run1)
    assert pending_mutation_ids(run1_events) == set()
    assert {
        RunEventType.MUTATION_STARTED,
        RunEventType.MUTATION_READBACK,
        RunEventType.MUTATION_CLEANED,
    }.issubset({event.event_type for event in run1_events})
    approval_decisions = [
        event
        for event in run1_events
        if event.event_type is RunEventType.APPROVAL_DECIDED
    ]
    assert len(approval_decisions) == 2
    assert {event.payload["source"] for event in approval_decisions} == {"operator"}

    continued = manager.tick_sustained_operations()[0]
    assert continued.runs[-1].run_id == run2
    _wait_until(
        lambda: store.run_row(run2)["status"] == RunStatus.SUCCEEDED.value
    )
    terminal = manager.tick_sustained_operations()[0]
    assert terminal.state.status is OperationStatus.SUCCEEDED
    assert len(terminal.runs) == 2
    run2_task = store.task(run2)
    assert run2_task.live_context_policy == policy
    assert run2_task.metadata["sustained_operation_id"] == operation_id
    assert run2_task.metadata["work_session_id"] == "session-live"
    assert shared_handlers.calls == {
        "fixture.read": 3,
        "fixture.write": 1,
        "fixture.rollback": 1,
    }
    store.close()


def test_live_context_modules_stay_under_mechanical_boundaries() -> None:
    limits = {
        ROOT
        / "packages"
        / "contracts"
        / "netsec_runtime_v3_contracts"
        / "live_context_contracts.py": 180,
        ROOT
        / "packages"
        / "contracts"
        / "netsec_runtime_v3_contracts"
        / "base.py": 40,
        ROOT
        / "services"
        / "agent-framework"
        / "netsec_agent_framework"
        / "runtime_v3"
        / "live_context.py": 500,
        ROOT
        / "services"
        / "api"
        / "netsec_control_plane"
        / "runtime_v3_live_policy.py": 180,
        ROOT
        / "services"
        / "api"
        / "netsec_control_plane"
        / "runtime_v3_engagement_scope.py": 100,
    }
    for path, limit in limits.items():
        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) <= limit, (
            f"{path.name} regrew to {len(lines)} lines; keep live-context policy "
            "in a focused module"
        )
