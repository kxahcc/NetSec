from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore, TaskBoardStore  # noqa: E402
from agent.kernel.execution_budget import (  # noqa: E402
    ExecutionBudgetLedger,
    ExecutionBudgetLimits,
)
from netsec_control_plane.route_runtime_v3 import (  # noqa: E402
    create_runtime_v3_router,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    TASK_SOLVING_SCHEMA_VERSION,
    CreateTaskGoal,
    EffectClass,
    LeaseTaskIntent,
    OutcomeContract,
    OutcomeKind,
    ProposeTaskIntent,
    RunEventType,
    TaskBudget,
    TaskSpec,
)


TARGET = "http://task-board-api.test"
RUN_ID = "run-task-board-api"


def _task(*, enabled: bool) -> TaskSpec:
    return TaskSpec(
        task_id="task-board-api",
        objective="Exercise the additive TaskBoard read and control API.",
        task_type="general",
        target=TARGET,
        resource_scope_targets=(TARGET,),
        outcome_contract=OutcomeContract(
            outcome_id="task-board-api-outcome",
            kind=OutcomeKind.OBJECTIVE,
        ),
        metadata={
            "task_solving": {
                "schema_version": TASK_SOLVING_SCHEMA_VERSION,
                "enabled": enabled,
            }
        },
    )


def _store(tmp_path: Path, *, enabled: bool) -> RuntimeV3SQLiteStore:
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    store.create_run(RUN_ID, _task(enabled=enabled))
    store.append_event(
        RUN_ID,
        RunEventType.RUN_STARTED,
        {"status": "running"},
        idempotency_key="api-run-started",
    )
    store.acquire_lease(RUN_ID, "api-test-owner", ttl_seconds=300)
    if enabled:
        ledger = ExecutionBudgetLedger(
            run_limits=ExecutionBudgetLimits(
                max_cost_usd=1.0,
                max_total_tokens=1000,
                max_uncached_tokens=800,
                max_tool_calls=10,
            ),
            root_instance_id="api-root",
        )
        board = TaskBoardStore(store, budget_ledger=ledger)
        board.apply(
            RUN_ID,
            CreateTaskGoal(
                goal_id="goal-api",
                title="API goal",
                description="Project a readable task-solving state.",
                scope_targets=(TARGET,),
                acceptance_conditions=("fixture objective verified",),
            ),
            actor="planner",
        )
        board.apply(
            RUN_ID,
            ProposeTaskIntent(
                intent_id="intent-api",
                goal_id="goal-api",
                title="Inspect the API-visible direction",
                hypothesis="This direction should be readable and controllable.",
                target=TARGET,
                target_generation=1,
                effect_class=EffectClass.READ_ONLY,
                prerequisites=(),
                depends_on_intent_ids=(),
                requested_budget=TaskBudget(cost_usd=0.1),
                priority=50,
            ),
            actor="planner",
        )
        board.apply(
            RUN_ID,
            LeaseTaskIntent(
                intent_id="intent-api",
                worker_instance_id="worker-api-internal",
            ),
            actor="dispatcher",
        )
    return store


def _client(store: RuntimeV3SQLiteStore) -> TestClient:
    app = FastAPI()
    app.include_router(create_runtime_v3_router(store))
    return TestClient(app)


def test_task_board_view_is_readable_and_hides_internal_hashes(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path, enabled=True)
    client = _client(store)

    response = client.get(f"/runtime-v3/runs/{RUN_ID}/task-board")

    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is True
    assert body["overview"]["intent_count"] == 1
    assert body["overview"]["active_worker_count"] == 1
    assert body["intents"][0]["title"] == "Inspect the API-visible direction"
    assert body["workers"][0]["slot"] == 1
    assert body["workers"][0]["status"] == "active"
    assert "fingerprint" not in response.text
    assert "trace_sha256" not in response.text
    assert "worker_instance_id" not in response.text
    assert "worker-api-internal" not in response.text
    assert "fencing_token" not in response.text


def test_task_board_steer_and_intent_cancel_are_operator_controls(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path, enabled=True)
    client = _client(store)

    steer = client.post(
        f"/runtime-v3/runs/{RUN_ID}/task-board/steer",
        json={
            "message": "Confirm the response with a read-only check.",
            "scope": "run",
            "request_id": "steer-request-1",
        },
    )
    duplicate = client.post(
        f"/runtime-v3/runs/{RUN_ID}/task-board/steer",
        json={
            "message": "Confirm the response with a read-only check.",
            "scope": "run",
            "request_id": "steer-request-1",
        },
    )
    conflict = client.post(
        f"/runtime-v3/runs/{RUN_ID}/task-board/steer",
        json={
            "message": "A conflicting operator instruction.",
            "scope": "run",
            "request_id": "steer-request-1",
        },
    )
    cancelled = client.post(
        f"/runtime-v3/runs/{RUN_ID}/task-board/intents/intent-api:cancel",
        json={"reason": "operator cancellation"},
    )

    assert steer.status_code == 200
    assert duplicate.status_code == 200
    assert conflict.status_code == 409
    assert cancelled.status_code == 200
    snapshot = TaskBoardStore(store).snapshot(RUN_ID)
    assert snapshot.hints[0].message.startswith("Confirm the response")
    assert snapshot.intents[0].status.value == "cancelled"
    assert all(not lease.is_active for lease in snapshot.leases)


def test_task_board_api_is_additive_when_feature_flag_is_off(
    tmp_path: Path,
) -> None:
    store = _store(tmp_path, enabled=False)
    client = _client(store)

    view = client.get(f"/runtime-v3/runs/{RUN_ID}/task-board")
    steer = client.post(
        f"/runtime-v3/runs/{RUN_ID}/task-board/steer",
        json={"message": "Disabled task solving must reject steering."},
    )

    assert view.status_code == 200
    assert view.json() == {
        "schema_version": "netsec.runtime_v3_task_board_view/1",
        "run_id": RUN_ID,
        "enabled": False,
    }
    assert steer.status_code == 409
