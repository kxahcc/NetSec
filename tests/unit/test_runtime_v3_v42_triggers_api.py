from __future__ import annotations

import sys
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore  # noqa: E402
from netsec_control_plane.runtime_v3_trigger_models import (  # noqa: E402
    TriggerDispatchRecord,
    TriggerDispatchStatus,
)
from netsec_runtime_v3_contracts import RunEventType, TaskSpec  # noqa: E402
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


PROJECT_ID = "proj-v42-trigger"


def _client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setenv("NETSEC_ADMIN_PASSWORD", "AdminPass123!")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    settings = runtime_v3_settings(tmp_path, auth_enabled=False)
    return TestClient(create_app(model_config_store=model_store, settings=settings))


def _project_and_work_item(
    client: TestClient,
    *,
    project_id: str = PROJECT_ID,
    delivery_mode: str = "report",
):
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": project_id,
            "title": "V4.2 trigger project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
            "assessment_focus": ["attack_surface"],
        },
    )
    assert created.status_code == 201, created.text
    return _create_work_item(client, project_id, delivery_mode=delivery_mode)


def _create_work_item(
    client: TestClient,
    project_id: str,
    *,
    delivery_mode: str = "report",
):
    templates = client.get(
        "/runtime-v3/assessment-templates",
        params={"project_id": project_id},
    )
    assert templates.status_code == 200, templates.text
    template = next(
        item for item in templates.json() if item["template_id"] == "attack_surface_baseline"
    )
    delivery = dict(template["default_delivery_contract"])
    delivery["verification_mode"] = delivery_mode
    if delivery_mode == "repair":
        delivery["task_type"] = "repair"
        delivery["capability_packs"] = ["repair"]
        agent_profile_id = "runtime-v3-repair-agent"
    else:
        agent_profile_id = "runtime-v3-recon-agent"
    item = client.post(
        f"/runtime-v3/projects/{project_id}/work-items",
        json={
            "title": "Triggered attack surface baseline",
            "objective": "Run authorized baseline from a trigger.",
            "assessment_focus": ["attack_surface"],
            "coverage_blueprint_refs": ["attack_surface.v1"],
            "origin": "manual",
            "agent_profile_id": agent_profile_id,
            "delivery_contract": delivery,
            "resource_scope_targets": ["example.test"],
            "metadata": {},
        },
    )
    assert item.status_code == 201, item.text
    return item.json()["item"]["work_item_id"]


def _create_rule(
    client: TestClient,
    project_id: str,
    work_item_id: str,
    *,
    condition_kind: str = "manual",
    interval_seconds: int | None = None,
    cooldown_seconds: int = 0,
    requires_confirmation: bool = False,
    event_type: str = "",
    budget_tokens: int = 0,
    max_total_runs: int = 10,
    max_runs_per_day: int = 4,
) -> dict:
    payload: dict[str, object] = {
        "project_id": project_id,
        "work_item_id": work_item_id,
        "condition_kind": condition_kind,
        "interval_seconds": interval_seconds,
        "event_type": event_type,
        "cooldown_seconds": cooldown_seconds,
        "max_runs_per_day": max_runs_per_day,
        "max_total_runs": max_total_runs,
        "budget_tokens": budget_tokens,
        "requires_confirmation": requires_confirmation,
        "enabled": True,
        "metadata": {},
    }
    response = client.post(
        f"/runtime-v3/projects/{project_id}/trigger-rules",
        json=payload,
    )
    assert response.status_code == 201, response.text
    return response.json()["rule"]


def _allow_admission(client: TestClient, monkeypatch) -> None:
    surface = client.app.state.runtime_v3_product_surface
    monkeypatch.setattr(
        surface.product_service.admission_service,
        "snapshot",
        lambda **_kwargs: {
            "can_start": True,
            "blocked_scope": "",
            "remaining_run_slots": 8,
        },
    )


def _append_runtime_event(surface, project_id: str, run_id: str, event_type: RunEventType, payload: dict) -> None:
    store = surface.product_service.runtime_store
    store.create_run(
        run_id,
        TaskSpec(
            task_id=f"task-{run_id}",
            objective="Trigger fixture run.",
            task_type="recon",
            target="example.test",
            metadata={
                "project_id": project_id,
                "work_session_id": "ws-v42-event-source",
                "work_session_version": 1,
            },
        ),
    )
    surface.product_service.product_store.sync_run_links(store)
    store.append_event(run_id, RunEventType.RUN_STARTED, {})
    store.append_event(run_id, event_type, payload)


def test_trigger_rule_enqueue_is_idempotent_and_dispatches_standard_run(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    work_item_id = _project_and_work_item(client)
    created = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "manual",
            "cooldown_seconds": 300,
            "max_runs_per_day": 2,
            "max_total_runs": 4,
            "budget_tokens": 0,
            "requires_confirmation": False,
            "enabled": True,
            "metadata": {},
        },
    )
    assert created.status_code == 201, created.text
    rule = created.json()
    assert rule["rule"]["enabled"] is True
    rule_id = rule["rule"]["rule_id"]

    first = client.post(
        f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
        json={
            "idempotency_key": "manual-k1",
            "reason": "operator requested baseline",
        },
    )
    assert first.status_code == 202, first.text
    dispatch = first.json()["dispatch"]
    assert dispatch["status"] == "queued"
    duplicate = client.post(
        f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
        json={"idempotency_key": "manual-k1", "reason": "retry"},
    )
    assert duplicate.status_code == 202
    assert duplicate.json()["dispatch"]["dispatch_id"] == dispatch["dispatch_id"]

    batch = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-dispatches:dispatch"
    )
    assert batch.status_code == 200, batch.text
    payload = batch.json()
    blocked = payload["dispatches"][0]["dispatch"]
    assert payload["launched"] == 1, {
        "status": blocked["status"],
        "error_code": blocked["error_code"],
        "error_message": blocked["error_message"],
        "blocked_scope": blocked["blocked_scope"],
    }
    launched = payload["dispatches"][0]["dispatch"]
    assert launched["status"] == "running"
    assert launched["run_id"].startswith("v3-")
    audit_types = {
        item["event_type"] for item in payload["dispatches"][0]["audit"]
    }
    assert {"dispatch_enqueued", "dispatch_started"} <= audit_types

    cooled = client.post(
        f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
        json={"idempotency_key": "manual-k2", "reason": "respect cooldown"},
    )
    assert cooled.status_code == 202, cooled.text
    assert cooled.json()["dispatch"]["status"] == "blocked"
    assert cooled.json()["dispatch"]["error_code"] == "cooldown_active"


def test_automatic_trigger_rejects_write_capable_delivery(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client, delivery_mode="repair")
    created = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "time",
            "interval_seconds": 60,
            "cooldown_seconds": 300,
            "max_runs_per_day": 2,
            "max_total_runs": 4,
            "requires_confirmation": False,
            "enabled": True,
            "metadata": {},
        },
    )
    assert created.status_code == 400
    assert "report or trace delivery" in created.text


def test_trigger_rule_archive_cancels_queued_dispatches(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    created = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "manual",
            "cooldown_seconds": 0,
            "requires_confirmation": False,
            "enabled": True,
            "metadata": {},
        },
    )
    rule_id = created.json()["rule"]["rule_id"]
    queued = client.post(
        f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
        json={"idempotency_key": "archive-me"},
    ).json()["dispatch"]
    archived = client.delete(f"/runtime-v3/trigger-rules/{rule_id}")
    assert archived.status_code == 200, archived.text
    assert archived.json()["archived_at"] is not None
    dispatches = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-dispatches",
        params={"rule_id": rule_id},
    )
    assert dispatches.status_code == 200
    row = next(
        item for item in dispatches.json()
        if item["dispatch"]["dispatch_id"] == queued["dispatch_id"]
    )
    assert row["dispatch"]["status"] == "cancelled"


def test_queued_dispatch_cancel_is_idempotent_and_audited(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rule = _create_rule(client, PROJECT_ID, work_item_id)
    queued = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "cancel-queued"},
    ).json()["dispatch"]
    cancelled = client.post(
        f"/runtime-v3/trigger-dispatches/{queued['dispatch_id']}:cancel",
        json={"reason": "operator cancelled"},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["dispatch"]["status"] == "cancelled"
    again = client.post(
        f"/runtime-v3/trigger-dispatches/{queued['dispatch_id']}:cancel",
        json={"reason": "retry"},
    )
    assert again.status_code == 200, again.text
    assert again.json()["dispatch"]["status"] == "cancelled"
    assert any(
        event["event_type"] == "dispatch_cancelled"
        for event in cancelled.json()["audit"]
    )


def test_trigger_rule_update_controls_enabled_state_and_automatic_safety(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    created = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "time",
            "interval_seconds": 120,
            "enabled": False,
            "metadata": {},
        },
    )
    assert created.status_code == 201, created.text
    rule_id = created.json()["rule"]["rule_id"]
    enabled = client.patch(
        f"/runtime-v3/trigger-rules/{rule_id}",
        json={"enabled": True, "reason": "enable scheduled report"},
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["rule"]["enabled"] is True
    assert enabled.json()["next_run_at"] is not None
    disabled = client.patch(
        f"/runtime-v3/trigger-rules/{rule_id}",
        json={"enabled": False, "reason": "pause schedule"},
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["next_run_at"] is None

    write_item_id = _create_work_item(client, PROJECT_ID, delivery_mode="repair")
    unsafe = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": write_item_id,
            "condition_kind": "time",
            "interval_seconds": 120,
            "enabled": False,
            "metadata": {},
        },
    )
    assert unsafe.status_code == 201, unsafe.text
    rejected = client.patch(
        f"/runtime-v3/trigger-rules/{unsafe.json()['rule']['rule_id']}",
        json={"enabled": True, "reason": "attempt automatic write"},
    )
    assert rejected.status_code == 400, rejected.text
    assert "report or trace delivery" in rejected.text


def test_template_trigger_materializes_standard_trigger_work_item(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    created_project = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": PROJECT_ID,
            "title": "V4.2 template trigger project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
            "assessment_focus": ["attack_surface"],
        },
    )
    assert created_project.status_code == 201, created_project.text
    created_rule = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "template_id": "attack_surface_baseline",
            "condition_kind": "manual",
            "cooldown_seconds": 0,
            "requires_confirmation": False,
            "enabled": True,
            "metadata": {"work_item_title": "Triggered baseline"},
        },
    )
    assert created_rule.status_code == 201, created_rule.text
    rule_id = created_rule.json()["rule"]["rule_id"]
    enqueued = client.post(
        f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
        json={"idempotency_key": "template-run"},
    )
    assert enqueued.status_code == 202, enqueued.text
    surface = client.app.state.runtime_v3_product_surface
    batch = surface.trigger_service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
    )
    assert batch.launched == 1
    dispatch = batch.dispatches[0].dispatch
    assert dispatch.status is TriggerDispatchStatus.RUNNING
    assert dispatch.work_item_id.startswith("wi-trigger-trgdisp-")
    work_items = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/work-items"
    ).json()
    materialized = next(
        item for item in work_items
        if item["item"]["work_item_id"] == dispatch.work_item_id
    )
    assert materialized["item"]["origin"] == "trigger"
    assert materialized["item"]["title"] == "Triggered baseline"


def test_running_dispatch_cancel_retains_target_lock_until_run_terminal(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    work_item_id = _project_and_work_item(client, delivery_mode="repair")
    rule = _create_rule(client, PROJECT_ID, work_item_id)
    queued = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "cancel-running"},
    ).json()["dispatch"]
    surface = client.app.state.runtime_v3_product_surface
    service = surface.trigger_service
    store = service.product_store
    runtime_store = service.runtime_store
    started_at = datetime.now(timezone.utc)
    batch = service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
        now=started_at,
    )
    assert batch.launched == 1
    running = store.get_trigger_dispatch(queued["dispatch_id"])
    original_run_row = runtime_store.run_row
    run_state = {"status": "running", "terminal_reason": ""}
    monkeypatch.setattr(
        runtime_store,
        "run_row",
        lambda run_id: (
            dict(run_state)
            if run_id == running.run_id
            else original_run_row(run_id)
        ),
    )
    cancellations: list[tuple[str, str]] = []
    monkeypatch.setattr(
        service,
        "cancel_run",
        lambda run_id, reason: cancellations.append((run_id, reason)),
    )

    requested = client.post(
        f"/runtime-v3/trigger-dispatches/{running.dispatch_id}:cancel",
        json={"reason": "operator stop"},
    )
    assert requested.status_code == 200, requested.text
    pending = requested.json()["dispatch"]
    assert pending["status"] == "running"
    assert pending["metadata"]["cancel_requested"] is True
    assert cancellations == [(running.run_id, "operator stop")]
    assert store.acquire_target_locks(
        project_id=PROJECT_ID,
        dispatch_id="trgdisp-competing",
        run_id="",
        target_keys=("example.test",),
        now=started_at + timedelta(seconds=1),
        expires_at=started_at + timedelta(seconds=20),
    ) is False

    run_state.update({"status": "cancelled", "terminal_reason": "operator stop"})
    reconciled = service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
        now=started_at + timedelta(seconds=2),
    )
    assert reconciled.reconciled == 1
    assert store.get_trigger_dispatch(running.dispatch_id).status is TriggerDispatchStatus.CANCELLED
    assert store.acquire_target_locks(
        project_id=PROJECT_ID,
        dispatch_id="trgdisp-competing",
        run_id="",
        target_keys=("example.test",),
        now=started_at + timedelta(seconds=3),
        expires_at=started_at + timedelta(seconds=20),
    ) is True


def test_cancel_racing_with_launch_keeps_run_tracked_and_lock_retained(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    work_item_id = _project_and_work_item(client, delivery_mode="repair")
    rule = _create_rule(client, PROJECT_ID, work_item_id)
    queued = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "cancel-launch-race"},
    ).json()["dispatch"]
    surface = client.app.state.runtime_v3_product_surface
    service = surface.trigger_service
    store = service.product_store
    started_at = datetime.now(timezone.utc)
    original_launch = service.assessment_service.launch_work_item
    cancellations: list[tuple[str, str]] = []

    def racing_launch(*args, **kwargs):
        launched = original_launch(*args, **kwargs)
        current = store.get_trigger_dispatch(queued["dispatch_id"])
        store.update_trigger_dispatch(
            current.model_copy(
                update={
                    "status": TriggerDispatchStatus.CANCELLED,
                    "error_code": "cancelled",
                    "error_message": "operator cancelled during launch",
                    "updated_at": started_at,
                    "revision": current.revision + 1,
                }
            ),
            expected_revision=current.revision,
        )
        return launched

    monkeypatch.setattr(
        service.assessment_service,
        "launch_work_item",
        racing_launch,
    )
    monkeypatch.setattr(
        service,
        "cancel_run",
        lambda run_id, reason: cancellations.append((run_id, reason)),
    )
    batch = service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
        now=started_at,
    )
    assert batch.launched == 1
    tracked = store.get_trigger_dispatch(queued["dispatch_id"])
    assert tracked.status is TriggerDispatchStatus.RUNNING
    assert tracked.run_id
    assert tracked.metadata["cancel_requested"] is True
    assert cancellations == [
        (tracked.run_id, "trigger dispatch cancelled during launch")
    ]
    assert store.get_trigger_rule(rule["rule_id"]).run_count_total == 1
    assert store.acquire_target_locks(
        project_id=PROJECT_ID,
        dispatch_id="trgdisp-competing",
        run_id="",
        target_keys=("example.test",),
        now=started_at + timedelta(seconds=1),
        expires_at=started_at + timedelta(seconds=20),
    ) is False


def test_trigger_api_rejects_direct_execution_metadata(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rejected = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "manual",
            "enabled": False,
            "metadata": {"tool_sequence": ["shell", "python"]},
        },
    )
    assert rejected.status_code == 422, rejected.text


def test_product_schema_migrates_additively_from_v5_to_current(
    tmp_path: Path,
) -> None:
    path = tmp_path / "product.sqlite"
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE runtime_v3_product_schema (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    connection.execute(
        "INSERT INTO runtime_v3_product_schema (key, value) VALUES ('schema_version', ?)",
        ("netsec.runtime_v3_product_schema/5",),
    )
    connection.commit()
    connection.close()
    store = RuntimeV3ProductStore(path)
    assert store.schema_version() == "netsec.runtime_v3_product_schema/11"
    connection = sqlite3.connect(path)
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    connection.close()
    assert {
        "runtime_v3_trigger_rules",
        "runtime_v3_trigger_dispatches",
        "runtime_v3_trigger_audit",
        "runtime_v3_target_locks",
    } <= tables


def test_trigger_queue_is_fair_across_projects(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    first_item = _project_and_work_item(client, project_id="proj-v42-a")
    second_item = _project_and_work_item(client, project_id="proj-v42-b")
    _allow_admission(client, monkeypatch)
    first_rule = _create_rule(client, "proj-v42-a", first_item)
    second_rule = _create_rule(client, "proj-v42-b", second_item)
    for rule, key in ((first_rule, "a-1"), (second_rule, "b-1")):
        response = client.post(
            f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
            json={"idempotency_key": key},
        )
        assert response.status_code == 202, response.text

    surface = client.app.state.runtime_v3_product_surface
    batch = surface.trigger_service.dispatch_batch(max_batch=2)
    assert batch.launched == 2
    assert {item.dispatch.project_id for item in batch.dispatches} == {
        "proj-v42-a",
        "proj-v42-b",
    }


def test_dispatch_candidate_query_does_not_starve_small_project(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    store = (
        client.app.state.runtime_v3_product_surface
        .product_service
        .product_store
    )
    base = datetime.now(timezone.utc)
    for index in range(4):
        store.insert_trigger_dispatch(
            TriggerDispatchRecord(
                dispatch_id=f"fair-a-{index}",
                rule_id="rule-a",
                project_id="proj-fair-a",
                work_item_id="wi-a",
                status=TriggerDispatchStatus.QUEUED,
                queued_at=base + timedelta(seconds=index),
                not_before=base + timedelta(seconds=index),
            )
        )
    store.insert_trigger_dispatch(
        TriggerDispatchRecord(
            dispatch_id="fair-b-0",
            rule_id="rule-b",
            project_id="proj-fair-b",
            work_item_id="wi-b",
            status=TriggerDispatchStatus.QUEUED,
            queued_at=base + timedelta(seconds=20),
            not_before=base + timedelta(seconds=20),
        )
    )
    candidates = store.list_dispatchable_trigger_dispatches(
        base + timedelta(seconds=30),
        limit=3,
    )
    assert {item.project_id for item in candidates} == {
        "proj-fair-a",
        "proj-fair-b",
    }


def test_automatic_trigger_waits_for_operator_confirmation(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rule = _create_rule(
        client,
        PROJECT_ID,
        work_item_id,
        condition_kind="time",
        interval_seconds=60,
        cooldown_seconds=300,
        requires_confirmation=True,
    )
    surface = client.app.state.runtime_v3_product_surface
    store = surface.trigger_service.product_store
    current = store.get_trigger_rule(rule["rule_id"])
    due = datetime.now(timezone.utc) - timedelta(seconds=1)
    store.update_trigger_rule(
        current.model_copy(
            update={"next_run_at": due, "revision": current.revision + 1}
        ),
        expected_revision=current.revision,
    )
    surface.trigger_service.dispatch_batch(project_id=PROJECT_ID, max_batch=2)
    rows = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-dispatches"
    ).json()
    waiting = next(
        item for item in rows
        if item["dispatch"]["error_code"] == "confirmation_required"
    )
    assert waiting["dispatch"]["status"] == "blocked"
    dispatch_id = waiting["dispatch"]["dispatch_id"]
    confirmed = client.post(
        f"/runtime-v3/trigger-dispatches/{dispatch_id}:confirm"
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["dispatch"]["status"] == "queued"
    confirmed_rules = client.get(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules"
    ).json()
    confirmed_rule = next(
        item for item in confirmed_rules
        if item["rule"]["rule_id"] == rule["rule_id"]
    )
    assert confirmed_rule["last_enqueued_at"] is not None
    batch = surface.trigger_service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
    )
    assert batch.launched == 1


def test_automatic_rule_honors_selected_stop_condition(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    created = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "time",
            "interval_seconds": 60,
            "cooldown_seconds": 0,
            "max_runs_per_day": 10,
            "max_total_runs": 1,
            "requires_confirmation": False,
            "stop_condition": "total_run_limit",
            "enabled": True,
            "metadata": {},
        },
    )
    assert created.status_code == 201, created.text
    rule_id = created.json()["rule"]["rule_id"]
    surface = client.app.state.runtime_v3_product_surface
    store = surface.trigger_service.product_store
    current = store.get_trigger_rule(rule_id)
    store.update_trigger_rule(
        current.model_copy(
            update={
                "run_count_total": 1,
                "next_run_at": datetime.now(timezone.utc) - timedelta(seconds=1),
                "revision": current.revision + 1,
            }
        ),
        expected_revision=current.revision,
    )
    surface.trigger_service.dispatch_batch(project_id=PROJECT_ID, max_batch=2)
    stopped = store.get_trigger_rule(rule_id)
    assert stopped.definition.enabled is False
    assert stopped.next_run_at is None
    audits = store.list_trigger_audit(rule_id=rule_id, limit=20)
    assert any(event.event_type == "rule_stopped" for event in audits)


def test_same_target_write_lock_blocks_parallel_write_capable_dispatch(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    first_item = _project_and_work_item(client, delivery_mode="repair")
    second_item = _create_work_item(client, PROJECT_ID, delivery_mode="repair")
    first_rule = _create_rule(client, PROJECT_ID, first_item)
    second_rule = _create_rule(client, PROJECT_ID, second_item)
    for rule, key in ((first_rule, "write-a"), (second_rule, "write-b")):
        response = client.post(
            f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
            json={"idempotency_key": key},
        )
        assert response.status_code == 202, response.text
    surface = client.app.state.runtime_v3_product_surface
    batch = surface.trigger_service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
    )
    assert batch.launched == 1
    assert batch.blocked == 1
    blocked = next(
        item for item in batch.dispatches
        if item.dispatch.status.value == "blocked"
    )
    assert blocked.dispatch.error_code == "target_locked"


def test_event_trigger_matches_new_runtime_event(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rule = _create_rule(
        client,
        PROJECT_ID,
        work_item_id,
        condition_kind="event",
        event_type="run.finished",
    )
    surface = client.app.state.runtime_v3_product_surface
    _append_runtime_event(
        surface,
        PROJECT_ID,
        "run-v42-event-source",
        RunEventType.RUN_FINISHED,
        {"status": "succeeded", "reason": "objective_verified"},
    )
    batch = surface.trigger_service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
    )
    assert batch.launched == 1
    dispatch = next(
        item.dispatch for item in batch.dispatches
        if item.dispatch.rule_id == rule["rule_id"]
    )
    assert dispatch.reason.startswith("event trigger")
    assert dispatch.metadata["source_run_id"] == "run-v42-event-source"


def test_trigger_budget_and_limits_block_new_dispatch(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rule = _create_rule(
        client,
        PROJECT_ID,
        work_item_id,
        budget_tokens=100,
        max_total_runs=5,
    )
    surface = client.app.state.runtime_v3_product_surface
    store = surface.product_service.product_store
    _append_runtime_event(
        surface,
        PROJECT_ID,
        "run-v42-budget-source",
        RunEventType.MODEL_DECISION,
        {
            "step": 0,
            "action_id": "a-1",
            "action": {"kind": "finish", "finish_reason": "done"},
            "model_invocation": True,
            "usage": {
                "provider": "fixture",
                "model": "fixture-model",
                "prompt_tokens": 200,
                "cache_telemetry_reported": False,
            },
        },
    )
    store.insert_trigger_dispatch(
        TriggerDispatchRecord(
            dispatch_id="trgdisp-budget-history",
            rule_id=rule["rule_id"],
            project_id=PROJECT_ID,
            work_item_id=work_item_id,
            status=TriggerDispatchStatus.SUCCEEDED,
            run_id="run-v42-budget-source",
            idempotency_key="history",
        )
    )
    response = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "over-budget"},
    )
    assert response.status_code == 202, response.text
    assert response.json()["dispatch"]["status"] == "blocked"
    assert response.json()["dispatch"]["error_code"] == "budget_exhausted"


def test_trigger_dispatch_lease_fences_duplicate_claimers(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rule = _create_rule(client, PROJECT_ID, work_item_id)
    queued = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "lease-me"},
    ).json()["dispatch"]
    store = (
        client.app.state.runtime_v3_product_surface
        .product_service
        .product_store
    )
    now = datetime.now(timezone.utc)
    first = store.claim_trigger_dispatch(
        queued["dispatch_id"],
        owner_id="scheduler-a",
        lease_expires_at=now + timedelta(seconds=60),
        now=now,
    )
    assert first is not None
    assert store.claim_trigger_dispatch(
        queued["dispatch_id"],
        owner_id="scheduler-b",
        lease_expires_at=now + timedelta(seconds=120),
        now=now,
    ) is None
    takeover = store.claim_trigger_dispatch(
        queued["dispatch_id"],
        owner_id="scheduler-b",
        lease_expires_at=now + timedelta(seconds=180),
        now=now + timedelta(seconds=61),
    )
    assert takeover is not None
    assert takeover.lease_owner == "scheduler-b"


def test_running_write_dispatch_renews_target_lock_until_terminal(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _allow_admission(client, monkeypatch)
    work_item_id = _project_and_work_item(client, delivery_mode="repair")
    rule = _create_rule(client, PROJECT_ID, work_item_id, cooldown_seconds=0)
    queued = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "renew-lock"},
    ).json()["dispatch"]
    surface = client.app.state.runtime_v3_product_surface
    service = surface.trigger_service
    store = service.product_store
    runtime_store = service.runtime_store
    started_at = datetime.now(timezone.utc)

    batch = service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
        now=started_at,
    )
    assert batch.launched == 1
    running = store.get_trigger_dispatch(queued["dispatch_id"])
    assert running.status is TriggerDispatchStatus.RUNNING
    original_run_row = runtime_store.run_row
    run_state = {"status": "running", "terminal_reason": ""}
    monkeypatch.setattr(
        runtime_store,
        "run_row",
        lambda run_id: (
            dict(run_state)
            if run_id == running.run_id
            else original_run_row(run_id)
        ),
    )

    service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
        now=started_at + timedelta(seconds=590),
    )
    assert store.acquire_target_locks(
        project_id=PROJECT_ID,
        dispatch_id="trgdisp-competing",
        run_id="",
        target_keys=("example.test",),
        now=started_at + timedelta(seconds=601),
        expires_at=started_at + timedelta(seconds=700),
    ) is False

    run_state.update({"status": "succeeded", "terminal_reason": "objective_verified"})
    reconciled = service.dispatch_batch(
        project_id=PROJECT_ID,
        max_batch=2,
        now=started_at + timedelta(seconds=605),
    )
    assert reconciled.reconciled == 1
    finished = store.get_trigger_dispatch(running.dispatch_id)
    assert finished.status is TriggerDispatchStatus.SUCCEEDED
    assert store.acquire_target_locks(
        project_id=PROJECT_ID,
        dispatch_id="trgdisp-competing",
        run_id="",
        target_keys=("example.test",),
        now=started_at + timedelta(seconds=606),
        expires_at=started_at + timedelta(seconds=700),
    ) is True


def test_trigger_daily_and_total_limits_are_visible_as_blocked(tmp_path: Path, monkeypatch) -> None:
    client = _client(tmp_path, monkeypatch)
    work_item_id = _project_and_work_item(client)
    rule = _create_rule(
        client,
        PROJECT_ID,
        work_item_id,
        max_runs_per_day=1,
        max_total_runs=5,
    )
    store = (
        client.app.state.runtime_v3_product_surface
        .product_service
        .product_store
    )
    today = datetime.now(timezone.utc).date().isoformat()
    current = store.get_trigger_rule(rule["rule_id"])
    store.update_trigger_rule(
        current.model_copy(
            update={
                "run_count_day": 1,
                "run_day_key": today,
                "revision": current.revision + 1,
            }
        ),
        expected_revision=current.revision,
    )
    daily = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "daily-block"},
    )
    assert daily.status_code == 202
    assert daily.json()["dispatch"]["error_code"] == "daily_limit_exceeded"

    current = store.get_trigger_rule(rule["rule_id"])
    store.update_trigger_rule(
        current.model_copy(
            update={
                "definition": current.definition.model_copy(
                    update={"max_runs_per_day": 10}
                ),
                "run_count_total": 5,
                "revision": current.revision + 1,
            }
        ),
        expected_revision=current.revision,
    )
    total = client.post(
        f"/runtime-v3/trigger-rules/{rule['rule_id']}:enqueue",
        json={"idempotency_key": "total-block"},
    )
    assert total.status_code == 202
    assert total.json()["dispatch"]["error_code"] == "total_limit_exceeded"
