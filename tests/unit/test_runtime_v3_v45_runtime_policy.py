from __future__ import annotations

import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.runtime import EvidenceLedger, InMemoryApprovalGate  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3ExecutionBundle,
    RuntimeV3RunRequest,
)
from netsec_control_plane.runtime_v3_host_resources import (  # noqa: E402
    HostResourceSnapshot,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_runtime_policy_models import (  # noqa: E402
    AdmissionPolicy,
    NotificationPolicy,
    RuntimePolicyDocument,
    TriggerQuotaPolicy,
)
from netsec_control_plane.runtime_v3_trigger_models import (  # noqa: E402
    TriggerDispatchRecord,
    TriggerDispatchStatus,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_client  # noqa: E402


PROJECT_ID = "proj-v45-policy"


class EmptyTools:
    def capabilities_for_task(self, task):
        del task
        return ()


class FinishModel:
    def decide(self, context, capabilities):
        del context, capabilities
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


def _run_bundle() -> RuntimeV3ExecutionBundle:
    return RuntimeV3ExecutionBundle(
        model=FinishModel(),
        tools=EmptyTools(),
        capabilities=(),
        verifier=None,
        judge=None,
        evidence_ledger=EvidenceLedger(),
        approval_gate=InMemoryApprovalGate(),
    )


def _run_terminal(surface, run_id: str, project_id: str = PROJECT_ID) -> None:
    request = RuntimeV3RunRequest(
        project_id=project_id,
        objective="Terminal notification fixture.",
        target="",
        task_type="general",
        metadata={"project_id": project_id},
        max_steps=2,
    )
    outcome = surface.manager.run_sync(
        request,
        run_id=run_id,
        bundle_factory=lambda _task, _request: _run_bundle(),
    )
    assert outcome.status.value == "partial"


def _project_and_rule(client) -> tuple[str, str]:
    created = client.post(
        "/runtime-v3/projects",
        json={
            "project_id": PROJECT_ID,
            "title": "V4.5 policy project",
            "targets": ["example.test"],
            "risk_mode": "manual_review",
            "assessment_focus": ["attack_surface"],
        },
    )
    assert created.status_code == 201, created.text
    template = next(
        item
        for item in client.get(
            "/runtime-v3/assessment-templates",
            params={"project_id": PROJECT_ID},
        ).json()
        if item["template_id"] == "attack_surface_baseline"
    )
    delivery = dict(template["default_delivery_contract"])
    delivery["verification_mode"] = "report"
    item = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/work-items",
        json={
            "title": "Trigger policy fixture",
            "objective": "Run an authorized baseline from a trigger.",
            "assessment_focus": ["attack_surface"],
            "coverage_blueprint_refs": ["attack_surface.v1"],
            "origin": "manual",
            "agent_profile_id": "runtime-v3-recon-agent",
            "delivery_contract": delivery,
            "resource_scope_targets": ["example.test"],
            "metadata": {},
        },
    )
    assert item.status_code == 201, item.text
    work_item_id = item.json()["item"]["work_item_id"]
    rule = client.post(
        f"/runtime-v3/projects/{PROJECT_ID}/trigger-rules",
        json={
            "project_id": PROJECT_ID,
            "work_item_id": work_item_id,
            "condition_kind": "manual",
            "cooldown_seconds": 0,
            "max_runs_per_day": 10,
            "max_total_runs": 20,
            "budget_tokens": 0,
            "requires_confirmation": False,
            "enabled": True,
            "metadata": {},
        },
    )
    assert rule.status_code == 201, rule.text
    return work_item_id, rule.json()["rule"]["rule_id"]


def test_product_schema_v7_adds_policy_and_notification_tables(tmp_path: Path) -> None:
    path = tmp_path / "product.sqlite"
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE runtime_v3_product_schema (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    connection.execute(
        "INSERT INTO runtime_v3_product_schema (key, value) VALUES ('schema_version', ?)",
        ("netsec.runtime_v3_product_schema/6",),
    )
    connection.commit()
    connection.close()

    store = RuntimeV3ProductStore(path)
    assert store.schema_version() == "netsec.runtime_v3_product_schema/10"
    with sqlite3.connect(path) as check:
        tables = {
            row[0]
            for row in check.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert {
        "runtime_v3_runtime_policy",
        "runtime_v3_runtime_policy_audit",
        "runtime_v3_notifications",
    } <= tables


def test_runtime_policy_write_rolls_back_document_when_audit_insert_fails(
    tmp_path: Path,
) -> None:
    store = RuntimeV3ProductStore(tmp_path / "product.sqlite")
    original = RuntimePolicyDocument(
        admission=AdmissionPolicy(max_active_runs_global=1),
    )
    record, _audit = store.write_runtime_policy(
        original,
        previous=RuntimePolicyDocument(),
        actor_id="operator",
        reason="initial",
        expected_revision=0,
        now=datetime.now(timezone.utc),
    )
    assert record.revision == 1
    with sqlite3.connect(store.path) as connection:
        connection.execute(
            """
            CREATE TRIGGER fail_policy_audit
            BEFORE INSERT ON runtime_v3_runtime_policy_audit
            BEGIN
                SELECT RAISE(ABORT, 'audit insert failed');
            END
            """
        )
    replacement = RuntimePolicyDocument(
        admission=AdmissionPolicy(max_active_runs_global=9),
        triggers=TriggerQuotaPolicy(max_dispatches_per_day_global=50),
        notifications=NotificationPolicy(enabled=False, retention_limit=10),
    )
    try:
        store.write_runtime_policy(
            replacement,
            previous=original,
            actor_id="operator",
            reason="must roll back",
            expected_revision=1,
            now=datetime.now(timezone.utc),
        )
    except sqlite3.IntegrityError:
        pass
    else:
        raise AssertionError("audit failure should abort the policy write")
    readback = store.read_runtime_policy()
    assert readback is not None
    assert readback.revision == 1
    assert readback.document == original
    assert len(store.list_runtime_policy_audit()) == 1


def test_runtime_policy_api_saves_reads_back_and_rejects_stale_or_unknown_fields(
    tmp_path: Path,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        initial = client.get("/runtime-v3/runtime-policy")
        assert initial.status_code == 200, initial.text
        initial_payload = initial.json()
        assert initial_payload["source"] == "runtime_defaults"
        assert initial_payload["revision"] == 0
        second_initial = client.get("/runtime-v3/runtime-policy")
        assert second_initial.status_code == 200, second_initial.text
        assert second_initial.json()["updated_at"] == initial_payload["updated_at"]
        assert initial_payload["policy"]["admission"]["max_active_runs_per_session"] == 1
        assert initial_payload["live"]["admission"]["resource_mode"] in {
            "resource_aware",
            "count_bounded",
            "unavailable",
        }
        assert "triggers" in initial_payload["live"]
        assert initial_payload["live"]["notifications"]["total_count"] == 0

        update = {
            "admission": {
                "max_active_runs_global": 2,
                "max_active_runs_per_project": 1,
                "max_active_runs_per_session": 1,
            },
            "triggers": {
                "max_dispatches_per_day_global": 10,
                "max_active_dispatches_global": 3,
                "max_tokens_per_day_global": 250_000,
            },
            "notifications": {
                "enabled": True,
                "retention_limit": 25,
            },
            "expected_revision": 0,
            "actor_id": "spoofed",
            "reason": "policy readback test",
        }
        saved = client.put("/runtime-v3/runtime-policy", json=update)
        assert saved.status_code == 200, saved.text
        body = saved.json()
        assert body["revision"] == 1
        assert body["source"] == "runtime_config"
        assert body["updated_by"] != "spoofed"
        assert body["policy"]["admission"]["max_active_runs_global"] == 2
        assert body["policy"]["triggers"]["max_tokens_per_day_global"] == 250_000
        assert body["policy"]["notifications"]["retention_limit"] == 25
        assert len(body["audit"]) == 1
        assert body["audit"][0]["before"]["notifications"]["retention_limit"] == 200
        assert body["audit"][0]["after"]["admission"]["max_active_runs_global"] == 2

        readback = client.get("/runtime-v3/runtime-policy").json()
        assert readback["policy"] == body["policy"]
        assert readback["revision"] == 1

        stale = client.put(
            "/runtime-v3/runtime-policy",
            json={**update, "expected_revision": 0},
        )
        assert stale.status_code == 409
        assert stale.json()["detail"]["code"] == "policy_revision_conflict"

        unknown = client.put(
            "/runtime-v3/runtime-policy",
            json={**update, "expected_revision": 1, "legacy_worker": True},
        )
        assert unknown.status_code == 422

        session_override = client.put(
            "/runtime-v3/runtime-policy",
            json={
                **update,
                "expected_revision": 1,
                "admission": {
                    "max_active_runs_global": 2,
                    "max_active_runs_per_project": 1,
                    "max_active_runs_per_session": 2,
                },
            },
        )
        assert session_override.status_code == 422
    finally:
        client.close()


def test_admission_service_reads_policy_changes_live(tmp_path: Path, monkeypatch) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        surface = client.app.state.runtime_v3_product_surface
        admission = surface.product_service.admission_service
        monkeypatch.setattr(
            admission,
            "_resource_probe",
            lambda _profile: HostResourceSnapshot(
                cpu_cores=8.0,
                memory_total_mb=8192,
                memory_available_mb=6144,
                disk_total_mb=100_000,
                disk_free_mb=90_000,
                available=True,
            ),
        )
        response = client.put(
            "/runtime-v3/runtime-policy",
            json={
                "admission": {
                    "max_active_runs_global": 2,
                    "max_active_runs_per_project": 1,
                    "max_active_runs_per_session": 1,
                },
                "triggers": {
                    "max_dispatches_per_day_global": 0,
                    "max_active_dispatches_global": 0,
                    "max_tokens_per_day_global": 0,
                },
                "notifications": {"enabled": True, "retention_limit": 200},
                "expected_revision": 0,
            },
        )
        assert response.status_code == 200, response.text
        snapshot = admission.snapshot(project_id="project-live")
        assert snapshot["limits"]["max_active_runs_global"] == 2
        assert snapshot["limits"]["max_active_runs_per_project"] == 1
        assert snapshot["limits"]["max_active_runs_per_session"] == 1
        assert snapshot["resource_mode"] == "count_bounded"
    finally:
        client.close()


def test_terminal_observer_notifications_dedupe_read_and_retention(
    tmp_path: Path,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        surface = client.app.state.runtime_v3_product_surface
        _run_terminal(surface, "v3-notify-1")
        inbox = client.get("/runtime-v3/notifications").json()
        assert inbox["total_count"] == 1
        assert inbox["unread_count"] == 1
        item = inbox["items"][0]
        assert item["project_id"] == PROJECT_ID
        assert item["run_id"] == "v3-notify-1"
        assert item["metadata"]["status"] == "partial"
        assert item["metadata"]["reason"] == "model_finished"

        surface.notification_service.notify_terminal("v3-notify-1")
        duplicate = client.get("/runtime-v3/notifications").json()
        assert duplicate["total_count"] == 1

        marked = client.post(
            f"/runtime-v3/notifications/{item['notification_id']}:read"
        )
        assert marked.status_code == 200, marked.text
        assert marked.json()["unread_count"] == 0

        _run_terminal(surface, "v3-notify-2")
        before_trim = client.get("/runtime-v3/notifications").json()
        assert before_trim["total_count"] == 2
        assert before_trim["unread_count"] == 1

        client.put(
            "/runtime-v3/runtime-policy",
            json={
                "admission": {
                    "max_active_runs_global": 0,
                    "max_active_runs_per_project": 0,
                    "max_active_runs_per_session": 1,
                },
                "triggers": {
                    "max_dispatches_per_day_global": 0,
                    "max_active_dispatches_global": 0,
                    "max_tokens_per_day_global": 0,
                },
                "notifications": {"enabled": True, "retention_limit": 1},
                "expected_revision": 0,
            },
        )
        trimmed = client.get("/runtime-v3/notifications").json()
        assert trimmed["total_count"] == 1
        assert trimmed["items"][0]["run_id"] == "v3-notify-2"
        assert trimmed["unread_count"] == 1

        all_read = client.post("/runtime-v3/notifications:read-all")
        assert all_read.status_code == 200, all_read.text
        assert all_read.json()["updated"] == 1
        assert all_read.json()["unread_count"] == 0

        disabled = client.put(
            "/runtime-v3/runtime-policy",
            json={
                "admission": {
                    "max_active_runs_global": 0,
                    "max_active_runs_per_project": 0,
                    "max_active_runs_per_session": 1,
                },
                "triggers": {
                    "max_dispatches_per_day_global": 0,
                    "max_active_dispatches_global": 0,
                    "max_tokens_per_day_global": 0,
                },
                "notifications": {"enabled": False, "retention_limit": 1},
                "expected_revision": 1,
            },
        )
        assert disabled.status_code == 200, disabled.text
        _run_terminal(surface, "v3-notify-3")
        silent = client.get("/runtime-v3/notifications").json()
        assert silent["enabled"] is False
        assert silent["total_count"] == 1
        assert silent["items"][0]["run_id"] == "v3-notify-2"
    finally:
        client.close()


def test_global_trigger_daily_and_active_quotas_block_and_audit(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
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
        _work_item_id, rule_id = _project_and_rule(client)

        client.put(
            "/runtime-v3/runtime-policy",
            json={
                "admission": {
                    "max_active_runs_global": 0,
                    "max_active_runs_per_project": 0,
                    "max_active_runs_per_session": 1,
                },
                "triggers": {
                    "max_dispatches_per_day_global": 1,
                    "max_active_dispatches_global": 0,
                    "max_tokens_per_day_global": 0,
                },
                "notifications": {"enabled": True, "retention_limit": 200},
                "expected_revision": 0,
            },
        )
        first = client.post(
            f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
            json={"idempotency_key": "quota-1", "reason": "first launch"},
        )
        assert first.status_code == 202, first.text
        batch = client.post(
            f"/runtime-v3/projects/{PROJECT_ID}/trigger-dispatches:dispatch"
        ).json()
        assert batch["launched"] == 1

        second = client.post(
            f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
            json={"idempotency_key": "quota-2", "reason": "second launch"},
        )
        assert second.status_code == 202, second.text
        blocked = second.json()["dispatch"]
        assert blocked["status"] == "blocked"
        assert blocked["error_code"] == "global_daily_limit_exceeded"

        policy = client.put(
            "/runtime-v3/runtime-policy",
            json={
                "admission": {
                    "max_active_runs_global": 0,
                    "max_active_runs_per_project": 0,
                    "max_active_runs_per_session": 1,
                },
                "triggers": {
                    "max_dispatches_per_day_global": 0,
                    "max_active_dispatches_global": 1,
                    "max_tokens_per_day_global": 0,
                },
                "notifications": {"enabled": True, "retention_limit": 200},
                "expected_revision": 1,
            },
        )
        assert policy.status_code == 200, policy.text
        now = datetime.now(timezone.utc)
        surface.product_service.product_store.insert_trigger_dispatch(
            TriggerDispatchRecord(
                dispatch_id="active-quota-fixture",
                rule_id=rule_id,
                project_id=PROJECT_ID,
                status=TriggerDispatchStatus.LEASED,
                lease_owner="other-worker",
                lease_expires_at=now + timedelta(minutes=10),
                run_id="active-quota-run",
                queued_at=now,
                not_before=now,
                created_at=now,
                updated_at=now,
            )
        )
        queued = client.post(
            f"/runtime-v3/trigger-rules/{rule_id}:enqueue",
            json={"idempotency_key": "quota-active", "reason": "active quota"},
        )
        assert queued.status_code == 202, queued.text
        active_batch = client.post(
            f"/runtime-v3/projects/{PROJECT_ID}/trigger-dispatches:dispatch"
        ).json()
        active_blocked = next(
            item["dispatch"]
            for item in active_batch["dispatches"]
            if item["dispatch"]["dispatch_id"] == queued.json()["dispatch"]["dispatch_id"]
        )
        assert active_blocked["status"] == "blocked"
        assert active_blocked["error_code"] == "global_active_limit_exceeded"
        usage = client.get("/runtime-v3/runtime-policy").json()["live"]["triggers"]
        assert usage["dispatches_today"] >= 1
        assert usage["active_dispatches"] >= 1
    finally:
        client.close()
