from __future__ import annotations

import sys
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane import create_app  # noqa: E402
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_control_plane.runtime_v3_assessment_models import (  # noqa: E402
    PlanProposalIntent,
    PlanProposalRecord,
    PlanProposalStatus,
)
from netsec_control_plane.runtime_v3_project_scope import (  # noqa: E402
    normalize_task_resource_scope_targets,
)
from netsec_control_plane.runtime_v3_product_models import utc_now  # noqa: E402
from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    Observation,
    RunEventType,
    TaskSpec,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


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


def _create_project(
    client: TestClient,
    *,
    project_id: str = "proj-v41-api",
    assessment_focus: list[str] | None = None,
) -> dict:
    payload: dict[str, object] = {
        "project_id": project_id,
        "title": "V4.1 API project",
        "targets": ["example.test"],
        "risk_mode": "manual_review",
    }
    if assessment_focus is not None:
        payload["assessment_focus"] = assessment_focus
    response = client.post("/runtime-v3/projects", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_project_assessment_focus_is_versioned_and_validated(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = _create_project(
        client,
        assessment_focus=["cloud", "attack_surface", "attack_surface"],
    )
    first = created["config_snapshot"]
    assert first["assessment_focus"] == ["attack_surface", "cloud"]
    assert first["version"] == 1

    invalid = client.patch(
        "/runtime-v3/projects/proj-v41-api",
        json={"assessment_focus": ["not-a-perspective"]},
    )
    assert invalid.status_code == 400
    assert invalid.json()["detail"]["code"] == "invalid_assessment_focus"

    updated = client.patch(
        "/runtime-v3/projects/proj-v41-api",
        json={
            "title": "V4.1 API project",
            "assessment_focus": ["attack_surface"],
            "reason": "focus narrowed by operator",
        },
    )
    assert updated.status_code == 200, updated.text
    second = updated.json()["config_snapshot"]
    assert second["version"] == 2
    assert second["assessment_focus"] == ["attack_surface"]
    assert second["previous_config_snapshot_id"] == first["config_snapshot_id"]
    assert second["scope_snapshot"]["snapshot_id"] == first["scope_snapshot"]["snapshot_id"]

    snapshots = client.get(
        "/runtime-v3/projects/proj-v41-api/config-snapshots"
    ).json()
    assert [item["assessment_focus"] for item in snapshots] == [
        ["attack_surface"],
        ["attack_surface", "cloud"],
    ]

    empty = _create_project(client, project_id="proj-v41-empty")
    assert empty["config_snapshot"]["assessment_focus"] == []


def test_overview_templates_and_admission_are_honest_project_projections(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    created = _create_project(client, assessment_focus=["attack_surface"])
    assert "assessment-planning" in created["config_snapshot"]["resource_policy"]["capability_packs"]["ids"]

    templates = client.get(
        "/runtime-v3/assessment-templates",
        params={"project_id": "proj-v41-api"},
    )
    assert templates.status_code == 200, templates.text
    template_rows = {item["template_id"]: item for item in templates.json()}
    assert template_rows["attack_surface_baseline"]["availability"] == "ready"
    assert template_rows["cloud_readonly_review"]["availability"] == "ready"
    assert template_rows["supply_chain_review"]["availability"] == "ready"
    assert template_rows["source_code_review"]["availability"] == "ready"
    assert template_rows["host_ad_review"]["availability"] == "ready"

    catalog = client.get("/runtime-v3/projects/proj-v41-api/catalog").json()
    packs = {item["pack_id"]: item for item in catalog["capability_packs"]}
    assert "assessment-planning" in packs
    proposal_capability = next(
        item
        for item in packs["assessment-planning"]["capabilities"]
        if item["capability_id"] == "assessment.plan.propose"
    )
    assert proposal_capability["output_kinds"] == ["assessment_plan_proposal"]

    overview = client.get("/runtime-v3/projects/proj-v41-api/overview")
    assert overview.status_code == 200, overview.text
    payload = overview.json()
    assert payload["project_id"] == "proj-v41-api"
    assert payload["assessment_focus"] == ["attack_surface"]
    perspectives = {item["perspective_id"]: item for item in payload["perspectives"]}
    assert perspectives["attack_surface"]["status"] in {"available", "partial"}
    assert perspectives["attack_surface"]["default_selected"] is True
    assert perspectives["cloud"]["status"] == "available"
    assert perspectives["cloud"]["missing_capabilities"] == []
    assert perspectives["supply_chain"]["status"] == "available"
    assert perspectives["host_ad"]["status"] == "available"
    assert perspectives["source_code"]["status"] == "available"
    assert payload["coverage_summary"]["expected_dimensions"] >= 10
    assert payload["coverage_summary"]["missing"] >= 1
    assert payload["active_run_count"] == 0
    baseline = next(
        item
        for item in payload["suggested_actions"]
        if item["kind"] == "run_template"
        and item["template_id"] == "attack_surface_baseline"
    )
    assert baseline["title_key"] == "assessment.suggestion.attackSurfaceBaseline.title"
    assert baseline["reason_key"] == "assessment.suggestion.attackSurfaceBaseline.reason"
    assert len(payload["projection_sha256"]) == 64

    admission = client.get("/runtime-v3/projects/proj-v41-api/admission")
    assert admission.status_code == 200, admission.text
    assert admission.json()["limits"] == {
        "max_active_runs_global": 0,
        "max_active_runs_per_project": 0,
        "max_active_runs_per_session": 1,
    }
    assert admission.json()["resource_mode"] in {"resource_aware", "unavailable"}
    assert admission.json()["resources"]["source"]
    assert admission.json()["next_run_budget"]["memory_mb"] > 0
    assert admission.json()["active_global"] >= 0

    relations = client.get("/runtime-v3/projects/proj-v41-api/relations")
    assert relations.status_code == 200, relations.text
    assert relations.json()["relations"] == []
    assert relations.json()["total"] == 0
    assert len(relations.json()["projection_sha256"]) == 64


def test_overview_suggestion_uses_gap_copy_after_partial_attack_surface_coverage(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client, assessment_focus=["attack_surface"])
    store = RuntimeV3SQLiteStore(tmp_path / "runtime-v3.sqlite3")
    try:
        task = TaskSpec(
            task_id="task-partial-coverage",
            objective="Observe one authorized attack-surface dimension.",
            task_type="recon",
            target="example.test",
            metadata={"project_id": "proj-v41-api"},
        )
        store.create_run("run-partial-coverage", task)
        store.append_event(
            "run-partial-coverage",
            RunEventType.RUN_STARTED,
            {},
            idempotency_key="partial-start",
        )
        observation = Observation(
            observation_id="obs-partial-dns",
            run_id="run-partial-coverage",
            step=0,
            kind="dns_records",
            source_capability="recon.dns.lookup",
            summary="DNS record observed for example.test.",
            target="example.test",
            payload={"host": "example.test", "addresses": ["192.0.2.10"]},
        )
        store.append_event(
            "run-partial-coverage",
            RunEventType.OBSERVATION_RECORDED,
            {"observation": observation.model_dump(mode="json")},
            idempotency_key="partial-dns",
        )
        store.append_event(
            "run-partial-coverage",
            RunEventType.RUN_FINISHED,
            {"status": "succeeded", "reason": "objective_verified"},
            idempotency_key="partial-finish",
        )
    finally:
        store.close()

    overview = client.get("/runtime-v3/projects/proj-v41-api/overview")
    assert overview.status_code == 200, overview.text
    payload = overview.json()
    assert payload["coverage_summary"]["covered_dimensions"] >= 1
    action = next(
        item
        for item in payload["suggested_actions"]
        if item["kind"] == "run_template"
        and item["template_id"] == "attack_surface_baseline"
    )
    assert action["coverage_gap_ids"]
    assert action["title_key"] == "assessment.suggestion.attackSurfaceGaps.title"
    assert action["reason_key"] == "assessment.suggestion.attackSurfaceGaps.reason"


def test_assessment_plan_and_work_item_api_persist_without_starting_runs(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client)

    plan_response = client.post(
        "/runtime-v3/projects/proj-v41-api/assessment-plans",
        json={
            "title": "Attack surface plan",
            "objective": "Map the authorized surface.",
            "assessment_focus": ["attack_surface"],
            "coverage_blueprint_refs": ["attack_surface.v1"],
        },
    )
    assert plan_response.status_code == 201, plan_response.text
    plan = plan_response.json()["plan"]
    assert plan["project_id"] == "proj-v41-api"
    assert plan["assessment_focus"] == ["attack_surface"]
    assert plan_response.json()["work_items"] == []

    invalid_plan = client.post(
        "/runtime-v3/projects/proj-v41-api/assessment-plans",
        json={
            "title": "Invalid",
            "objective": "Bad focus",
            "assessment_focus": ["unknown"],
        },
    )
    assert invalid_plan.status_code == 400
    assert invalid_plan.json()["detail"]["code"] == "invalid_assessment_focus"

    work_item_response = client.post(
        "/runtime-v3/projects/proj-v41-api/work-items",
        json={
            "plan_id": plan["plan_id"],
            "title": "Run DNS and service baseline",
            "objective": "Collect explicit evidence for the attack surface.",
            "assessment_focus": ["attack_surface"],
            "coverage_blueprint_refs": ["attack_surface.v1"],
            "origin": "template",
            "agent_profile_id": "runtime-v3-recon-agent",
            "delivery_contract": {
                "task_type": "recon",
                "verification_mode": "report",
                "preset_id": "assessment",
                "environment_profile": "kali-full",
                "capability_packs": ["recon", "recon-results", "web-api"],
            },
            "resource_scope_targets": ["example.test"],
            "max_steps": 24,
        },
    )
    assert work_item_response.status_code == 201, work_item_response.text
    item = work_item_response.json()
    assert item["item"]["plan_id"] == plan["plan_id"]
    assert item["item"]["origin"] == "template"
    assert item["status"] == "planned"

    forbidden_workflow = client.post(
        "/runtime-v3/projects/proj-v41-api/work-items",
        json={
            "title": "Bad workflow",
            "objective": "Should be rejected.",
            "steps": [{"tool": "recon.dns.resolve"}],
        },
    )
    assert forbidden_workflow.status_code == 422

    overview = client.get("/runtime-v3/projects/proj-v41-api/overview").json()
    assert overview["active_plan_count"] == 1
    assert overview["work_items"][0]["item"]["work_item_id"] == item["item"]["work_item_id"]
    assert overview["active_run_count"] == 0

    archived = client.post(
        f"/runtime-v3/work-items/{item['item']['work_item_id']}:archive",
        json={"reason": "operator deferred"},
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["item"]["archived_at"] is not None

    missing = client.patch(
        "/runtime-v3/work-items/work_item_missing",
        json={"title": "Missing"},
    )
    assert missing.status_code == 404


def test_work_item_resource_scope_accepts_namespaced_resources_and_freezes_run_scope(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client)

    denied = client.post(
        "/runtime-v3/projects/proj-v41-api/work-items",
        json={
            "title": "Out of scope",
            "objective": "Must fail closed.",
            "resource_scope_targets": ["outside.test"],
        },
    )
    assert denied.status_code == 403, denied.text
    assert denied.json()["detail"]["code"] == "scope_denied"

    created = client.post(
        "/runtime-v3/projects/proj-v41-api/work-items",
        json={
            "title": "Cloud and supply review",
            "objective": "Use explicit resource scopes.",
            "assessment_focus": ["cloud", "supply_chain"],
            "resource_scope_targets": [
                "aws:account:123456789012",
                "supply:org/repo",
                "example.test",
            ],
        },
    )
    assert created.status_code == 201, created.text
    item = created.json()["item"]
    assert item["resource_scope_targets"] == [
        "aws:account:123456789012",
        "supply:org/repo",
        "example.test",
    ]

    launched = client.post(
        f"/runtime-v3/work-items/{item['work_item_id']}:launch",
        json={},
    )
    assert launched.status_code == 202, launched.text
    runtime_store = (
        client.app.state.runtime_v3_product_surface
        .product_service
        .runtime_store
    )
    task = runtime_store.task(launched.json()["run_id"])
    assert task.target == "example.test"
    assert task.resource_scope_targets == (
        "aws:account:123456789012",
        "supply:org/repo",
        "example.test",
    )


def test_task_resource_scope_normalization_keeps_namespaces_and_network_scope_separate() -> None:
    assert normalize_task_resource_scope_targets(
        ("example.test",),
        (
            "aws:account:123456789012",
            "cloud://account-1/",
            "supply:org/repo",
            "asn:AS64500",
            "example.test",
            "example.test:443/path",
        ),
    ) == (
        "aws:account:123456789012",
        "cloud://account-1",
        "supply:org/repo",
        "asn:AS64500",
        "example.test",
        "example.test:443/path",
    )

    for invalid in ("outside.test", "aws:", "aws:account:bad value"):
        with pytest.raises(ValueError):
            normalize_task_resource_scope_targets(("example.test",), (invalid,))


def test_plan_proposal_accept_and_reject_routes_are_idempotent(
    tmp_path: Path,
    monkeypatch,
) -> None:
    client = _client(tmp_path, monkeypatch)
    _create_project(client)
    store = RuntimeV3ProductStore(tmp_path / "runtime-v3.sqlite3")
    now = utc_now()
    for proposal_id, title in (
        ("proposal-accept-api", "Agent proposed surface task"),
        ("proposal-reject-api", "Agent proposed deferred task"),
    ):
        store.insert_plan_proposal(
            PlanProposalRecord(
                proposal_id=proposal_id,
                project_id="proj-v41-api",
                intent=PlanProposalIntent.SAVE_WORK_ITEM,
                title=title,
                objective="Collect a structured assessment result.",
                assessment_focus=("attack_surface",),
                template_id="attack_surface_baseline",
                coverage_blueprint_refs=("attack_surface.v1",),
                agent_profile_id="runtime-v3-recon-agent",
                resource_scope_targets=("example.test",),
                proposal_sha256=proposal_id.ljust(64, "0"),
                status=PlanProposalStatus.PENDING_CONFIRMATION,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
    pending = client.get(
        "/runtime-v3/projects/proj-v41-api/plan-proposals",
        params={"status": "pending_confirmation"},
    )
    assert pending.status_code == 200, pending.text
    assert {item["proposal"]["proposal_id"] for item in pending.json()} == {
        "proposal-accept-api",
        "proposal-reject-api",
    }

    accepted = client.post("/runtime-v3/plan-proposals/proposal-accept-api:accept")
    assert accepted.status_code == 200, accepted.text
    body = accepted.json()
    assert body["created_object_kind"] == "work_item"
    object_id = body["created_object_id"]
    repeated = client.post("/runtime-v3/plan-proposals/proposal-accept-api:accept")
    assert repeated.status_code == 200
    assert repeated.json()["created_object_id"] == object_id

    rejected = client.post(
        "/runtime-v3/plan-proposals/proposal-reject-api:reject",
        json={"reason": "not needed now"},
    )
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["proposal"]["status"] == "rejected"
