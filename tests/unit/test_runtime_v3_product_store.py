from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane import InMemoryControlPlaneStore  # noqa: E402
from netsec_control_plane.engagements import EngagementCreateRequest  # noqa: E402
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectResourcePolicy,
    ResourceSelection,
    ResourceSelectionMode,
    WorkSessionCreateRequest,
    WorkSessionDeliveryContract,
    WorkSessionKind,
    WorkSessionStatus,
    WorkSessionUpdateRequest,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_resource_policy import (  # noqa: E402
    ResourceInventory,
    default_project_resource_policy,
)
from netsec_runtime_v3_contracts import TaskSpec  # noqa: E402


def _inventory() -> ResourceInventory:
    return ResourceInventory(
        capability_packs=("crypto", "web-api"),
        environment_profiles=("kali-full",),
        skills=("skill-a",),
        mcp_connectors=("mcp-a",),
        knowledge_collections=("kb-a",),
        default_capability_packs=("web-api",),
        default_environment_profile="kali-full",
    )


def test_project_snapshots_are_immutable_and_scope_changes_append_version(
    tmp_path: Path,
) -> None:
    product_store = RuntimeV3ProductStore(tmp_path / "product.sqlite3")
    control_store = InMemoryControlPlaneStore()
    engagement = control_store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-r2",
            title="R2 project",
            root_domains=("example.test",),
            risk_mode="manual_review",
        )
    )
    first = product_store.ensure_project_config(
        "eng-r2",
        engagement.scope_snapshot,
        default_policy_factory=lambda: default_project_resource_policy(_inventory()),
    )
    assert first.version == 1
    assert first.project_id == first.engagement_id == "eng-r2"
    assert first.resource_policy.skills.mode is ResourceSelectionMode.NONE
    assert first.resource_policy.capability_packs.ids == ("web-api",)

    updated_engagement, event = control_store.append_scope_roots(
        "eng-r2",
        ("api.example.test",),
        actor_id="operator",
        reason="approved expansion",
    )
    assert updated_engagement.scope_snapshot.snapshot_id != first.scope_snapshot.snapshot_id
    assert event.payload["scope_snapshot_id"] == updated_engagement.scope_snapshot.snapshot_id

    second = product_store.ensure_project_config(
        "eng-r2",
        updated_engagement.scope_snapshot,
        default_policy_factory=lambda: default_project_resource_policy(_inventory()),
        actor_id="operator",
        reason="approved expansion",
    )
    assert second.version == 2
    assert second.previous_config_snapshot_id == first.config_snapshot_id
    assert second.scope_snapshot.snapshot_id == updated_engagement.scope_snapshot.snapshot_id
    assert second.resource_policy == first.resource_policy
    restored_first = product_store.get_config_snapshot(
        "eng-r2", first.config_snapshot_id
    )
    assert restored_first.scope_snapshot.allowed_roots == ("example.test",)
    assert len(product_store.list_config_snapshots("eng-r2")) == 2

    explicit_policy = ProjectResourcePolicy(
        capability_packs=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST, ids=("web-api", "crypto")
        ),
        environment_profiles=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST, ids=("kali-full",)
        ),
        skills=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST, ids=("skill-a",)
        ),
        mcp_connectors=ResourceSelection(mode=ResourceSelectionMode.NONE),
        knowledge_collections=ResourceSelection(mode=ResourceSelectionMode.NONE),
    )
    third = product_store.append_config_snapshot(
        "eng-r2",
        updated_engagement.scope_snapshot,
        explicit_policy,
        actor_id="operator",
        reason="enable crypto capability",
    )
    assert third.version == 3
    assert third.previous_config_snapshot_id == second.config_snapshot_id
    assert third.resource_policy.capability_packs.ids == ("crypto", "web-api")
    assert product_store.get_config_snapshot(
        "eng-r2", second.config_snapshot_id
    ).resource_policy == second.resource_policy


def test_work_session_versions_and_run_link_rebuild(tmp_path: Path) -> None:
    db_path = tmp_path / "runtime.sqlite3"
    product_store = RuntimeV3ProductStore(db_path)
    runtime_store = RuntimeV3SQLiteStore(db_path)
    session = product_store.create_work_session(
        WorkSessionCreateRequest(
            project_id="eng-r2",
            kind=WorkSessionKind.PROFESSIONAL_TASK,
            title="Assess API",
            objective="Verify the API authorization boundary.",
            delivery_contract=WorkSessionDeliveryContract(
                verification_mode="report",
                preset_id="assessment",
                target_context="lab",
            ),
            created_by="alice",
        )
    )
    assert session.current_version == 1
    assert session.status is WorkSessionStatus.OPEN

    updated = product_store.update_work_session(
        session.work_session_id,
        WorkSessionUpdateRequest(
            objective="Verify API authorization and object ownership.",
            actor_id="alice",
        ),
    )
    assert updated.current_version == 2
    versions = product_store.get_work_session_versions(session.work_session_id)
    assert [item.version for item in versions] == [1, 2]
    assert versions[0].objective.startswith("Verify the API authorization")
    assert versions[1].objective.startswith("Verify API authorization and object")

    task = TaskSpec(
        task_id="task-r2",
        objective="Run project task.",
        metadata={
            "project_id": "eng-r2",
            "engagement_id": "eng-r2",
            "work_session_id": session.work_session_id,
            "work_session_version": 2,
            "source_kind": "professional_task",
            "config_snapshot_id": "projcfg_test",
        },
    )
    runtime_store.create_run("run-r2", task)
    assert product_store.sync_run_links(runtime_store) == 1
    links = product_store.list_project_run_links("eng-r2")
    assert len(links) == 1
    assert links[0].run_id == "run-r2"
    assert links[0].work_session_version == 2
    assert product_store.get_run_link("run-r2") == links[0]

    reopened = RuntimeV3ProductStore(db_path)
    restored_session = reopened.get_work_session(session.work_session_id)
    assert restored_session.current_version == 2
    assert [item.version for item in reopened.get_work_session_versions(session.work_session_id)] == [1, 2]
    assert reopened.get_run_link("run-r2").run_id == "run-r2"

    with product_store._connection() as connection:
        columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(runtime_v3_work_session_runs)"
            ).fetchall()
        }
    assert columns == {
        "work_session_id",
        "run_id",
        "project_id",
        "source_kind",
        "work_session_version",
        "config_snapshot_id",
        "created_at",
    }
    assert not columns & {"status", "terminal_reason", "evidence", "report", "verdict"}


def test_work_session_kind_boundaries() -> None:
    try:
        WorkSessionCreateRequest(
            kind=WorkSessionKind.PROFESSIONAL_TASK,
            title="Missing project",
            objective="Should fail",
            delivery_contract=WorkSessionDeliveryContract(),
        )
    except ValueError as exc:
        assert "project_id" in str(exc)
    else:  # pragma: no cover - contract must reject this
        raise AssertionError("professional task without project must be rejected")

    chat = WorkSessionCreateRequest(
        kind=WorkSessionKind.AGENT_CHAT,
        title="Free chat",
    )
    assert chat.project_id == ""
    assert chat.delivery_contract is None
