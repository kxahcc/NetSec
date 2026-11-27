from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4
import sys
from pathlib import Path

import pytest
from sqlalchemy import text
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, ServerSettings, SqlControlPlaneStore, create_app  # noqa: E402
import netsec_control_plane.store as store_module  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults  # noqa: E402
from netsec_control_plane.host_scheduler import HostRunLaunch, HostRunLaunchResult  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402
from netsec_control_plane.agent_runtime import AgentRuntimeTaskLease  # noqa: E402
from agent.storage.session import SessionStore  # noqa: E402
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AssetStatus,
    AssetType,
    ContractViolation,
    HostRunRecord,
    HostRunStatus,
    LayeredQuotas,
    PentestHandoff,
    PentestTarget,
    RunIsolation,
)


@pytest.fixture(autouse=True)
def _close_test_clients_after_each_test(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    clients: list[TestClient] = []
    original_init = TestClient.__init__

    def tracking_init(self: TestClient, *args: object, **kwargs: object) -> None:
        original_init(self, *args, **kwargs)
        clients.append(self)

    monkeypatch.setattr(TestClient, "__init__", tracking_init)
    yield
    for client in clients:
        try:
            client.close()
        except Exception:  # noqa: BLE001 - best-effort cleanup.
            pass


class FakeHostRunExecutor:
    def start(self, record: HostRunRecord) -> HostRunLaunch:
        return HostRunLaunch(
            result=HostRunLaunchResult(
                status=HostRunStatus.RUNNING,
                process_id=1357,
                log_artifact_uri="runtime/host-runs/sql-fake",
                message="fake host run started",
            )
        )


def sqlite_url(path: Path) -> str:
    return f"sqlite+pysqlite:///{path.as_posix()}"


def test_schema_creates_event_type_sequence_index(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        with store.engine.connect() as conn:
            rows = conn.execute(
                text(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='index' AND name='ix_control_plane_events_type_sequence'"
                )
            ).scalars().all()

        assert rows == ["ix_control_plane_events_type_sequence"]


def test_sql_store_persists_host_target_state_outside_events(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        engagement = store.create_engagement(
            EngagementCreateRequest(
                engagement_id="eng-target-state",
                root_domains=("example.test",),
            )
        )
        asset = store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.SUBDOMAIN,
                    value="www.example.test",
                    source_id="manual-target-state",
                    source_type="operator_manual",
                ),
            ),
        ).assets[0]
        store.approve_assets(
            engagement.engagement_id,
            (asset.asset_id,),
            actor_id="operator",
        )
        host_run = HostRunRecord(
            run_id="host-target-state",
            engagement_id=engagement.engagement_id,
            handoff=PentestHandoff(
                handoff_id="handoff-target-state",
                source_package_id="pkg-target-state",
                target=PentestTarget(
                    asset_id=asset.asset_id,
                    host="www.example.test",
                ),
                approved_asset_ids=(asset.asset_id,),
                scope_snapshot=engagement.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace="host-target-state",
                    evidence_namespace="evidence-target-state",
                    approval_queue_id="approval-target-state",
                ),
            ),
        )
        store.create_host_run(host_run, actor="operator")
        state = {
            "engagement_id": engagement.engagement_id,
            "host_run_id": host_run.run_id,
            "target": "http://www.example.test/",
            "transcript": [{"role": "user", "content": "durable target state"}],
        }

        store.save_host_target_state(
            engagement.engagement_id,
            host_run.run_id,
            state,
        )

        assert store.get_host_target_state(
            engagement.engagement_id,
            host_run.run_id,
        ) == state
        with store.engine.connect() as conn:
            table_count = conn.execute(
                text(
                    "SELECT COUNT(*) FROM control_plane_host_target_states "
                    "WHERE engagement_id='eng-target-state'"
                )
            ).scalar_one()
            stored_revision = conn.execute(
                text(
                    "SELECT write_revision FROM control_plane_host_target_states "
                    "WHERE engagement_id='eng-target-state'"
                )
            ).scalar_one()
        assert table_count == 1
        assert stored_revision == 1


def test_sql_store_enforces_monotonic_non_resurrecting_target_state(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        engagement = store.create_engagement(
            EngagementCreateRequest(
                engagement_id="eng-target-state-guard",
                root_domains=("example.test",),
            )
        )
        asset = store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.SUBDOMAIN,
                    value="www.example.test",
                    source_id="manual-target-state-guard",
                    source_type="operator_manual",
                ),
            ),
        ).assets[0]
        store.approve_assets(
            engagement.engagement_id,
            (asset.asset_id,),
            actor_id="operator",
        )
        host_run = HostRunRecord(
            run_id="host-target-state-guard",
            engagement_id=engagement.engagement_id,
            handoff=PentestHandoff(
                handoff_id="handoff-target-state-guard",
                source_package_id="pkg-target-state-guard",
                target=PentestTarget(
                    asset_id=asset.asset_id,
                    host="www.example.test",
                ),
                approved_asset_ids=(asset.asset_id,),
                scope_snapshot=engagement.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace="host-target-state-guard",
                    evidence_namespace="evidence-target-state-guard",
                    approval_queue_id="approval-target-state-guard",
                ),
            ),
        )
        store.create_host_run(host_run, actor="operator")
        state = {
            "engagement_id": engagement.engagement_id,
            "host_run_id": host_run.run_id,
            "target": "http://www.example.test/",
            "turn_index": 3,
            "terminal_status": "",
            "evidence_refs": ["ev-1"],
        }
        store.save_host_target_state(
            engagement.engagement_id,
            host_run.run_id,
            state,
        )

        with pytest.raises(ContractViolation, match="revision regressed"):
            store.save_host_target_state(
                engagement.engagement_id,
                host_run.run_id,
                {**state, "turn_index": 2},
            )

        terminal = {**state, "turn_index": 4, "terminal_status": "finished"}
        store.save_host_target_state(
            engagement.engagement_id,
            host_run.run_id,
            terminal,
        )
        with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
            store.save_host_target_state(
                engagement.engagement_id,
                host_run.run_id,
                {**terminal, "turn_index": 5},
            )
        with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
            store.save_host_target_state(
                engagement.engagement_id,
                host_run.run_id,
                {**terminal, "terminal_status": "budget_exhausted"},
            )
        reconciled = {
            **terminal,
            "terminal_status": "budget_exhausted",
            "budget": {
                "completion_state_reconciled_from": "finished",
                "completion_state_reconciliation": (
                    "worker_terminal_outcome_overrides_host_state"
                ),
            },
        }
        store.save_host_target_state(
            engagement.engagement_id,
            host_run.run_id,
            reconciled,
        )
        with pytest.raises(ContractViolation, match="terminal host target state is immutable"):
            store.save_host_target_state(
                engagement.engagement_id,
                host_run.run_id,
                {**reconciled, "terminal_status": "finished"},
            )
        with store.engine.connect() as conn:
            write_revision = conn.execute(
                text(
                    "SELECT write_revision FROM control_plane_host_target_states "
                    "WHERE engagement_id='eng-target-state-guard'"
                )
            ).scalar_one()
        assert write_revision == 3


def test_latest_global_event_query_returns_one_row_per_engagement(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-latest", root_domains=("example.test",))
        )
        store.append_event(
            "eng-latest",
            event_type="agent_framework.graph_run",
            actor="runtime",
            payload={"status": "running"},
        )
        store.append_event(
            "eng-latest",
            event_type="agent_framework.graph_run",
            actor="runtime",
            payload={"status": "completed"},
        )

        latest = store.list_latest_events_by_type_globally("agent_framework.graph_run")

        assert len(latest) == 1
        assert latest[0].payload["status"] == "completed"


def test_global_latest_events_do_not_cross_engagement_clocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new engagement must not inherit the next old engagement's timestamp."""

    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        now = datetime.now(timezone.utc)
        store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-new", root_domains=("example.test",))
        )
        store.append_event(
            "eng-new",
            event_type="agent_framework.graph_run",
            actor="runtime",
            payload={"status": "waiting_worker"},
        )

        old = datetime(2026, 9, 21, 8, 0, 55, tzinfo=timezone.utc)
        monkeypatch.setattr(store_module, "_utc_now", lambda: old)
        store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-old", root_domains=("example.test",))
        )
        store.append_event(
            "eng-old",
            event_type="agent_framework.graph_run",
            actor="runtime",
            payload={"status": "waiting_worker"},
        )

        latest = {
            event.engagement_id: event
            for event in store.list_latest_events_by_type_globally(
                "agent_framework.graph_run"
            )
        }

        assert abs((latest["eng-new"].created_at - now).total_seconds()) < 5
        assert latest["eng-old"].created_at == old


def test_event_type_read_model_scopes_before_decoding_payloads(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        store.create_engagement(
            EngagementCreateRequest(
                engagement_id="eng-event-types",
                root_domains=("example.test",),
            )
        )
        store.append_event(
            "eng-event-types",
            event_type="agent_framework.graph_run",
            actor="runtime",
            payload={"status": "running"},
        )
        store.append_event(
            "eng-event-types",
            event_type="agent_runtime.tool_call_started",
            actor="runtime",
            payload={"tool_id": "unrelated"},
        )

        selected = store.list_events_by_types(
            "eng-event-types",
            ("agent_framework.graph_run",),
        )

        assert len(selected) == 1
        assert selected[0].event_type == "agent_framework.graph_run"
        assert selected[0].payload["status"] == "running"


def test_append_event_rejects_unclassified_event_types(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-taxonomy", root_domains=("example.test",))
        )

        with pytest.raises(ContractViolation, match="unclassified durable event_type"):
            store.append_event(
                "eng-taxonomy",
                event_type="totally_unknown_event",
                actor="test",
                payload={},
            )


def test_sql_deterministic_event_id_is_idempotent_across_store_reopen(
    tmp_path: Path,
) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        store.create_engagement(
            EngagementCreateRequest(
                engagement_id="eng-deterministic-event",
                root_domains=("example.test",),
            )
        )
        request = {
            "event_id": "evt_deterministic_host_sql_1",
            "event_type": "host.agent_turn.completed",
            "actor": "host_target_agent",
            "payload": {"turn_index": 9, "transition": "agent_turn"},
            "run_id": "host-run-sql-1",
        }
        first = store.append_event("eng-deterministic-event", **request)
        reopened = SqlControlPlaneStore(sqlite_url(path))
        mutation_version = reopened.mutation_version
        second = reopened.append_event("eng-deterministic-event", **request)

        assert second.event_id == first.event_id
        assert reopened.mutation_version == mutation_version
        assert len(
            reopened.list_events_by_types(
                "eng-deterministic-event",
                ("host.agent_turn.completed",),
            )
        ) == 1
        with pytest.raises(ContractViolation, match="already exists with different content"):
            reopened.append_event(
                "eng-deterministic-event",
                **{**request, "payload": {"turn_index": 10}},
            )


@contextmanager
def disposable_sqlite_path() -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-dbs"
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{uuid4().hex}.sqlite3"
    try:
        yield path
    finally:
        for candidate in (path, path.with_suffix(".sqlite3-shm"), path.with_suffix(".sqlite3-wal")):
            if candidate.exists():
                try:
                    candidate.unlink()
                except PermissionError:
                    pass


@contextmanager
def workspace_temp_dir(prefix: str) -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-temp" / f"{prefix}-{uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        try:
            import shutil

            shutil.rmtree(root, ignore_errors=True)
        except OSError:
            pass


def test_sql_store_persists_assets_approvals_and_events() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        store = SqlControlPlaneStore(database_url)
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-sql-1", root_domains=("example.test",))
        )
        ingested = store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.SUBDOMAIN,
                    value="WWW.Example.Test",
                    source_id="ct-1",
                    source_type="ct",
                ),
            ),
        )
        asset_id = ingested.assets[0].asset_id

        store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator", reason="owned lab")
        store.select_targets(engagement.engagement_id, (asset_id,), actor_id="operator")

        restored = SqlControlPlaneStore(database_url)
        restored_asset = restored.get_asset(engagement.engagement_id, asset_id)

        assert restored.get_engagement(engagement.engagement_id).scope_snapshot.allowed_roots == ("example.test",)
        assert restored_asset.status is AssetStatus.APPROVED
        assert restored_asset.scope_snapshot_id == engagement.scope_snapshot.snapshot_id
        assert [decision.decision_type.value for decision in restored.list_approvals(engagement.engagement_id)] == [
            "approve_assets",
            "select_targets",
        ]
        assert [event.event_type for event in restored.list_events(engagement.engagement_id)] == [
            "engagement.created",
            "assets.ingested",
            "assets.approved",
            "targets.selected",
        ]
        restored.engine.dispose()
        store.engine.dispose()


def test_sql_store_constructor_passes_dict_connect_args_for_non_sqlite(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_create_engine(url: str, **kwargs: object) -> object:
        captured["url"] = url
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            url=SimpleNamespace(get_backend_name=lambda: "postgresql"),
            dispose=lambda: None,
        )

    monkeypatch.setattr("netsec_control_plane.sql_store.create_engine", fake_create_engine)
    store = SqlControlPlaneStore(
        "postgresql+psycopg://operator:secret@127.0.0.1:5432/netsec",
        create_schema=False,
    )

    assert store.engine.url.get_backend_name() == "postgresql"
    assert captured["kwargs"]["connect_args"] == {}
    assert captured["kwargs"]["poolclass"] is None


def test_sql_store_delete_engagement_removes_all_rows() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        store = SqlControlPlaneStore(database_url)
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-sql-delete-1", root_domains=("example.test",))
        )
        store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.ROOT_DOMAIN,
                    value="example.test",
                    source_id="scope-1",
                    source_type="operator_scope",
                ),
            ),
        )

        result = store.delete_engagement(engagement.engagement_id, actor_id="operator", reason="test cleanup")

        assert result.deleted is True
        assert result.asset_count == 1
        assert result.event_count >= 1
        assert store.list_engagements() == ()
        store.engine.dispose()


def test_sql_store_model_usage_ledger_survives_engagement_delete() -> None:
    """Durable LLM usage must survive engagement cleanup so aggregate cost and
    cache-hit statistics stay honest after failed/problem runs are deleted."""

    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        store = SqlControlPlaneStore(database_url)
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-sql-usage-1", root_domains=("example.test",))
        )
        store.append_event(
            engagement.engagement_id,
            event_type="agent_runtime.model_call_completed",
            actor="worker",
            payload={
                "task_id": "t1",
                "provider": "deepseek_official",
                "model": "deepseek-v4-flash",
                "worker_kind": "web_surface",
                "duration_ms": 1234,
                "usage": {
                    "prompt_tokens": 500,
                    "completion_tokens": 50,
                    "cached_prompt_tokens": 400,
                    "uncached_prompt_tokens": 100,
                },
            },
        )

        usage = store.list_model_usage(engagement.engagement_id)
        assert len(usage) == 1
        assert usage[0].prompt_tokens == 500
        assert usage[0].cached_prompt_tokens == 400
        assert usage[0].uncached_prompt_tokens == 100
        assert usage[0].duration_ms == 1234

        store.delete_engagement(engagement.engagement_id, actor_id="operator", reason="cleanup")
        # The ledger row is retained even though the engagement row is gone.
        assert len(store.list_model_usage(engagement.engagement_id)) == 1
        assert len(store.list_model_usage()) == 1
        store.engine.dispose()


def test_sql_store_persists_quota_adjustments() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        store = SqlControlPlaneStore(database_url)
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-sql-quota-1", root_domains=("example.test",))
        )

        store.adjust_quotas(
            engagement.engagement_id,
            LayeredQuotas(http_probe=2, port_scan=0, deep_test_targets=2),
            actor_id="operator",
            reason="allow a two-target dry run batch",
        )

        restored = SqlControlPlaneStore(database_url)
        assert [decision.decision_type.value for decision in restored.list_approvals(engagement.engagement_id)] == [
            "adjust_quota",
        ]
        assert [event.event_type for event in restored.list_events(engagement.engagement_id)] == [
            "engagement.created",
            "quotas.adjusted",
        ]
        assert restored.list_events(engagement.engagement_id)[-1].payload["quotas"]["http_probe"] == 2
        restored.engine.dispose()
        store.engine.dispose()


def test_control_plane_api_uses_sql_store_when_database_url_is_configured() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        client = TestClient(create_app(settings=settings))

        created = client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-sql-1",
                "root_domains": ["example.test"],
            },
        )
        assert created.status_code == 200
        ingested = client.post(
            "/engagements/eng-api-sql-1/assets:ingest",
            json={
                "discoveries": [
                    {
                        "asset_type": "subdomain",
                        "value": "app.example.test",
                        "source_id": "passive-1",
                        "source_type": "passive_dns",
                    }
                ]
            },
        )
        assert ingested.status_code == 200
        asset_id = ingested.json()["assets"][0]["asset_id"]
        approved = client.post(
            "/engagements/eng-api-sql-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        assert approved.status_code == 200

        restarted_client = TestClient(create_app(settings=settings))
        assets_response = restarted_client.get("/engagements/eng-api-sql-1/assets")
        events_response = restarted_client.get("/engagements/eng-api-sql-1/events")

        assert assets_response.status_code == 200
        assert assets_response.json()["assets"][0]["status"] == "approved"
        assert events_response.status_code == 200
        assert [event["event_type"] for event in events_response.json()["events"]] == [
            "engagement.created",
            "agent_runtime.worker_pool_configured",
            "assets.ingested",
            "assets.approved",
        ]
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()


def test_control_plane_api_persists_passive_discovery_results_with_sql_store() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        client = TestClient(create_app(settings=settings))
        created = client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-passive-sql-1",
                "root_domains": ["example.test"],
            },
        )
        assert created.status_code == 200
        discovery = client.post(
            "/engagements/eng-api-passive-sql-1/passive-discovery:run",
            json={
                "profile": {
                    "connector_names": ["scope_seed"],
                    "dry_run": True,
                    "include_scope_seeds": True,
                },
                "ingest_candidates": True,
            },
        )
        assert discovery.status_code == 200

        restarted_client = TestClient(create_app(settings=settings))
        assets_response = restarted_client.get("/engagements/eng-api-passive-sql-1/assets")
        events_response = restarted_client.get("/engagements/eng-api-passive-sql-1/events")

        assert [asset["value"] for asset in assets_response.json()["assets"]] == ["example.test"]
        assert [event["event_type"] for event in events_response.json()["events"]] == [
            "engagement.created",
            "agent_runtime.worker_pool_configured",
            "passive_discovery.completed",
            "assets.ingested",
        ]
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()


def test_control_plane_api_persists_web_surface_assessment_with_sql_store() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        client = TestClient(create_app(settings=settings))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-web-surface-sql-1",
                "root_domains": ["example.test"],
            },
        )
        ingested = client.post(
            "/engagements/eng-api-web-surface-sql-1/assets:ingest",
            json={
                "discoveries": [
                    {
                        "asset_type": "subdomain",
                        "value": "www.example.test",
                        "source_id": "manual-1",
                        "source_type": "operator_manual",
                    }
                ]
            },
        )
        asset_id = ingested.json()["assets"][0]["asset_id"]
        client.post(
            "/engagements/eng-api-web-surface-sql-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        probed = client.post(
            "/engagements/eng-api-web-surface-sql-1/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "profile": {"dry_run": True, "include_tlsx": False, "include_wafw00f": False, "include_cdncheck": False},
            },
        )
        assert probed.status_code == 200

        restarted_client = TestClient(create_app(settings=settings))
        preview = restarted_client.post(
            "/engagements/eng-api-web-surface-sql-1/handoffs:preview",
            json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
        )
        events_response = restarted_client.get("/engagements/eng-api-web-surface-sql-1/events")

        assert preview.status_code == 200
        assert "https://www.example.test" in preview.json()["package"]["web_surface"]["urls"]
        assert preview.json()["package"]["relations"][0]["relation_type"] == "hosts_service"
        assert "web_surface.assessed" in [event["event_type"] for event in events_response.json()["events"]]
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()


def test_control_plane_api_persists_prepared_host_runs_with_sql_store() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        client = TestClient(create_app(settings=settings))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-hostrun-sql-1",
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        ingested = client.post(
            "/engagements/eng-api-hostrun-sql-1/assets:ingest",
            json={
                "discoveries": [
                    {
                        "asset_type": "subdomain",
                        "value": "www.example.test",
                        "source_id": "manual-1",
                        "source_type": "operator_manual",
                    }
                ]
            },
        )
        asset_id = ingested.json()["assets"][0]["asset_id"]
        approved = client.post(
            "/engagements/eng-api-hostrun-sql-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        assert approved.status_code == 200
        probed = client.post(
            "/engagements/eng-api-hostrun-sql-1/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "profile": {"dry_run": True, "include_tlsx": False, "include_wafw00f": False, "include_cdncheck": False},
            },
        )
        assert probed.status_code == 200
        prepared = client.post(
            "/engagements/eng-api-hostrun-sql-1/host-runs:prepare",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "skill_refs": ["web-safe-recon"],
                "max_steps": 3,
            },
        )
        assert prepared.status_code == 200
        run_id = prepared.json()["host_runs"][0]["run_id"]
        assert prepared.json()["host_runs"][0]["status"] == "prepared"
        assert prepared.json()["host_runs"][0]["handoff"]["skill_refs"] == ["web-safe-recon"]

        restarted_client = TestClient(create_app(settings=settings))
        host_runs = restarted_client.get("/engagements/eng-api-hostrun-sql-1/host-runs")
        events_response = restarted_client.get("/engagements/eng-api-hostrun-sql-1/events")

        assert host_runs.status_code == 200
        assert host_runs.json()["host_runs"][0]["run_id"] == run_id
        event_types = [event["event_type"] for event in events_response.json()["events"]]
        assert "host_run.prepared" in event_types
        # The retired per-node Host materializer must not reappear as a
        # second execution identity for one persistent target session.
        assert "agent_runtime.host_stage_materialized" not in event_types
        assert "action_request.created" in event_types
        assert "host_runs.prepared" in event_types
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()


def test_control_plane_api_persists_started_host_run_state_with_sql_store() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        with workspace_temp_dir("sql-host-run-start") as temp_dir:
            model_store = LocalModelConfigStore(
                ModelProviderDefaults(),
                config_path=temp_dir / "config" / "model-provider.json",
                secret_path=temp_dir / "secrets" / "model-provider.env",
                environ={},
            )
        client = TestClient(
            create_app(settings=settings, host_run_executor=FakeHostRunExecutor(), model_config_store=model_store)
        )
        client.put(
            "/model-provider",
            json={
                "provider": "openai_compatible",
                "model": "compatible-model",
                "base_url": "https://models.example.test",
                "api_path": "/v1/chat/completions",
                "auth_env": "MODEL_API_KEY",
                "api_key": "secret-from-web",
                "actor_id": "operator",
            },
        )
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-hostrun-start-sql-1",
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        ingested = client.post(
            "/engagements/eng-api-hostrun-start-sql-1/assets:ingest",
            json={
                "discoveries": [
                    {
                        "asset_type": "subdomain",
                        "value": "www.example.test",
                        "source_id": "manual-1",
                        "source_type": "operator_manual",
                    }
                ]
            },
        )
        asset_id = ingested.json()["assets"][0]["asset_id"]
        client.post(
            "/engagements/eng-api-hostrun-start-sql-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-api-hostrun-start-sql-1/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "profile": {"dry_run": True, "include_tlsx": False, "include_wafw00f": False, "include_cdncheck": False},
            },
        )
        prepared = client.post(
            "/engagements/eng-api-hostrun-start-sql-1/host-runs:prepare",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "max_steps": 3,
            },
        )
        run_id = prepared.json()["host_runs"][0]["run_id"]

        started = client.post(
            f"/engagements/eng-api-hostrun-start-sql-1/host-runs/{run_id}:start",
            json={"actor_id": "operator"},
        )

        restarted_client = TestClient(create_app(settings=settings, host_run_executor=FakeHostRunExecutor()))
        host_runs = restarted_client.get("/engagements/eng-api-hostrun-start-sql-1/host-runs")
        events_response = restarted_client.get("/engagements/eng-api-hostrun-start-sql-1/events")

        assert started.status_code == 200
        assert host_runs.status_code == 200
        assert host_runs.json()["host_runs"][0]["status"] == "running"
        assert host_runs.json()["host_runs"][0]["process_id"] == 1357
        event_types = [event["event_type"] for event in events_response.json()["events"]]
        assert "host_run.started" in event_types
        assert event_types[-1] in {"host_run.started", "action_request.completed"}


def test_control_plane_api_persists_host_evidence_sync_events_with_sql_store() -> None:
    with disposable_sqlite_path() as database_path, workspace_temp_dir("sql-host-evidence") as temp_dir:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        run_root = temp_dir / "runtime" / "host-runs"
        evidence_store = EvidenceStore(run_root, run_id="sql-host-evidence-1")
        run_dir = evidence_store.run_dir
        evidence_store.write_tool_artifact(
            "curl",
            "stdout",
            "HTTP/1.1 200 OK\nServer: Apache\n",
        )
        evidence_store.write_report_json({"headline": "SQL host evidence summary"})

        session = SessionStore.open_existing(run_dir, "sql-host-evidence-1")
        session.record_start(
            config={"llm": {"provider": "deepseek_official", "model": "deepseek-chat"}},
            intent={
                "mode": "resume",
                "planner": "llm_first",
                "target_input_type": "host",
                "selected_target": "www.example.test",
            },
            scope={
                "allowed_hosts": ["example.test"],
                "denied_hosts": [],
                "allow_subnet_targets": False,
                "max_hosts_per_run": 1,
            },
            tools=[{"tool_id": "curl", "available": True}],
            system_prompt="NetSec V2 operator prompt",
        )
        session.write_checkpoint(
            {
                "phase": "host_pentest",
                "step_index": 3,
                "event": "checkpoint.sync",
                "pending_actions": ["sync"],
                "last_control_action": "sync",
                "last_control_reason": "evidence capture",
            }
        )
        session.write_recap(
            {"kind": "structured_session_recap_v1", "headline": "SQL host branch ready"},
            phase="host_pentest",
            step_index=3,
        )

        client = TestClient(create_app(settings=settings))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-host-evidence-sql-1",
                "root_domains": ["example.test"],
            },
        )
        ingested = client.post(
            "/engagements/eng-api-host-evidence-sql-1/assets:ingest",
            json={
                "discoveries": [
                    {
                        "asset_type": "subdomain",
                        "value": "www.example.test",
                        "source_id": "manual-1",
                        "source_type": "operator_manual",
                    }
                ]
            },
        )
        asset_id = ingested.json()["assets"][0]["asset_id"]
        client.post(
            "/engagements/eng-api-host-evidence-sql-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        store = client.app.state.store
        handoff = PentestHandoff(
            handoff_id="handoff-sql-host-evidence-1",
            source_package_id="pkg-sql-host-evidence-1",
            target=PentestTarget(asset_id=asset_id, host="www.example.test"),
            approved_asset_ids=(asset_id,),
            scope_snapshot=store.get_engagement("eng-api-host-evidence-sql-1").scope_snapshot,
            run_isolation=RunIsolation(
                run_namespace="sql-host-evidence-1",
                evidence_namespace="evidence-sql-host-evidence-1",
                approval_queue_id="approval-sql-host-evidence-1",
            ),
        )
        host_run = HostRunRecord(
            run_id="sql-host-evidence-1",
            engagement_id="eng-api-host-evidence-sql-1",
            handoff=handoff,
        )
        created = store.create_host_run(host_run, actor="operator")
        store.update_host_run(
            created.model_copy(
                update={
                    "log_artifact_uri": str(run_dir),
                    "status": HostRunStatus.FAILED,
                    "execution_requested": True,
                    "last_message": "failed after evidence capture",
                    "exit_code": 1,
                    "started_at": datetime.now(timezone.utc),
                    "completed_at": datetime.now(timezone.utc),
                    "updated_at": datetime.now(timezone.utc),
                }
            ),
            actor="operator",
        )

        sync = client.post(
            "/engagements/eng-api-host-evidence-sql-1/host-runs/sql-host-evidence-1:sync-evidence",
            json={"actor_id": "operator"},
        )
        sync_detail = client.get(
            "/engagements/eng-api-host-evidence-sql-1/host-runs/evidence-syncs/"
            f"{sync.json()['sync']['sync_id']}"
        )
        restarted_client = TestClient(create_app(settings=settings))
        evidence = restarted_client.get("/engagements/eng-api-host-evidence-sql-1/evidence")
        events_response = restarted_client.get("/engagements/eng-api-host-evidence-sql-1/events")
        report = restarted_client.get("/engagements/eng-api-host-evidence-sql-1/report?kind=audit")

        assert sync.status_code == 200
        assert sync.json()["sync"]["artifacts"]
        assert sync_detail.status_code == 200
        assert sync_detail.json()["sync"]["sync_id"] == sync.json()["sync"]["sync_id"]
        assert sync_detail.json()["event"]["event_type"] == "host_run.evidence_synced"
        assert evidence.status_code == 200
        assert report.status_code == 200
        assert any(ref["stage"] == "host_pentest" for ref in evidence.json()["evidence_refs"])
        assert any(event["event_type"] == "host_run.evidence_synced" for event in events_response.json()["events"])
        assert events_response.json()["events"][-1]["payload"]["artifacts"]
        # The platform authors no report body (review 16 §7.20), so the machine
        # view is where a reader finds the sync: the section, not a rendered table.
        assert report.json()["markdown"] == ""
        host_evidence = [
            section
            for section in report.json()["sections"]
            if section["section_id"] == "host_evidence"
        ]
        assert host_evidence and host_evidence[0]["items"]
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()



def test_sql_store_reconciles_owner_column_on_legacy_database() -> None:
    """A database created before multi-tenant isolation must get owner_user_id."""
    with disposable_sqlite_path() as database_path:
        url = sqlite_url(database_path)
        store = SqlControlPlaneStore(url)
        with store.engine.begin() as conn:
            conn.execute(text("ALTER TABLE control_plane_engagements DROP COLUMN owner_user_id"))
        # A fresh store runs initialize_schema again and must re-add the column.
        upgraded = SqlControlPlaneStore(url)
        record = upgraded.create_engagement(
            EngagementCreateRequest(engagement_id="legacy-owner-1", root_domains=("example.test",)),
            owner_user_id="user_tenant_1",
        )
        assert record.owner_user_id == "user_tenant_1"
        assert upgraded.get_engagement("legacy-owner-1").owner_user_id == "user_tenant_1"


def test_sql_store_persists_runtime_lease_owner_as_a_revisioned_row(tmp_path: Path) -> None:
    with disposable_sqlite_path() as path:
        store = SqlControlPlaneStore(sqlite_url(path))
        engagement = store.create_engagement(
            EngagementCreateRequest(
                engagement_id="eng-runtime-lease",
                root_domains=("example.test",),
            )
        )
        now = datetime.now(timezone.utc)
        lease = AgentRuntimeTaskLease(
            lease_id="lease-runtime-1",
            task_id="task-runtime-1",
            worker_id="worker-1",
            holder_id="holder-1",
            expires_at=now + timedelta(minutes=5),
        )

        store.persist_runtime_lease(engagement.engagement_id, lease.task_id, lease)
        loaded = store.load_runtime_lease(engagement.engagement_id, lease.task_id)

        assert loaded is not None
        assert loaded.lease_id == lease.lease_id
        assert store.list_runtime_leases(engagement.engagement_id) == {lease.task_id: loaded}

        heartbeat = loaded.model_copy(
            update={
                "heartbeat_at": now + timedelta(seconds=30),
                "expires_at": now + timedelta(minutes=6),
                "heartbeat_count": 1,
            }
        )
        store.persist_runtime_lease(engagement.engagement_id, heartbeat.task_id, heartbeat)

        with store.engine.connect() as conn:
            revision = conn.execute(
                text(
                    "SELECT revision FROM control_plane_runtime_leases "
                    "WHERE engagement_id=:engagement_id AND task_id=:task_id"
                ),
                {"engagement_id": engagement.engagement_id, "task_id": lease.task_id},
            ).scalar_one()
        assert revision == 2

        store.delete_engagement(engagement.engagement_id)
