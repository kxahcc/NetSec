from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, ServerSettings, SqlControlPlaneStore, create_app  # noqa: E402
from netsec_control_plane.host_scheduler import HostRunLaunch, HostRunLaunchResult  # noqa: E402
from netsec_v2_contracts import AssetStatus, AssetType, HostRunRecord, HostRunStatus  # noqa: E402
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402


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
        assert [event["event_type"] for event in events_response.json()["events"]][-2:] == [
            "host_run.prepared",
            "host_runs.prepared",
        ]
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()


def test_control_plane_api_persists_started_host_run_state_with_sql_store() -> None:
    with disposable_sqlite_path() as database_path:
        database_url = sqlite_url(database_path)
        settings = ServerSettings(database_url=database_url)
        client = TestClient(create_app(settings=settings, host_run_executor=FakeHostRunExecutor()))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-api-hostrun-start-sql-1",
                "root_domains": ["example.test"],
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
        assert events_response.json()["events"][-1]["event_type"] == "host_run.started"
        restarted_client.app.state.store.engine.dispose()
        client.app.state.store.engine.dispose()
