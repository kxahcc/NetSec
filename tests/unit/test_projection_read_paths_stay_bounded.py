from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "web-intel-agent"))
sys.path.insert(0, str(ROOT / "services" / "skill-service"))
sys.path.insert(0, str(ROOT / "services" / "knowledge-service"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import (  # noqa: E402
    EngagementCreateRequest,
    InMemoryControlPlaneStore,
    create_app,
)
from netsec_control_plane.reporting import EngagementReportResponse  # noqa: E402
from netsec_control_plane.route_reports import (  # noqa: E402
    _with_report_currentness,
)
from netsec_control_plane.route_engagements_reports import _REPORT_READ_CACHE  # noqa: E402
from netsec_control_plane.app import (  # noqa: E402
    _link_project_report_to_host_conversation,
    _report_snapshot_by_id,
)


def test_project_report_links_to_terminal_host_conversation() -> None:
    class Report:
        mission_id = ""
        conversation_id = ""

        def model_copy(self, *, update: dict[str, str]):
            clone = Report()
            clone.mission_id = update["mission_id"]
            clone.conversation_id = update["conversation_id"]
            return clone

    linked = _link_project_report_to_host_conversation(
        Report(),
        host_runs=(
            SimpleNamespace(
                mission_id="mission-host-old",
                conversation_id="conversation-old",
                started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            ),
            SimpleNamespace(
                mission_id="mission-host-new",
                conversation_id="conversation-new",
                started_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
            ),
        ),
    )

    assert linked.mission_id == "mission-host-new"
    assert linked.conversation_id == "conversation-new"


class CountingStore:
    def __init__(self) -> None:
        self.inner = InMemoryControlPlaneStore()
        self.full_event_reads = 0
        self.event_type_reads = 0
        self.global_event_type_reads = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def list_events(self, engagement_id: str):
        self.full_event_reads += 1
        return self.inner.list_events(engagement_id)

    def list_events_by_types(
        self,
        engagement_id: str,
        event_types: tuple[str, ...],
    ):
        self.event_type_reads += 1
        return self.inner.list_events_by_types(engagement_id, event_types)

    def list_events_by_types_globally(self, event_types: tuple[str, ...]):
        self.global_event_type_reads += 1
        return self.inner.list_events_by_types_globally(event_types)


def test_lightweight_global_conversations_do_not_rebuild_full_project_projections() -> None:
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-light-conversations",
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )
    before = store.full_event_reads

    response = client.get("/agent-conversations?lightweight=true")

    assert response.status_code == 200, response.text
    conversations = response.json()["conversations"]
    assert len(conversations) == 1
    assert conversations[0]["engagement_id"] == "eng-light-conversations"
    assert conversations[0]["mission_type"] == "web_asset"
    assert store.full_event_reads == before
    assert store.global_event_type_reads >= 1


def test_report_lifecycle_reads_only_report_events() -> None:
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-report-lifecycle-bounded",
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )
    before = store.full_event_reads

    response = client.get(
        "/engagements/eng-report-lifecycle-bounded/reports?language=en-US"
    )

    assert response.status_code == 200, response.text
    assert response.json()["revisions"] == []
    assert store.full_event_reads == before
    assert store.event_type_reads == 1


def test_live_report_fallback_is_not_frozen_under_lifecycle_cache_key() -> None:
    engagement_id = "eng-report-live-fallback-not-frozen"
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id=engagement_id,
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )
    _REPORT_READ_CACHE.clear()

    response = client.get(
        f"/engagements/{engagement_id}/report?language=zh-CN&view=latest"
    )

    assert response.status_code == 200, response.text
    assert not any(key[0] == engagement_id for key in _REPORT_READ_CACHE)


def test_persisted_report_repeat_read_is_cached_by_ledger_generation() -> None:
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-report-read-cache",
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )
    draft = client.post(
        "/engagements/eng-report-read-cache/reports:draft",
        json={"actor_id": "operator", "response_language": "zh-CN"},
    )
    assert draft.status_code == 200, draft.text

    first = client.get(
        "/engagements/eng-report-read-cache/report?language=zh-CN&view=latest"
    )
    full_reads_after_first = store.full_event_reads
    second = client.get(
        "/engagements/eng-report-read-cache/report?language=zh-CN&view=latest"
    )

    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert second.json()["report_id"] == first.json()["report_id"]
    assert store.full_event_reads == full_reads_after_first
    fallback = client.get(
        "/engagements/eng-report-read-cache/report?language=en-US&view=latest"
    )
    assert fallback.status_code == 200, fallback.text
    assert fallback.json()["response_language"] == "zh-CN"
    assert fallback.json()["report_id"] == first.json()["report_id"]
    full_reads_after_fallback = store.full_event_reads

    store.append_event(
        "eng-report-read-cache",
        event_type="host.tool_batch.completed",
        actor="host_target_agent",
        payload={"recent_results": []},
    )
    third = client.get(
        "/engagements/eng-report-read-cache/report?language=zh-CN&view=latest"
    )
    assert third.status_code == 200, third.text
    assert third.json()["report_id"] == first.json()["report_id"]
    assert store.full_event_reads == full_reads_after_fallback

    second_draft = client.post(
        "/engagements/eng-report-read-cache/reports:draft",
        json={"actor_id": "operator", "response_language": "zh-CN"},
    )
    assert second_draft.status_code == 200, second_draft.text
    refreshed = client.get(
        "/engagements/eng-report-read-cache/report?language=zh-CN&view=latest"
    )
    assert refreshed.status_code == 200, refreshed.text
    assert refreshed.json()["report_id"] != first.json()["report_id"]


def test_report_lifecycle_list_does_not_return_the_wrong_requested_language() -> None:
    engagement_id = "eng-report-language-fallback"
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id=engagement_id,
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )
    draft = client.post(
        f"/engagements/{engagement_id}/reports:draft",
        json={"actor_id": "operator", "response_language": "zh-CN"},
    )
    assert draft.status_code == 200, draft.text

    lifecycle = client.get(
        f"/engagements/{engagement_id}/reports?language=en-US&kind=results"
    )

    assert lifecycle.status_code == 200, lifecycle.text
    revisions = lifecycle.json()["revisions"]
    assert revisions == []


def test_results_report_language_fallback_never_returns_an_audit_report() -> None:
    engagement_id = "eng-report-kind-fallback"
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id=engagement_id,
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )

    results = client.post(
        f"/engagements/{engagement_id}/reports:draft",
        json={
            "actor_id": "operator",
            "response_language": "zh-CN",
            "report_kind": "results",
        },
    )
    assert results.status_code == 200, results.text
    audit = client.post(
        f"/engagements/{engagement_id}/reports:draft",
        json={
            "actor_id": "operator",
            "response_language": "zh-CN",
            "report_kind": "audit",
        },
    )
    assert audit.status_code == 200, audit.text

    read = client.get(
        f"/engagements/{engagement_id}/report"
        "?language=en-US&kind=results&view=latest"
    )

    assert read.status_code == 200, read.text
    assert read.json()["report_kind"] == "results"
    assert read.json()["report_id"] == results.json()["report_id"]
    assert read.json()["response_language"] == "zh-CN"


def test_persisted_report_currentness_does_not_rebuild_the_report() -> None:
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-report-currentness-bounded",
            root_domains=("example.test",),
        )
    )
    report = EngagementReportResponse(
        engagement_id="eng-report-currentness-bounded",
        report_id="report-bounded:r1",
        document_id="report-bounded",
        revision=1,
        lifecycle_status="draft",
        generated_at=datetime.now(timezone.utc),
        title="Bounded report",
        executive_summary="",
        safety_boundary=(),
        source_sha256="a" * 64,
        markdown_sha256="",
        metrics={},
        sections=(),
        markdown="",
    )

    store.append_event(
        report.engagement_id,
        event_type="agent_runtime.task_updated",
        actor="report_writer",
        payload={
            "task_id": f"task.report.writer.{report.engagement_id}",
            "update": {"status": "completed"},
        },
    )
    store.append_event(
        report.engagement_id,
        event_type="agent_runtime.task_created",
        actor="report_writer",
        payload={
            "task": {
                "task_id": "task.report.writer.eng-report-currentness-bounded.abc",
                "worker_kind": "report_writer",
                "metadata": {"report_writer": True},
            }
        },
    )
    store.append_event(
        report.engagement_id,
        event_type="agent_runtime.worker_pool_configured",
        actor="embedded_agent_worker",
        payload={"enabled": False, "paused": False},
    )

    result = _with_report_currentness(store, report)

    assert result.is_source_current is True
    assert store.full_event_reads == 0

    store.append_event(
        report.engagement_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="host_pentest",
        payload={"task_id": "task.host.new-evidence"},
    )

    stale = _with_report_currentness(store, report)

    assert stale.is_source_current is False


def test_persisted_report_currentness_uses_ledger_order_not_wall_clock() -> None:
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-report-currentness-clock",
            root_domains=("example.test",),
        )
    )
    report = EngagementReportResponse(
        engagement_id="eng-report-currentness-clock",
        report_id="reportdoc_clock:r1",
        document_id="reportdoc_clock",
        revision=1,
        lifecycle_status="draft",
        # Deliberately later than every event in the test: the old timestamp
        # comparison would miss real post-report evidence and call it current.
        generated_at=datetime(2099, 1, 1, tzinfo=timezone.utc),
        title="Clock-safe report",
        executive_summary="",
        safety_boundary=(),
        source_sha256="c" * 64,
        markdown_sha256="d" * 64,
        metrics={},
        sections=(),
        markdown="# Report",
    )
    store.append_event(
        report.engagement_id,
        event_type="report.draft_created",
        actor="host_target_agent",
        payload={
            "lifecycle": {
                "document_id": report.document_id,
                "report_id": report.report_id,
                "engagement_id": report.engagement_id,
                "revision": 1,
                "status": "draft",
            },
            "report": {"report_id": report.report_id, "markdown": report.markdown},
        },
    )
    store.append_event(
        report.engagement_id,
        event_type="agent_runtime.task_updated",
        actor="report_writer",
        payload={
            "task_id": f"task.report.writer.{report.engagement_id}",
            "update": {"status": "completed"},
        },
    )

    result = _with_report_currentness(store, report)

    # The writer's own lifecycle churn is not new report content.
    assert result.is_source_current is True
    assert store.full_event_reads == 0

    store.append_event(
        report.engagement_id,
        event_type="host.tool_batch.completed",
        actor="host_target_agent",
        payload={"task_id": "task.host.real-new-evidence"},
    )

    stale = _with_report_currentness(store, report)

    assert stale.is_source_current is False


def test_persisted_report_lookup_uses_the_global_report_event_index() -> None:
    store = CountingStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-report-lookup-bounded",
            root_domains=("example.test",),
        )
    )
    report_id = "reportdoc_bounded:r1"
    store.append_event(
        engagement.engagement_id,
        event_type="report.draft_created",
        actor="operator",
        payload={
            "lifecycle": {
                "document_id": "reportdoc_bounded",
                "report_id": report_id,
                "engagement_id": engagement.engagement_id,
                "revision": 1,
                "status": "draft",
            },
            "report": {
                "schema_version": "netsec.report/1",
                "engagement_id": engagement.engagement_id,
                "report_id": report_id,
                "document_id": "reportdoc_bounded",
                "revision": 1,
                "lifecycle_status": "draft",
                "title": "Bounded report",
                "executive_summary": "",
                "safety_boundary": [],
                "source_sha256": "a" * 64,
                "markdown_sha256": "",
                "metrics": {},
                "sections": [],
                "markdown": "",
                "generated_at": datetime.now(timezone.utc).isoformat(),
            },
        },
    )
    before_full = store.full_event_reads
    before_global = store.global_event_type_reads

    snapshot = _report_snapshot_by_id(report_id, active_store=store)

    assert snapshot.report_id == report_id
    assert store.full_event_reads == before_full
    assert store.global_event_type_reads == before_global + 1


def test_lightweight_conversation_catalog_hides_archived_primary() -> None:
    store = CountingStore()
    store.create_engagement(
        EngagementCreateRequest(
            engagement_id="eng-light-conversation-archive",
            root_domains=("example.test",),
        )
    )
    client = TestClient(
        create_app(store=store, enable_background_services=False)
    )
    conversation = client.get(
        "/engagements/eng-light-conversation-archive/agent-conversations"
    ).json()["conversations"][0]

    archived = client.delete(
        f"/conversations/{conversation['conversation_id']}"
        "?actor_id=operator&reason=test"
    )

    assert archived.status_code == 200, archived.text
    response = client.get("/agent-conversations?lightweight=true")
    assert response.status_code == 200, response.text
    assert response.json()["conversations"] == []
