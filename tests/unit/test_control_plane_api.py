from __future__ import annotations

import hashlib
import importlib
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore, ServerSettings, create_app, require_safe_bind  # noqa: E402
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults, ModelProviderUpdate  # noqa: E402
from netsec_control_plane.host_scheduler import HostRunLaunch, HostRunLaunchResult  # noqa: E402
from agent.storage.session import SessionStore  # noqa: E402
from netsec_knowledge_service import KnowledgeCatalogStore, KnowledgeRegistry  # noqa: E402
from netsec_skill_service import SkillDraftStore, SkillRegistry  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AssetStatus,
    AssetType,
    CandidateFinding,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    HostRunRecord,
    HostRunStatus,
    TargetBinding,
    WebSurface,
)


class FakeHostRunExecutor:
    def __init__(self) -> None:
        self.started: list[HostRunRecord] = []

    def start(self, record: HostRunRecord) -> HostRunLaunch:
        self.started.append(record)
        return HostRunLaunch(
            result=HostRunLaunchResult(
                status=HostRunStatus.RUNNING,
                process_id=2468,
                log_artifact_uri="runtime/host-runs/fake",
                message="fake host run started",
            )
        )


@contextmanager
def workspace_temp_dir(prefix: str) -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-temp" / f"{prefix}-{uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_control_plane_api_runs_engagement_asset_approval_and_selection_flow() -> None:
    client = TestClient(create_app())
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["host"] == "127.0.0.1"

    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-1",
            "root_domains": ["Example.Test."],
            "risk_mode": "standard_verify",
        },
    )
    assert created.status_code == 200
    assert created.json()["scope_snapshot"]["allowed_roots"] == ["example.test"]

    ingested = client.post(
        "/engagements/eng-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "ct-1",
                    "source_type": "ct",
                }
            ]
        },
    )
    assert ingested.status_code == 200
    asset_id = ingested.json()["assets"][0]["asset_id"]

    blocked = client.post(
        "/engagements/eng-1/targets:select",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert blocked.status_code == 400

    approved = client.post(
        "/engagements/eng-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator", "reason": "lab owned"},
    )
    assert approved.status_code == 200
    assert approved.json()["assets"][0]["status"] == "approved"

    selected = client.post(
        "/engagements/eng-1/targets:select",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert selected.status_code == 200
    assert selected.json()["selected_assets"][0]["asset_id"] == asset_id

    blocked_handoff = client.post(
        "/engagements/eng-1/handoffs:preview",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )

    assert blocked_handoff.status_code == 400
    assert "web-surface:probe" in blocked_handoff.json()["detail"]

    probed = client.post(
        "/engagements/eng-1/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    handoff = client.post(
        "/engagements/eng-1/handoffs:preview",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert probed.status_code == 200
    assert handoff.status_code == 200
    assert handoff.json()["handoffs"][0]["target"]["host"] == "www.example.test"
    assert "present" not in handoff.json()["invocations"][0]["command"]
    assert "run" in handoff.json()["invocations"][0]["command"]

    events = client.get("/engagements/eng-1/events")
    assert [event["event_type"] for event in events.json()["events"]] == [
        "engagement.created",
        "assets.ingested",
        "assets.approved",
        "targets.selected",
        "web_surface.assessed",
        "targets.selected",
        "handoffs.previewed",
    ]


def test_non_loopback_bind_requires_authentication() -> None:
    with pytest.raises(ValueError):
        require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=False))

    require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=True))


def test_operator_console_static_entrypoint_is_served() -> None:
    client = TestClient(create_app())

    response = client.get("/console/operator-console.html")

    assert response.status_code == 200
    assert "NetSec V2 Operator Console" in response.text
    assert "Run passive discovery" in response.text
    assert "Run web surface probe" in response.text
    assert "Web Surface" in response.text
    assert "Web Security Candidates" in response.text
    assert "Evidence Explorer" in response.text
    assert "Asset Graph" in response.text
    assert "Select visible" in response.text
    assert "Reject selected" in response.text
    assert "Knowledge Gateway" in response.text
    assert "Knowledge Catalog" in response.text
    assert "Import/update source" in response.text
    assert "Refresh catalog" in response.text
    assert "Rebuild index" in response.text
    assert "Generate Skill draft" in response.text
    assert "Skill Drafts" in response.text
    assert "Report Preview" in response.text
    assert "Download Markdown" in response.text
    assert "Include Nmap version-light" in response.text
    assert "Skill Recommendations" in response.text
    assert "Model Provider" in response.text
    assert "Flow State" in response.text
    assert "Supervisor guidance" in response.text
    assert "Save model config" in response.text
    assert "Prepare Host run" in response.text
    assert "Host Runs" in response.text


def test_operator_console_root_prefers_react_build_and_keeps_legacy_fallback(monkeypatch) -> None:
    control_plane_app = importlib.import_module("netsec_control_plane.app")
    with workspace_temp_dir("console-root") as temp_dir:
        missing_dist = temp_dir / "missing-dist"
        monkeypatch.setattr(control_plane_app, "_react_console_dist", lambda: missing_dist)
        monkeypatch.setattr(control_plane_app, "_react_console_index", lambda: missing_dist / "index.html")

        fallback_client = TestClient(create_app())
        fallback_root = fallback_client.get("/", follow_redirects=False)

        assert fallback_root.status_code == 307
        assert fallback_root.headers["location"] == "/console/operator-console.html"

        dist = temp_dir / "react-dist"
        dist.mkdir()
        (dist / "index.html").write_text("<!doctype html><title>React Operator Console</title>", encoding="utf-8")
        monkeypatch.setattr(control_plane_app, "_react_console_dist", lambda: dist)
        monkeypatch.setattr(control_plane_app, "_react_console_index", lambda: dist / "index.html")

        react_client = TestClient(create_app())
        react_root = react_client.get("/", follow_redirects=False)
        react_app = react_client.get("/app/")

        assert react_root.status_code == 307
        assert react_root.headers["location"] == "/app/"
        assert react_app.status_code == 200
        assert "React Operator Console" in react_app.text


def test_control_plane_api_lists_engagement_summaries_with_flow_metrics() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-list-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "standard_verify",
        },
    )
    ingested = client.post(
        "/engagements/eng-list-api-1/assets:ingest",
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
    client.post("/engagements/eng-list-api-1/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})

    response = client.get("/engagements")

    assert response.status_code == 200
    summary = response.json()["engagements"][0]
    assert summary["engagement_id"] == "eng-list-api-1"
    assert summary["scope_snapshot"]["allowed_roots"] == ["example.test"]
    assert summary["current_phase"] == "web_surface_assessment"
    assert summary["ready_for_handoff"] is False
    assert summary["metrics"]["approved_asset_count"] == 1


def test_control_plane_api_reports_passive_discovery_tool_availability() -> None:
    client = TestClient(create_app())

    response = client.get("/web-intel/passive-discovery/tools")

    assert response.status_code == 200
    assert [tool["binary"] for tool in response.json()["tools"]] == ["subfinder", "amass"]


def test_control_plane_api_lists_and_recommends_approved_skills() -> None:
    client = TestClient(create_app())

    listed = client.get("/skills")
    recommended = client.post(
        "/skills:recommend",
        json={
            "context": {
                "technologies": ["generic-web"],
                "services": ["https"],
                "vulnerability_families": ["exposure"],
                "asset_type": "subdomain",
                "risk_mode": "safe_recon",
            }
        },
    )

    assert listed.status_code == 200
    assert "web-safe-recon" in [skill["name"] for skill in listed.json()["skills"]]
    assert recommended.status_code == 200
    assert recommended.json()["recommendations"][0]["skill"]["name"] == "web-safe-recon"
    assert "service:https" in recommended.json()["recommendations"][0]["reasons"]


def test_control_plane_api_runs_passive_discovery_and_ingests_candidates() -> None:
    client = TestClient(create_app())
    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-passive-api-1",
            "root_domains": ["example.test"],
            "cidrs": ["192.0.2.0/24"],
            "asns": ["AS64512"],
        },
    )
    assert created.status_code == 200

    discovery = client.post(
        "/engagements/eng-passive-api-1/passive-discovery:run",
        json={
            "profile": {
                "connector_names": ["scope_seed"],
                "dry_run": True,
                "include_scope_seeds": True,
            },
            "ingest_candidates": True,
            "actor_id": "operator",
        },
    )

    assert discovery.status_code == 200
    assert [item["value"] for item in discovery.json()["run"]["discoveries"]] == [
        "AS64512",
        "192.0.2.0/24",
        "example.test",
    ]
    assert discovery.json()["ingestion"]["assets"][0]["status"] == "candidate"

    events = client.get("/engagements/eng-passive-api-1/events")
    assert [event["event_type"] for event in events.json()["events"]] == [
        "engagement.created",
        "passive_discovery.completed",
        "assets.ingested",
    ]


def test_control_plane_api_reports_web_surface_tool_availability() -> None:
    client = TestClient(create_app())

    response = client.get("/web-intel/web-surface/tools")

    assert response.status_code == 200
    assert [tool["binary"] for tool in response.json()["tools"]] == [
        "httpx",
        "tlsx",
        "wafw00f",
        "cdncheck",
        "katana",
        "nuclei",
        "naabu",
        "nmap",
    ]


def test_control_plane_api_exposes_knowledge_sources_and_search() -> None:
    client = TestClient(create_app())

    sources = client.get("/knowledge/sources")
    search = client.post("/knowledge:search", json={"query": "web asset intelligence evidence", "max_results": 3})

    assert sources.status_code == 200
    assert any(source["source_id"] == "web-asset-intelligence-operating-principles" for source in sources.json()["sources"])
    assert search.status_code == 200
    assert search.json()["hits"]
    assert search.json()["hits"][0]["citation"]["usage_policy"]


def test_control_plane_api_manages_runtime_knowledge_catalog() -> None:
    with workspace_temp_dir("api-knowledge-catalog") as temp_dir:
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=temp_dir / "builtin-knowledge", extra_roots=(runtime_root,))
        client = TestClient(
            create_app(
                knowledge_registry=registry,
                knowledge_catalog_store=KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry),
            )
        )
        imported = client.post(
            "/knowledge/sources:upsert",
            json={
                "actor_id": "operator",
                "source_id": "operator-web-note",
                "title": "Operator Web Note",
                "body": "# Operator Web Note\n\nUse approved Web surface evidence and keep sources target-bound.\n",
                "source_type": "imported_file",
                "status": "draft",
                "trust_level": "operator_reviewed",
                "summary": "Operator-reviewed Web note.",
                "tags": ["web", "stage1"],
                "replace_existing": True,
            },
        )
        catalog = client.get("/knowledge/catalog")
        updated = client.post(
            "/knowledge/sources/operator-web-note:status",
            json={"actor_id": "operator", "status": "active", "reason": "publish"},
        )
        reindexed = client.post("/knowledge:reindex", json={"actor_id": "operator", "reason": "refresh"})
        sources = client.get("/knowledge/sources")
        search = client.post("/knowledge:search", json={"query": "target-bound", "max_results": 3})

        assert imported.status_code == 200
        assert imported.json()["entry"]["source"]["status"] == "draft"
        assert catalog.status_code == 200
        assert catalog.json()["entries"][0]["source"]["source_id"] == "operator-web-note"
        assert updated.status_code == 200
        assert updated.json()["entry"]["source"]["status"] == "active"
        assert reindexed.status_code == 200
        assert reindexed.json()["chunk_count"] >= 1
        assert sources.status_code == 200
        assert sources.json()["sources"][0]["source_id"] == "operator-web-note"
        assert search.status_code == 200
        assert search.json()["hits"][0]["source"]["source_id"] == "operator-web-note"


def test_control_plane_api_lists_stage1_evidence_refs() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-evidence-api-1", root_domains=("example.test",))
    )
    evidence_ref = EvidenceReference(
        evidence_id="evidence-web-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(domain="www.example.test"),
        artifact_uri="runtime/evidence/web-surface/run/asset/httpx.json",
        artifact_hash="sha256:abc123",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    store.record_web_assessment(
        engagement.engagement_id,
        web_surface=WebSurface(urls=("https://www.example.test",)),
        evidence_refs=(evidence_ref,),
    )
    client = TestClient(create_app(store=store))

    response = client.get("/engagements/eng-evidence-api-1/evidence")

    assert response.status_code == 200
    assert response.json()["evidence_refs"][0]["artifact_hash"] == "sha256:abc123"
    assert response.json()["evidence_refs"][0]["target_binding"]["domain"] == "www.example.test"


def test_control_plane_api_returns_latest_web_assessment_status() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-web-assessment-api-1", root_domains=("example.test",))
    )
    client = TestClient(create_app(store=store))
    empty = client.get("/engagements/eng-web-assessment-api-1/web-assessment")
    assert empty.status_code == 200
    assert empty.json()["assessment_present"] is False

    evidence_ref = EvidenceReference(
        evidence_id="evidence-finding-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(domain="www.example.test"),
        artifact_uri="runtime/evidence/web-surface/run/asset/nuclei.json",
        artifact_hash="sha256:def456",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    finding = CandidateFinding(
        finding_id="finding-admin-1",
        title="Exposed admin panel",
        category="exposed-panel",
        severity_signal="medium",
        evidence_refs=(evidence_ref,),
    )
    store.record_web_assessment(
        engagement.engagement_id,
        asset_ids=("asset_www_example_test",),
        web_surface=WebSurface(
            urls=("https://www.example.test",),
            technologies=("nginx",),
            services=("https",),
            admin_interfaces=("https://www.example.test/admin",),
        ),
        candidate_findings=(finding,),
        evidence_refs=(evidence_ref,),
    )

    response = client.get("/engagements/eng-web-assessment-api-1/web-assessment")

    assert response.status_code == 200
    assert response.json()["assessment_present"] is True
    assert response.json()["asset_ids"] == ["asset_www_example_test"]
    assert response.json()["web_surface"]["technologies"] == ["nginx"]
    assert response.json()["candidate_findings"][0]["category"] == "exposed-panel"
    assert response.json()["candidate_findings"][0]["evidence_refs"][0]["evidence_id"] == "evidence-finding-1"


def test_control_plane_api_distills_approves_and_lists_runtime_skill() -> None:
    with workspace_temp_dir("api-skill-distiller") as temp_dir:
        store = InMemoryControlPlaneStore()
        store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-skill-distill-api-1", root_domains=("example.test",))
        )
        approved_root = temp_dir / "approved-skills"
        client = TestClient(
            create_app(
                store=store,
                skill_registry=SkillRegistry(root=temp_dir / "builtin-skills", extra_roots=(approved_root,)),
                skill_draft_store=SkillDraftStore(draft_root=temp_dir / "drafts", approved_root=approved_root),
            )
        )
        ingested = client.post(
            "/engagements/eng-skill-distill-api-1/assets:ingest",
            json={
                "discoveries": [
                    {
                        "asset_type": "subdomain",
                        "value": "app.example.test",
                        "source_id": "manual-1",
                        "source_type": "operator_manual",
                    }
                ]
            },
        )
        asset_id = ingested.json()["assets"][0]["asset_id"]
        client.post(
            "/engagements/eng-skill-distill-api-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        evidence_ref = EvidenceReference(
            evidence_id="evidence-skill-1",
            stage=EvidenceStage.WEB_ASSET,
            target_binding=TargetBinding(domain="app.example.test"),
            artifact_uri="runtime/evidence/web-surface/run/asset/httpx.json",
            artifact_hash="sha256:skill123",
            evidence_type=EvidenceType.RAW_OUTPUT,
        )
        store.record_web_assessment(
            "eng-skill-distill-api-1",
            asset_ids=(asset_id,),
            web_surface=WebSurface(
                urls=("https://app.example.test",),
                technologies=("nginx",),
                services=("https",),
                admin_interfaces=("https://app.example.test/admin",),
            ),
            candidate_findings=(
                CandidateFinding(
                    finding_id="finding-skill-1",
                    title="Exposed admin panel",
                    category="exposed-panel",
                    severity_signal="medium",
                    evidence_refs=(evidence_ref,),
                ),
            ),
            evidence_refs=(evidence_ref,),
        )

        draft = client.post(
            "/engagements/eng-skill-distill-api-1/skills:draft",
            json={"actor_id": "operator", "name": "distilled-web-admin-panel"},
        )
        drafts = client.get("/skills/drafts")
        approved = client.post(
            "/engagements/eng-skill-distill-api-1/skills/drafts/distilled-web-admin-panel:approve",
            json={"actor_id": "operator", "notes": "pytest approval"},
        )
        skills = client.get("/skills")

        assert draft.status_code == 200
        assert draft.json()["result"]["ready_for_review"] is True
        assert draft.json()["draft_path"]
        assert "app.example.test" not in draft.json()["result"]["skill"]["body"]
        assert drafts.json()["drafts"][0]["name"] == "distilled-web-admin-panel"
        assert drafts.json()["drafts"][0]["ready_for_review"] is True
        assert drafts.json()["drafts"][0]["checks"][2]["check_id"] == "evidence_refs"
        assert approved.status_code == 200
        assert approved.json()["skill"]["status"] == "approved"
        assert any(skill["name"] == "distilled-web-admin-panel" for skill in skills.json()["skills"])


def test_control_plane_api_blocks_skill_distillation_without_assessed_approved_assets() -> None:
    store = InMemoryControlPlaneStore()
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-skill-distill-block-1", root_domains=("example.test",))
    )
    store.record_web_assessment(
        "eng-skill-distill-block-1",
        web_surface=WebSurface(urls=("https://assessment.example.test",), services=("https",)),
        asset_ids=(),
        evidence_refs=(),
    )
    client = TestClient(create_app(store=store))
    ingested = client.post(
        "/engagements/eng-skill-distill-block-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "app.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    client.post(
        "/engagements/eng-skill-distill-block-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )

    response = client.post(
        "/engagements/eng-skill-distill-block-1/skills:draft",
        json={"actor_id": "operator", "name": "blocked-skill"},
    )

    assert response.status_code == 400
    assert "approved assets covered by the latest Web assessment" in response.json()["detail"]


def test_control_plane_api_reports_flow_state_next_actions_and_stage_gates() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-flow-state-api-1",
            "root_domains": ["example.test"],
        },
    )

    empty = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert empty.status_code == 200
    assert empty.json()["current_phase"] == "asset_discovery"
    assert empty.json()["metrics"]["asset_count"] == 0
    assert "Run passive discovery" in empty.json()["recommended_actions"][0]

    ingested = client.post(
        "/engagements/eng-flow-state-api-1/assets:ingest",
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
    candidate = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert candidate.json()["current_phase"] == "scope_confirmation"
    assert candidate.json()["metrics"]["candidate_asset_count"] == 1

    client.post(
        "/engagements/eng-flow-state-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    approved = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert approved.json()["current_phase"] == "web_surface_assessment"
    assert approved.json()["metrics"]["approved_unassessed_asset_count"] == 1
    assert any("Web surface assessment" in blocker for blocker in approved.json()["blockers"])

    client.post(
        "/engagements/eng-flow-state-api-1/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    assessed = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert assessed.json()["current_phase"] == "stage2_handoff"
    assert assessed.json()["ready_for_handoff"] is True
    assert assessed.json()["metrics"]["handoff_ready_asset_count"] == 1

    client.post(
        "/engagements/eng-flow-state-api-1/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    prepared = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert prepared.json()["current_phase"] == "host_run_start"
    assert prepared.json()["metrics"]["prepared_host_run_count"] == 1
    assert any(step["step_id"] == "host_runs" and step["status"] == "ready" for step in prepared.json()["steps"])


def test_control_plane_api_returns_asset_graph_for_stage1_assessment() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-asset-graph-api-1",
            "root_domains": ["example.test"],
        },
    )
    ingested = client.post(
        "/engagements/eng-asset-graph-api-1/assets:ingest",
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

    graph_before_assessment = client.get("/engagements/eng-asset-graph-api-1/asset-graph")
    client.post(
        "/engagements/eng-asset-graph-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    client.post(
        "/engagements/eng-asset-graph-api-1/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    graph_after_assessment = client.get("/engagements/eng-asset-graph-api-1/asset-graph")

    assert graph_before_assessment.status_code == 200
    assert graph_before_assessment.json()["nodes"][0]["node_id"] == asset_id
    assert graph_before_assessment.json()["nodes"][0]["status"] == "candidate"
    assert graph_before_assessment.json()["edges"] == []

    assert graph_after_assessment.status_code == 200
    node_types = {node["node_type"] for node in graph_after_assessment.json()["nodes"]}
    assert {"subdomain", "web_service"}.issubset(node_types)
    assert any(node["node_id"].startswith("websvc_") for node in graph_after_assessment.json()["nodes"])
    assert graph_after_assessment.json()["edges"][0]["source_id"] == asset_id
    assert graph_after_assessment.json()["edges"][0]["relation_type"] == "hosts_service"
    assert "evidence_ids" in graph_after_assessment.json()["edges"][0]


def test_control_plane_api_returns_unified_report_preview_without_secret_leakage() -> None:
    with workspace_temp_dir("api-report-preview") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        model_store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="report-model",
                base_url="https://models.example.test",
                api_path="/v1/chat/completions",
                auth_env="MODEL_API_KEY",
                api_key="secret-from-web",
                actor_id="operator",
            )
        )
        client = TestClient(create_app(model_config_store=model_store))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-report-api-1",
                "root_domains": ["example.test"],
                "risk_mode": "standard_verify",
            },
        )
        ingested = client.post(
            "/engagements/eng-report-api-1/assets:ingest",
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
            "/engagements/eng-report-api-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-report-api-1/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "profile": {
                    "dry_run": True,
                    "include_tlsx": False,
                    "include_wafw00f": False,
                    "include_cdncheck": False,
                },
            },
        )
        client.post(
            "/engagements/eng-report-api-1/host-runs:prepare",
            json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
        )

        response = client.get("/engagements/eng-report-api-1/report")

        assert response.status_code == 200
        assert response.json()["title"] == "NetSec Agent V2 Engagement Report: eng-report-api-1"
        assert response.json()["schema_version"] == "netsec.report/1"
        assert response.json()["report_id"].startswith("rpt_")
        assert len(response.json()["source_sha256"]) == 64
        assert response.json()["markdown_sha256"] == hashlib.sha256(response.json()["markdown"].encode("utf-8")).hexdigest()
        assert "## Executive summary" in response.json()["markdown"]
        assert "## Safety boundary" in response.json()["markdown"]
        assert "## Web attack surface" in response.json()["markdown"]
        assert "## Host Pentest handoff and runs" in response.json()["markdown"]
        assert "## Remediation and next actions" in response.json()["markdown"]
        assert "## Flow state and gate guidance" in response.json()["markdown"]
        assert "secret-from-web" not in response.text
        assert "report-model" in response.json()["markdown"]

        markdown = client.get("/engagements/eng-report-api-1/report.md")

        assert markdown.status_code == 200
        assert markdown.headers["content-type"].startswith("text/markdown")
        assert markdown.headers["x-netsec-report-id"] == response.json()["report_id"]
        assert markdown.headers["x-netsec-report-source-sha256"] == response.json()["source_sha256"]
        assert "attachment; filename=\"netsec-v2-eng-report-api-1-" in markdown.headers["content-disposition"]
        assert "secret-from-web" not in markdown.text


def test_control_plane_api_runs_web_surface_probe_for_approved_assets_and_enriches_handoff() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-web-surface-api-1",
            "root_domains": ["example.test"],
        },
    )
    ingested = client.post(
        "/engagements/eng-web-surface-api-1/assets:ingest",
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

    blocked = client.post(
        "/engagements/eng-web-surface-api-1/web-surface:probe",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    assert blocked.status_code == 400

    client.post(
        "/engagements/eng-web-surface-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    probed = client.post(
        "/engagements/eng-web-surface-api-1/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    preview = client.post(
        "/engagements/eng-web-surface-api-1/handoffs:preview",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    events = client.get("/engagements/eng-web-surface-api-1/events")

    assert probed.status_code == 200
    assert probed.json()["run"]["dry_run"] is True
    assert [command["tool_name"] for command in probed.json()["run"]["planned_commands"]] == ["httpx", "httpx"]
    assert "https://www.example.test" in probed.json()["web_surface"]["urls"]
    assert probed.json()["relations"][0]["relation_type"] == "hosts_service"
    assert preview.status_code == 200
    assert "https://www.example.test" in preview.json()["package"]["web_surface"]["urls"]
    assert preview.json()["package"]["relations"][0]["relation_type"] == "hosts_service"
    assert preview.json()["handoffs"][0]["service_findings"][0]["service_id"].startswith("websvc_")
    assert "web_surface.assessed" in [event["event_type"] for event in events.json()["events"]]


def test_control_plane_api_blocks_handoff_for_assets_missing_web_assessment_coverage() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-web-coverage-api-1",
            "root_domains": ["example.test"],
        },
    )
    ingested = client.post(
        "/engagements/eng-web-coverage-api-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "one.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                },
                {
                    "asset_type": "subdomain",
                    "value": "two.example.test",
                    "source_id": "manual-2",
                    "source_type": "operator_manual",
                },
            ]
        },
    )
    asset_ids = [asset["asset_id"] for asset in ingested.json()["assets"]]
    client.post(
        "/engagements/eng-web-coverage-api-1/assets:approve",
        json={"asset_ids": asset_ids, "actor_id": "operator"},
    )
    probed = client.post(
        "/engagements/eng-web-coverage-api-1/web-surface:probe",
        json={
            "asset_ids": asset_ids,
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "max_assets": 1,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    blocked = client.post(
        "/engagements/eng-web-coverage-api-1/handoffs:preview",
        json={"asset_ids": [asset_ids[1]], "actor_id": "operator", "max_steps": 3},
    )

    assert probed.status_code == 200
    assert probed.json()["run"]["truncated"] is True
    assert blocked.status_code == 400
    assert "Web surface assessment coverage" in blocked.json()["detail"]


def test_control_plane_api_prepares_host_runs_from_approved_assets() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "standard_verify",
        },
    )
    ingested = client.post(
        "/engagements/eng-hostrun-api-1/assets:ingest",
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
        "/engagements/eng-hostrun-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    blocked_prepare = client.post(
        "/engagements/eng-hostrun-api-1/host-runs:prepare",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "reason": "operator staged host run",
            "skill_refs": ["web-safe-recon"],
            "max_steps": 3,
        },
    )
    client.post(
        "/engagements/eng-hostrun-api-1/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )

    prepared = client.post(
        "/engagements/eng-hostrun-api-1/host-runs:prepare",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "reason": "operator staged host run",
            "skill_refs": ["web-safe-recon"],
            "max_steps": 3,
        },
    )
    listed = client.get("/engagements/eng-hostrun-api-1/host-runs")

    assert blocked_prepare.status_code == 400
    assert prepared.status_code == 200
    assert prepared.json()["host_runs"][0]["status"] == "prepared"
    assert prepared.json()["host_runs"][0]["execution_requested"] is False
    assert prepared.json()["host_runs"][0]["handoff"]["skill_refs"] == ["web-safe-recon"]
    assert "present" not in prepared.json()["host_runs"][0]["invocation_command"]
    assert listed.json()["host_runs"][0]["run_id"] == prepared.json()["host_runs"][0]["run_id"]


def test_control_plane_api_prepares_isolated_host_runs_for_multiple_assets() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-multi-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "standard_verify",
        },
    )
    ingested = client.post(
        "/engagements/eng-hostrun-multi-api-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "one.example.test",
                    "source_id": "manual-1",
                    "source_type": "operator_manual",
                },
                {
                    "asset_type": "subdomain",
                    "value": "two.example.test",
                    "source_id": "manual-2",
                    "source_type": "operator_manual",
                },
            ]
        },
    )
    asset_ids = [asset["asset_id"] for asset in ingested.json()["assets"]]
    client.post(
        "/engagements/eng-hostrun-multi-api-1/assets:approve",
        json={"asset_ids": asset_ids, "actor_id": "operator"},
    )
    client.post(
        "/engagements/eng-hostrun-multi-api-1/web-surface:probe",
        json={
            "asset_ids": asset_ids,
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )

    prepared = client.post(
        "/engagements/eng-hostrun-multi-api-1/host-runs:prepare",
        json={
            "asset_ids": asset_ids,
            "actor_id": "operator",
            "reason": "operator staged multiple host runs",
            "max_steps": 3,
        },
    )
    listed = client.get("/engagements/eng-hostrun-multi-api-1/host-runs")

    assert prepared.status_code == 200
    assert len(prepared.json()["host_runs"]) == 2
    assert len({run["run_id"] for run in prepared.json()["host_runs"]}) == 2
    assert {run["handoff"]["target"]["host"] for run in prepared.json()["host_runs"]} == {
        "one.example.test",
        "two.example.test",
    }
    assert all(run["status"] == "prepared" for run in prepared.json()["host_runs"])
    assert len(listed.json()["host_runs"]) == 2


def test_control_plane_api_starts_prepared_host_run_with_explicit_operator_action() -> None:
    executor = FakeHostRunExecutor()
    client = TestClient(create_app(host_run_executor=executor))
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-start-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "standard_verify",
        },
    )
    ingested = client.post(
        "/engagements/eng-hostrun-start-api-1/assets:ingest",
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
        "/engagements/eng-hostrun-start-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    client.post(
        "/engagements/eng-hostrun-start-api-1/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "profile": {
                "dry_run": True,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    prepared = client.post(
        "/engagements/eng-hostrun-start-api-1/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    run_id = prepared.json()["host_runs"][0]["run_id"]

    started = client.post(
        f"/engagements/eng-hostrun-start-api-1/host-runs/{run_id}:start",
        json={"actor_id": "operator"},
    )
    duplicate = client.post(
        f"/engagements/eng-hostrun-start-api-1/host-runs/{run_id}:start",
        json={"actor_id": "operator"},
    )
    events = client.get("/engagements/eng-hostrun-start-api-1/events")

    assert started.status_code == 200
    assert started.json()["host_run"]["status"] == "running"
    assert started.json()["host_run"]["execution_requested"] is True
    assert started.json()["host_run"]["process_id"] == 2468
    assert executor.started[0].run_id == run_id
    assert duplicate.status_code == 400
    assert events.json()["events"][-1]["event_type"] == "host_run.started"


def test_control_plane_api_exposes_host_run_recovery_state() -> None:
    with workspace_temp_dir("api-hostrun-recovery") as temp_dir:
        store = InMemoryControlPlaneStore()
        executor = FakeHostRunExecutor()
        client = TestClient(create_app(store=store, host_run_executor=executor))
        engagement_id = "eng-hostrun-recovery-api-1"

        client.post(
            "/engagements",
            json={
                "engagement_id": engagement_id,
                "root_domains": ["example.test"],
                "risk_mode": "standard_verify",
            },
        )
        ingested = client.post(
            f"/engagements/{engagement_id}/assets:ingest",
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
            f"/engagements/{engagement_id}/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            f"/engagements/{engagement_id}/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "profile": {
                    "dry_run": True,
                    "include_tlsx": False,
                    "include_wafw00f": False,
                    "include_cdncheck": False,
                },
            },
        )
        prepared = client.post(
            f"/engagements/{engagement_id}/host-runs:prepare",
            json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
        )
        run_id = prepared.json()["host_runs"][0]["run_id"]
        run_dir = temp_dir / "runtime" / "host-runs" / run_id
        session = SessionStore(run_dir, run_id)
        session.record_start(
            config={
                "llm": {
                    "provider": "deepseek_official",
                    "model": "deepseek-chat",
                    "base_url": "https://api.example.test",
                    "api_path": "/chat/completions",
                    "auth_env": "DEEPSEEK_API_KEY",
                }
            },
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
            tools=[{"tool_id": "nmap", "available": True}],
            system_prompt="NetSec V2 operator prompt",
        )
        checkpoint_payload = {
            "phase": "web_surface_assessment",
            "step_index": 4,
            "event": "checkpoint.recovery",
            "pending_actions": ["resume"],
            "last_control_action": "resume",
            "last_control_reason": "operator approved branch",
            "recommended_skills": [{"name": "web-safe-recon"}],
            "loaded_skills": [{"name": "web-safe-recon"}],
        }
        session.write_checkpoint(checkpoint_payload)
        latest_checkpoint = session.load_latest_checkpoint()
        assert latest_checkpoint is not None
        session.record_resume(latest_checkpoint)
        session.record_resume_fork(
            source_run_id="source-run-1",
            source_checkpoint=latest_checkpoint,
            reason="manual_branch_for_recovery",
        )
        session.write_recap(
            {"kind": "structured_session_recap_v1", "headline": "Recovered branch ready"},
            phase="web_surface_assessment",
            step_index=4,
        )

        record = store.get_host_run(engagement_id, run_id)
        updated = record.model_copy(
            update={
                "log_artifact_uri": str(run_dir),
                "status": HostRunStatus.FAILED,
                "execution_requested": True,
                "process_id": None,
                "last_message": "failed after checkpoint",
                "exit_code": 1,
                "started_at": datetime.now(timezone.utc),
                "completed_at": datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            }
        )
        store.update_host_run(updated, actor="operator")

        response = client.get(f"/engagements/{engagement_id}/host-runs/{run_id}/recovery")

        assert response.status_code == 200
        recovery = response.json()["recovery"]
        assert recovery["session_available"] is True
        assert recovery["session_index"]["resume_ready"] is True
        assert recovery["session_index"]["source_run_id"] == "source-run-1"
        assert recovery["session_index"]["source_checkpoint_id"] == latest_checkpoint["checkpoint_id"]
        assert recovery["snapshot_check"]["ok"] is True
        assert recovery["flow"]["checkpoint_count"] == 1
        assert recovery["latest_checkpoint"]["is_latest"] is True
        assert recovery["transcript_tail"][-1]["event_type"] == "session_recap"
        assert recovery["latest_recap"]["recap"]["headline"] == "Recovered branch ready"

        resume = client.post(
            f"/engagements/{engagement_id}/host-runs/{run_id}:prepare-resume",
            json={"actor_id": "operator", "checkpoint": latest_checkpoint["checkpoint_id"]},
        )
        resumed_command = resume.json()["host_run"]["invocation_command"]

        assert resume.status_code == 200
        assert resume.json()["host_run"]["status"] == "prepared"
        assert "runs" in resumed_command
        assert "resume" in resumed_command
        assert latest_checkpoint["checkpoint_id"] in resumed_command
        assert "--target" not in resumed_command
        assert resume.json()["recovery"]["session_available"] is True

        started = client.post(
            f"/engagements/{engagement_id}/host-runs/{run_id}:start",
            json={"actor_id": "operator"},
        )

        assert started.status_code == 200
        assert started.json()["host_run"]["status"] == "running"
        assert executor.started[-1].invocation_command == tuple(resumed_command)


def test_control_plane_api_updates_model_provider_without_returning_secret() -> None:
    with workspace_temp_dir("api-model-provider") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        client = TestClient(create_app(model_config_store=model_store))

        updated = client.put(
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
        body_text = updated.text

        assert updated.status_code == 200
        assert updated.json()["model_provider"]["configured"] is True
        assert updated.json()["model_provider"]["secret_configured_by"] == "runtime_secret_file"
        assert "secret-from-web" not in body_text
        assert "secret-from-web" not in model_store.config_path.read_text(encoding="utf-8")
        assert model_store.effective_environment()["MODEL_API_KEY"] == "secret-from-web"


def test_control_plane_api_passes_configured_model_provider_to_host_invocation() -> None:
    with workspace_temp_dir("api-host-model") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        model_store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="compatible-model",
                base_url="https://models.example.test",
                api_path="/v1/chat/completions",
                auth_env="MODEL_API_KEY",
                api_key="secret-from-web",
                actor_id="operator",
            )
        )
        client = TestClient(create_app(model_config_store=model_store))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-hostrun-model-api-1",
                "root_domains": ["example.test"],
            },
        )
        ingested = client.post(
            "/engagements/eng-hostrun-model-api-1/assets:ingest",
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
            "/engagements/eng-hostrun-model-api-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-hostrun-model-api-1/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "operator",
                "profile": {
                    "dry_run": True,
                    "include_tlsx": False,
                    "include_wafw00f": False,
                    "include_cdncheck": False,
                },
            },
        )

        prepared = client.post(
            "/engagements/eng-hostrun-model-api-1/host-runs:prepare",
            json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
        )
        command = prepared.json()["host_runs"][0]["invocation_command"]

        assert prepared.status_code == 200
        assert "--provider" in command
        assert "openai_compatible" in command
        assert "--model" in command
        assert "compatible-model" in command
        assert "--base-url" in command
        assert "https://models.example.test" in command
        assert "--api-path" in command
        assert "/v1/chat/completions" in command
        assert "--auth-env" in command
        assert "MODEL_API_KEY" in command
        assert "secret-from-web" not in command


def test_control_plane_api_reports_invalid_local_model_config_as_contract_error() -> None:
    with workspace_temp_dir("api-model-provider-invalid") as temp_dir:
        config_path = temp_dir / "config" / "model-provider.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_text(
            '{"schema_version": "unsupported", "provider": "deepseek_official", "model": "deepseek-v4-pro"}\n',
            encoding="utf-8",
        )
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=config_path,
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        client = TestClient(create_app(model_config_store=model_store))

        response = client.get("/model-provider")

        assert response.status_code == 400
        assert "unsupported model provider config schema" in response.json()["detail"]
