from __future__ import annotations

# ruff: noqa: E402

import hashlib
import importlib
import json
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import EngagementCreateRequest, InMemoryControlPlaneStore, ServerSettings, create_app, require_safe_bind  # noqa: E402
from netsec_control_plane.agent_actions import append_host_run_action_candidates  # noqa: E402
from netsec_control_plane.agent_runtime import (  # noqa: E402
    AgentRuntimeContextWindow,
    AgentRuntimeSnapshot,
    AgentRuntimeTask,
    AgentRuntimeTaskLease,
    sweep_expired_task_leases,
)
from netsec_control_plane.app_helpers import _flow_has_gate
from netsec_control_plane.app_helpers import _normalize_evidence_judgements
from netsec_control_plane.app import _host_agent_environment
from netsec_control_plane.model_config import LocalModelConfigStore, ModelProviderDefaults, ModelProviderUpdate, ModelRoleProfileUpdate  # noqa: E402
from netsec_control_plane.mcp_config import LocalMCPConnectorConfigStore, MCPToolSchemaImportRequest  # noqa: E402
from netsec_control_plane.mcp_probe import MCPConnectorProbeResponse, MCPConnectorProbeRequest, MCPDiscoveredToolSchema  # noqa: E402
from netsec_control_plane.mcp_tool_call import MCPExternalToolTransportResult  # noqa: E402
from netsec_control_plane.mission_identity import graph_run_id_for, runtime_conversation_id, stage1_mission_id  # noqa: E402
from netsec_control_plane.system_config import LocalSystemConfigStore  # noqa: E402

pytestmark = pytest.mark.slow
from netsec_control_plane.host_scheduler import (  # noqa: E402
    GraphHostRunExecutor,
    HostRunLaunch,
    HostRunLaunchResult,
)
from netsec_control_plane.recovery import build_host_run_recovery_response  # noqa: E402
from netsec_control_plane.readiness import _knowledge_schema_status  # noqa: E402
from netsec_control_plane.server import PROJECT_ROOT, resolve_server_settings_paths  # noqa: E402
from netsec_control_plane.conversation_memory import ConversationMemoryQuery, build_conversation_memory_snapshot  # noqa: E402
from agent.storage.evidence import EvidenceStore  # noqa: E402
from agent.storage.session import SessionStore  # noqa: E402
from netsec_knowledge_service import (  # noqa: E402
    KNOWLEDGE_SQL_SCHEMA_VERSION,
    GraphCandidateRecord,
    HashEmbeddingProvider,
    KnowledgeCatalogStore,
    KnowledgeEmbeddingConfig,
    KnowledgeGraphCandidateStatus,
    KnowledgeOnlineSearchGateway,
    KnowledgeRegistry,
    KnowledgeSourceUpsertRequest,
    KnowledgeSqlCatalogStore,
)
from netsec_skill_service import SkillAvailabilityStore, SkillDraftStore, SkillLearningStore, SkillLifecycleStore, SkillRegistry  # noqa: E402
from netsec_web_intel_agent import DiscoveredAsset  # noqa: E402
from netsec_v2_contracts import (  # noqa: E402
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentActionRisk,
    AssetRelation,
    AssetType,
    CandidateFinding,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    AgentEvent,
    HostRunRecord,
    HostRunStatus,
    PentestHandoff,
    PentestTarget,
    RelationType,
    RunIsolation,
    TargetBinding,
    ToolArtifactReference,
    ToolResultEnvelope,
    WebSurface,
)


@pytest.fixture(autouse=True)
def _close_test_clients_after_each_test(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Close every TestClient a test creates.

    TestClient without the ``with`` context manager leaks its anyio portal and
    worker threads. With 100+ tests in this file the accumulated threads make
    later tests hang (SQLite file locks, threadpool exhaustion). Tracking
    instances and closing them after each test keeps the file stable.
    """

    # This file exercises API contracts, not Kali's real network scanners.  A
    # missed per-test env flag previously left non-daemon bootstrap threads
    # running live probes and blocked interpreter shutdown on Kali.
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    monkeypatch.setattr(
        _CONTROL_PLANE_APP_HELPERS,
        "_search_agent_knowledge",
        lambda _query, **_kwargs: (),
    )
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


@pytest.fixture
def real_agent_knowledge_bootstrap(
    _close_test_clients_after_each_test: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Restore real bounded Knowledge bootstrap for tests that assert hits."""

    monkeypatch.setattr(
        _CONTROL_PLANE_APP_HELPERS,
        "_search_agent_knowledge",
        _REAL_SEARCH_AGENT_KNOWLEDGE,
    )


def _isolated_model_store(tmp_path: Path) -> LocalModelConfigStore:
    # Never read the developer machine's real runtime/config secrets: tests
    # must stay hermetic (no accidental real-model calls or file coupling).
    tmp_path.mkdir(parents=True, exist_ok=True)
    return LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )


_CONTROL_PLANE_APP_HELPERS = importlib.import_module("netsec_control_plane.app_helpers")
_REAL_SEARCH_AGENT_KNOWLEDGE = _CONTROL_PLANE_APP_HELPERS._search_agent_knowledge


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


def test_flow_gate_projection_accepts_structured_action_request_events() -> None:
    events = (
        AgentEvent(
            event_id="event-flow-gate-1",
            engagement_id="eng-flow-gate-1",
            event_type="action_request.created",
            actor="supervisor",
            payload={"action_request": {"gate_type": "asset_approval"}},
            created_at=datetime(2026, 8, 1, 0, 0, tzinfo=timezone.utc),
        ),
        AgentEvent(
            event_id="event-flow-gate-malformed-1",
            engagement_id="eng-flow-gate-1",
            event_type="action_request.created",
            actor="supervisor",
            payload={"action_request": "legacy-invalid-payload"},
            created_at=datetime(2026, 8, 1, 0, 1, tzinfo=timezone.utc),
        ),
    )

    assert _flow_has_gate(events, "asset_approval") is True
    assert _flow_has_gate(events, "host_run_start") is False


def test_readiness_accepts_current_knowledge_schema_version() -> None:
    result = _knowledge_schema_status(
        {
            "schema_version": KNOWLEDGE_SQL_SCHEMA_VERSION,
            "tables": ("netsec_knowledge_documents",),
            "index_run_count": 1,
            "latest_index_run": {"index_id": "knowledge-index-current", "embedding_count": 1},
        }
    )

    assert result["status"] == "ok"
    assert result["metadata"]["schema_version"] == KNOWLEDGE_SQL_SCHEMA_VERSION


def test_evidence_judge_unknown_reference_is_downgraded() -> None:
    judgements = _normalize_evidence_judgements(
        (
            {
                "level": "l5_impact",
                "status": "accepted",
                "information_source": "observation",
                "evidence_id": "ev:recorded-l5-impact",
            },
            {
                "level": "l3_candidate",
                "status": "accepted",
                "information_source": "observation",
                "evidence_id": "ev_tool_real-1",
            },
        ),
        candidate_ids=frozenset({"ev_tool_real-1"}),
    )

    assert judgements[0]["status"] == "needs_evidence"
    assert "exact target-bound EvidenceReference" in judgements[0]["reason"]
    assert judgements[1]["status"] == "accepted"


@contextmanager
def workspace_temp_dir(prefix: str) -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-temp" / f"{prefix}-{uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def write_recommendable_test_skill(root: Path, name: str = "web-safe-recon") -> Path:
    skill_dir = root / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    path = skill_dir / "SKILL.md"
    path.write_text(
        f"""---
schema_version: v2.skill/1
name: {name}
version: 1.0.0
kind: plugin
status: approved
summary: Safe reusable Web discovery pattern.
applies_to:
  technologies:
    - generic-web
  services:
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  risk_modes:
    - safe_mode
risk: safe_mode
evidence_requirements:
  - Keep source evidence.
review:
  sanitized: true
  reviewed_by: pytest
---
# Safe Web reconnaissance

Keep discovery inside the approved scope and preserve source evidence.
""",
        encoding="utf-8",
    )
    return path


def test_control_plane_host_agent_environment_uses_runtime_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "NETSEC_MSF_ADAPTER",
        "NETSEC_MSF_AUTO_START",
        "MSF_RPC_HOST",
        "MSF_RPC_PORT",
        "MSF_RPC_SSL",
        "MSF_RPC_URI",
        "MSF_RPC_USER",
        "MSF_RPC_PASS",
        "MSF_RPC_TIMEOUT",
        "MSF_WORKSPACE",
        "NETSEC_NETWORK_CONTEXT_MODE",
        "NETSEC_HTML_SEARCH_URL",
        "DEEPSEEK_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NETSEC_TEST_MSF_PASS", "msf-secret")
    config_path = tmp_path / "runtime.yaml"
    secret_path = tmp_path / "model-provider.env"
    secret_path.write_text("DEEPSEEK_API_KEY=model-secret\n", encoding="utf-8")
    config_path.write_text(
        f"""
runtime_profile:
  name: web-controlled-host
run:
  mode: safe_mode
  output_dir: {tmp_path.as_posix()}/runs
scope:
  allowed_hosts: []
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
integrations:
  metasploit:
    enabled: true
    adapter: rpc
    auto_start_rpc: false
    host: 127.0.0.1
    port: 55554
    username: web-msf
    password_env: NETSEC_TEST_MSF_PASS
    workspace: web-host-run
    timeout_seconds: 91
network_context:
  mode: builtin_direct_http
  html_search_url: https://duckduckgo.com/html/
""",
        encoding="utf-8",
    )

    env = _host_agent_environment(
        LocalModelConfigStore(ModelProviderDefaults(), secret_path=secret_path),
        runtime_config_path=str(config_path),
    )

    assert env["NETSEC_MSF_ADAPTER"] == "rpc"
    assert env["NETSEC_MSF_AUTO_START"] == "0"
    assert env["MSF_RPC_PORT"] == "55554"
    assert env["MSF_RPC_USER"] == "web-msf"
    assert env["MSF_RPC_PASS"] == "msf-secret"
    assert env["MSF_WORKSPACE"] == "web-host-run"
    assert env["MSF_RPC_TIMEOUT"] == "91"
    assert env["NETSEC_NETWORK_CONTEXT_MODE"] == "builtin_direct_http"
    assert env["NETSEC_HTML_SEARCH_URL"] == "https://duckduckgo.com/html/"
    assert env["DEEPSEEK_API_KEY"] == "model-secret"


def test_control_plane_health_requires_v2_contract_capabilities() -> None:
    client = TestClient(create_app())

    health = client.get("/health")
    missions = client.get("/missions")

    assert health.status_code == 200
    payload = health.json()
    assert payload["schema_version"] == "netsec.control_plane_health/2"
    assert payload["service_id"] == "netsec-control-plane"
    assert payload["contract_version"] == "netsec.control_plane/2"
    assert {"missions", "conversations", "agent_runtime", "action_requests"}.issubset(set(payload["capabilities"]))
    assert payload["port"] == 8000
    assert payload["build"]["schema_version"] == "netsec.control_plane_build/1"
    assert isinstance(payload["build"]["dirty"], bool)
    assert payload["build"]["started_at"]
    assert missions.status_code == 200


def test_control_plane_system_status_distinguishes_sqlite_and_disabled_embedding(tmp_path: Path) -> None:
    database_url = f"sqlite:///{(tmp_path / 'control-plane.sqlite3').as_posix()}"
    system_store = LocalSystemConfigStore(
        config_path=tmp_path / "runtime" / "config" / "system.json",
        secret_path=tmp_path / "runtime" / "secrets" / "system.env",
        environ={},
    )
    client = TestClient(
        create_app(
            settings=ServerSettings(
                database_url=database_url,
                system_config_path=str(system_store.config_path),
                system_secret_path=str(system_store.secret_path),
                agent_worker_mode="disabled",
            ),
            system_config_store=system_store,
        )
    )

    status = client.get("/system/status")
    runtime_config = client.get("/runtime-config")

    assert status.status_code == 200
    runtime = status.json()["runtime"]
    assert runtime["database_mode"] == "sqlite"
    assert runtime["database_connected"] is True
    assert runtime["database_persistent"] is True
    assert runtime["pgvector_available"] is False
    assert runtime["vector_retrieval_backend"] == "disabled"
    assert status.json()["knowledge"]["embedding_configured"] is False
    assert status.json()["knowledge"]["vector_retrieval_backend"] == "disabled"
    assert runtime_config.status_code == 200
    assert runtime_config.json()["active"]["database"]["mode"] == "sqlite"
    assert runtime_config.json()["active"]["embedding"]["enabled"] is False


def test_control_plane_runtime_config_persists_database_embedding_and_restart_flags(tmp_path: Path) -> None:
    system_store = LocalSystemConfigStore(
        config_path=tmp_path / "runtime" / "config" / "system.json",
        secret_path=tmp_path / "runtime" / "secrets" / "system.env",
        environ={},
    )
    client = TestClient(
        create_app(
            settings=ServerSettings(
                system_config_path=str(system_store.config_path),
                system_secret_path=str(system_store.secret_path),
                agent_worker_mode="disabled",
            ),
            system_config_store=system_store,
        )
    )

    saved = client.put(
        "/runtime-config",
        json={
            "database": {
                "backend": "sqlite",
                "sqlite_path": str(tmp_path / "runtime" / "state" / "netsec.sqlite3"),
                "host": "127.0.0.1",
                "port": 5432,
                "database": "netsec",
                "username": "netsec",
                "password_env": "NETSEC_DATABASE_PASSWORD",
                "sslmode": "prefer",
            },
            "embedding": {
                "provider": "ollama",
                "model": "bge-m3",
                "base_url": "http://127.0.0.1:11434",
                "api_path": None,
                "auth_env": None,
                "dimension": 1024,
                "batch_size": 32,
                "timeout_seconds": 30,
                "max_retries": 2,
                "normalize": True,
            },
            "actor_id": "operator",
        },
    )

    assert saved.status_code == 200
    payload = saved.json()
    assert payload["restart_required"] is True
    assert payload["reindex_required"] is True
    assert payload["migration_required"] is False
    assert "database" in payload["changed_sections"]
    assert "embedding" in payload["changed_sections"]
    runtime_config = client.get("/runtime-config").json()
    assert runtime_config["saved"]["database"]["backend"] == "sqlite"
    assert runtime_config["saved"]["embedding"]["provider"] == "ollama"
    assert runtime_config["pending_restart"] is True
    assert set(runtime_config["pending_sections"]) == {"database", "embedding"}
    assert runtime_config["reindex_required"] is True


def test_control_plane_system_status_reports_agent_worker_model_secret_store(tmp_path: Path) -> None:
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "runtime" / "config" / "model-provider.json",
        secret_path=tmp_path / "runtime" / "secrets" / "model-provider.env",
        environ={},
    )
    model_store.update(
        ModelProviderUpdate(
            provider="openai_compatible",
            backend="auto",
            model="agent-worker-model",
            base_url="https://models.example.test/v1",
            api_path="/chat/completions",
            auth_env="MODEL_API_KEY",
            api_key="secret-from-web",
            actor_id="operator",
        )
    )
    client = TestClient(
        create_app(
            settings=ServerSettings(agent_worker_mode="disabled"),
            model_config_store=model_store,
        )
    )

    status = client.get("/system/status")

    assert status.status_code == 200
    worker = status.json()["runtime"]["agent_worker"]
    execution = status.json()["runtime"]["agent_execution"]
    assert worker["model_secret_path"] == str(model_store.secret_path)
    assert worker["model_secret_source"] == "runtime_secret_file"
    assert worker["model_secret_configured"] is True
    assert execution["normal_task_owner"] == "agent_worker_llm_tool_loop"
    assert execution["maintenance_dispatcher"] == "explicit_worker_kinds_only"
    assert execution["production_fallbacks"] == []
    assert status.json()["model"]["configured"] is True
    assert "secret-from-web" not in status.text
    memory = client.get("/system/memory?refresh_gc=false")
    assert memory.status_code == 200
    assert memory.json()["schema_version"] == "netsec.system_memory/1"
    assert set(
        memory.json()["caches"]
    ) >= {
        "agent_runtime_cache",
        "live_report_cache",
        "mission_projection_cache",
        "task_execution_envelope_cache",
    }
    trim = client.post("/system/memory:trim")
    assert trim.status_code == 200
    assert trim.json()["schema_version"] == "netsec.system_memory_trim/1"


def test_control_plane_api_one_click_root_url_intake() -> None:
    """POST /engagements with root_urls must authorize the URL as an approved
    URL asset in one step (no separate ingest+approve), and the scope snapshot
    must carry the normalized URL root."""
    from fastapi.testclient import TestClient
    from netsec_control_plane.app import create_app

    client = TestClient(create_app())
    created = client.post(
        "/engagements",
        json={
            "engagement_id": "eng-url-1",
            "root_urls": ["http://192.168.78.1:9100/login.php"],
            "risk_mode": "open_mode",
        },
    )
    assert created.status_code == 200, created.text
    allowed = created.json()["scope_snapshot"]["allowed_roots"]
    assert "http://192.168.78.1:9100/login.php" in allowed

    assets = client.get("/engagements/eng-url-1/assets").json()["assets"]
    url_assets = [a for a in assets if a["asset_type"] == "url"]
    assert url_assets, assets
    assert url_assets[0]["status"] == "approved"
    assert url_assets[0]["value"] == "http://192.168.78.1:9100/login.php"

    events = client.get("/engagements/eng-url-1/events").json()["events"]
    assert any(
        e["event_type"] == "operator_intake.url_targets_seeded"
        for e in events
    )
    assert any(
        e["event_type"] == "targets.selected" or e["event_type"] == "assets.approved"
        for e in events
    )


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
            "risk_mode": "manual_review",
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
    assert handoff.json()["execution_plans"][0]["execution_backend"] == "langgraph_agent_worker"
    assert handoff.json()["execution_plans"][0]["graph_entrypoint"] == "host_context_bootstrap"

    events = client.get("/engagements/eng-1/events")
    assert [event["event_type"] for event in events.json()["events"]] == [
        "engagement.created",
        "agent_runtime.worker_pool_configured",
        "assets.ingested",
        "assets.approved",
        "targets.selected",
        "web_surface.assessed",
        "handoffs.previewed",
    ]
    assert events.json()["engagement_id"] == "eng-1"
    assert events.json()["event_count"] == 7
    assert events.json()["next_cursor"] == events.json()["events"][-1]["event_id"]

    first_page = client.get("/engagements/eng-1/events?limit=2").json()
    next_page = client.get(f"/engagements/eng-1/events?after_event_id={first_page['next_cursor']}&limit=10").json()
    recovered_tail = client.get("/engagements/eng-1/events?after_event_id=missing-cursor&limit=2").json()
    latest_tail = client.get("/engagements/eng-1/events?latest=true&limit=2").json()
    streamed = client.get("/engagements/eng-1/events:stream?max_events=2&idle_timeout_seconds=0")
    reset_stream = client.get("/engagements/eng-1/events:stream?after_event_id=missing-cursor&max_events=1&idle_timeout_seconds=0")

    assert first_page["event_count"] == 2
    assert first_page["has_more"] is True
    assert [event["event_type"] for event in next_page["events"]] == [
        "assets.ingested",
        "assets.approved",
        "targets.selected",
        "web_surface.assessed",
        "handoffs.previewed",
    ]
    assert recovered_tail["cursor_found"] is False
    assert recovered_tail["truncated"] is True
    assert [event["event_type"] for event in recovered_tail["events"]] == [
        "web_surface.assessed",
        "handoffs.previewed",
    ]
    assert [event["event_type"] for event in latest_tail["events"]] == [
        "web_surface.assessed",
        "handoffs.previewed",
    ]
    assert latest_tail["next_cursor"] == latest_tail["events"][-1]["event_id"]
    assert latest_tail["has_more"] is True
    assert streamed.status_code == 200
    assert streamed.headers["content-type"].startswith("text/event-stream")
    assert "event: agent_event" in streamed.text
    assert "event: stream_closed" in streamed.text
    assert "web_surface.assessed" not in streamed.text
    assert "event: cursor_reset" in reset_stream.text
    assert "event: agent_event" in reset_stream.text
    with client.websocket_connect("/engagements/eng-1/events:ws?max_events=1&idle_timeout_seconds=0") as websocket:
        opened = websocket.receive_json()
        message = websocket.receive_json()
        closed = websocket.receive_json()
    assert opened["type"] == "stream_opened"
    assert message["type"] == "agent_event"
    assert message["event"]["event_type"] == "engagement.created"
    assert closed["type"] == "stream_closed"


def test_control_plane_api_plans_operator_intake_from_natural_language(tmp_path: Path) -> None:
    model_store = _isolated_model_store(tmp_path)
    client = TestClient(create_app(model_config_store=model_store))

    planned = client.post(
        "/operator-intake:plan",
        json={
            "message": "对 example.com 和 http://app.example.com:8080/admin 做授权 Web/API 攻击面识别，再由我确认是否进入 Host 深测。",
            "skill_mode": "auto",
            "knowledge_enabled": True,
        },
    )

    payload = planned.json()
    assert planned.status_code == 200
    assert payload["schema_version"] == "netsec.operator_intake/1"
    assert payload["start_phase"] == "web_surface_assessment"
    assert payload["runtime_config"]["selected_entry_role"] == "web_asset_intelligence"
    assert payload["runtime_config"]["knowledge_default"] == "enabled"
    assert payload["runtime_config"]["use_context_cache"] is True
    assert payload["intake_route"]["schema_version"] == "netsec.agent_intake_route/1"
    assert payload["intake_route"]["recommended_start_phase"] == payload["start_phase"]
    assert payload["intake_route"]["recommended_agent_role"] == "web_asset_intelligence"
    assert payload["intake_route"]["decision_envelope"]["schema_version"] == "netsec.agent_intake_decision_envelope/1"
    assert payload["intake_route"]["decision_envelope"]["decision_owner"] in {
        "deterministic_fallback",
        "llm_supervisor",
    }
    assert "target_locked_to_supplied_or_approved_assets" in payload["intake_route"]["decision_envelope"]["platform_invariants"]
    assert "example.com" in payload["engagement_request"]["root_domains"]
    assert any(target["target_type"] == "url" and target["port"] == 8080 for target in payload["targets"])
    assert any(item["asset_type"] == "url" for item in payload["initial_discoveries"])
    assert any(card["action_type"] == "confirm_scope" and card["required"] for card in payload["confirmation_cards"])
    assert "operator_intake:commit" in payload["next_actions"]


def test_runtime_task_knowledge_enabled_resolves_intent_and_explicit_override(tmp_path: Path) -> None:
    from netsec_control_plane.agent_runtime import (
        AgentRuntimeTaskCreateRequest,
        task_from_create_request,
    )
    from netsec_control_plane.app_helpers import _runtime_task_knowledge_enabled

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, model_config_store=_isolated_model_store(tmp_path)))
    engagement_id = "eng-knowledge-toggle-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    intake_plan = client.post(
        "/operator-intake:plan",
        json={
            "message": "Authorized web assessment for example.test.",
            "skill_mode": "auto",
            "knowledge_enabled": False,
        },
    ).json()
    store.append_event(
        engagement_id,
        event_type="operator_intake.committed",
        actor="operator",
        payload={
            "schema_version": intake_plan["schema_version"],
            "plan_id": intake_plan["plan_id"],
            "plan": intake_plan,
            "operator_message": intake_plan["normalized_goal"],
            "message_hash": intake_plan["message_hash"],
            "start_phase": intake_plan["start_phase"],
        },
    )

    def make_task(enable_knowledge: bool | None = None) -> Any:
        kwargs: dict[str, Any] = {
            "agent_role": "web_asset_intelligence",
            "title": "KB toggle worker",
            "objective": "Exercise knowledge toggle.",
        }
        if enable_knowledge is not None:
            kwargs["enable_knowledge"] = enable_knowledge
        return task_from_create_request(
            engagement_id=engagement_id,
            current_phase="web_surface_assessment",
            request=AgentRuntimeTaskCreateRequest(**kwargs),
        )

    implicit = make_task()
    assert "knowledge_enabled" not in implicit.metadata
    assert _runtime_task_knowledge_enabled(store, implicit, default=True) is False

    explicit_on = make_task(enable_knowledge=True)
    assert explicit_on.metadata.get("knowledge_enabled") is True
    assert _runtime_task_knowledge_enabled(store, explicit_on, default=True) is True

    explicit_off = make_task(enable_knowledge=False)
    assert explicit_off.metadata.get("knowledge_enabled") is False
    assert _runtime_task_knowledge_enabled(store, explicit_off, default=True) is False


def test_control_plane_api_replans_with_explicit_operator_targets(tmp_path: Path) -> None:
    client = TestClient(create_app(model_config_store=_isolated_model_store(tmp_path)))

    planned = client.post(
        "/operator-intake:plan",
        json={
            "message": "Plan an authorized Web review for old.example.test.",
            "explicit_targets": ["https://new.example.test/app", "10.20.30.0/24"],
        },
    )

    payload = planned.json()
    assert planned.status_code == 200
    assert {target["value"] for target in payload["targets"]} == {
        "https://new.example.test/app",
        "10.20.30.0/24",
    }
    assert "old.example.test" not in payload["engagement_request"]["root_domains"]
    assert "new.example.test" in payload["engagement_request"]["root_domains"]
    assert "10.20.30.0/24" in payload["engagement_request"]["cidrs"]


def test_control_plane_api_commit_reuses_plan_after_web_canonicalizes_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    route_intake_module = importlib.import_module("netsec_control_plane.route_operator_intake")
    route_platform_module = importlib.import_module("netsec_control_plane.route_platform")
    intake_module = importlib.import_module("netsec_control_plane.operator_intake")
    planner_calls: list[tuple[str, ...]] = []

    def counted_planner(request: object, **_kwargs: object) -> object:
        explicit_targets = tuple(getattr(request, "explicit_targets", ()))
        planner_calls.append(explicit_targets)
        return intake_module.build_operator_intake_plan(request)

    monkeypatch.setattr(route_intake_module, "_build_operator_intake_plan_for_control_plane", counted_planner)
    monkeypatch.setattr(route_platform_module, "_build_operator_intake_plan_for_control_plane", counted_planner)
    client = TestClient(create_app())
    planned = client.post(
        "/operator-intake:plan",
        json={"message": "Plan an authorized Web review for https://example.test/app."},
    )
    plan = planned.json()

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Plan an authorized Web review for https://example.test/app.",
            "engagement_id": plan["engagement_request"]["engagement_id"],
            "explicit_targets": [target["value"] for target in plan["targets"]],
            "plan_id": plan["plan_id"],
            "wait_for_graph": False,
        },
    )

    assert planned.status_code == 200
    assert committed.status_code == 200
    assert committed.json()["plan"]["plan_id"] == plan["plan_id"]
    assert planner_calls == [()]


def test_control_plane_api_commit_replans_when_confirmed_targets_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    route_intake_module = importlib.import_module("netsec_control_plane.route_operator_intake")
    route_platform_module = importlib.import_module("netsec_control_plane.route_platform")
    intake_module = importlib.import_module("netsec_control_plane.operator_intake")
    planner_calls: list[tuple[str, ...]] = []

    def counted_planner(request: object, **_kwargs: object) -> object:
        planner_calls.append(tuple(getattr(request, "explicit_targets", ())))
        return intake_module.build_operator_intake_plan(request)

    monkeypatch.setattr(route_intake_module, "_build_operator_intake_plan_for_control_plane", counted_planner)
    monkeypatch.setattr(route_platform_module, "_build_operator_intake_plan_for_control_plane", counted_planner)
    client = TestClient(create_app())
    plan = client.post(
        "/operator-intake:plan",
        json={"message": "Plan an authorized Web review for example.test."},
    ).json()

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Plan an authorized Web review for example.test.",
            "engagement_id": plan["engagement_request"]["engagement_id"],
            "explicit_targets": ["changed.example.test"],
            "plan_id": plan["plan_id"],
            "wait_for_graph": False,
        },
    )

    assert committed.status_code == 200
    assert committed.json()["plan"]["plan_id"] != plan["plan_id"]
    assert planner_calls == [(), ("changed.example.test",)]


def test_long_intake_message_is_bounded_before_graph_start(tmp_path: Path) -> None:
    model_store = _isolated_model_store(tmp_path)
    client = TestClient(create_app(model_config_store=model_store))

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Authorized Web review for https://example.test/app. " * 120,
            "engagement_id": "eng-long-intake-goal",
            "objectives": "Assess the authorized example application without a fixed checklist.",
            "explicit_targets": ["https://example.test/app"],
            "risk_mode": "open_mode",
            "run_initial_discovery": True,
            "wait_for_graph": False,
        },
    )

    assert committed.status_code == 200, committed.text
    assert committed.json()["engagement"]["engagement_id"] == "eng-long-intake-goal"


def test_control_plane_api_operator_intake_clears_router_target_blocker_after_deterministic_parse(
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(model_config_store=_isolated_model_store(tmp_path)))

    planned = client.post(
        "/operator-intake:plan",
        json={
            "message": "授权测试目标：example.test。请规划一次演示性 Web 资产发现，不执行真实攻击，只验证系统流程。",
            "response_language": "zh-CN",
        },
    )

    payload = planned.json()
    assert planned.status_code == 200
    assert payload["engagement_request"]["root_domains"] == ["example.test"]
    assert any(target["value"] == "example.test" for target in payload["targets"])
    assert payload["blockers"] == []


def test_control_plane_api_propagates_response_language_to_intake_and_agent_context(
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(model_config_store=_isolated_model_store(tmp_path)))

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "请对 example.com 做授权 Web/API 攻击面识别，先不要进入 Host 深测。",
            "engagement_id": "eng-intake-language",
            "response_language": "zh-CN",
            "seed_candidate_assets": True,
        },
    )

    payload = committed.json()
    assert committed.status_code == 200
    assert payload["plan"]["runtime_config"]["response_language"] == "zh-CN"
    assert payload["plan"]["agent_context_defaults"]["response_language"] == "zh-CN"
    assert any(card["title"] == "确认授权范围" for card in payload["plan"]["confirmation_cards"])

    context = client.post(
        "/engagements/eng-intake-language/agent-context",
        json={
            "agent_role": "auto",
            "max_knowledge_hits": 1,
        },
    )

    context_payload = context.json()
    assert context.status_code == 200
    assert context_payload["prompt_brief"]["response_language"] == "zh-CN"
    assert "Response language: 简体中文" in context_payload["prompt_brief"]["system_prompt"]
    assert "Simplified Chinese" in context_payload["prompt_brief"]["response_language_instruction"]


def test_control_plane_api_web_commit_starts_runtime_v3_without_blocking(
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(model_config_store=_isolated_model_store(tmp_path)))
    engagement_id = "eng-intake-async-web"

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Plan an authorized review for example.test without executing target-facing tools.",
            "engagement_id": engagement_id,
            "seed_candidate_assets": True,
            "run_initial_discovery": True,
            "wait_for_graph": False,
        },
    )

    assert committed.status_code == 200
    payload = committed.json()
    assert payload["graph_execution"] is None
    assert payload["runtime_v3_started"] is True
    assert payload["runtime_v3_run_id"].startswith("v3-")
    assert payload["runtime_v3_task_id"]
    run_id = payload["runtime_v3_run_id"]
    projected = client.get(f"/runtime-v3/runs/{run_id}")
    assert projected.status_code == 200
    assert projected.json()["summary"]["status"] in {
        "planned",
        "running",
        "failed",
        "partial",
        "succeeded",
    }
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    v3_task = next(
        event
        for event in events
        if event["event_type"] == "agent_runtime.task_updated"
        and event["payload"].get("task_id") == payload["runtime_v3_task_id"]
    )
    assert v3_task["payload"]["update"]["metadata"]["runtime_v3_run_id"] == run_id


def test_control_plane_api_confirms_direct_ip_intake_as_exact_stage2_targets(tmp_path: Path) -> None:
    model_store = _isolated_model_store(tmp_path)
    client = TestClient(create_app(model_config_store=model_store))

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "授权测试 10.10.10.5:22，先确认端口和服务，再决定是否进入 Host Pentest。",
            "engagement_id": "eng-intake-ip",
            "seed_candidate_assets": True,
            "auto_approve_candidates": False,
        },
    )

    payload = committed.json()
    assert committed.status_code == 200
    assert payload["engagement"]["engagement_id"] == "eng-intake-ip"
    assert payload["plan"]["start_phase"] == "host_pentest_direct_review"
    assert payload["plan"]["intake_route"]["recommended_agent_role"] == "host_pentest"
    assert payload["plan"]["intake_route"]["direct_host_requires_web_assessment"] is False
    assert payload["engagement"]["scope_snapshot"]["allowed_roots"] == ["10.10.10.5/32"]
    assert payload["ingestion"]["assets"]
    assert {asset["status"] for asset in payload["ingestion"]["assets"]} == {"candidate"}
    assert {asset["asset_type"] for asset in payload["ingestion"]["assets"]} >= {"ip", "service"}
    # A direct IP:port target is already an exact Stage-2 unit, so the product
    # lane starts the Host mission instead of parking it for Web assessment.
    assert payload["flow_state"]["current_phase"] == "host_pentest_running"

    service_asset_id = next(asset["asset_id"] for asset in payload["ingestion"]["assets"] if asset["asset_type"] == "service")
    assert service_asset_id in payload["confirmed_seed_asset_ids"]
    current_assets = client.get("/engagements/eng-intake-ip/assets").json()["assets"]
    assert {asset["status"] for asset in current_assets if asset["asset_id"] in payload["confirmed_seed_asset_ids"]} == {"approved"}
    direct_handoff = client.post(
        "/engagements/eng-intake-ip/handoffs:preview",
        json={"asset_ids": [service_asset_id], "actor_id": "operator", "max_steps": 3},
    )

    direct_flow = client.get("/engagements/eng-intake-ip/flow-state")
    assert direct_flow.status_code == 200
    assert direct_flow.json()["current_phase"] == "host_pentest_running"
    # The direct target has already crossed the handoff boundary and is
    # running, so there is no second handoff waiting to be accepted.
    assert direct_flow.json()["ready_for_handoff"] is False
    assert not any("Web surface assessment" in blocker for blocker in direct_flow.json()["blockers"])
    assert direct_handoff.status_code == 200
    assert direct_handoff.json()["handoffs"][0]["target"]["ip"] == "10.10.10.5"
    assert direct_handoff.json()["handoffs"][0]["target"]["port"] == 22
    assert direct_handoff.json()["handoffs"][0]["service_findings"][0]["source"] == "direct_stage2_target"

    events = client.get("/engagements/eng-intake-ip/events").json()["events"]
    event_types = [event["event_type"] for event in events]
    # The primary lane is recorded when the engagement is created, so its mission,
    # conversation and graph run sit between the engagement and its first assets -- the lane
    # exists before anything lands in it.  This assertion used to pin their *absence*, which
    # is exactly why the Recon lane's start had no recorded time (measured 2026-09-21: the
    # sidebar showed Recon created after the Host session it precedes).
    assert event_types[:6] == [
        "engagement.created",
        "mission.created",
        "conversation.created",
        "graph_run.created",
        "assets.ingested",
        "operator_intake.committed",
    ]
    assert "agent_runtime.plan_materialized" in event_types
    assert "assets.approved" in event_types
    assert "targets.selected" in event_types
    target_event = next(event for event in events if event["event_type"] == "targets.selected")
    assert target_event["payload"]["asset_ids"] == [service_asset_id]
    assert event_types[-1] == "handoffs.previewed"


def test_control_plane_api_confirmed_direct_host_product_flow_creates_one_host_mission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_module = importlib.import_module("netsec_control_plane.app")

    def recorded_background_graph_failure(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("recorded background graph failure")

    monkeypatch.setattr(app_module, "run_engagement_agent_graph", recorded_background_graph_failure)
    client = TestClient(
        create_app(
            host_run_executor=FakeHostRunExecutor(),
            model_config_store=_isolated_model_store(tmp_path),
            settings=ServerSettings(
                langgraph_checkpoint_uri=f"sqlite:///{tmp_path / 'direct-host-product.sqlite3'}",
            ),
        )
    )
    engagement_id = "eng-direct-host-product-1"
    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "授权测试 10.10.10.5:22 SSH 服务，直接进入 Host 深测。",
            "engagement_id": engagement_id,
            "seed_candidate_assets": True,
            "run_initial_discovery": True,
            "wait_for_graph": False,
        },
    )

    assert committed.status_code == 200
    payload = committed.json()
    # The graph is queued asynchronously; the control-plane wiring below is
    # produced synchronously by the commit itself and must hold regardless of
    # the background graph outcome.
    assert payload["graph_execution"] is None
    assert payload["graph_start_error"] == ""
    assert payload["graph_started"] is False
    assert "direct_host_entry" in payload["graph_start_skipped_reason"]
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    assert not any(event["event_type"] == "agent_runtime.worker_pool_configured" for event in events)
    assert not any(event["event_type"] == "agent_framework.graph_start_queued" for event in events)

    selected_event = next(
        event
        for event in client.get(f"/engagements/{engagement_id}/events").json()["events"]
        if event["event_type"] == "targets.selected"
    )
    selected_asset_ids = selected_event["payload"]["asset_ids"]
    assets = client.get(f"/engagements/{engagement_id}/assets").json()["assets"]
    assert len(selected_asset_ids) == 1
    assert next(asset for asset in assets if asset["asset_id"] == selected_asset_ids[0])["asset_type"] == "service"

    host_runs = client.get(f"/engagements/{engagement_id}/host-runs").json()["host_runs"]
    assert len(host_runs) == 1
    missions = client.get(f"/engagements/{engagement_id}/missions").json()["missions"]
    host_missions = [mission for mission in missions if mission["mission_type"] == "host_pentest"]
    assert len(host_missions) == 1
    conversations = [
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == engagement_id and item["mission_type"] == "host_pentest"
    ]
    assert len(conversations) == 1
    action_requests = client.get(
        f"/conversations/{conversations[0]['conversation_id']}/action-requests"
    ).json()["action_requests"]
    assert [item["gate_type"] for item in action_requests] == ["host_runtime_start"]
    event_types = [
        event["event_type"]
        for event in client.get(f"/engagements/{engagement_id}/events").json()["events"]
    ]
    assert "host_runs.prepared" in event_types
    assert "web_surface.assessed" not in event_types
    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime?lightweight=true").json()
    assert not any(
        task["worker_kind"] == "web_surface" and task["status"] != "cancelled"
        for task in runtime["tasks"]
    )


def test_control_plane_api_action_request_rejects_scope_expansion_then_retries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The deterministic passive-discovery bootstrap is best-effort and runs in a
    # background thread; disable it so this test asserts graph behaviour instead
    # of racing the scanner (it failed on Kali, where the real tools are slow).
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            model_config_store=_isolated_model_store(tmp_path),
            settings=ServerSettings(
                langgraph_checkpoint_uri=f"sqlite:///{tmp_path / 'action-request-retry.sqlite3'}",
            )
        )
    )
    engagement_id = "eng-action-request-retry-1"
    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "对 example.test 开展授权的外部 Web 资产发现与安全验证。",
            "engagement_id": engagement_id,
                "risk_mode": "manual_review",
            "seed_candidate_assets": True,
            "run_initial_discovery": True,
            "auto_approve_candidates": False,
        },
    )
    assert committed.status_code == 200
    graph_execution = committed.json()["graph_execution"]
    if graph_execution is None:
        explicit = client.post(
            f"/engagements/{engagement_id}/agent-framework/graph:run",
            json={"max_nodes": 12, "actor_id": "recorded_worker", "reason": "explicit legacy test"},
        )
        assert explicit.status_code == 200
        graph_execution = explicit.json()
    if graph_execution["graph_run"]["backend"] != "langgraph":
        assert committed.json()["graph_start_error"]
        return
    # The authoritative graph must actually have advanced past intake.  (The
    # background passive-discovery bootstrap is disabled above, so asserting its
    # completion event here would only test thread scheduling.)
    assert graph_execution["graph_run"]["status"] in {"interrupted", "completed"}, (
        graph_execution["graph_run"]["status"],
        (graph_execution["graph_run"].get("final_state") or {}).get("blockers"),
        [
            (item.get("interrupt_id"), item.get("node_id"))
            for item in (graph_execution["graph_run"].get("pending_interrupts") or [])
        ],
    )
    conversation = next(
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == engagement_id and item["mission_type"] == "web_asset"
    )
    continued = client.post(
        f"/engagements/{engagement_id}/agent-framework/graph:run",
        json={"max_nodes": 12, "actor_id": "recorded_worker", "reason": "continue after discovery"},
    )
    assert continued.status_code == 200
    assert continued.json()["graph_run"]["status"] == "interrupted"
    action_request = next(
        item
        for item in client.get(
            f"/conversations/{conversation['conversation_id']}/action-requests"
        ).json()["action_requests"]
        if item["gate_type"] == "asset_approval"
    )
    candidate_asset_ids = action_request["resume_payload"]["candidate_asset_ids"]
    assert candidate_asset_ids

    invalid = client.post(
        f"/action-requests/{action_request['action_request_id']}:decide",
        json={
            "decision": "approve",
            "actor_id": "operator",
            "reason": "attempt scope expansion",
            "resume_payload": {"asset_ids": ["asset_outside_interrupt_snapshot"]},
        },
    )
    assert invalid.status_code == 200
    assert invalid.json()["graph_resumed"] is False
    assert invalid.json()["action_request"]["status"] == "failed"
    assert "target expansion rejected" in invalid.json()["execution_error"]
    assert invalid.json()["action_request"]["execution_attempts"] == 1
    assert invalid.json()["action_request"]["resume_payload"]["candidate_asset_ids"] == candidate_asset_ids
    assert invalid.json()["action_request"]["last_requested_resume_payload"] == {
        "asset_ids": ["asset_outside_interrupt_snapshot"]
    }

    retried = client.post(
        f"/action-requests/{action_request['action_request_id']}:decide",
        json={
            "decision": "approve",
            "actor_id": "operator",
            "reason": "approve the immutable interrupt snapshot",
            "resume_payload": {"asset_ids": candidate_asset_ids},
        },
    )
    assert retried.status_code == 200
    assert retried.json()["graph_resumed"] is True
    assert retried.json()["execution_error"] == ""
    assert retried.json()["action_request"]["status"] == "completed"
    assert retried.json()["action_request"]["execution_attempts"] == 2
    assert retried.json()["action_request"]["resume_payload"]["candidate_asset_ids"] == candidate_asset_ids
    assert retried.json()["action_request"]["last_requested_resume_payload"] == {
        "asset_ids": candidate_asset_ids
    }
    approved_assets = client.get(f"/engagements/{engagement_id}/assets").json()["assets"]
    assert {
        asset["status"]
        for asset in approved_assets
        if asset["asset_id"] in set(candidate_asset_ids)
    } == {"approved"}


def test_control_plane_action_request_proposal_drives_asset_and_host_handoff_flow(tmp_path: Path) -> None:
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "model-provider.json",
        secret_path=tmp_path / "model-provider.env",
        environ={},
    )
    client = TestClient(create_app(model_config_store=model_store))
    engagement_id = "eng-action-proposal-1"
    created = client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["10.10.10.5"], "risk_mode": "manual_review"},
    )
    assert created.status_code == 200
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "service",
                    "value": "10.10.10.5:22/ssh",
                    "source_id": "operator-console-manual",
                    "source_type": "operator_manual",
                    "risk_flags": [],
                }
            ]
        },
    )
    assert ingested.status_code == 200
    asset_id = ingested.json()["assets"][0]["asset_id"]

    asset_review = client.post(
        f"/engagements/{engagement_id}/action-requests:propose",
        json={
            "gate_type": "asset_approval",
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "reason": "review candidate asset",
        },
    )
    assert asset_review.status_code == 200
    asset_request = asset_review.json()["action_request"]
    assert asset_request["gate_type"] == "asset_approval"
    assert asset_request["resume_payload"]["graph_kind"] == "control_plane_proposal"
    assert asset_request["resume_payload"]["candidate_asset_ids"] == [asset_id]

    approved = client.post(
        f"/action-requests/{asset_request['action_request_id']}:decide",
        json={
            "decision": "approve",
            "actor_id": "operator",
            "reason": "approve candidate",
            "resume_payload": {"asset_ids": [asset_id]},
        },
    )
    assert approved.status_code == 200
    assert approved.json()["execution_error"] == ""
    assert approved.json()["graph_resumed"] is True
    assert approved.json()["graph_run"] is not None
    assert client.get(f"/engagements/{engagement_id}/assets").json()["assets"][0]["status"] == "approved"

    target_review = client.post(
        f"/engagements/{engagement_id}/action-requests:propose",
        json={
            "gate_type": "target_selection",
            "asset_ids": [asset_id],
            "actor_id": "operator",
            "reason": "prepare Host mission",
            "prepare_host_runs": True,
        },
    )
    assert target_review.status_code == 200
    target_request = target_review.json()["action_request"]
    assert target_request["gate_type"] == "target_selection"
    target_graph_kind = target_request["resume_payload"].get("graph_kind", "global")
    assert target_graph_kind in {"global", "control_plane_proposal"}

    target_decision = client.post(
        f"/action-requests/{target_request['action_request_id']}:decide",
        json={
            "decision": "approve",
            "actor_id": "operator",
            "reason": "confirm Host target",
            "resume_payload": {"asset_ids": [asset_id]},
        },
    )
    assert target_decision.status_code == 200
    assert target_decision.json()["execution_error"] == ""
    assert target_decision.json()["graph_resumed"] is True
    assert target_decision.json()["graph_run"] is not None
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    # Both a durable LangGraph target-selection interrupt and a direct
    # control-plane proposal represent the same product action. Approval must
    # materialize the Host Mission instead of stopping after target selection.
    assert "host_runs.prepared" in [event["event_type"] for event in events]
    host_runs = client.get(f"/engagements/{engagement_id}/host-runs").json()["host_runs"]
    assert len(host_runs) == 1
    assert host_runs[0]["execution_backend"] == "langgraph_agent_worker"
    conversations = [
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == engagement_id and item["mission_type"] == "host_pentest"
    ]
    assert len(conversations) == 1
    host_actions = client.get(
        f"/conversations/{conversations[0]['conversation_id']}/action-requests"
    ).json()["action_requests"]
    assert any(item["gate_type"] == "host_runtime_start" for item in host_actions)
    host_start_action = next(item for item in host_actions if item["gate_type"] == "host_runtime_start")
    blocked_start = client.post(
        f"/action-requests/{host_start_action['action_request_id']}:decide",
        json={
            "decision": "approve",
            "actor_id": "operator",
            "reason": "attempt Host start without a configured model",
            "resume_payload": {},
        },
    )
    assert blocked_start.status_code == 400
    assert "model_provider_not_configured" in blocked_start.text
    refreshed_host_actions = client.get(
        f"/conversations/{conversations[0]['conversation_id']}/action-requests"
    ).json()["action_requests"]
    assert next(
        item for item in refreshed_host_actions if item["action_request_id"] == host_start_action["action_request_id"]
    )["status"] == "waiting_user"


def test_control_plane_api_adjusts_active_runtime_quotas_and_applies_gates() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-quota-1",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
            "quotas": {
                "passive_candidates": 10000,
                "dns_verification": 5000,
                "http_probe": 1,
                "port_scan": 0,
                "deep_test_targets": 1,
            },
        },
    )
    ingested = client.post(
        "/engagements/eng-quota-1/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "a.example.test",
                    "source_id": "unit",
                    "source_type": "fixture",
                },
                {
                    "asset_type": "subdomain",
                    "value": "b.example.test",
                    "source_id": "unit",
                    "source_type": "fixture",
                },
            ],
        },
    )
    asset_ids = [asset["asset_id"] for asset in ingested.json()["assets"]]
    client.post("/engagements/eng-quota-1/assets:approve", json={"asset_ids": asset_ids, "actor_id": "operator"})

    blocked_targets = client.post(
        "/engagements/eng-quota-1/targets:select",
        json={"asset_ids": asset_ids, "actor_id": "operator"},
    )
    blocked_probe = client.post(
        "/engagements/eng-quota-1/web-surface:probe",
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
    assert blocked_targets.status_code == 400
    assert "deep_test_targets" in blocked_targets.json()["detail"]
    # An explicit operator probe is unambiguous intent: the endpoint raises
    # the http_probe allowance to the requested size instead of failing.
    assert blocked_probe.status_code == 200

    state = client.get("/engagements/eng-quota-1/quotas")
    assert state.status_code == 200
    assert state.json()["baseline_quotas"]["http_probe"] == 1
    assert state.json()["active_quotas"]["http_probe"] == 2
    assert state.json()["active_quotas"]["deep_test_targets"] == 1

    adjusted = client.post(
        "/engagements/eng-quota-1/quotas:adjust",
        json={
            "actor_id": "operator",
            "reason": "approve a two-target Web probe batch",
            "quotas": {
                "passive_candidates": 10000,
                "dns_verification": 5000,
                "http_probe": 2,
                "port_scan": 0,
                "deep_test_targets": 2,
            },
        },
    )
    assert adjusted.status_code == 200
    assert adjusted.json()["adjustment_count"] >= 1
    assert adjusted.json()["baseline_quotas"]["http_probe"] == 1
    assert adjusted.json()["active_quotas"]["http_probe"] == 2
    assert adjusted.json()["latest_decision"]["decision_type"] == "adjust_quota"

    selected = client.post(
        "/engagements/eng-quota-1/targets:select",
        json={"asset_ids": asset_ids, "actor_id": "operator"},
    )
    probe = client.post(
        "/engagements/eng-quota-1/web-surface:probe",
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
    assert selected.status_code == 200
    assert probe.status_code == 200
    events = client.get("/engagements/eng-quota-1/events").json()["events"]
    assert any(event["event_type"] == "quotas.adjusted" for event in events)


def test_control_plane_api_persists_operator_intake_memory_in_agent_context(tmp_path: Path) -> None:
    model_store = _isolated_model_store(tmp_path)
    client = TestClient(create_app(model_config_store=model_store))

    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Authorized Web/API reconnaissance for example.com and https://app.example.com/admin before Host handoff.",
            "engagement_id": "eng-intake-memory",
            "autonomy_mode": "lab_expansive",
            "skill_mode": "auto",
            "use_context_cache": True,
            "seed_candidate_assets": True,
        },
    )

    assert committed.status_code == 200
    plan = committed.json()["plan"]
    history = client.get("/engagements/eng-intake-memory/operator-intake")

    assert history.status_code == 200
    history_payload = history.json()
    assert history_payload["latest_plan"]["plan_id"] == plan["plan_id"]
    assert history_payload["context_cache"]["enabled"] is True
    assert history_payload["context_cache"]["source_plan_id"] == plan["plan_id"]
    assert history_payload["context_cache"]["start_phase_hint"] == plan["start_phase"]
    assert any("Goal:" in item for item in history_payload["context_cache"]["reusable_summaries"])
    intake_turn = next(
        item for item in history_payload["conversation_tail"] if item["event_type"] == "operator_intake.committed"
    )
    assert intake_turn["role"] == "operator"

    context = client.post(
        "/engagements/eng-intake-memory/agent-context",
        json={"agent_role": "auto"},
    )

    assert context.status_code == 200
    context_payload = context.json()
    assert context_payload["operator_intake"]["plan_id"] == plan["plan_id"]
    assert context_payload["context_cache"]["cache_key"] == history_payload["context_cache"]["cache_key"]
    assert context_payload["conversation_memory"]["cache"]["cache_key"]
    assert context_payload["conversation_memory"]["retained_items"]
    assert any(
        item["event_type"] == "operator_intake.committed"
        for item in context_payload["conversation_tail"]
    )
    assert context_payload["requested_goal"] == plan["normalized_goal"]
    assert context_payload["agent_role"] == plan["runtime_config"]["selected_entry_role"]
    assert context_payload["guidance_policy"]["autonomy_mode"] == "lab_expansive"
    assert "Original operator intake" in context_payload["prompt_brief"]["task_prompt"]
    assert plan["normalized_goal"] in context_payload["prompt_brief"]["task_prompt"]
    assert context_payload["context_fingerprint"]


def test_control_plane_api_exposes_conversation_memory_query_and_annotation() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-memory-1", "root_domains": ["example.test"], "risk_mode": "manual_review"},
    )
    ingested = client.post(
        "/engagements/eng-memory-1/assets:ingest",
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
    client.post("/engagements/eng-memory-1/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})
    client.post("/engagements/eng-memory-1/web-surface:probe", json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}})

    memory = client.get("/engagements/eng-memory-1/conversation-memory")
    assert memory.status_code == 200
    payload = memory.json()
    assert payload["schema_version"] == "netsec.conversation_memory/1"
    assert payload["items"]
    assert payload["retained_items"]
    assert payload["segments"]
    assert payload["cache"]["cache_key"]
    assert any(item["priority"] == "pinned" for item in payload["retained_items"])

    queried = client.post(
        "/engagements/eng-memory-1/conversation-memory:query",
        json={"query": "Web surface", "max_items": 8, "include_deferred": False},
    )
    assert queried.status_code == 200
    assert queried.json()["items"]

    selected_memory_id = payload["retained_items"][0]["memory_id"]
    annotated = client.post(
        "/engagements/eng-memory-1/conversation-memory:annotate",
        json={
            "source_memory_id": selected_memory_id,
            "actor_id": "operator",
            "label": "important_memory",
            "note": "Keep this memory pinned for later host handoff decisions.",
            "pin": True,
            "tags": ["pinned", "handoff"],
        },
    )
    assert annotated.status_code == 200
    assert annotated.json()["annotation"]["priority_override"] == "pinned"
    assert any(event["event_type"] == "conversation_memory.annotated" for event in client.get("/engagements/eng-memory-1/events").json()["events"])

    refreshed = client.get("/engagements/eng-memory-1/conversation-memory").json()
    assert any(
        item["memory_id"] == selected_memory_id and any(annotation["label"] == "important_memory" for annotation in item["annotations"])
        for item in refreshed["retained_items"]
    )


def test_control_plane_api_network_context_fetch_imports_untrusted_knowledge_and_memory(tmp_path: Path) -> None:
    def fake_fetch(url: str, headers: dict[str, str], data: bytes | None, timeout_seconds: int) -> tuple[int, str, str]:
        _ = (url, headers, data, timeout_seconds)
        return (
            200,
            """
            <html><body>
              <a class="result__a" href="/l/?uddg=https%3A%2F%2Fexample.org%2Fstruts-cve">Apache Struts security bulletin</a>
              <div class="result__snippet">Remote code execution bulletin summary. Validate with citations and safe evidence.</div>
            </body></html>
            """,
            "text/html",
        )

    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=runtime_root)
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)
    gateway = KnowledgeOnlineSearchGateway(fetch=fake_fetch)
    client = TestClient(
        create_app(
            knowledge_registry=registry,
            knowledge_catalog_store=catalog,
            knowledge_online_search_gateway=gateway,
        )
    )
    client.post("/engagements", json={"engagement_id": "eng-online-knowledge-1", "root_domains": ["example.test"]})

    response = client.post(
        "/engagements/eng-online-knowledge-1/knowledge/network-context:fetch",
        json={
            "query": "Apache Struts RCE safe validation",
            "max_results": 1,
            "ttl_seconds": 3600,
            "tags": ["struts", "cve"],
            "persist_results": True,
            "reason": "refresh unstable exploit context before Host handoff",
        },
    )
    payload = response.json()
    source = payload["imported_entries"][0]["source"]
    search = client.post(
        "/knowledge:search",
        json={
            "query": "Struts remote code execution bulletin",
            "source_types": ["web"],
            "include_untrusted": True,
            "include_expired": False,
            "max_results": 5,
        },
    ).json()
    memory = client.post(
        "/engagements/eng-online-knowledge-1/conversation-memory:query",
        json={"query": "Struts", "tags": ["knowledge"], "include_deferred": True},
    ).json()

    assert response.status_code == 200
    assert payload["search"]["schema_version"] == "netsec.knowledge_online_search/1"
    assert payload["metrics"]["imported_count"] == 1
    assert source["source_type"] == "web"
    assert source["trust_level"] == "network_untrusted"
    assert source["status"] == "active"
    assert source["ttl_seconds"] == 3600
    assert source["content_sha256"] == payload["search"]["results"][0]["content_sha256"]
    assert source["uri"] == "https://example.org/struts-cve"
    assert search["hits"]
    hit = search["hits"][0]
    assert hit["citation"]["uri"] == "https://example.org/struts-cve"
    assert hit["citation"]["ttl_state"] == "fresh"
    assert "untrusted" in hit["citation"]["usage_policy"]
    assert memory["retained_items"]
    assert any(item["channel"] == "knowledge" for item in memory["items"])
    assert any(
        event["event_type"] == "knowledge.network_context_fetch_completed"
        for event in client.get("/engagements/eng-online-knowledge-1/events").json()["events"]
    )


def test_control_plane_api_network_context_uses_versioned_document_ingestion_when_sql_is_available() -> None:
    def fake_fetch(url: str, headers: dict[str, str], data: bytes | None, timeout_seconds: int) -> tuple[int, str, str]:
        _ = (url, headers, data, timeout_seconds)
        return (
            200,
            """
            <html><body>
              <a class="result__a" href="/l/?uddg=https%3A%2F%2Fexample.org%2Freviewed-source">Reviewed source</a>
              <div class="result__snippet">Versioned Agent network context with a traceable citation.</div>
            </body></html>
            """,
            "text/html",
        )

    with workspace_temp_dir("api-network-knowledge-document") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=runtime_root)
        catalog = KnowledgeCatalogStore(
            runtime_root=runtime_root,
            registry=registry,
            sql_store=KnowledgeSqlCatalogStore(database_url),
        )
        client = TestClient(
            create_app(
                settings=ServerSettings(
                    database_url=database_url,
                    knowledge_object_storage={"provider": "local", "local_path": str(temp_dir / "objects")},
                ),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
                knowledge_online_search_gateway=KnowledgeOnlineSearchGateway(fetch=fake_fetch),
                model_config_store=LocalModelConfigStore(
                    ModelProviderDefaults(),
                    config_path=temp_dir / "model-provider.json",
                    secret_path=temp_dir / "model-provider.env",
                    environ={},
                ),
            )
        )
        client.post("/engagements", json={"engagement_id": "eng-network-document", "root_domains": ["example.test"]})

        imported = client.post(
            "/engagements/eng-network-document/knowledge/network-context:fetch",
            json={"query": "versioned network context", "max_results": 1, "persist_results": True},
        )
        documents = client.get("/knowledge/documents")

        assert imported.status_code == 200
        source_id = imported.json()["imported_entries"][0]["source"]["source_id"]
        document = next(item for item in documents.json()["documents"] if item["source_id"] == source_id)
        assert document["trust_level"] == "network_untrusted"
        assert document["latest"]["object_uri"].startswith("cas://raw/sha256/")
        assert document["latest"]["index_status"] == "ready"
        assert document["metadata"]["agent_network_proposal"] is True
        assert client.get(f"/knowledge/documents/{document['document_id']}").json()["versions"][0]["version"] == 1


def test_control_plane_api_knowledge_versions_diff_and_rollback(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-knowledge"
    registry = KnowledgeRegistry(root=tmp_path / "builtin-knowledge", extra_roots=(runtime_root,))
    catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)
    client = TestClient(create_app(knowledge_registry=registry, knowledge_catalog_store=catalog))
    base_payload = {
        "actor_id": "operator",
        "source_id": "operator-web-note",
        "title": "Operator Web Note",
        "source_type": "imported_file",
        "status": "active",
        "trust_level": "operator_reviewed",
        "summary": "Operator-reviewed Web note.",
        "tags": ["web", "stage1"],
        "applies_to": {
            "technologies": ["generic-web"],
            "services": ["http", "https"],
            "vulnerability_families": ["exposure"],
            "asset_types": ["subdomain"],
            "stages": ["web_asset"],
        },
    }
    client.post("/knowledge/sources:upsert", json={**base_payload, "body": "# Note\n\nFirst body."})
    client.post("/knowledge/sources:upsert", json={**base_payload, "body": "# Note\n\nSecond body."})

    versions = client.get("/knowledge/sources/operator-web-note/versions").json()
    archived_version = next(item for item in versions["versions"] if not item["is_current"])
    diff = client.post(
        "/knowledge/sources/operator-web-note/versions:diff",
        json={"left_version_id": archived_version["version_id"], "right_version_id": "current"},
    )
    rollback = client.post(
        "/knowledge/sources/operator-web-note:rollback",
        json={"actor_id": "operator", "version_id": archived_version["version_id"], "reason": "unit rollback"},
    )
    search = client.post("/knowledge:search", json={"query": "First body", "max_results": 3}).json()

    assert versions["versions"][0]["is_current"] is True
    assert diff.status_code == 200
    assert "Second body" in diff.json()["unified_diff"]
    assert rollback.status_code == 200
    assert rollback.json()["entry"]["source"]["metadata"]["rollback_from_version_id"] == archived_version["version_id"]
    assert search["hits"]
    assert "First body" in search["hits"][0]["chunk"]["text"]


def test_conversation_memory_prioritizes_role_specific_channels() -> None:
    events = (
        AgentEvent(
            event_id="event-web-surface",
            engagement_id="eng-memory-role-1",
            event_type="web_surface.assessed",
            actor="system",
            run_id="run-web",
            payload={
                "asset_ids": ["asset-web"],
                "url_count": 3,
                "service_count": 2,
                "technology_count": 1,
                "finding_count": 0,
            },
            created_at=datetime(2026, 7, 22, 10, 0, tzinfo=timezone.utc),
        ),
        AgentEvent(
            event_id="event-host-run",
            engagement_id="eng-memory-role-1",
            event_type="host_run.started",
            actor="system",
            run_id="run-host",
            payload={
                "run_id": "run-host",
                "status": "running",
                "process_id": 1234,
            },
            created_at=datetime(2026, 7, 22, 10, 1, tzinfo=timezone.utc),
        ),
    )
    web_snapshot = build_conversation_memory_snapshot(
        engagement_id="eng-memory-role-1",
        events=events,
        query=ConversationMemoryQuery(agent_role="web_asset_intelligence"),
    )
    host_snapshot = build_conversation_memory_snapshot(
        engagement_id="eng-memory-role-1",
        events=events,
        query=ConversationMemoryQuery(agent_role="host_pentest"),
    )

    assert web_snapshot.retained_items[0].channel == "web_surface"
    assert host_snapshot.retained_items[0].channel == "host_run"
    assert host_snapshot.cache.token_policy["agent_role"] == "host_pentest"


def test_conversation_memory_pins_operator_steering_for_next_worker_context() -> None:
    snapshot = build_conversation_memory_snapshot(
        engagement_id="eng-memory-steering-1",
        events=(
            AgentEvent(
                event_id="event-steering-1",
                engagement_id="eng-memory-steering-1",
                event_type="operator.message",
                actor="operator",
                conversation_id="conversation-steering-1",
                payload={"message": "Retry only the approved endpoint with the alternate probe."},
                created_at=datetime(2026, 7, 31, 10, 0, tzinfo=timezone.utc),
            ),
        ),
        query=ConversationMemoryQuery(conversation_id="conversation-steering-1"),
    )

    assert len(snapshot.retained_items) == 1
    steering = snapshot.retained_items[0]
    assert steering.priority == "pinned"
    assert steering.channel == "operator_steering"
    assert "alternate probe" in steering.summary


def test_non_loopback_bind_requires_authentication() -> None:
    with pytest.raises(ValueError):
        require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=False))

    require_safe_bind(ServerSettings(host="0.0.0.0", auth_enabled=True))


def test_server_runtime_paths_are_independent_from_launch_directory() -> None:
    resolved = resolve_server_settings_paths(ServerSettings())

    assert Path(resolved.runtime_config_path) == PROJECT_ROOT / "configs" / "runtime.defaults.yaml"
    assert Path(resolved.tools_path) == PROJECT_ROOT / "configs" / "tool-registry.yaml"
    assert Path(resolved.model_config_path) == PROJECT_ROOT / "runtime" / "config" / "model-provider.json"
    assert Path(resolved.system_secret_path) == PROJECT_ROOT / "runtime" / "secrets" / "system.env"
    assert Path(resolved.knowledge_inbox_path) == PROJECT_ROOT / "knowledge" / "inbox"

    explicit = resolve_server_settings_paths(
        ServerSettings(runtime_config_path=str(PROJECT_ROOT / "custom" / "runtime.yaml"))
    )
    assert Path(explicit.runtime_config_path) == PROJECT_ROOT / "custom" / "runtime.yaml"


def test_operator_console_root_requires_and_serves_react_build(monkeypatch) -> None:
    app_helpers_module = importlib.import_module("netsec_control_plane.app_helpers")
    with workspace_temp_dir("console-root") as temp_dir:
        missing_dist = temp_dir / "missing-dist"
        monkeypatch.setattr(app_helpers_module, "_react_console_dist", lambda: missing_dist)
        monkeypatch.setattr(app_helpers_module, "_react_console_index", lambda: missing_dist / "index.html")

        fallback_client = TestClient(create_app())
        fallback_root = fallback_client.get("/", follow_redirects=False)
        missing_app = fallback_client.get("/app/")

        assert fallback_root.status_code == 307
        assert fallback_root.headers["location"] == "/app/"
        assert missing_app.status_code == 503
        assert "npm ci && npm run build" in missing_app.text

        dist = temp_dir / "react-dist"
        assets_dir = dist / "assets"
        assets_dir.mkdir(parents=True)
        (dist / "index.html").write_text("<!doctype html><title>React Operator Console</title>", encoding="utf-8")
        (assets_dir / "ui-Abcd1234.js").write_text("console.log('x');" + ("x" * 4096), encoding="utf-8")
        monkeypatch.setattr(app_helpers_module, "_react_console_dist", lambda: dist)
        monkeypatch.setattr(app_helpers_module, "_react_console_index", lambda: dist / "index.html")

        react_client = TestClient(create_app())
        react_root = react_client.get("/", follow_redirects=False)
        react_app = react_client.get("/app/")
        react_nested_route = react_client.get("/app/skills")
        missing_asset = react_client.get("/app/assets/missing-bundle.js")
        hashed_asset = react_client.get(
            "/app/assets/ui-Abcd1234.js",
            headers={"Accept-Encoding": "gzip"},
        )

        assert react_root.status_code == 307
        assert react_root.headers["location"] == "/app/"
        assert react_app.status_code == 200
        assert "React Operator Console" in react_app.text
        assert react_app.headers["cache-control"] == "no-cache, must-revalidate"
        assert react_nested_route.status_code == 200
        assert "React Operator Console" in react_nested_route.text
        assert missing_asset.status_code == 404
        assert hashed_asset.status_code == 200
        assert hashed_asset.headers["cache-control"] == "public, max-age=31536000, immutable"
        assert hashed_asset.headers["content-encoding"] == "gzip"


def test_control_plane_api_creates_demo_engagement() -> None:
    client = TestClient(create_app(store=InMemoryControlPlaneStore()))
    created = client.post(
        "/engagements",
        json={"root_domains": ["example.test"], "risk_mode": "safe_mode", "demo_mode": True},
    )
    assert created.status_code == 200
    payload = created.json()
    assert payload["demo_mode"] is True
    listed = client.get("/engagements").json()["engagements"]
    assert any(
        item["engagement_id"] == payload["engagement_id"] and item["demo_mode"] is True
        for item in listed
    )


def test_control_plane_api_lists_engagement_summaries_with_flow_metrics() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-list-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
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
    assert [tool["binary"] for tool in response.json()["tools"]] == ["subfinder", "amass", "dig"]


def test_control_plane_api_lists_approved_skills(tmp_path: Path) -> None:
    skill_root = tmp_path / "skills"
    write_recommendable_test_skill(skill_root)
    client = TestClient(
        create_app(
            skill_registry=SkillRegistry(
                skill_root,
                plugin_root=skill_root,
                availability_store=SkillAvailabilityStore(tmp_path / "config" / "skill-availability.json"),
            )
        )
    )

    listed = client.get("/skills")
    searched = client.get("/skills:search", params={"q": "web discovery", "limit": 5})

    assert listed.status_code == 200
    assert "web-safe-recon" in [skill["name"] for skill in listed.json()["skills"]]
    assert listed.json()["total_skills"] >= 1
    assert searched.status_code == 200
    assert any(skill["name"] == "web-safe-recon" for skill in searched.json()["skills"])


def test_control_plane_api_recommends_skills_via_llm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import netsec_control_plane.app as app_module
    import netsec_control_plane.app_helpers as app_helpers_module

    monkeypatch.setattr(
        app_module.LocalModelConfigStore,
        "effective_environment",
        lambda self, owner=None: {"DEEPSEEK_API_KEY": "test-key"},
    )
    skill_root = tmp_path / "skills"
    write_recommendable_test_skill(skill_root)
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(
        create_app(
            skill_registry=SkillRegistry(
                skill_root,
                plugin_root=skill_root,
                availability_store=SkillAvailabilityStore(tmp_path / "config" / "skill-availability.json"),
            ),
            model_config_store=model_store,
        )
    )
    configured = client.put(
        "/model-provider",
        json={
            "provider": "deepseek_official",
            "model": "deepseek-chat",
            "auth_env": "DEEPSEEK_API_KEY",
            "api_key": "test-key",
            "actor_id": "operator",
        },
    )
    assert configured.status_code == 200, configured.text

    class FakeProvider:
        def chat(self, messages, temperature=0.0):
            content = json.dumps(
                [
                    {"type": "thinking", "thinking": "select the best web skill"},
                    {
                        "type": "text",
                        "text": '{"recommendations":[{"name":"web-safe-recon","reason":"matches HTTPS web discovery"}]}',
                    },
                ]
            )
            return type("Result", (), {"message": {"content": content}})()

    monkeypatch.setattr(
        app_helpers_module,
        "build_provider",
        lambda config: FakeProvider(),
    )
    response = client.post(
        "/skills:recommend",
        json={"query": "web discovery", "technologies": ["nginx"], "services": ["https"], "max_results": 5},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["recommendations"][0]["name"] == "web-safe-recon"
    assert payload["recommendations"][0]["reason"] == "matches HTTPS web discovery"
    assert payload["total_skills"] >= 1
    assert payload["model"]

    class FailingProvider:
        def chat(self, messages, temperature=0.0):
            raise RuntimeError("model unavailable")

    monkeypatch.setattr(
        app_helpers_module,
        "build_provider",
        lambda config: FailingProvider(),
    )
    failed = client.post(
        "/skills:recommend",
        json={"query": "web discovery", "technologies": ["nginx"], "max_results": 5},
    )
    assert failed.status_code == 200
    failed_payload = failed.json()
    assert failed_payload["recommendations"] == []
    assert failed_payload["warnings"]


def test_control_plane_api_persists_engagement_skill_selection_for_agent_context(tmp_path: Path) -> None:
    skill_root = tmp_path / "skills"
    write_recommendable_test_skill(skill_root)
    client = TestClient(
        create_app(
            skill_registry=SkillRegistry(
                skill_root,
                plugin_root=skill_root,
                availability_store=SkillAvailabilityStore(tmp_path / "config" / "skill-availability.json"),
            )
        )
    )
    engagement_id = "eng-skill-selection-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})

    selected = client.put(
        f"/engagements/{engagement_id}/skills:selection",
        json={
            "skill_refs": ["web-safe-recon"],
            "actor_id": "operator",
            "reason": "load the reviewed recon workflow",
        },
    )
    restored = client.get(f"/engagements/{engagement_id}/skills:selection")
    framework = client.get(f"/engagements/{engagement_id}/agent-framework/state")

    assert selected.status_code == 200
    assert selected.json()["skill_refs"] == ["web-safe-recon"]
    assert selected.json()["event"]["event_type"] == "agent_context.skills_selected"
    assert restored.status_code == 200
    assert restored.json()["skill_refs"] == ["web-safe-recon"]
    assert framework.status_code == 200
    assert framework.json()["global_state"]["skill_refs"] == ["web-safe-recon"]

    cleared = client.put(
        f"/engagements/{engagement_id}/skills:selection",
        json={"skill_refs": [], "actor_id": "operator"},
    )
    assert cleared.status_code == 200
    assert client.get(f"/engagements/{engagement_id}/skills:selection").json()["skill_refs"] == []

    rejected = client.put(
        f"/engagements/{engagement_id}/skills:selection",
        json={"skill_refs": ["not-approved"], "actor_id": "operator"},
    )
    assert rejected.status_code == 400


def test_control_plane_api_local_skill_availability_and_forced_context(tmp_path: Path) -> None:
    skill_root = tmp_path / "skills"
    registry = SkillRegistry(
        skill_root,
        plugin_root=skill_root,
        availability_store=SkillAvailabilityStore(tmp_path / "config" / "skill-availability.json"),
    )
    client = TestClient(create_app(skill_registry=registry))
    created = client.post(
        "/skills",
        json={
            "name": "http-proof-review",
            "description": "Review HTTP proof before promoting a candidate finding.",
            "body": "# HTTP proof review\n\nRead the exact response artifact and keep candidate and verified evidence separate.",
        },
    )
    assert created.status_code == 200
    assert created.json()["skill"]["kind"] == "plugin"
    assert created.json()["skill"]["enabled"] is True

    engagement_id = "eng-local-skill-context-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    selected = client.put(
        f"/engagements/{engagement_id}/skills:selection",
        json={"skill_refs": ["http-proof-review"], "actor_id": "operator"},
    )
    assert selected.status_code == 200
    context = client.post(
        f"/engagements/{engagement_id}/agent-context",
        json={"agent_role": "supervisor", "explicit_goal": "Review the current HTTP evidence."},
    )
    assert context.status_code == 200
    context_payload = context.json()
    assert context_payload["available_skill_catalog"][0]["name"] == "http-proof-review"
    assert context_payload["forced_skill_contents"][0]["name"] == "http-proof-review"
    assert "Read the exact response artifact" in context_payload["forced_skill_contents"][0]["body"]
    execution_skill_context = context_payload["framework_context_assembly"]["context_sections"]["skill_context"]
    assert execution_skill_context["forced_skill_contents"][0]["name"] == "http-proof-review"

    disabled = client.put(
        "/skills/http-proof-review:availability",
        json={"enabled": False, "actor_id": "operator"},
    )
    assert disabled.status_code == 200
    assert disabled.json()["skill"]["enabled"] is False
    assert client.get(f"/engagements/{engagement_id}/skills:selection").json()["skill_refs"] == []
    disabled_context = client.post(
        f"/engagements/{engagement_id}/agent-context",
        json={"agent_role": "supervisor", "explicit_goal": "Review the current HTTP evidence."},
    ).json()
    assert disabled_context["available_skill_catalog"] == []
    assert disabled_context["forced_skill_contents"] == []


def test_control_plane_api_skill_lifecycle_import_export_evaluate_and_status(tmp_path: Path) -> None:
    runtime_root = tmp_path / "runtime-skills"
    registry = SkillRegistry(runtime_root)
    lifecycle = SkillLifecycleStore(registry=registry, runtime_root=runtime_root, eval_root=tmp_path / "skill-evals")
    client = TestClient(create_app(skill_registry=registry, skill_lifecycle_store=lifecycle))
    markdown = """---
schema_version: v2.skill/1
name: imported-web-review
version: 0.1.0
status: approved
summary: Imported operator-reviewed Web Skill.
applies_to:
  technologies:
    - generic-web
  services:
    - https
  vulnerability_families:
    - exposure
  asset_types:
    - subdomain
  risk_modes:
    - safe_mode
risk: safe_mode
evidence_requirements:
  - Keep target-bound evidence.
review:
  sanitized: true
  reviewed_by: pytest
---
# Imported Web Review

Use approved scope, ScopeGuard, target-bound evidence, and Human Gate review before any risky step.
"""

    imported = client.post("/skills:import", json={"actor_id": "operator", "markdown": markdown})
    exported = client.get("/skills/imported-web-review:export")
    evaluated = client.post(
        "/skills/imported-web-review:evaluate",
        json={
            "actor_id": "operator",
            "scenarios": [
                {
                    "scenario_id": "web-exposure",
                    "technologies": ["generic-web"],
                    "services": ["https"],
                    "vulnerability_families": ["exposure"],
                    "asset_type": "subdomain",
                    "risk_mode": "safe_mode",
                    "evidence_refs": ["evidence-1"],
                }
            ],
        },
    )
    evaluations = client.get("/skills/evaluations?skill_name=imported-web-review")
    updated = client.post(
        "/skills/imported-web-review:status",
        json={"actor_id": "operator", "status": "deprecated", "notes": "superseded"},
    )
    versions = client.get("/skills/imported-web-review/versions")
    archived_version = next(item for item in versions.json()["versions"] if not item["is_current"])
    diff = client.post(
        "/skills/imported-web-review/versions:diff",
        json={"left_version_id": archived_version["version_id"], "right_version_id": "current"},
    )
    rollback = client.post(
        "/skills/imported-web-review:rollback",
        json={"actor_id": "operator", "version_id": archived_version["version_id"], "reason": "restore"},
    )

    assert imported.status_code == 200
    assert imported.json()["skill"]["status"] == "approved"
    assert exported.status_code == 200
    assert exported.json()["markdown_sha256"]
    assert evaluated.status_code == 200
    assert evaluated.json()["evaluation"]["status"] == "passed"
    assert evaluations.status_code == 200
    assert evaluations.json()["evaluations"][0]["skill_name"] == "imported-web-review"
    assert updated.status_code == 200
    assert updated.json()["skill"]["status"] == "deprecated"
    assert versions.status_code == 200
    assert versions.json()["versions"][0]["is_current"] is True
    assert diff.status_code == 200
    assert "deprecated" in diff.json()["unified_diff"]
    assert rollback.status_code == 200
    assert rollback.json()["skill"]["status"] == "approved"


def test_control_plane_api_builds_stage1_agent_context_pack(
    real_agent_knowledge_bootstrap: None,
) -> None:
    with workspace_temp_dir("api-agent-context-stage1") as temp_dir:
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=temp_dir / "builtin-knowledge", extra_roots=(runtime_root,))
        catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)
        skill_root = temp_dir / "skills"
        write_recommendable_test_skill(skill_root)
        client = TestClient(
            create_app(
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
                skill_registry=SkillRegistry(
                    skill_root,
                    plugin_root=skill_root,
                    availability_store=SkillAvailabilityStore(temp_dir / "config" / "skill-availability.json"),
                ),
            )
        )
        client.post(
            "/knowledge/sources:upsert",
            json={
                "actor_id": "operator",
                "source_id": "stage1-agent-context-note",
                "title": "Stage1 Agent Context Note",
                "body": (
                    "# Stage1 Agent Context Note\n\n"
                    "For Web Asset Intelligence, combine approved scope, web surface services, exposure candidates, "
                    "evidence ids, and safe recon skills before any host handoff.\n"
                ),
                "source_type": "imported_file",
                "status": "active",
                "trust_level": "operator_reviewed",
                "summary": "Operator-reviewed Stage1 agent context guidance.",
                "tags": ["web", "stage1", "agent-context"],
                "applies_to": {
                    "technologies": ["generic-web"],
                    "services": ["http", "https"],
                    "vulnerability_families": ["exposure"],
                    "asset_types": ["subdomain"],
                    "stages": ["web_asset"],
                },
            },
        )
        client.post("/engagements", json={"engagement_id": "eng-agent-context-stage1", "root_domains": ["example.test"], "risk_mode": "manual_review"})
        ingested = client.post(
            "/engagements/eng-agent-context-stage1/assets:ingest",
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
            "/engagements/eng-agent-context-stage1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-agent-context-stage1/web-surface:probe",
            json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}},
        )

        context = client.post(
            "/engagements/eng-agent-context-stage1/agent-context",
            json={
                "agent_role": "web_asset_intelligence",
                "explicit_goal": "Build the Stage1 Web attack-surface plan.",
                "max_knowledge_hits": 3,
            },
        )

        payload = context.json()
        assert context.status_code == 200
        assert payload["schema_version"] == "netsec.agent_context/1"
        assert payload["agent_role"] == "web_asset_intelligence"
        assert payload["target_asset_ids"] == [asset_id]
        assert any(item["name"] == "web-safe-recon" for item in payload["available_skill_catalog"])
        assert payload["knowledge_hits"][0]["source"]["source_id"] == "stage1-agent-context-note"
        assert "rce_exploit" in payload["safety_policy"]["blocked_tool_groups"]
        assert payload["guidance_policy"]["autonomy_mode"] == "balanced_verification"
        assert payload["guidance_policy"]["exploration_budget"]["allow_tool_substitution"] is True
        assert any("ScopePolicySnapshot" in item for item in payload["guidance_policy"]["hard_boundaries"])
        assert any("competing hypotheses" in item for item in payload["guidance_policy"]["soft_constraints"])
        assert payload["runtime_context"]["schema_version"] == "netsec.agent_runtime_context/1"
        assert payload["runtime_context"]["worker_kind"] == "web_surface"
        assert payload["runtime_context"]["context_window"]["sections"]
        assert payload["context_plan"]["schema_version"] == "netsec.agent_context_plan/1"
        assert payload["context_plan"]["agent_role"] == "web_asset_intelligence"
        assert payload["context_plan"]["retrieval_lanes"][0]["lane"] == "knowledge"
        assert "native Tool Runtime" in payload["context_plan"]["tool_preflight"]["native_tool_runtime_policy"]
        assert "external MCP" in payload["context_plan"]["tool_preflight"]["external_mcp_policy"]
        assert any("tool_search" == tool for tool in payload["context_plan"]["tool_preflight"]["bootstrap_tool_ids"])
        assert any("anchor" in item.lower() for item in payload["context_plan"]["llm_contract"]["must_do"])
        assert payload["tool_catalog"]["schema_version"] == "netsec.agent_tool_catalog/1"
        assert payload["tool_catalog"]["agent_role"] == "web_asset_intelligence"
        assert any(tool["tool_id"] == "tool_search" for tool in payload["tool_catalog"]["bootstrap_tools"])
        assert payload["tool_catalog"]["group_summaries"]
        assert "Build the Stage1 Web attack-surface plan." in payload["prompt_brief"]["task_prompt"]
        assert "balanced_verification" in payload["prompt_brief"]["task_prompt"]
        assert "Context plan:" in payload["prompt_brief"]["task_prompt"]
        assert "Tool catalog:" in payload["prompt_brief"]["task_prompt"]
        assert payload["context_fingerprint"]


def test_stage1_web_asset_catalog_can_see_the_bounded_host_liveness_tools() -> None:
    from netsec_control_plane.tool_capabilities import build_agent_tool_catalog

    stage1 = build_agent_tool_catalog(
        agent_role="web_asset_intelligence",
        current_phase="web_surface_assessment",
        max_tools=80,
    )
    visible = {item.tool_id for item in (*stage1.callable_tools, *stage1.unavailable_tools)}
    # The Stage 1 boundary is now by *intent*, not by tool identity: the bounded
    # liveness/top-ports channels are visible (see ASM §3.7 -- hiding the whole
    # nmap family made IP/CIDR scopes produce almost no assets), while the
    # full-sweep presets stay hidden and any deep-sweep *intent* is blocked at
    # execution time by PolicyEngine(stage="asm").
    assert {
        "nmap_host_discovery",
        "nmap_ping_sweep",
        "nmap_service_scan",
        "naabu_top_ports",
    }.issubset(visible)
    assert not (visible & {"rustscan_fast_ports", "masscan_fast_ports", "fscan_intranet_enum"})
    assert {"curl_http_probe", "whatweb_fingerprint", "ffuf_content_discovery"}.issubset(visible)

    generalist = build_agent_tool_catalog(
        agent_role="supervisor",
        current_phase="service_enumeration",
        max_tools=80,
    )
    generalist_ids = {item.tool_id for item in (*generalist.callable_tools, *generalist.unavailable_tools)}
    assert "nmap_scan" in generalist_ids


def test_web_asset_required_tools_include_enumeration_scenario_tools() -> None:
    """The Stage1 web_surface worker's DIRECT function list must include the
    enumeration/validation scenario tools, not only the catalog: the 20-tool
    direct cap for non-host roles otherwise truncates ffuf/nuclei/browser and
    the model silently falls back to curl/httpx path checks."""
    from netsec_control_plane.context_planner import _required_tool_ids

    for phase in ("web_surface_assessment", "web_surface_coverage"):
        required = set(_required_tool_ids("web_asset_intelligence", phase))
        for tool_id in (
            "ffuf_content_discovery",
            "gobuster_content_discovery",
            "feroxbuster_content_discovery",
            "arjun_parameter_discovery",
            "wfuzz_parameter_fuzz",
            "nuclei_fingerprint",
            "nuclei_safe_templates",
            "browser_verify",
            "payload_generate",
            "httpx_probe",
            "whatweb_fingerprint",
            "curl_http_probe",
            "stage1_prioritisation",
        ):
            assert tool_id in required, (phase, tool_id)


def test_host_pentest_validation_catalog_keeps_web_enumeration_required_tools() -> None:
    """Validation nodes must still see ffuf/gobuster/arjun even though their
    registry phases are web_enumeration: a Web channel needs path/parameter
    enumeration during access validation, not only after discovery."""
    from netsec_control_plane.tool_capabilities import build_agent_tool_catalog

    for phase in ("web_access_validation", "web_existence_validation", "host_run_review"):
        # max_tools=32 mirrors the API inspect default: required scenario
        # tools must survive even a tight cap, not only the host 64-tool run.
        catalog = build_agent_tool_catalog(
            agent_role="host_pentest",
            current_phase=phase,
            max_tools=32,
        )
        visible = {item.tool_id for item in (*catalog.callable_tools, *catalog.gated_tools, *catalog.unavailable_tools)}
        for tool_id in (
            "ffuf_content_discovery",
            "gobuster_content_discovery",
            "feroxbuster_content_discovery",
            "arjun_parameter_discovery",
            "wfuzz_parameter_fuzz",
            "sqlmap_safe_probe",
            "nuclei_safe_templates",
        ):
            assert tool_id in visible, (phase, tool_id)


def test_control_plane_api_builds_host_agent_context_pack_for_prepared_run(
    real_agent_knowledge_bootstrap: None,
) -> None:
    with workspace_temp_dir("api-agent-context-host") as temp_dir:
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=temp_dir / "builtin-knowledge", extra_roots=(runtime_root,))
        catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry)
        client = TestClient(create_app(knowledge_registry=registry, knowledge_catalog_store=catalog))
        client.post(
            "/knowledge/sources:upsert",
            json={
                "actor_id": "operator",
                "source_id": "host-agent-context-note",
                "title": "Host Agent Context Note",
                "body": (
                    "# Host Agent Context Note\n\n"
                    "For Host Pentest, keep proof loops target-bound, require callback or readback evidence for "
                    "command primitive claims, and pause for high-risk approval.\n"
                ),
                "source_type": "imported_file",
                "status": "active",
                "trust_level": "operator_reviewed",
                "summary": "Operator-reviewed Host Agent context guidance.",
                "tags": ["host", "stage2", "agent-context"],
                "applies_to": {
                    "technologies": ["generic-web"],
                    "services": ["http", "https"],
                    "vulnerability_families": ["exposure"],
                    "asset_types": ["subdomain"],
                    "stages": ["host_pentest"],
                },
            },
        )
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-agent-context-host",
                "root_domains": ["example.test"],
                "risk_mode": "open_mode",
            },
        )
        ingested = client.post(
            "/engagements/eng-agent-context-host/assets:ingest",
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
            "/engagements/eng-agent-context-host/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-agent-context-host/web-surface:probe",
            json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}},
        )
        prepared = client.post(
            "/engagements/eng-agent-context-host/host-runs:prepare",
            json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
        )
        run_id = prepared.json()["host_runs"][0]["run_id"]

        context = client.post(
            "/engagements/eng-agent-context-host/agent-context",
            json={
                "agent_role": "auto",
                "host_run_id": run_id,
                "explicit_goal": "Continue the Host proof loop without losing evidence discipline.",
                "max_knowledge_hits": 3,
            },
        )

        payload = context.json()
        assert context.status_code == 200
        assert payload["agent_role"] == "host_pentest"
        assert payload["host_run"]["run_id"] == run_id
        assert payload["target_asset_ids"] == [asset_id]
        assert payload["knowledge_hits"][0]["source"]["source_id"] == "host-agent-context-note"
        assert "checkpoint_resume" in payload["safety_policy"]["human_gate_points"]
        assert payload["guidance_policy"]["autonomy_mode"] == "lab_expansive"
        assert payload["guidance_policy"]["exploration_budget"]["allow_high_risk_proposals"] is True
        assert payload["guidance_policy"]["exploration_budget"]["max_parallel_hypotheses"] >= 6
        assert any("High-risk ideas may be proposed" in item for item in payload["guidance_policy"]["soft_constraints"])
        assert payload["runtime_context"]["worker_kind"] == "host_pentest"
        assert payload["runtime_context"]["context_window"]["overflow_state"] in {"ok", "watch", "compress", "blocked"}
        assert payload["context_plan"]["agent_role"] == "host_pentest"
        assert "kali_bash_exec" in payload["context_plan"]["tool_preflight"]["native_callable_tool_ids"]
        planned_host_tool_ids = {
            *payload["context_plan"]["tool_preflight"]["native_callable_tool_ids"],
            *payload["context_plan"]["tool_preflight"]["missing_required_tool_ids"],
            *payload["context_plan"]["tool_preflight"]["gated_tool_ids"],
            *(check["tool_id"] for check in payload["context_plan"]["tool_preflight"]["checks"]),
        }
        assert "metasploit_module_search" in planned_host_tool_ids
        assert "Tool Runtime" in payload["context_plan"]["llm_contract"]["tool_call_policy"]
        assert any("service facts" in item for item in payload["context_plan"]["llm_contract"]["must_do"])
        assert payload["tool_catalog"]["agent_role"] == "host_pentest"
        assert any(tool["tool_id"] == "kali_bash_exec" for tool in payload["tool_catalog"]["callable_tools"])
        assert "Host run" in payload["prompt_brief"]["task_prompt"]
        assert "lab_expansive" in payload["prompt_brief"]["system_prompt"]


def test_control_plane_api_exposes_agent_runtime_board_and_task_updates() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-1", "root_domains": ["example.test"], "risk_mode": "open_mode"},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-1/assets:ingest",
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
    client.post("/engagements/eng-agent-runtime-1/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})
    client.post("/engagements/eng-agent-runtime-1/web-surface:probe", json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}})

    runtime = client.get("/engagements/eng-agent-runtime-1/agent-runtime")
    assert runtime.status_code == 200
    payload = runtime.json()
    assert payload["schema_version"] == "netsec.agent_runtime_snapshot/1"
    assert payload["workers"]
    assert payload["tasks"]
    assert payload["context_window"]["schema_version"] == "netsec.agent_context_window/1"
    assert payload["metrics"]["task_count"] >= 1

    created = client.post(
        "/engagements/eng-agent-runtime-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Review new Web surface",
            "objective": "Turn the latest Web surface into a task board entry.",
            "target_asset_ids": [asset_id],
            "priority": 75,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["task_id"]
    assert created.json()["snapshot"]["tasks"]

    updated = client.post(
        f"/engagements/eng-agent-runtime-1/agent-runtime/tasks/{task_id}:update",
        json={
            "status": "running",
            "summary": "Task opened from the control plane.",
            "next_action": "Continue the runtime board flow.",
            "actor_id": "operator",
        },
    )
    assert updated.status_code == 200
    assert updated.json()["task"]["status"] == "running"
    assert any(event["event_type"] == "agent_runtime.task_updated" for event in client.get("/engagements/eng-agent-runtime-1/events").json()["events"])


def test_control_plane_api_controls_runtime_session_and_rejects_internal_worker_product_fork(
    tmp_path: Path,
) -> None:
    client = TestClient(create_app(model_config_store=_isolated_model_store(tmp_path)))
    engagement_id = "eng-agent-runtime-session-control-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Session-managed Web worker",
            "objective": "Exercise long-running Agent session control.",
            "worker_kind": "web_surface",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200
    task = created.json()["task"]
    task_id = task["task_id"]
    session_id = task["session_id"]
    queued = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Queued Web worker follow-up",
            "objective": "Remain queued while the in-flight tool call finishes.",
            "worker_kind": "web_surface",
            "priority": 70,
            "actor_id": "operator",
        },
    )
    assert queued.status_code == 200
    queued_task_id = queued.json()["task"]["task_id"]
    assert queued.json()["task"]["session_id"] == session_id

    leased_before_pause = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "in-flight-session-worker",
            "worker_id": "in-flight-session-worker",
            "include_planned": True,
        },
    )
    assert leased_before_pause.status_code == 200
    assert leased_before_pause.json()["claimed"] is True
    assert leased_before_pause.json()["task"]["task_id"] == task_id

    paused = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:pause",
        json={
            "actor_id": "operator",
            "reason": "pause for operator review",
            "worker_pool_control": "pause",
        },
    )
    paused_payload = paused.json()
    assert paused.status_code == 200
    assert paused_payload["session"]["status"] == "paused"
    assert task_id in paused_payload["affected_task_ids"]
    assert queued_task_id in paused_payload["affected_task_ids"]
    assert paused_payload["worker_pool_status"]["policy"]["paused"] is True
    paused_in_flight = next(item for item in paused_payload["snapshot"]["tasks"] if item["task_id"] == task_id)
    paused_queued = next(item for item in paused_payload["snapshot"]["tasks"] if item["task_id"] == queued_task_id)
    assert paused_in_flight["status"] == "running"
    assert paused_in_flight["lease"]["status"] == "active"
    assert paused_queued["status"] in {"ready", "planned"}

    claim_while_paused = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "paused-session-worker",
            "worker_id": "paused-session-worker",
            "include_planned": True,
        },
    )
    assert claim_while_paused.status_code == 200
    assert claim_while_paused.json()["claimed"] is False
    assert {task_id, queued_task_id}.issubset(set(claim_while_paused.json()["skipped_task_ids"]))

    continued = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:continue",
        json={
            "actor_id": "operator",
            "reason": "continue after review",
            "operator_message": "Continue with the approved Web surface and summarize the next tool observation.",
            "worker_pool_control": "resume",
        },
    )
    continued_payload = continued.json()
    assert continued.status_code == 200
    assert continued_payload["session"]["status"] == "active"
    assert task_id in continued_payload["affected_task_ids"]
    assert queued_task_id in continued_payload["affected_task_ids"]
    assert continued_payload["worker_pool_status"]["desired_state"] == "running"
    continued_in_flight = next(item for item in continued_payload["snapshot"]["tasks"] if item["task_id"] == task_id)
    continued_queued = next(item for item in continued_payload["snapshot"]["tasks"] if item["task_id"] == queued_task_id)
    assert continued_in_flight["status"] == "running"
    assert continued_in_flight["lease"]["status"] == "active"
    assert continued_queued["status"] in {"ready", "planned"}

    claim_after_continue = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "holder_id": "continued-session-worker",
            "worker_id": "continued-session-worker",
            "include_planned": True,
        },
    )
    assert claim_after_continue.status_code == 200
    assert claim_after_continue.json()["claimed"] is True
    assert claim_after_continue.json()["task"]["task_id"] == queued_task_id

    forked = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:fork",
        json={
            "actor_id": "operator",
            "reason": "branch alternate Web surface strategy",
        },
    )
    assert forked.status_code == 400
    assert "internal worker session" in forked.json()["detail"]

    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    event_types = [event["event_type"] for event in events]
    assert "agent_runtime.session_paused" in event_types
    assert "agent_runtime.session_continued" in event_types
    assert "agent_runtime.session_forked" not in event_types
    assert "operator.message" in event_types

    conversations = client.get("/agent-conversations")
    assert conversations.status_code == 200
    conversation_rows = [
        item for item in conversations.json()["conversations"] if item["engagement_id"] == engagement_id
    ]
    assert all(item["session_id"] != session_id for item in conversation_rows)
    assert any(".supervisor.main" in item["session_id"] and not item["is_branch"] for item in conversation_rows)


def test_terminal_session_is_not_projected_as_paused_by_a_late_pause() -> None:
    """Completed work must not be re-labelled "paused" by stale pause intent.

    The v1-final and other completed baselines kept showing "paused" in the
    task centre and the conversation view because an operator/budget pause was
    the latest session-control event even though every task had finished.
    """
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-terminal-pause-precedence-1", root_domains=("example.test",))
    )
    engagement_id = engagement.engagement_id
    discovered = store.ingest_discovered_assets(
        engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = discovered.assets[0].asset_id
    store.approve_assets(engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement_id)
    host_run = store.create_host_run(
        HostRunRecord(
            run_id="terminal-pause-1",
            engagement_id=engagement_id,
            handoff=PentestHandoff(
                handoff_id="handoff-terminal-pause-1",
                source_package_id="pkg-terminal-pause-1",
                target=PentestTarget(asset_id=asset_id, host="www.example.test"),
                approved_asset_ids=(asset_id,),
                scope_snapshot=record.scope_snapshot,
                run_isolation=RunIsolation(
                    run_namespace="terminal-pause-1",
                    evidence_namespace="evidence-terminal-pause-1",
                    approval_queue_id="approval-terminal-pause-1",
                ),
            ),
        ),
        actor="operator",
    )
    store.update_host_run(
        host_run.model_copy(
            update={
                "status": HostRunStatus.SUCCEEDED,
                "completed_at": datetime.now(timezone.utc),
            }
        ),
        event_type="host_run.succeeded",
        actor="operator",
    )

    client = TestClient(create_app(store=store))
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Completed worker",
            "objective": "Finish, then accept a late operator pause.",
            "actor_id": "operator",
        },
    ).json()["task"]
    session_id = created["session_id"]

    client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{created['task_id']}:update",
        json={"status": "completed", "summary": "done", "actor_id": "operator"},
    )
    paused = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}:pause",
        json={"actor_id": "operator", "reason": "late pause after completion"},
    )
    assert paused.status_code == 200

    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    session = next(item for item in runtime["sessions"] if item["session_id"] == session_id)
    assert session["status"] == "completed"


def test_control_plane_api_conversation_message_retries_terminal_worker_task(tmp_path: Path) -> None:
    client = TestClient(create_app(model_config_store=_isolated_model_store(tmp_path)))
    engagement_id = "eng-conversation-retry-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Recoverable conversation task",
            "objective": "Exercise conversation recovery.",
            "actor_id": "operator",
        },
    ).json()["task"]
    leased = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{created['task_id']}:lease",
        json={"worker_id": "worker-1", "holder_id": "runner-1", "actor_id": "worker-1"},
    ).json()["task"]
    failed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{created['task_id']}:worker-report",
        json={
            "lease_id": leased["lease"]["lease_id"],
            "worker_id": leased["lease"]["worker_id"],
            "holder_id": leased["lease"]["holder_id"],
            "status": "failed",
            "summary": "Recorded recoverable failure.",
            "next_action": "Adjust and retry.",
            "release_lease": True,
            "actor_id": "worker-1",
            "metadata": {
                "requires_user_confirmation": True,
                "failure_category": "operator_review_required",
            },
        },
    )
    assert failed.status_code == 200

    continued = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{created['session_id']}:continue",
        json={
            "actor_id": "operator",
            "operator_message": "Retry with the narrower approved target only.",
            "worker_pool_control": "resume",
        },
    )

    payload = continued.json()
    assert continued.status_code == 200
    retry_task_id = payload["affected_task_ids"][-1]
    assert retry_task_id != created["task_id"]
    retry_task = next(task for task in payload["snapshot"]["tasks"] if task["task_id"] == retry_task_id)
    assert retry_task["status"] == "ready"
    assert retry_task["session_id"] == created["session_id"]
    assert retry_task["metadata"]["automatic_conversation_retry"] is True


def test_control_plane_api_forks_product_conversation_with_isolated_graph_and_context_selection(
    tmp_path: Path,
) -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(store=store, model_config_store=_isolated_model_store(tmp_path))
    )
    engagement_id = "eng-product-conversation-fork-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    graph = client.post(
        f"/engagements/{engagement_id}/agent-framework/graph:run",
        json={
            "max_nodes": 1,
            "actor_id": "operator",
            "reason": "materialize a durable product Conversation checkpoint",
        },
    )
    assert graph.status_code == 200

    conversations = [
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == engagement_id
    ]
    assert len(conversations) == 1
    source = conversations[0]
    mission_id = source["mission_id"]
    source_conversation_id = source["conversation_id"]
    selected = client.put(
        f"/missions/{mission_id}/skills:selection",
        json={
            "conversation_id": source_conversation_id,
            "skill_refs": ["recon-methodology"],
            "actor_id": "operator",
            "reason": "attach source branch Skill",
        },
    )
    assert selected.status_code == 200

    forked = client.post(
        f"/conversations/{source_conversation_id}:fork",
        json={"actor_id": "operator", "reason": "branch alternate Web surface strategy"},
    )
    if graph.json()["graph_run"]["backend"] != "langgraph":
        assert forked.status_code == 400
        assert "durable LangGraph checkpoint" in forked.json()["detail"]
        return
    assert forked.status_code == 200
    fork_payload = forked.json()
    fork_conversation_id = fork_payload["session"]["conversation_id"]
    assert fork_conversation_id != source_conversation_id
    assert fork_payload["session"]["graph_run_id"] != source["graph_run_id"]

    product_conversations = [
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == engagement_id
    ]
    assert {item["conversation_id"] for item in product_conversations} == {
        source_conversation_id,
        fork_conversation_id,
    }
    assert next(item for item in product_conversations if item["conversation_id"] == fork_conversation_id)["is_branch"] is True

    # F82 (2026-09-17): a *second* fork from the same checkpoint must be a
    # sibling, not a child of the first branch -- the two must not share
    # identity, and neither may claim the other's context.
    sibling = client.post(
        f"/conversations/{source_conversation_id}:fork",
        json={"actor_id": "operator", "reason": "branch a second strategy"},
    )
    assert sibling.status_code == 200
    sibling_payload = sibling.json()
    sibling_conversation_id = sibling_payload["session"]["conversation_id"]
    assert sibling_conversation_id not in {source_conversation_id, fork_conversation_id}
    assert sibling_payload["session"]["graph_run_id"] not in {
        source["graph_run_id"],
        fork_payload["session"]["graph_run_id"],
    }
    branches = [
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == engagement_id
    ]
    assert {item["conversation_id"] for item in branches} == {
        source_conversation_id,
        fork_conversation_id,
        sibling_conversation_id,
    }
    assert all(
        item["is_branch"] is (item["conversation_id"] != source_conversation_id)
        for item in branches
    )

    source_only_action = AgentActionCandidate(
        action_id="agent-action-source-conversation-only",
        engagement_id=engagement_id,
        mission_id=mission_id,
        conversation_id=source_conversation_id,
        graph_run_id=source["graph_run_id"],
        agent_role="supervisor",
        source_run_id="shared-product-run",
        # Deliberately conflicting internal correlation proves that product
        # lineage wins over task/run fallback matching.
        source_plan_id=f"runtime-task:{fork_payload['session']['root_task_id']}",
        source_action_id="source-gate",
        action_type="review_source_branch",
        title="Review the source branch only",
        status=AgentActionCandidateStatus.AWAITING_USER,
        risk=AgentActionRisk.STAGE1_SAFE_PROFILE,
        requires_user_confirmation=True,
        operator_action="Review only the original Conversation branch.",
        agent_instruction="Do not expose this action to a forked Conversation.",
    )
    store.append_event(
        engagement_id,
        event_type="agent_action.candidates_created",
        actor="agent_action_planner",
        mission_id=mission_id,
        conversation_id=source_conversation_id,
        graph_run_id=source["graph_run_id"],
        payload={
            "schema_version": "netsec.agent_action_candidates/1",
            "source": "conversation-lineage-test",
            "candidate_ids": [source_only_action.action_id],
            "candidates": [source_only_action.model_dump(mode="json")],
        },
    )
    fork_cockpit = client.get(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{fork_payload['session']['session_id']}/cockpit"
    )
    assert fork_cockpit.status_code == 200
    assert source_only_action.action_id not in {item["action_id"] for item in fork_cockpit.json()["actions"]}

    inherited = client.get(
        f"/missions/{mission_id}/skills:selection",
        params={"conversation_id": fork_conversation_id},
    )
    assert inherited.status_code == 200
    assert inherited.json()["skill_refs"] == ["recon-methodology"]
    cleared = client.put(
        f"/missions/{mission_id}/skills:selection",
        json={
            "conversation_id": fork_conversation_id,
            "skill_refs": [],
            "actor_id": "operator",
            "reason": "change only the fork selection",
        },
    )
    assert cleared.status_code == 200
    original_selection = client.get(
        f"/missions/{mission_id}/skills:selection",
        params={"conversation_id": source_conversation_id},
    )
    assert original_selection.json()["skill_refs"] == ["recon-methodology"]

    paused = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{fork_payload['session']['session_id']}:pause",
        json={"actor_id": "operator", "reason": "pause only the fork"},
    )
    assert paused.status_code == 200
    assert paused.json()["session"]["status"] == "paused"
    paused_detail = client.get(f"/missions/{mission_id}")
    assert paused_detail.status_code == 200
    paused_fork = next(
        item for item in paused_detail.json()["conversations"] if item["conversation_id"] == fork_conversation_id
    )
    assert paused_fork["status"] == "paused"

    continued = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{fork_payload['session']['session_id']}:continue",
        json={
            "actor_id": "operator",
            "reason": "continue only the fork",
            "operator_message": "Use the alternate branch strategy only.",
        },
    )
    assert continued.status_code == 200
    internal_turn_id = "internal-web-agent-turn-1"
    store.append_event(
        engagement_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="web_asset_agent",
        mission_id=mission_id,
        conversation_id=f"session.{engagement_id}.web_asset_intelligence.main",
        graph_run_id="internal-web-agent-graph-run",
        payload={
            "turn_id": internal_turn_id,
            "task_id": "internal-web-surface-task",
            "status": "completed",
            "summary": "Internal Web Asset Agent completed a scoped tool turn.",
            "tool_calls": [],
            "evidence_ref_ids": [],
        },
    )
    source_timeline = client.get(f"/conversations/{source_conversation_id}/timeline").json()["events"]
    fork_timeline = client.get(f"/conversations/{fork_conversation_id}/timeline").json()["events"]
    assert all(event["payload"].get("message") != "Use the alternate branch strategy only." for event in source_timeline)
    assert any(event["payload"].get("message") == "Use the alternate branch strategy only." for event in fork_timeline)
    assert any(event["payload"].get("turn_id") == internal_turn_id for event in source_timeline)
    assert all(event["payload"].get("turn_id") != internal_turn_id for event in fork_timeline)

    source_report = client.get(
        f"/missions/{mission_id}/report",
        params={"conversation_id": source_conversation_id, "language": "en-US"},
    )
    fork_report = client.get(
        f"/missions/{mission_id}/report",
        params={"conversation_id": fork_conversation_id, "language": "en-US"},
    )
    assert source_report.status_code == 200
    assert fork_report.status_code == 200
    assert source_report.json()["conversation_id"] == source_conversation_id
    assert fork_report.json()["conversation_id"] == fork_conversation_id


def test_control_plane_api_returns_agent_runtime_session_cockpit(tmp_path: Path) -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(store=store, model_config_store=_isolated_model_store(tmp_path))
    )
    engagement_id = "eng-agent-runtime-session-cockpit-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    intake_plan = client.post(
        "/operator-intake:plan",
        json={
            "message": "Authorized web assessment for example.test, then let me decide whether to continue to Host testing.",
            "skill_mode": "auto",
            "knowledge_enabled": True,
        },
    ).json()
    store.append_event(
        engagement_id,
        event_type="operator_intake.committed",
        actor="operator",
        payload={
            "schema_version": intake_plan["schema_version"],
            "plan_id": intake_plan["plan_id"],
            "plan": intake_plan,
            "operator_message": intake_plan["normalized_goal"],
            "message_hash": intake_plan["message_hash"],
            "start_phase": intake_plan["start_phase"],
        },
    )
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Cockpit Web worker",
            "objective": "Exercise the Web-first session cockpit aggregate.",
            "worker_kind": "web_surface",
            "priority": 90,
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200
    task = created.json()["task"]
    task_id = task["task_id"]
    session_id = task["session_id"]

    client.put(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool",
        json={
            "actor_id": "operator",
            "enabled": True,
            "paused": False,
            "reason": "enable cockpit worker pool status",
        },
    )
    heartbeat = client.post(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool/runner-heartbeat",
        json={
            "runner_id": "runner-cockpit-1",
            "actor_id": "agent_worker_runner",
            "status": "running",
            "hostname": "windows-dev",
            "tick_count": 1,
            "executed_count": 0,
            "metadata": {
                "runner_kind": "agent_worker_runner",
                "dry_run_llm": True,
                "execute_tools": False,
                "last_task_id": task_id,
                "last_task_status": "blocked",
            },
        },
    )
    assert heartbeat.status_code == 200
    tool_envelope = ToolResultEnvelope(
        envelope_id="toolenv-cockpit-1",
        engagement_id=engagement_id,
        agent_role="web_asset_intelligence",
        worker_kind="web_surface",
        tool_id="curl_http_probe",
        tool_family="web_surface_probe",
        command=("curl", "--fail", "https://example.test/health"),
        request_arguments={"url": "https://example.test/health", "timeout_seconds": 5},
        status="failed",
        returncode=7,
        summary="HTTP probe could not produce target-bound proof yet.",
        artifact_refs=(
            ToolArtifactReference(
                artifact_uri="runtime/evidence/cockpit/toolenv-cockpit-1/stdout.txt",
                artifact_hash="sha256:toolenv-cockpit-1",
                artifact_kind="raw_stdout",
                mime_type="text/plain",
            ),
        ),
    )
    lifecycle = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-call:record",
        json={
            "actor_id": "agent_worker",
            "execution_id": "exec-cockpit-1",
            "turn_index": 1,
            "status": "failed",
            "tool_id": "curl_http_probe",
            "tool_call_id": "call-cockpit-1",
            "duration_ms": 120,
            "summary": "HTTP probe failed with exit code 7.",
            "metadata": {
                "arguments_preview": {"url": "https://example.test/health"},
                "command": ["curl", "--fail", "https://example.test/health"],
                "returncode": 7,
                "artifact_refs": ["runtime/evidence/cockpit/toolenv-cockpit-1/stdout.txt"],
                "failure_category": "connection_failed",
            },
        },
    )
    assert lifecycle.status_code == 200
    turn = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-loop:turn",
        json={
            "actor_id": "agent_worker",
            "turn_index": 1,
            "status": "blocked",
            "summary": "Dry-run worker needs operator review before continuing.",
            "next_action": "Review generated recovery action, then retry or continue the task.",
            "update_task": True,
            "evidence_judgements": [
                {
                    "level": "l3_candidate",
                    "status": "needs_evidence",
                    "ref": "candidate:missing-http-proof",
                    "reason": "HTTP proof is not target-bound yet.",
                }
            ],
            "tool_result_envelopes": [tool_envelope.model_dump(mode="json")],
            "failure_attribution": {"category": "operator_review_required"},
            "repair_actions": ["review_cockpit_action", "retry_after_operator_decision"],
            "metadata": {
                "create_agent_action": True,
                "failure_category": "operator_review_required",
                "blocker_category": "operator_review_required",
                "requires_user_confirmation": True,
                "stale_or_superseded_refs": ["toolenv-cockpit-old"],
                "reflection_outcome": {
                    "status": "strategy_adjusted",
                    "summary": "The Agent selected an alternate probe after the failed observation.",
                    "previous_failed_tool_ids": ["curl_http_probe"],
                    "next_tool_ids": ["alternate_http_probe"],
                    "repeated_tool_ids": [],
                    "trigger_turn_index": 1,
                },
            },
        },
    )
    assert turn.status_code == 200

    cockpit = client.get(f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}/cockpit?task_id={task_id}")
    assert cockpit.status_code == 200
    payload = cockpit.json()
    assert payload["schema_version"] == "netsec.agent_runtime_session_cockpit/1"
    assert payload["session"]["session_id"] == session_id
    assert payload["focus_task"]["task"]["task_id"] == task_id
    assert payload["focus_task"]["recommended_view"] == "review"
    assert payload["latest_tool_loop"]["status"] == "blocked"
    assert payload["latest_tool_loop"]["tool_result_envelope_refs"] == ["toolenv-cockpit-1"]
    projected_envelope = payload["latest_tool_loop"]["tool_result_envelopes"][0]
    assert projected_envelope["command"] == ["curl", "--fail", "https://example.test/health"]
    assert projected_envelope["request_arguments"]["timeout_seconds"] == 5
    assert projected_envelope["returncode"] == 7
    assert projected_envelope["artifact_refs"][0]["artifact_uri"].endswith("stdout.txt")
    assert payload["latest_tool_loop"]["evidence_judgements"][0]["status"] == "needs_evidence"
    assert payload["latest_tool_loop"]["repair_actions"] == ["review_cockpit_action", "retry_after_operator_decision"]
    assert payload["latest_observation_feedback"]["tool_result_envelope_refs"] == ["toolenv-cockpit-1"]
    assert "runtime/evidence/cockpit/toolenv-cockpit-1/stdout.txt" in payload["latest_observation_feedback"]["tool_result_resource_refs"]
    assert "netsec://tool-result-envelope/toolenv-cockpit-1" in payload["latest_observation_feedback"]["tool_result_resource_refs"]
    assert payload["latest_observation_feedback"]["stale_or_superseded_refs"] == ["toolenv-cockpit-old"]
    assert payload["latest_observation_feedback"]["repair_actions"] == ["review_cockpit_action", "retry_after_operator_decision"]
    assert payload["worker_pool"]["desired_state"] == "running"
    assert payload["runners"][0]["runner_id"] == "runner-cockpit-1"
    assert payload["actions"]
    assert payload["report_id"] == ""
    operation_ids = {operation["operation_id"]: operation for operation in payload["available_operations"]}
    assert operation_ids["load_agent_envelope"]["enabled"] is True
    assert operation_ids["load_tool_loop"]["enabled"] is True
    assert operation_ids["retry_focus_task"]["enabled"] is True
    assert operation_ids["review_action_queue"]["enabled"] is True
    assert payload["context_connectors"]["operator_intake_plan_id"] == intake_plan["plan_id"]
    assert payload["context_connectors"]["operator_intake_route"] == intake_plan["start_phase"]
    assert "example.test" in payload["context_connectors"]["operator_goal"]
    assert payload["context_connectors"]["model_route"] == payload["session"]["model_route"]
    assert payload["context_connectors"]["context_overflow_state"] in {"ok", "watch", "compress", "blocked"}
    assert "knowledge_skill" in payload["context_connectors"]["context_sections"]
    assert payload["context_connectors"]["active_knowledge_source_count"] >= 0
    assert payload["context_connectors"]["approved_skill_count"] >= 0
    assert {target["target_id"] for target in payload["navigation_targets"]} >= {
        "focus_task",
        "tool_loop",
        "action_queue",
        "evidence",
        "knowledge",
        "skills",
        "report",
    }
    assert payload["event_cursor"]
    assert payload["event_count"] >= 1
    assert payload["metrics"]["action_count"] >= 1
    assert payload["snapshot"] is None
    events = client.get(f"/engagements/{engagement_id}/events").json()["events"]
    tool_lifecycle = next(event for event in events if event["event_type"] == "agent_runtime.tool_call_failed")
    assert tool_lifecycle["payload"]["metadata"]["command"] == [
        "curl",
        "--fail",
        "https://example.test/health",
    ]
    reflection = next(event for event in events if event["event_type"] == "agent_runtime.reflection.completed")
    assert reflection["payload"]["status"] == "strategy_adjusted"
    assert reflection["payload"]["previous_failed_tool_ids"] == ["curl_http_probe"]
    assert reflection["payload"]["next_tool_ids"] == ["alternate_http_probe"]

    # Historical event ledgers can contain pre-normalizer replay claims. The
    # read model must downgrade an accepted judgement when no platform-owned
    # Tool Runtime observation id exists for the task.
    store.append_event(
        engagement_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="legacy_recorded_replay",
        payload={
            "turn_id": "legacy-fictional-evidence-turn",
            "task_id": task_id,
            "turn_index": 2,
            "status": "completed",
            "summary": "Legacy replay claimed proof without a Tool Runtime observation.",
            "evidence_judgements": [
                {
                    "level": "l5_impact",
                    "status": "accepted",
                    "information_source": "observation",
                    "evidence_id": "ev:recorded-l5-impact",
                }
            ],
            "observation_evidence_ref_ids": [],
        },
    )
    history = client.get(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}/tool-loop"
    )
    assert history.status_code == 200
    legacy_turn = next(
        item for item in history.json()["turns"] if item["turn_id"] == "legacy-fictional-evidence-turn"
    )
    assert legacy_turn["evidence_judgements"][0]["status"] == "needs_evidence"

    diagnostic_cockpit = client.get(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}/cockpit",
        params={"task_id": task_id, "include_snapshot": True},
    )
    assert diagnostic_cockpit.status_code == 200
    assert diagnostic_cockpit.json()["snapshot"]["tasks"]

    internal_child_task_id = f"{task_id}:evidence-judge"
    internal_child = AgentRuntimeTask(
        task_id=internal_child_task_id,
        engagement_id=engagement_id,
        agent_role="evidence_judge",
        title="Evidence Judge internal worker",
        objective="Calibrate the current evidence claim without taking over the operator cockpit.",
        status="running",
        phase=task["phase"],
        worker_kind="evidence_judge",
        parent_task_id=task_id,
        session_id=session_id,
        priority=100,
        context_fingerprint=task.get("context_fingerprint") or "",
        next_action="Judge the evidence level and return a bounded finding summary.",
        metadata={"internal_worker": True},
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="agent_worker_runner",
        payload={"task": internal_child.model_dump(mode="json")},
    )
    default_cockpit = client.get(f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}/cockpit")
    assert default_cockpit.status_code == 200
    default_payload = default_cockpit.json()
    assert default_payload["focus_task"]["task"]["task_id"] == task_id
    assert default_payload["focus_task"]["is_root"] is True
    assert internal_child_task_id in {item["task_id"] for item in default_payload["child_tasks"]}

    explicit_child_cockpit = client.get(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}/cockpit?task_id={internal_child_task_id}"
    )
    assert explicit_child_cockpit.status_code == 200
    explicit_child_payload = explicit_child_cockpit.json()
    assert explicit_child_payload["focus_task"]["task"]["task_id"] == internal_child_task_id
    assert explicit_child_payload["focus_task"]["is_root"] is False

    active_child_task_id = f"{task_id}:active-web-worker"
    now = datetime.now(timezone.utc)
    active_child = AgentRuntimeTask(
        task_id=active_child_task_id,
        engagement_id=engagement_id,
        agent_role="web_asset_intelligence",
        title="Active Web worker",
        objective="Expose the task that is actually calling the model and tools.",
        status="running",
        phase=task["phase"],
        worker_kind="web_surface",
        parent_task_id=task_id,
        session_id=session_id,
        priority=95,
        context_fingerprint=task.get("context_fingerprint") or "",
        next_action="Continue the current model/tool loop.",
        lease=AgentRuntimeTaskLease(
            lease_id=f"lease:{active_child_task_id}",
            task_id=active_child_task_id,
            worker_id="web-surface-worker",
            holder_id="agent-worker-runner",
            acquired_at=now,
            heartbeat_at=now,
            expires_at=now + timedelta(minutes=5),
        ),
    )
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="agent_worker_runner",
        payload={"task": active_child.model_dump(mode="json")},
    )
    active_cockpit = client.get(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{session_id}/cockpit?task_id={task_id}"
    )
    assert active_cockpit.status_code == 200
    active_payload = active_cockpit.json()
    assert active_payload["focus_task"]["task"]["task_id"] == active_child_task_id
    assert active_payload["focus_task"]["has_active_lease"] is True
    active_operations = {
        operation["operation_id"]: operation for operation in active_payload["available_operations"]
    }
    assert active_operations["pause_session"]["enabled"] is True
    assert active_operations["continue_session"]["enabled"] is False


def test_control_plane_api_model_stream_tail_roundtrip() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-model-stream-1", root_domains=("example.test",))
    )
    created = client.post(
        "/engagements/eng-model-stream-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Stream roundtrip",
            "objective": "Exercise the transient model stream endpoints.",
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]

    for part in ("hello ", "world"):
        posted = client.post(
            f"/engagements/eng-model-stream-1/agent-runtime/tasks/{task_id}/model-stream",
            json={
                "actor_id": "agent_worker",
                "execution_id": "exec-stream-1",
                "turn_index": 1,
                "text": part,
                "done": False,
            },
        )
        assert posted.status_code == 200
    finished = client.post(
        f"/engagements/eng-model-stream-1/agent-runtime/tasks/{task_id}/model-stream",
        json={
            "actor_id": "agent_worker",
            "execution_id": "exec-stream-1",
            "turn_index": 1,
            "text": "",
            "done": True,
        },
    )
    assert finished.json()["done"] is True
    assert finished.json()["seq"] == 3

    tail = client.get(
        f"/engagements/eng-model-stream-1/agent-runtime/tasks/{task_id}/model-stream?execution_id=exec-stream-1&after=0"
    )
    assert tail.status_code == 200
    assert tail.json()["text"] == "hello world"
    assert tail.json()["done"] is True
    assert tail.json()["seq"] == 3


def test_control_plane_api_deletes_engagement_and_cancels_runtime_tasks() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-delete-api-1", root_domains=("example.test",))
    )
    created = client.post(
        "/engagements/eng-delete-api-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Delete me",
            "objective": "Verify engagement deletion cancels runtime tasks.",
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["task_id"]

    response = client.delete("/engagements/eng-delete-api-1?actor_id=operator&reason=test cleanup")

    assert response.status_code == 200
    payload = response.json()
    assert payload["deleted"] is True
    assert task_id in payload["cancelled_task_ids"]
    assert any("supervisor" in item for item in payload["cancelled_task_ids"])
    assert payload["event_count"] >= 1
    assert client.get("/engagements").json()["engagements"] == []

    missing = client.delete("/engagements/eng-delete-api-1")
    assert missing.status_code == 400


def test_control_plane_api_operator_task_is_claimable_without_include_planned() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-claimable-1", root_domains=("example.test",))
    )
    created = client.post(
        "/engagements/eng-claimable-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Claimable task",
            "objective": "The embedded worker must be able to claim operator-created tasks.",
            "actor_id": "operator",
        },
    )
    assert created.status_code == 200
    assert created.json()["task"]["status"] == "ready"

    claim = client.post(
        "/engagements/eng-claimable-1/agent-runtime/tasks:claim-next",
        json={
            "execution_owner": "agent_worker",
            "worker_id": "worker-claim-1",
            "holder_id": "holder-claim-1",
            "ttl_seconds": 300,
            "include_planned": False,
            "actor_id": "operator",
            "note": "embedded worker claimability check",
        },
    )
    assert claim.status_code == 200
    assert claim.json()["claimed"] is True


def test_control_plane_api_operator_pause_does_not_create_repair_gate() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-pause-gate-1", root_domains=("example.test",))
    )
    created = client.post(
        "/engagements/eng-pause-gate-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Pause gate",
            "objective": "Operator pause must not become a repair gate.",
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    reported = client.post(
        f"/engagements/eng-pause-gate-1/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "actor_id": "agent_worker",
            "worker_id": "worker-pause-1",
            "holder_id": "holder-pause-1",
            "status": "deferred",
            "summary": "Operator paused the session at a safe boundary.",
            "next_action": "Continue when ready.",
            "blockers": ["operator_pause"],
            "metadata": {
                "failure_category": "operator_pause",
                "failure_attribution": {"category": "operator_pause"},
            },
            "release_lease": True,
        },
    )
    assert reported.status_code == 200
    events = client.get("/engagements/eng-pause-gate-1/events").json()["events"]
    assert not any(event["event_type"] == "agent_action.candidates_created" for event in events)


def test_control_plane_api_archive_restore_syncs_mission_and_conversation_lists(tmp_path: Path) -> None:
    model_store = _isolated_model_store(tmp_path)
    client = TestClient(create_app(model_config_store=model_store))
    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Authorized web assessment for archive.test",
            "engagement_id": "eng-archive-restore-1",
            "seed_candidate_assets": False,
            "run_initial_discovery": False,
            "wait_for_graph": False,
        },
    )
    assert committed.status_code == 200

    conversations = client.get("/agent-conversations").json()["conversations"]
    assert len(conversations) == 1
    assert len(client.get("/missions").json()["missions"]) == 1
    conversation_id = conversations[0]["conversation_id"]

    archived = client.delete(f"/conversations/{conversation_id}?actor_id=operator&reason=cleanup")
    assert archived.status_code == 200
    assert archived.json()["archived"] is True
    assert client.get("/agent-conversations").json()["conversations"] == []
    assert client.get("/missions").json()["missions"] == []
    archived_list = client.get("/agent-conversations?include_archived=true").json()["conversations"]
    assert [item["conversation_id"] for item in archived_list] == [conversation_id]

    restored = client.post(f"/conversations/{conversation_id}:restore?actor_id=operator&reason=restore")
    assert restored.status_code == 200
    assert restored.json()["restored"] is True
    assert len(client.get("/agent-conversations").json()["conversations"]) == 1
    assert len(client.get("/missions").json()["missions"]) == 1


def test_control_plane_api_intake_plan_stream_tail_endpoint(tmp_path: Path) -> None:
    model_store = _isolated_model_store(tmp_path)
    client = TestClient(create_app(model_config_store=model_store))
    planned = client.post(
        "/operator-intake:plan",
        json={
            "message": "Authorized web assessment for stream.test",
            "stream_id": "intake-plan-stream-1",
        },
    )
    assert planned.status_code == 200
    tail = client.get("/operator-intake:plan/stream?stream_id=intake-plan-stream-1&after=0")
    assert tail.status_code == 200
    assert tail.json()["execution_id"] == "intake-plan-stream-1"
    assert tail.json()["done"] is False
    assert tail.json()["text"] == ""


def test_control_plane_api_does_not_materialize_or_claim_projection_only_runtime_plan() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-plan-1", "root_domains": ["example.test"]},
    )

    initial = client.get("/engagements/eng-agent-runtime-plan-1/agent-runtime")
    assert initial.status_code == 200
    assert initial.json()["tasks"]
    assert not [
        event
        for event in client.get("/engagements/eng-agent-runtime-plan-1/events").json()["events"]
        if event["event_type"] == "agent_runtime.task_created"
    ]

    planned = client.post(
        "/engagements/eng-agent-runtime-plan-1/agent-runtime:materialize-plan",
        json={
            "actor_id": "operator",
            "include_supervisor": True,
            "include_completed": False,
                "max_tasks": 16,
            "reason": "seed worker queue for current phase",
        },
    )

    payload = planned.json()
    assert planned.status_code == 200
    assert payload["created_task_ids"] == []
    assert payload["skipped_task_ids"]
    assert payload["snapshot"]["tasks"]
    assert any(event["event_type"] == "agent_runtime.plan_materialized" for event in payload["events"])
    assert all(
        task["metadata"]["execution_owner"] == "projection_only"
        for task in payload["snapshot"]["tasks"]
        if task["metadata"].get("source") == "derived_projection"
    )

    claimed = client.post(
        "/engagements/eng-agent-runtime-plan-1/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "passive_recon",
            "holder_id": "worker-passive",
            "worker_id": "worker-passive",
            "ttl_seconds": 900,
            "include_planned": True,
            "note": "worker pool claim",
        },
    )
    claim_payload = claimed.json()
    assert claimed.status_code == 200
    assert claim_payload["claimed"] is False
    assert claim_payload["task"] is None

    repeated = client.post(
        "/engagements/eng-agent-runtime-plan-1/agent-runtime:materialize-plan",
        json={"actor_id": "operator", "include_supervisor": True, "include_completed": False, "max_tasks": 16},
    )
    assert repeated.status_code == 200
    assert repeated.json()["created_task_ids"] == []
    assert set(repeated.json()["skipped_task_ids"]) == set(payload["skipped_task_ids"])
    events = client.get("/engagements/eng-agent-runtime-plan-1/events").json()["events"]
    assert not any(event["event_type"] == "agent_runtime.task_created" for event in events)
    missed = client.post(
        "/engagements/eng-agent-runtime-plan-1/agent-runtime/tasks:claim-next",
        json={"agent_role": "host_pentest", "worker_kind": "host_pentest", "include_planned": False},
    )
    assert missed.status_code == 200
    assert missed.json()["claimed"] is False


def test_control_plane_api_scheduler_tick_is_maintenance_only_by_default() -> None:
    # 0.3 single-scheduler contract: production task claiming belongs to
    # claim-next (embedded Agent Worker).  scheduler-tick materializes and
    # observes but must not sign leases unless an explicit maintenance
    # dispatcher opts in with allow_claims=True.
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-tick-1", "root_domains": ["example.test"]},
    )
    for worker_kind in ("passive_recon", "dns_ownership"):
        created = client.post(
            "/engagements/eng-agent-runtime-tick-1/agent-runtime/tasks",
            json={
                "agent_role": "web_asset_intelligence",
                "worker_kind": worker_kind,
                "title": f"Production {worker_kind} task",
                "objective": "Exercise scheduler limits with an explicit event-backed task.",
                "priority": 80,
                "metadata": {
                    "source": "agent_framework_service_handler",
                    "handler_mode": "production_plan",
                    "execution_owner": "agent_worker",
                },
            },
        )
        assert created.status_code == 200

    maintenance_tick = client.post(
        "/engagements/eng-agent-runtime-tick-1/agent-runtime:scheduler-tick",
        json={
            "actor_id": "runtime_scheduler",
            "ensure_plan_materialized": True,
            "include_supervisor": False,
            "include_planned": True,
            "agent_roles": ["web_asset_intelligence"],
            "worker_kinds": ["passive_recon", "dns_ownership", "web_surface"],
            "max_claims": 2,
            "max_active_leases": 2,
            "per_role_limit": {"web_asset_intelligence": 2},
            "ttl_seconds": 900,
            "holder_prefix": "pool",
            "worker_id_prefix": "pool",
            "reason": "unit scheduler tick",
        },
    )
    payload = maintenance_tick.json()
    assert maintenance_tick.status_code == 200
    assert payload["materialized_task_ids"] == []
    assert payload["assignments"] == []
    assert payload["claimed_task_ids"] == []
    assert "claim-next" in payload["reason"]
    assert payload["snapshot"]["metrics"]["active_lease_count"] == 0

    # An explicit maintenance dispatcher may still opt in and respects limits.
    explicit = client.post(
        "/engagements/eng-agent-runtime-tick-1/agent-runtime:scheduler-tick",
        json={
            "ensure_plan_materialized": True,
            "include_planned": True,
            "agent_roles": ["web_asset_intelligence"],
            "worker_kinds": ["passive_recon", "dns_ownership"],
            "max_claims": 2,
            "max_active_leases": 2,
            "allow_claims": True,
        },
    )
    assert explicit.status_code == 200
    assert len(explicit.json()["assignments"]) == 2
    assert set(explicit.json()["claimed_task_ids"]) == {
        assignment["task_id"] for assignment in explicit.json()["assignments"]
    }
    assert all(assignment["lease_id"] for assignment in explicit.json()["assignments"])
    assert explicit.json()["snapshot"]["metrics"]["active_lease_count"] == 2

    blocked_by_capacity = client.post(
        "/engagements/eng-agent-runtime-tick-1/agent-runtime:scheduler-tick",
        json={
            "ensure_plan_materialized": True,
            "include_planned": True,
            "agent_roles": ["web_asset_intelligence"],
            "max_claims": 2,
            "max_active_leases": 2,
            "allow_claims": True,
        },
    )
    assert blocked_by_capacity.status_code == 200
    assert blocked_by_capacity.json()["assignments"] == []
    assert "active lease limit" in blocked_by_capacity.json()["reason"]
    events = client.get("/engagements/eng-agent-runtime-tick-1/events").json()["events"]
    assert any(event["event_type"] == "agent_runtime.scheduler_tick" for event in events)


def test_control_plane_runtime_claim_waits_for_declared_dependencies() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-dependencies-1"
    host_run_id = "host-runtime-dependencies-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )

    upstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Host prerequisite",
            "objective": "Complete the prerequisite before the dependent task.",
            "host_run_id": host_run_id,
            "priority": 20,
        },
    ).json()["task"]
    downstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Host dependent",
            "objective": "Run only after the prerequisite completes.",
            "host_run_id": host_run_id,
            "priority": 100,
            "depends_on_task_ids": [upstream["task_id"]],
        },
    ).json()["task"]

    first_claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )
    assert first_claim.status_code == 200
    assert first_claim.json()["task"]["task_id"] == upstream["task_id"]
    assert downstream["task_id"] in first_claim.json()["skipped_task_ids"]

    completed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{upstream['task_id']}:update",
        json={"status": "completed", "summary": "prerequisite complete"},
    )
    assert completed.status_code == 200

    second_claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )
    assert second_claim.status_code == 200
    assert second_claim.json()["task"]["task_id"] == downstream["task_id"]


def test_control_plane_scheduler_waits_for_declared_dependencies() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-scheduler-dependencies-1"
    host_run_id = "host-runtime-scheduler-dependencies-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    upstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Scheduler prerequisite",
            "objective": "Complete before the scheduler exposes the dependent task.",
            "host_run_id": host_run_id,
            "priority": 20,
        },
    ).json()["task"]
    downstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Scheduler dependent",
            "objective": "Remain hidden from scheduler selection until its dependency completes.",
            "host_run_id": host_run_id,
            "priority": 100,
            "depends_on_task_ids": [upstream["task_id"]],
        },
    ).json()["task"]

    tick = client.post(
        f"/engagements/{engagement_id}/agent-runtime:scheduler-tick",
        json={
            "ensure_plan_materialized": False,
            "include_planned": True,
            "agent_roles": ["host_pentest"],
            "worker_kinds": ["host_pentest"],
            "host_run_id": host_run_id,
            "max_claims": 1,
            "max_active_leases": 1,
        },
    )
    # 0.3: scheduler-tick is maintenance-only and must not sign leases.
    assert tick.status_code == 200
    assert tick.json()["claimed_task_ids"] == []
    assert tick.json()["assignments"] == []

    # Production claiming happens through claim-next, which honors declared
    # dependencies: the upstream is claimable, the downstream is not until
    # the dependency completes.
    first = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "host_run_id": host_run_id,
            "include_planned": True,
            "execution_owner": "agent_worker",
            "actor_id": "embedded_agent_worker",
            "note": "unit claim-next dependency check",
        },
    )
    assert first.status_code == 200
    assert first.json()["claimed"] is True
    assert first.json()["task"]["task_id"] == upstream["task_id"]

    second = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={
            "host_run_id": host_run_id,
            "include_planned": True,
            "execution_owner": "agent_worker",
            "actor_id": "embedded_agent_worker",
            "note": "unit claim-next dependency check",
        },
    )
    assert second.status_code == 200
    assert second.json()["claimed"] is False
    assert downstream["task_id"] in second.json()["skipped_task_ids"]


@pytest.mark.parametrize("dependency_status", ["deferred", "failed", "cancelled", "waiting_user"])
def test_control_plane_runtime_claim_blocks_noncompleted_dependency(dependency_status: str) -> None:
    client = TestClient(create_app())
    engagement_id = f"eng-agent-runtime-dependency-{dependency_status}"
    host_run_id = f"host-runtime-dependency-{dependency_status}"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    upstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Blocked prerequisite",
            "objective": "Represent a prerequisite that has not completed.",
            "host_run_id": host_run_id,
            "priority": 20,
        },
    ).json()["task"]
    client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{upstream['task_id']}:update",
        json={"status": dependency_status, "summary": "dependency did not complete"},
    )
    downstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Blocked dependent",
            "objective": "Remain unclaimable while the prerequisite is incomplete.",
            "host_run_id": host_run_id,
            "priority": 100,
            "depends_on_task_ids": [upstream["task_id"]],
        },
    ).json()["task"]

    claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )
    assert claim.status_code == 200
    assert claim.json()["claimed"] is False
    assert downstream["task_id"] in claim.json()["skipped_task_ids"]


def test_control_plane_runtime_claim_accepts_completed_retry_as_dependency_completion() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-retry-dependency-1"
    host_run_id = "host-runtime-retry-dependency-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    upstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Retryable prerequisite",
            "objective": "Complete through an in-line retry.",
            "host_run_id": host_run_id,
            "priority": 20,
        },
    ).json()["task"]
    downstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Dependent after retry",
            "objective": "Run after the retry completes the logical prerequisite.",
            "host_run_id": host_run_id,
            "priority": 100,
            "depends_on_task_ids": [upstream["task_id"]],
        },
    ).json()["task"]
    retry = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{upstream['task_id']}:retry",
        json={
            "branch_mode": "retry",
            "status": "ready",
            "reason": "repair the same logical prerequisite",
            "actor_id": "operator",
        },
    ).json()["task"]
    client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{retry['task_id']}:update",
        json={"status": "completed", "summary": "retry completed"},
    )
    continued = client.post(
        f"/engagements/{engagement_id}/agent-runtime/sessions/{retry['session_id']}:continue",
        json={"actor_id": "operator", "reason": "continue after the in-line retry"},
    )
    assert continued.status_code == 200

    claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )

    assert claim.status_code == 200
    assert claim.json()["claimed"] is True, {
        "reason": claim.json()["reason"],
        "sessions": [
            (session["session_id"], session["status"])
            for session in claim.json()["snapshot"]["sessions"]
            if session["session_id"] == retry["session_id"]
        ],
        "downstream": {
            key: value
            for key, value in next(
                task for task in claim.json()["snapshot"]["tasks"] if task["task_id"] == downstream["task_id"]
            ).items()
            if key in {"task_id", "status", "session_id", "host_run_id", "depends_on_task_ids"}
        },
    }
    assert claim.json()["task"]["task_id"] == downstream["task_id"]


def test_control_plane_runtime_claim_does_not_accept_completed_fork_as_dependency_completion() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-fork-dependency-1"
    host_run_id = "host-runtime-fork-dependency-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    upstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Forked prerequisite",
            "objective": "Keep fork completion isolated from the source path.",
            "host_run_id": host_run_id,
            "priority": 20,
        },
    ).json()["task"]
    downstream = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "Source-line dependent",
            "objective": "Remain blocked when only an alternate fork completed.",
            "host_run_id": host_run_id,
            "priority": 100,
            "depends_on_task_ids": [upstream["task_id"]],
        },
    ).json()["task"]
    fork = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{upstream['task_id']}:retry",
        json={
            "branch_mode": "fork",
            "status": "ready",
            "reason": "explore an alternate branch",
            "actor_id": "operator",
        },
    ).json()["task"]
    client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{fork['task_id']}:update",
        json={"status": "completed", "summary": "fork completed"},
    )

    claim = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )

    assert claim.status_code == 200
    assert claim.json()["claimed"] is False
    assert downstream["task_id"] in claim.json()["skipped_task_ids"]


def test_control_plane_runtime_claim_waits_for_langgraph_gate_resolution() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-langgraph-gate-1"
    host_run_id = "host-runtime-langgraph-gate-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    task = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "title": "L4 validation behind LangGraph Gate",
            "objective": "Wait for the durable Human Gate before target-facing execution.",
            "host_run_id": host_run_id,
            "priority": 100,
            "metadata": {
                "target_agent_task": True,
                "target_phase": "l4_control_validation",
                "host_target_loop": True,
                "agent_loop": "host_target_session_v1",
                "langgraph_gate_owned": True,
            },
        },
    ).json()["task"]

    blocked = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )
    assert blocked.status_code == 200
    assert blocked.json()["claimed"] is False
    assert task["task_id"] in blocked.json()["skipped_task_ids"]

    resolved = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task['task_id']}:update",
        json={
            "status": "ready",
            "summary": "operator approved the LangGraph Gate",
            "metadata": {"approved_gate_consumed": True},
        },
    )
    assert resolved.status_code == 200
    claimed = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks:claim-next",
        json={"host_run_id": host_run_id, "include_planned": True},
    )
    assert claimed.status_code == 200
    assert claimed.json()["claimed"] is True
    assert claimed.json()["task"]["task_id"] == task["task_id"]


def test_control_plane_api_accepts_runtime_worker_report_and_releases_lease() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-report-1", "root_domains": ["example.test"]},
    )
    created = client.post(
        "/engagements/eng-agent-runtime-report-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "passive_recon",
            "title": "Production passive recon task",
            "objective": "Exercise worker reporting with an event-backed Agent task.",
            "priority": 80,
            "metadata": {
                "source": "agent_framework_service_handler",
                "handler_mode": "production_plan",
                "execution_owner": "agent_worker",
            },
        },
    )
    assert created.status_code == 200
    claim = client.post(
        "/engagements/eng-agent-runtime-report-1/agent-runtime/tasks:claim-next",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "passive_recon",
            "execution_owner": "agent_worker",
            "include_planned": True,
            "actor_id": "embedded_agent_worker",
            "worker_id": "worker-passive-recon-1",
            "holder_id": "holder-passive-recon-1",
            "ttl_seconds": 900,
            "note": "claim before worker report",
        },
    )
    assert claim.status_code == 200
    assert claim.json()["claimed"] is True
    task_id = claim.json()["task"]["task_id"]
    leased_task = next(task for task in claim.json()["snapshot"]["tasks"] if task["task_id"] == task_id)
    lease_id = leased_task["lease"]["lease_id"]

    reported = client.post(
        f"/engagements/eng-agent-runtime-report-1/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "lease_id": lease_id,
            "worker_id": leased_task["lease"]["worker_id"],
            "holder_id": leased_task["lease"]["holder_id"],
            "status": "completed",
            "summary": "Passive recon worker completed seeded discovery review.",
            "next_action": "Continue with DNS ownership review.",
            "evidence_refs": ["ev.passive.1"],
            "artifact_refs": ["runtime/artifacts/passive.json"],
            "metrics": {"commands": 1, "success": True},
            "metadata": {"asset_discoveries_candidate": []},
            "release_lease": True,
            "actor_id": "worker-passive",
        },
    )

    payload = reported.json()
    assert reported.status_code == 200
    assert payload["task"]["status"] == "completed"
    assert payload["task"]["lease"]["status"] == "released"
    assert payload["task"]["evidence_refs"] == ["ev.passive.1"]
    assert [event["event_type"] for event in payload["events"]] == [
        "agent_runtime.worker_reported",
        "agent_runtime.task_updated",
        "agent_runtime.memory_snapshot_recorded",
        "agent_runtime.task_released",
    ]
    replayed = client.get("/engagements/eng-agent-runtime-report-1/agent-runtime").json()
    replayed_task = next(task for task in replayed["tasks"] if task["task_id"] == task_id)
    assert replayed_task["status"] == "completed"
    assert replayed_task["lease"]["status"] == "released"


def test_control_plane_api_ingests_dns_ownership_discoveries_as_candidates() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-dns-own-1", "root_domains": ["example.test"]},
    )
    created = client.post(
        "/engagements/eng-agent-runtime-dns-own-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "dns_ownership",
            "title": "DNS ownership review",
            "objective": "Review ownership for discovered subdomains.",
            "metadata": {"execution_owner": "agent_worker"},
        },
    )
    assert created.status_code == 200
    task_id = created.json()["task"]["task_id"]
    lease = created.json()["task"]["lease"]
    lease_id = lease["lease_id"] if lease else ""
    if not lease_id:
        claimed = client.post(
            "/engagements/eng-agent-runtime-dns-own-1/agent-runtime/tasks:claim-next",
            json={"worker_kind": "dns_ownership", "include_planned": True},
        )
        assert claimed.status_code == 200
        lease_id = claimed.json()["task"]["lease"]["lease_id"]

    reported = client.post(
        f"/engagements/eng-agent-runtime-dns-own-1/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "lease_id": lease_id,
            "worker_id": "worker-dns-own",
            "holder_id": "worker-dns-own",
            "status": "completed",
            "summary": "DNS ownership review completed with candidate subdomains.",
            "metadata": {
                "asset_discoveries_candidate": [
                    {
                        "asset_type": "subdomain",
                        "value": "www.example.test",
                        "source_id": "subfinder.e2e",
                        "source_type": "passive_osint",
                    },
                    {
                        "asset_type": "ip",
                        "value": "203.0.113.10",
                        "source_id": "dns.e2e",
                        "source_type": "dns",
                    },
                ]
            },
            "release_lease": True,
            "actor_id": "worker-dns-own",
        },
    )
    assert reported.status_code == 200
    event_types = [event["event_type"] for event in reported.json()["events"]]
    assert "agent_runtime.asset_discoveries_committed" in event_types

    assets = client.get("/engagements/eng-agent-runtime-dns-own-1/assets").json()["assets"]
    values = {asset["value"] for asset in assets}
    assert {"www.example.test", "203.0.113.10"}.issubset(values)
    assert all(asset["status"] == "candidate" for asset in assets)


def test_control_plane_api_commits_web_assessment_with_attack_surface_fields() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-web-surface-1", "root_domains": ["example.test"]},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-web-surface-1/assets:ingest",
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
        "/engagements/eng-agent-runtime-web-surface-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    created = client.post(
        "/engagements/eng-agent-runtime-web-surface-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Web surface assessment",
            "objective": "Assess the approved web surface.",
            "target_asset_ids": [asset_id],
            "metadata": {"execution_owner": "agent_worker"},
        },
    )
    task = created.json()["task"]
    lease_id = task["lease"]["lease_id"] if task["lease"] else ""
    if not lease_id:
        claimed = client.post(
            "/engagements/eng-agent-runtime-web-surface-1/agent-runtime/tasks:claim-next",
            json={"worker_kind": "web_surface", "include_planned": True},
        )
        lease_id = claimed.json()["task"]["lease"]["lease_id"]

    reported = client.post(
        f"/engagements/eng-agent-runtime-web-surface-1/agent-runtime/tasks/{task['task_id']}:worker-report",
        json={
            "lease_id": lease_id,
            "worker_id": "worker-web",
            "holder_id": "worker-web",
            "status": "completed",
            "summary": "Web surface assessment completed.",
            "metadata": {
                "web_assessment_candidate": {
                    "web_surface": {
                        "urls": ["https://app.example.test/login"],
                        "api_endpoints": ["/api/v1/users"],
                        "login_interfaces": ["/login"],
                        "security_headers": {"strict-transport-security": "absent", "content-security-policy": "absent"},
                        "cors": "no access-control-allow-origin on /api/v1/users",
                    },
                    "coverage": [
                        {"item": "security_headers", "status": "observed", "note": "HSTS and CSP absent on /login"},
                        {"item": "sqli_channels", "status": "not_found", "note": "no parameterized query params observed"},
                    ],
                    "candidate_findings": [
                        {
                            "finding_id": "candidate.web.1",
                            "title": "Reflected parameter on /search",
                            "category": "xss",
                            "severity_signal": "low",
                            "stage_cap": "l3_candidate",
                            "channel_type": "query_param",
                            "url": "https://app.example.test/search?q=test",
                            "param": "q",
                            "method": "GET",
                        }
                    ],
                    "evidence_refs": [],
                }
            },
            "release_lease": True,
            "actor_id": "worker-web",
        },
    )
    assert reported.status_code == 200
    event_types = [event["event_type"] for event in reported.json()["events"]]
    assert "agent_runtime.web_assessment_committed" in event_types

    assessment = client.get("/engagements/eng-agent-runtime-web-surface-1/web-assessment").json()
    assert assessment["assessment_present"] is True
    assert assessment["web_surface"]["api_endpoints"] == ["/api/v1/users"]
    assert assessment["candidate_findings"][0]["category"] == "xss"
    assert assessment["candidate_findings"][0]["param"] == "q"


def test_control_plane_api_runs_independent_llm_skill_distiller_and_reviewer() -> None:
    with workspace_temp_dir("api-llm-skill-review") as temp_dir:
        store = InMemoryControlPlaneStore()
        draft_store = SkillDraftStore(
            draft_root=temp_dir / "drafts",
            approved_root=temp_dir / "approved",
        )
        client = TestClient(
            create_app(
                store=store,
                skill_registry=SkillRegistry(temp_dir / "approved"),
                skill_draft_store=draft_store,
                skill_learning_store=SkillLearningStore(temp_dir / "learning"),
            )
        )
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-llm-skill-review-1", root_domains=("example.test",))
        )
        ingestion = store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.SUBDOMAIN,
                    value="app.example.test",
                    source_id="manual-skill-review",
                    source_type="operator_manual",
                ),
            ),
        )
        asset_id = ingestion.assets[0].asset_id
        store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
        evidence = EvidenceReference(
            evidence_id="ev-skill-review-1",
            stage=EvidenceStage.WEB_ASSET,
            target_binding=TargetBinding(asset_id=asset_id, domain="app.example.test"),
            artifact_uri="runtime://evidence/ev-skill-review-1.json",
            evidence_type=EvidenceType.RAW_OUTPUT,
        )
        store.record_web_assessment(
            engagement.engagement_id,
            asset_ids=(asset_id,),
            web_surface=WebSurface(
                urls=("https://app.example.test",),
                technologies=("nginx",),
                services=("https",),
            ),
            candidate_findings=(
                CandidateFinding(
                    finding_id="finding-skill-review-1",
                    title="Reusable header validation path",
                    category="security_headers",
                    evidence_refs=(evidence,),
                ),
            ),
            evidence_refs=(evidence,),
        )

        created = client.post(
            f"/engagements/{engagement.engagement_id}/agent-runtime/tasks",
            json={
                "agent_role": "skill_distiller",
                "worker_kind": "skill_distiller",
                "title": "Distill accepted Web validation path",
                "objective": "Generalize the accepted path and preserve failed-path repair lessons.",
                "phase": "skill_distillation",
                "target_asset_ids": [asset_id],
                "metadata": {"success_level": "l3_candidate"},
                "actor_id": "skill_intelligence",
            },
        )
        assert created.status_code == 200
        distiller_task_id = created.json()["task"]["task_id"]
        client.post(
            f"/engagements/{engagement.engagement_id}/agent-runtime/tasks/{distiller_task_id}:update",
            json={"evidence_refs": [evidence.evidence_id], "status": "ready", "actor_id": "skill_intelligence"},
        )
        leased = client.post(
            f"/engagements/{engagement.engagement_id}/agent-runtime/tasks/{distiller_task_id}:lease",
            json={"worker_id": "distiller-worker", "holder_id": "distiller-holder"},
        ).json()["task"]
        proposal = {
            "name": "web-header-validation",
            "title": "Reusable Web header validation",
            "summary": "Validate observable response headers and preserve target-bound evidence before making a claim.",
            "technologies": ["nginx"],
            "services": ["https"],
            "vulnerability_families": ["security_headers"],
            "reasoning_steps": ["Establish the service", "Capture response evidence", "Judge the claim level"],
            "tool_sequence": ["Probe the approved Web service", "Read the stored response artifact"],
            "failure_repairs": ["Retry with a bounded alternate HTTP method when the first probe is inconclusive"],
            "negative_lessons": ["A response banner alone does not prove the security finding"],
            "evidence_requirements": ["Target-bound response artifact"],
            "scope_constraints": ["Only probe the approved asset and service"],
            "tags": ["web", "evidence"],
            "source_observation_refs": [evidence.evidence_id],
        }
        distilled = client.post(
            f"/engagements/{engagement.engagement_id}/agent-runtime/tasks/{distiller_task_id}:worker-report",
            json={
                "lease_id": leased["lease"]["lease_id"],
                "worker_id": leased["lease"]["worker_id"],
                "holder_id": leased["lease"]["holder_id"],
                "status": "completed",
                "summary": "LLM Distiller returned a structured proposal.",
                "evidence_refs": [evidence.evidence_id],
                "actor_id": "distiller-worker",
                "metadata": {"skill_draft_candidate": proposal, "skill_distillation_basis": {"successful_path_refs": [evidence.evidence_id]}},
            },
        )
        assert distilled.status_code == 200
        runtime = client.get(f"/engagements/{engagement.engagement_id}/agent-runtime").json()
        reviewer_task = next(task for task in runtime["tasks"] if task["worker_kind"] == "skill_reviewer")
        assert reviewer_task["agent_role"] == "skill_reviewer"
        assert reviewer_task["parent_task_id"] == distiller_task_id

        reviewer_leased = client.post(
            f"/engagements/{engagement.engagement_id}/agent-runtime/tasks/{reviewer_task['task_id']}:lease",
            json={"worker_id": "reviewer-worker", "holder_id": "reviewer-holder"},
        ).json()["task"]
        reviewed = client.post(
            f"/engagements/{engagement.engagement_id}/agent-runtime/tasks/{reviewer_task['task_id']}:worker-report",
            json={
                "lease_id": reviewer_leased["lease"]["lease_id"],
                "worker_id": reviewer_leased["lease"]["worker_id"],
                "holder_id": reviewer_leased["lease"]["holder_id"],
                "status": "completed",
                "summary": "Independent LLM Reviewer approved the generalized proposal for human review.",
                "actor_id": "reviewer-worker",
                "metadata": {
                    "skill_review_verdict": {
                        "decision": "approve",
                        "confidence": 0.94,
                        "generalizable": True,
                        "evidence_trace_complete": True,
                        "target_redacted": True,
                        "secret_free": True,
                        "scope_safe": True,
                        "issues": [],
                        "suggested_changes": [],
                        "failure_lessons_preserved": True,
                        "rationale": "The strategy is target-independent, evidence-backed and preserves negative-path learning.",
                    }
                },
            },
        )
        assert reviewed.status_code == 200
        events = client.get(f"/engagements/{engagement.engagement_id}/events").json()["events"]
        assert any(event["event_type"] == "skill.llm_distillation_proposed" for event in events)
        # The reviewer completed, but the engagement has no complete-target
        # lineage yet, so the result is an auditable stage candidate.
        assert any(event["event_type"] == "skill.llm_review_stage_candidate" for event in events)
        drafts = client.get("/skills/drafts").json()["drafts"]
        assert any(draft["name"] == "web-header-validation" for draft in drafts)
        stage_draft = next(draft for draft in drafts if draft["name"] == "web-header-validation")
        assert stage_draft["ready_for_review"] is False
        assert stage_draft["qualification_status"] == "blocked"
        publication_gates = [
            event
            for event in events
            if event["event_type"] == "action_request.created"
            and str(
                (event.get("payload") or {}).get("action_request", {}).get("gate_type")
                or (event.get("payload") or {}).get("gate_type")
                or ""
            )
            == "skill_publication"
        ]
        assert not publication_gates, "a stage candidate must not open a publication gate"


def test_control_plane_api_maintenance_dispatch_does_not_execute_web_surface_agent_task() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-dispatch-1", "root_domains": ["example.test"]},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-dispatch-1/assets:ingest",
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
        "/engagements/eng-agent-runtime-dispatch-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )

    dispatched = client.post(
        "/engagements/eng-agent-runtime-dispatch-1/agent-runtime:dispatch",
        json={
            "worker_kinds": ["web_surface"],
            "max_tasks": 1,
            "dry_run": True,
            "reason": "unit dispatch web surface worker",
        },
    )
    assessment = client.get("/engagements/eng-agent-runtime-dispatch-1/web-assessment")
    runtime = client.get("/engagements/eng-agent-runtime-dispatch-1/agent-runtime")
    events = client.get("/engagements/eng-agent-runtime-dispatch-1/events").json()["events"]

    assert dispatched.status_code == 200
    payload = dispatched.json()
    assert payload["metrics"]["executed_task_count"] == 0
    assert payload["task_results"] == []
    assert payload["decision"]["schema_version"] == "netsec.agent_runtime_dispatch_decision/1"
    assert payload["decision"]["severity"] == "idle"
    assert assessment.json()["assessment_present"] is False
    runtime_task = next(task for task in runtime.json()["tasks"] if task["worker_kind"] == "web_surface")
    assert runtime_task["metadata"]["execution_owner"] == "projection_only"
    assert runtime_task["lease"] is None
    assert not any(event["event_type"] == "agent_runtime.production_service_handler_started" for event in events)
    assert any(event["event_type"] == "agent_runtime.dispatch_completed" for event in events)


def test_control_plane_api_runtime_dispatch_without_worker_kinds_is_maintenance_skip() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-dispatch-no-workers-1", "root_domains": ["example.test"]},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-dispatch-no-workers-1/assets:ingest",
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
        "/engagements/eng-agent-runtime-dispatch-no-workers-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )

    dispatched = client.post(
        "/engagements/eng-agent-runtime-dispatch-no-workers-1/agent-runtime:dispatch",
        json={"max_tasks": 1, "dry_run": True, "reason": "unit dispatch without explicit maintenance worker"},
    )
    assessment = client.get("/engagements/eng-agent-runtime-dispatch-no-workers-1/web-assessment")
    runtime = client.get("/engagements/eng-agent-runtime-dispatch-no-workers-1/agent-runtime")
    events = client.get("/engagements/eng-agent-runtime-dispatch-no-workers-1/events").json()["events"]

    assert dispatched.status_code == 200
    payload = dispatched.json()
    assert payload["claimed_task_ids"] == []
    assert payload["executed_task_ids"] == []
    assert payload["task_results"] == []
    assert payload["metrics"]["executed_task_count"] == 0
    assert payload["metrics"]["maintenance_worker_kinds_required"] is True
    assert payload["decision"]["severity"] == "idle"
    assert payload["decision"]["stop_reason_hint"] == "maintenance_worker_kinds_required"
    assert "Agent Worker" in payload["decision"]["summary"]
    assert assessment.json()["assessment_present"] is False
    assert all(task.get("lease") is None for task in runtime.json()["tasks"])
    skipped = next(event for event in events if event["event_type"] == "agent_runtime.dispatch_skipped")
    assert skipped["payload"]["production_owner"] == "agent_worker_llm_tool_loop"
    assert any(event["event_type"] == "agent_runtime.dispatch_completed" for event in events)


def test_control_plane_api_runtime_dispatch_skips_unsafe_worker_filter() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-dispatch-safe-filter-1", "root_domains": ["example.test"]},
    )

    dispatched = client.post(
        "/engagements/eng-agent-runtime-dispatch-safe-filter-1/agent-runtime:dispatch",
        json={
            "worker_kinds": ["host_pentest"],
            "max_tasks": 1,
            "dry_run": True,
            "reason": "unit dispatch unsafe worker should not fall back to all workers",
        },
    )
    runtime = client.get("/engagements/eng-agent-runtime-dispatch-safe-filter-1/agent-runtime").json()
    events = client.get("/engagements/eng-agent-runtime-dispatch-safe-filter-1/events").json()["events"]

    assert dispatched.status_code == 200
    payload = dispatched.json()
    assert payload["claimed_task_ids"] == []
    assert payload["executed_task_ids"] == []
    assert payload["metrics"]["executed_task_count"] == 0
    assert payload["metrics"]["filtered_worker_kind_count"] == 0
    assert payload["decision"]["stop_reason_hint"] == "no_claimable_safe_worker"
    assert payload["task_results"] == []
    assert payload["decision"]["severity"] == "idle"
    assert payload["decision"]["recommended_action_types"] == []
    assert all(task.get("lease") is None for task in runtime["tasks"])
    assert not any(event["event_type"] == "agent_runtime.dispatch_skipped" for event in events)
    assert any(event["event_type"] == "agent_runtime.dispatch_completed" for event in events)


def test_control_plane_api_empty_knowledge_task_remains_owned_by_agent_worker() -> None:
    with workspace_temp_dir("runtime-knowledge-empty-worker") as temp_dir:
        registry = KnowledgeRegistry(root=temp_dir / "empty-knowledge")
        client = TestClient(create_app(knowledge_registry=registry))
        client.post(
            "/engagements",
            json={"engagement_id": "eng-agent-runtime-empty-knowledge-1", "root_domains": ["example.test"]},
        )
        created = client.post(
            "/engagements/eng-agent-runtime-empty-knowledge-1/agent-runtime/tasks",
            json={
                "agent_role": "knowledge",
                "title": "Retrieve RAG context for a new Web worker",
                "objective": "Find cited knowledge for an intentionally empty knowledge registry.",
                "worker_kind": "knowledge_retriever",
                "priority": 90,
                "actor_id": "operator",
            },
        )
        assert created.status_code == 200

        dispatched = client.post(
            "/engagements/eng-agent-runtime-empty-knowledge-1/agent-runtime:dispatch",
            json={
                "worker_kinds": ["knowledge_retriever"],
                "agent_roles": ["knowledge"],
                "max_tasks": 1,
                "dry_run": True,
                "reason": "unit dispatch empty knowledge worker",
            },
        )
        actions = client.get("/engagements/eng-agent-runtime-empty-knowledge-1/agent-actions")
        events = client.get("/engagements/eng-agent-runtime-empty-knowledge-1/events").json()["events"]

        assert dispatched.status_code == 200
        payload = dispatched.json()
        assert payload["metrics"]["executed_task_count"] == 0
        assert payload["task_results"] == []
        assert payload["decision"]["severity"] == "idle"
        runtime = client.get("/engagements/eng-agent-runtime-empty-knowledge-1/agent-runtime").json()
        task = next(item for item in runtime["tasks"] if item["worker_kind"] == "knowledge_retriever")
        assert task["metadata"]["execution_owner"] == "agent_worker"
        assert not any(event["event_type"] == "agent_runtime.knowledge_retrieved" for event in events)
        assert actions.status_code == 200
        assert actions.json()["candidates"] == []


def test_control_plane_api_maintenance_dispatch_loop_does_not_claim_projection_tasks() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-dispatch-loop-1", "root_domains": ["example.test"]},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-dispatch-loop-1/assets:ingest",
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
        "/engagements/eng-agent-runtime-dispatch-loop-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )

    looped = client.post(
        "/engagements/eng-agent-runtime-dispatch-loop-1/agent-runtime:dispatch-loop",
        json={
            "max_rounds": 3,
            "dispatch": {
                "worker_kinds": ["web_surface", "safe_validation"],
                "max_tasks": 1,
                "dry_run": True,
                "reason": "unit safe loop",
            },
        },
    )
    events = client.get("/engagements/eng-agent-runtime-dispatch-loop-1/events").json()["events"]
    jobs = client.get("/engagements/eng-agent-runtime-dispatch-loop-1/agent-runtime/dispatch-jobs").json()
    agent_worker_claim = client.post(
        "/engagements/eng-agent-runtime-dispatch-loop-1/agent-runtime/tasks:claim-next",
        json={
            "worker_kind": "web_surface",
            "execution_owner": "agent_worker",
            "holder_id": "unit-agent-worker",
            "worker_id": "unit-agent-worker",
        },
    ).json()

    assert looped.status_code == 200
    payload = looped.json()
    assert payload["stop_reason"] in {"no_claimable_safe_worker", "max_rounds_reached"}
    assert 1 <= payload["metrics"]["round_count"] <= 3
    assert payload["metrics"]["executed_task_count"] == 0
    assert agent_worker_claim["claimed"] is False
    runtime = client.get("/engagements/eng-agent-runtime-dispatch-loop-1/agent-runtime").json()
    web_projection = next(task for task in runtime["tasks"] if task["worker_kind"] == "web_surface")
    assert web_projection["metadata"]["execution_owner"] == "projection_only"
    assert payload["dispatches"][0]["task_results"] == []
    assert payload["decision"]["schema_version"] == "netsec.agent_runtime_dispatch_decision/1"
    assert payload["decision"]["severity"] in {"ok", "idle", "review"}
    assert payload["dispatches"][0]["decision"]["severity"] == "idle"
    assert any(event["event_type"] == "agent_runtime.dispatch_loop_completed" for event in events)
    assert jobs["metrics"]["dispatch_loop"] == 1
    assert jobs["metrics"]["dispatch"] >= 1
    assert jobs["jobs"][0]["job_type"] == "dispatch_loop"
    assert jobs["jobs"][0]["executed_task_count"] == payload["metrics"]["executed_task_count"]
    assert jobs["jobs"][0]["decision"]["stop_reason_hint"] == payload["stop_reason"]


def _write_worker_pool_service_preflight_fixture(root: Path, engagement_id: str) -> tuple[Path, Path, Path]:
    repo_root = root / "repo"
    home_dir = root / "home"
    (repo_root / "deploy" / "systemd").mkdir(parents=True)
    (repo_root / "deploy" / "scripts" / "kali").mkdir(parents=True)
    (repo_root / ".venv" / "bin").mkdir(parents=True)
    (repo_root / "pyproject.toml").write_text("[project]\nname='netsec-test'\n", encoding="utf-8")
    (repo_root / "deploy" / "systemd" / "netsec-v2-worker-pool@.service").write_text("[Service]\n", encoding="utf-8")
    (repo_root / "deploy" / "scripts" / "kali" / "run-worker-pool-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    (repo_root / "deploy" / "scripts" / "kali" / "install-worker-pool-user-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    (repo_root / "deploy" / "systemd" / "netsec-v2-agent-worker@.service").write_text(
        "[Service]\n",
        encoding="utf-8",
    )
    (repo_root / "deploy" / "scripts" / "kali" / "run-agent-worker-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    (repo_root / "deploy" / "scripts" / "kali" / "install-agent-worker-user-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    python_bin = repo_root / ".venv" / "bin" / "python"
    python_bin.write_text("#!/usr/bin/env python\n", encoding="utf-8")
    (home_dir / ".config" / "systemd" / "user").mkdir(parents=True)
    (home_dir / ".config" / "netsec-agent" / "v2-worker-pool").mkdir(parents=True)
    (home_dir / ".config" / "netsec-agent" / "v2-agent-worker").mkdir(parents=True)
    (home_dir / ".config" / "systemd" / "user" / "netsec-v2-worker-pool@.service").write_text(
        "[Service]\n",
        encoding="utf-8",
    )
    (home_dir / ".config" / "systemd" / "user" / "netsec-v2-agent-worker@.service").write_text(
        "[Service]\n",
        encoding="utf-8",
    )
    (home_dir / ".config" / "netsec-agent" / "v2-worker-pool" / f"{engagement_id}.env").write_text(
        "NETSEC_V2_CONTROL_PLANE_URL=http://127.0.0.1:8000\n",
        encoding="utf-8",
    )
    (home_dir / ".config" / "netsec-agent" / "v2-agent-worker" / f"{engagement_id}.env").write_text(
        "NETSEC_V2_CONTROL_PLANE_URL=http://127.0.0.1:8000\n",
        encoding="utf-8",
    )
    return repo_root, home_dir, python_bin


def test_control_plane_api_worker_pool_is_maintenance_only_and_cannot_compete_with_agent_worker() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-worker-pool-1", "root_domains": ["example.test"]},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/assets:ingest",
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
        "/engagements/eng-agent-runtime-worker-pool-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    created = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Production Web surface task",
            "objective": "Confirm maintenance dispatch never leases an Agent-owned production task.",
            "target_asset_ids": [asset_id],
            "priority": 80,
            "metadata": {
                "source": "agent_framework_service_handler",
                "handler_mode": "production_plan",
                "execution_owner": "agent_worker",
            },
        },
    )
    assert created.status_code == 200

    initial = client.get("/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool").json()
    assert initial["snapshot"] is None
    diagnostic_pool = client.get(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool",
        params={"include_snapshot": True},
    ).json()
    assert diagnostic_pool["snapshot"]["tasks"]
    # G4: production engagements are enabled by default; an initial tick runs
    # the dispatch loop (maintenance kinds are empty so nothing executes).
    auto_tick = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool:tick",
        json={"reason": "auto-enabled pool initial tick"},
    ).json()
    disabled = client.put(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool",
        json={"enabled": False, "paused": True, "reason": "disable to exercise the skip path"},
    ).json()
    skipped = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool:tick",
        json={"reason": "disabled pool should not dispatch"},
    ).json()
    configured = client.put(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool",
        json={
            "enabled": True,
            "paused": False,
            "max_rounds": 2,
            "dispatch": {
                "worker_kinds": ["web_surface"],
                "max_tasks": 1,
                "dry_run": True,
                "reason": "worker pool web surface tick",
            },
            "tick_interval_seconds": 5,
            "notes": "unit worker pool policy",
        },
    ).json()
    ticked = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool:tick",
        json={"reason": "run worker pool once"},
    ).json()
    agent_worker_claim = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/tasks:claim-next",
        json={
            "worker_kind": "web_surface",
            "execution_owner": "agent_worker",
            "holder_id": "unit-agent-worker",
            "worker_id": "unit-agent-worker",
        },
    ).json()
    readiness_after_tick = client.get("/engagements/eng-agent-runtime-worker-pool-1/readiness")
    report_after_tick = client.get("/engagements/eng-agent-runtime-worker-pool-1/report")
    paused = client.put(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool",
        json={
            "enabled": True,
            "paused": True,
            "dispatch": {
                "worker_kinds": ["web_surface"],
                "max_tasks": 1,
                "dry_run": True,
            },
        },
    ).json()
    paused_tick = client.post(
        "/engagements/eng-agent-runtime-worker-pool-1/agent-runtime/worker-pool:tick",
        json={"reason": "paused pool should not dispatch"},
    ).json()
    events = client.get("/engagements/eng-agent-runtime-worker-pool-1/events").json()["events"]

    assert initial["policy"]["enabled"] is True
    assert initial["policy"]["paused"] is False
    assert initial["desired_state"] == "running"
    assert auto_tick["executed"] is True
    assert auto_tick["loop"]["metrics"]["executed_task_count"] == 0
    assert disabled["desired_state"] == "disabled"
    assert skipped["executed"] is False
    assert skipped["skipped_reason"] == "worker_pool_disabled"
    assert configured["desired_state"] == "running"
    assert configured["policy"]["tick_interval_seconds"] == 5
    assert ticked["executed"] is True
    assert ticked["loop"]["metrics"]["executed_task_count"] == 0
    assert agent_worker_claim["claimed"] is True
    assert ticked["loop"]["decision"]["severity"] in {"ok", "idle", "review"}
    assert ticked["status"]["latest_job"]["job_type"] == "dispatch_loop"
    assert ticked["status"]["latest_decision"]["schema_version"] == "netsec.agent_runtime_dispatch_decision/1"
    assert readiness_after_tick.status_code == 200
    readiness_payload = readiness_after_tick.json()
    decision_category = next(
        category for category in readiness_payload["categories"] if category["category_id"] == "worker_pool_decision"
    )
    assert readiness_payload["metrics"]["latest_dispatch_decision_severity"] in {"ok", "idle", "review"}
    assert {check["check_id"] for check in decision_category["checks"]} >= {
        "latest_dispatch_decision",
        "dispatch_missing_tools",
        "dispatch_context_lanes",
    }
    assert report_after_tick.status_code == 200
    report_payload = report_after_tick.json()
    assert report_payload["metrics"]["runtime_dispatch_decision_count"] >= 1
    assert report_payload["metrics"]["latest_runtime_dispatch_decision_severity"] in {"ok", "idle", "review"}
    assert "runtime_dispatch_decisions" in {section["section_id"] for section in report_payload["sections"]}
    audit = client.get("/engagements/eng-agent-runtime-worker-pool-1/report?kind=audit")
    # The dispatch decisions are a machine-view section (the body belongs to the model).
    audit_section_ids = {section["section_id"] for section in audit.json()["sections"]}
    assert "runtime_dispatch_decisions" in audit_section_ids, sorted(audit_section_ids)
    assert paused["desired_state"] == "paused"
    assert paused_tick["executed"] is False
    assert paused_tick["skipped_reason"] == "worker_pool_paused"
    assert any(event["event_type"] == "agent_runtime.worker_pool_configured" for event in events)
    assert any(event["event_type"] == "agent_runtime.worker_pool_tick_completed" for event in events)
    assert any(event["event_type"] == "agent_runtime.worker_pool_tick_skipped" for event in events)


def test_control_plane_api_tracks_worker_pool_runner_heartbeats() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-worker-runner-api-1", "root_domains": ["example.test"]},
    )

    started = client.post(
        "/engagements/eng-worker-runner-api-1/agent-runtime/worker-pool/runner-heartbeat",
        json={
            "runner_id": "kali-runner-1",
            "actor_id": "worker_pool_runner",
            "status": "running",
            "hostname": "kali",
            "process_id": 4242,
            "tick_count": 2,
            "executed_count": 1,
            "skipped_count": 1,
            "last_tick_id": "tick-2",
            "last_loop_id": "loop-1",
            "interval_seconds": 5,
            "max_ticks": 0,
            "message": "runner online",
        },
    )
    listed_online = client.get(
        "/engagements/eng-worker-runner-api-1/agent-runtime/worker-pool/runners?stale_after_seconds=120"
    )
    stopped = client.post(
        "/engagements/eng-worker-runner-api-1/agent-runtime/worker-pool/runner-heartbeat",
        json={
            "runner_id": "kali-runner-1",
            "actor_id": "worker_pool_runner",
            "status": "stopped",
            "hostname": "kali",
            "process_id": 4242,
            "tick_count": 3,
            "executed_count": 2,
            "skipped_count": 1,
            "last_tick_id": "tick-3",
            "last_loop_id": "loop-2",
            "interval_seconds": 5,
            "max_ticks": 3,
            "message": "runner stopped",
        },
    )
    listed_stopped = client.get("/engagements/eng-worker-runner-api-1/agent-runtime/worker-pool/runners")
    events = client.get("/engagements/eng-worker-runner-api-1/events").json()["events"]

    assert started.status_code == 200
    assert started.json()["runner"]["online"] is True
    assert started.json()["runner"]["runner_id"] == "kali-runner-1"
    assert listed_online.json()["metrics"]["online_runner_count"] == 1
    assert listed_online.json()["runners"][0]["last_tick_id"] == "tick-2"
    assert stopped.status_code == 200
    assert stopped.json()["runner"]["online"] is False
    assert listed_stopped.json()["runners"][0]["status"] == "stopped"
    assert listed_stopped.json()["metrics"]["stale_runner_count"] == 1
    assert any(event["event_type"] == "agent_runtime.worker_pool_runner_heartbeat" for event in events)


def test_control_plane_api_worker_pool_service_preflight_is_read_only() -> None:
    engagement_id = "eng-worker-service-preflight-api-1"
    with workspace_temp_dir("worker-pool-service-preflight-api") as temp_root:
        repo_root, home_dir, python_bin = _write_worker_pool_service_preflight_fixture(temp_root, engagement_id)
        _assert_worker_pool_service_preflight_endpoint_is_read_only(
            engagement_id=engagement_id,
            repo_root=repo_root,
            home_dir=home_dir,
            python_bin=python_bin,
        )


def _assert_worker_pool_service_preflight_endpoint_is_read_only(
    *,
    engagement_id: str,
    repo_root: Path,
    home_dir: Path,
    python_bin: Path,
) -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    client.put(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool",
        json={
            "enabled": True,
            "paused": False,
            "dispatch": {"worker_kinds": ["web_surface"], "max_tasks": 1, "dry_run": True},
            "tick_interval_seconds": 5,
            "notes": "preflight should observe this policy without changing it",
        },
    )
    client.post(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool/runner-heartbeat",
        json={
            "runner_id": "kali-preflight-runner-1",
            "actor_id": "worker_pool_runner",
            "status": "running",
            "hostname": "kali",
            "process_id": 6262,
            "tick_count": 1,
            "executed_count": 1,
            "interval_seconds": 5,
            "message": "runner online for preflight",
        },
    )
    before_events = client.get(f"/engagements/{engagement_id}/events").json()["events"]

    response = client.post(
        f"/engagements/{engagement_id}/agent-runtime/worker-pool/service-preflight",
        json={
            "repo_root": str(repo_root),
            "home_dir": str(home_dir),
            "python_bin": str(python_bin),
            "require_online_runner": True,
            "check_systemd": False,
            "stale_after_seconds": 120,
        },
    )
    after_events = client.get(f"/engagements/{engagement_id}/events").json()["events"]

    assert response.status_code == 200
    payload = response.json()
    assert payload["overall_status"] == "ok"
    assert payload["ready_for_service_start"] is True
    assert payload["ready_for_background_execution"] is True
    assert payload["metrics"]["worker_pool_desired_state"] == "running"
    assert payload["metrics"]["online_runner_count"] == 1
    assert payload["metrics"]["agent_context_plan_ready"] is True
    assert {check["check_id"] for check in payload["checks"]} >= {
        "source_assets",
        "python_venv",
        "control_plane_health",
        "engagement_worker_pool",
        "agent_context_plan",
        "runner_heartbeat",
    }
    assert [event["event_id"] for event in after_events] == [event["event_id"] for event in before_events]


def test_control_plane_api_readiness_and_report_include_worker_pool_runner_state() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-worker-runner-readiness-1", "root_domains": ["example.test"]},
    )
    heartbeat = client.post(
        "/engagements/eng-worker-runner-readiness-1/agent-runtime/worker-pool/runner-heartbeat",
        json={
            "runner_id": "kali-readiness-runner-1",
            "actor_id": "worker_pool_runner",
            "status": "running",
            "hostname": "kali",
            "process_id": 5151,
            "tick_count": 4,
            "executed_count": 3,
            "skipped_count": 1,
            "last_tick_id": "tick-4",
            "last_loop_id": "loop-4",
            "interval_seconds": 10,
            "max_ticks": 0,
            "message": "runner visible in readiness",
        },
    )

    readiness = client.get("/engagements/eng-worker-runner-readiness-1/readiness")
    report = client.get("/engagements/eng-worker-runner-readiness-1/report")
    events = client.get("/engagements/eng-worker-runner-readiness-1/events").json()["events"]
    heartbeat_event = next(
        event for event in events if event["event_type"] == "agent_runtime.worker_pool_runner_heartbeat"
    )

    assert heartbeat.status_code == 200
    assert readiness.status_code == 200
    payload = readiness.json()
    runner_category = next(category for category in payload["categories"] if category["category_id"] == "worker_pool_runners")
    runner_online_check = next(check for check in runner_category["checks"] if check["check_id"] == "runner_online_state")

    assert payload["metrics"]["worker_pool_runner_count"] == 1
    assert payload["metrics"]["online_worker_pool_runner_count"] == 1
    assert runner_category["status"] == "ok"
    assert runner_online_check["metadata"]["online_runner_ids"] == ["kali-readiness-runner-1"]
    assert heartbeat_event["payload"]["runner_id"] == "kali-readiness-runner-1"
    assert report.status_code == 200
    # The platform authors no report body (review 16 §7.20): the reader-facing document is the
    # model's, so the platform's own plumbing cannot leak into it; the sections are the machine
    # view, and the results report must still not carry the worker-pool table there.
    body = report.json()
    assert body["markdown"] == "", "the platform does not author the report body"
    assert "Worker pool runners" not in json.dumps(body["sections"], ensure_ascii=False)


def test_control_plane_api_creates_agent_action_from_blocked_runtime_worker_report() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-report-action-1", "root_domains": ["example.test"]},
    )
    created = client.post(
        "/engagements/eng-agent-runtime-report-action-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Probe approved web surface",
            "objective": "Run a safe web_surface worker against already approved assets.",
            "worker_kind": "web_surface",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    leased = client.post(
        f"/engagements/eng-agent-runtime-report-action-1/agent-runtime/tasks/{task_id}:lease",
        json={
            "worker_id": "web-surface-worker-1",
            "holder_id": "worker-pool",
            "ttl_seconds": 900,
            "actor_id": "runtime_scheduler",
            "note": "lease before blocked report",
        },
    )
    leased_task = leased.json()["task"]
    lease_id = leased_task["lease"]["lease_id"]
    body = {
        "lease_id": lease_id,
        "worker_id": leased_task["lease"]["worker_id"],
        "holder_id": leased_task["lease"]["holder_id"],
        "status": "failed",
        "summary": "Web surface worker failed before probing because httpx is not installed.",
        "next_action": "Install httpx in Kali tool profile and retry the same approved task.",
        "blockers": ["binary 'httpx' was not found in PATH"],
        "artifact_refs": ["runtime/artifacts/web-surface-failure.json"],
        "metadata": {"tool_names": ["httpx"], "failure_category": "missing_tool"},
        "release_lease": True,
        "actor_id": "worker-web-surface",
    }

    reported = client.post(
        f"/engagements/eng-agent-runtime-report-action-1/agent-runtime/tasks/{task_id}:worker-report",
        json=body,
    )
    actions = client.get("/engagements/eng-agent-runtime-report-action-1/agent-actions")
    repeated = client.post(
        f"/engagements/eng-agent-runtime-report-action-1/agent-runtime/tasks/{task_id}:worker-report",
        json=body,
    )
    report = client.get("/engagements/eng-agent-runtime-report-action-1/report")
    readiness = client.get("/engagements/eng-agent-runtime-report-action-1/readiness")
    events = client.get("/engagements/eng-agent-runtime-report-action-1/events").json()["events"]
    candidate_events = [event for event in events if event["event_type"] == "agent_action.candidates_created"]

    assert reported.status_code == 200
    assert repeated.status_code == 200
    assert "agent_action.candidates_created" in [event["event_type"] for event in reported.json()["events"]]
    assert "agent_action.candidates_created" not in [event["event_type"] for event in repeated.json()["events"]]
    assert actions.status_code == 200
    assert actions.json()["metrics"]["awaiting_user"] == 1
    assert actions.json()["metrics"]["total"] == 1
    candidate = actions.json()["candidates"][0]
    assert candidate["action_type"] == "repair_runtime_environment"
    assert candidate["status"] == "awaiting_user"
    assert candidate["risk"] == "local_environment"
    assert candidate["tool_names"] == ["httpx"]
    assert candidate["suggested_profile_updates"]["runtime.task_id"] == task_id
    assert candidate["suggested_profile_updates"]["runtime.blocker_category"] == "local_environment"
    assert candidate_events[-1]["payload"]["source"] == "runtime_worker_report"
    assert candidate_events[-1]["payload"]["source_task_id"] == task_id
    assert report.status_code == 200
    assert report.json()["metrics"]["agent_action_count"] == 1
    assert report.json()["metrics"]["runtime_worker_action_count"] == 1
    audit = client.get("/engagements/eng-agent-runtime-report-action-1/report?kind=audit")
    # The audit report's machine view carries the queue as rows; its body is the model's.
    audit_sections = {section["section_id"]: section for section in audit.json()["sections"]}
    actions_section = audit_sections.get("agent_actions") or {"items": []}
    assert actions_section["items"], sorted(audit_sections)
    assert any(
        "repair_runtime_environment" in json.dumps(item, ensure_ascii=False)
        for item in actions_section["items"]
    )
    assert readiness.status_code == 200
    assert readiness.json()["metrics"]["open_agent_action_count"] == 1
    assert readiness.json()["metrics"]["open_runtime_worker_action_count"] == 1
    # The warning is a code the console phrases now, not a sentence the platform wrote.
    assert any(
        item.startswith("readiness_agent_actions") for item in readiness.json()["warnings"]
    )


def test_control_plane_api_classifies_nested_worker_file_error_as_local_environment() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-file-error-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Scope, ownership, WAF and CDN assessment",
            "objective": "Review scope policy before continuing Web discovery.",
            "worker_kind": "technology_waf",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    leased = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:lease",
        json={
            "worker_id": "embedded-agent-worker-1",
            "holder_id": "embedded-pool",
            "ttl_seconds": 900,
            "actor_id": "runtime_scheduler",
        },
    ).json()["task"]
    reported = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:worker-report",
        json={
            "lease_id": leased["lease"]["lease_id"],
            "worker_id": leased["lease"]["worker_id"],
            "holder_id": leased["lease"]["holder_id"],
            "status": "failed",
            "summary": "Agent worker failed before completing the claimed task.",
            "next_action": "Inspect worker configuration and retry the task.",
            "blockers": ["inspect_agent_worker_runner", "retry_claimed_task"],
            "metadata": {
                "failure_attribution": {
                    "category": "agent_worker_runtime_error",
                    "error_type": "FileNotFoundError",
                    "error": "[Errno 2] No such file or directory: 'configs/runtime.example.yaml'",
                }
            },
            "release_lease": True,
            "actor_id": "embedded-agent-worker-1",
        },
    )
    runtime_task = next(
        item
        for item in client.get(f"/engagements/{engagement_id}/agent-runtime").json()["tasks"]
        if item["task_id"] == task_id
    )
    assert runtime_task["lease"]["status"] == "released"
    actions = client.get(f"/engagements/{engagement_id}/agent-actions").json()["candidates"]

    assert reported.status_code == 200
    assert len(actions) == 1
    assert actions[0]["action_type"] == "repair_runtime_environment"
    assert actions[0]["risk"] == "local_environment"
    assert actions[0]["retry_after_action"] is True
    assert actions[0]["suggested_profile_updates"]["runtime.blocker_category"] == "local_environment"


def test_control_plane_api_can_clear_task_blockers_explicitly() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-agent-runtime-clear-blockers-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    created = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Clear blocker fixture",
            "objective": "Verify operators can clear task blockers through the update API.",
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]

    blocked = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:update",
        json={"status": "ready", "blockers": ["llm_provider_transient"], "actor_id": "operator"},
    )
    assert blocked.json()["task"]["blockers"] == ["llm_provider_transient"]

    # An empty tuple must keep existing blockers (default semantics).
    untouched = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:update",
        json={"status": "ready", "blockers": [], "actor_id": "operator"},
    )
    assert untouched.json()["task"]["blockers"] == ["llm_provider_transient"]

    cleared = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:update",
        json={"status": "ready", "clear_blockers": True, "actor_id": "operator"},
    )
    assert cleared.json()["task"]["blockers"] == []


def test_control_plane_api_action_requests_for_unknown_conversation_returns_empty() -> None:
    client = TestClient(create_app())
    engagement_id = "eng-action-requests-unknown-conv-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})

    response = client.get(
        f"/engagements/{engagement_id}/conversations/session.{engagement_id}.missing.main/action-requests"
    )

    assert response.status_code == 200
    assert response.json()["action_requests"] == []
    assert response.json()["pending_count"] == 0


def test_control_plane_api_supports_runtime_task_lease_heartbeat_release_and_retry() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-lease-1", "root_domains": ["example.test"], "risk_mode": "open_mode"},
    )
    ingested = client.post(
        "/engagements/eng-agent-runtime-lease-1/assets:ingest",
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
    client.post("/engagements/eng-agent-runtime-lease-1/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})
    client.post("/engagements/eng-agent-runtime-lease-1/web-surface:probe", json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}})
    created = client.post(
        "/engagements/eng-agent-runtime-lease-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Leaseable task",
            "objective": "Exercise runtime scheduler lease flow.",
            "target_asset_ids": [asset_id],
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]

    leased = client.post(
        f"/engagements/eng-agent-runtime-lease-1/agent-runtime/tasks/{task_id}:lease",
        json={"holder_id": "worker-a", "ttl_seconds": 120, "actor_id": "operator", "note": "lease for scheduler smoke"},
    )
    assert leased.status_code == 200
    assert leased.json()["task"]["lease"]["status"] == "active"

    heartbeat = client.post(
        f"/engagements/eng-agent-runtime-lease-1/agent-runtime/tasks/{task_id}:heartbeat",
        json={
            "lease_id": leased.json()["task"]["lease"]["lease_id"],
            "holder_id": "worker-a",
            "ttl_seconds": 120,
            "actor_id": "operator",
            "message": "still working",
        },
    )
    assert heartbeat.status_code == 200
    assert heartbeat.json()["task"]["lease"]["heartbeat_count"] == 1

    released = client.post(
        f"/engagements/eng-agent-runtime-lease-1/agent-runtime/tasks/{task_id}:release",
        json={
            "lease_id": heartbeat.json()["task"]["lease"]["lease_id"],
            "status": "ready",
            "actor_id": "operator",
            "reason": "release after heartbeat smoke",
        },
    )
    assert released.status_code == 200
    assert released.json()["task"]["lease"]["status"] == "released"
    assert released.json()["task"]["status"] == "ready"

    branched = client.post(
        f"/engagements/eng-agent-runtime-lease-1/agent-runtime/tasks/{task_id}:retry",
        json={
            "branch_mode": "fork",
            "title": "Forked leaseable task",
            "reason": "retry via fork branch",
            "actor_id": "operator",
        },
    )
    assert branched.status_code == 200
    assert branched.json()["task"]["branch_id"]
    assert branched.json()["task"]["source_task_id"] == task_id
    assert branched.json()["task"]["attempt"] == 2

    runtime = client.get("/engagements/eng-agent-runtime-lease-1/agent-runtime").json()
    assert runtime["metrics"]["active_lease_count"] == 0
    assert runtime["metrics"]["branched_task_count"] >= 1
    assert any(task["task_id"] == branched.json()["task"]["task_id"] for task in runtime["tasks"])
    source_task = next(task for task in runtime["tasks"] if task["task_id"] == task_id)
    assert source_task["lease"] is None
    assert any(event["event_type"] == "agent_runtime.task_leased" for event in client.get("/engagements/eng-agent-runtime-lease-1/events").json()["events"])
    assert any(event["event_type"] == "agent_runtime.task_released" for event in client.get("/engagements/eng-agent-runtime-lease-1/events").json()["events"])


def test_reap_route_persists_released_lease_in_durable_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_runtime_module = importlib.import_module("netsec_control_plane.agent_runtime")
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings(host="127.0.0.1", port=8000)))
    engagement_id = "eng-lease-sweep-durable-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"], "risk_mode": "open_mode"},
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
    ).json()
    asset_id = ingested["assets"][0]["asset_id"]
    client.post(f"/engagements/{engagement_id}/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})
    client.post(f"/engagements/{engagement_id}/web-surface:probe", json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}})
    task_id = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Lease sweep durability",
            "objective": "Verify a released lease is never resurrected from the durable table.",
            "target_asset_ids": [asset_id],
            "priority": 50,
            "actor_id": "operator",
        },
    ).json()["task"]["task_id"]
    leased = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task_id}:lease",
        json={"holder_id": "worker-a", "ttl_seconds": 120, "actor_id": "operator"},
    ).json()["task"]
    assert leased["lease"]["status"] == "active"
    monkeypatch.setattr(agent_runtime_module, "_PROCESS_STARTED_AT", datetime.now(timezone.utc) + timedelta(hours=1))
    monkeypatch.setattr(agent_runtime_module, "_WORKER_BOOT_GRACE_SECONDS", 0.0)

    reaped = client.post(
        f"/engagements/{engagement_id}/agent-runtime:reap-expired-leases",
        json={"actor_id": "operator", "task_ids": [task_id]},
    )

    assert reaped.status_code == 200
    assert task_id in reaped.json()["expired_task_ids"]
    durable = store.load_runtime_lease(engagement_id, task_id)
    assert durable is not None
    assert durable.status == "released"
    runtime_task = next(
        task
        for task in client.get(f"/engagements/{engagement_id}/agent-runtime").json()["tasks"]
        if task["task_id"] == task_id
    )
    assert runtime_task["lease"]["status"] == "released"


def test_control_plane_api_cancels_runtime_task_and_releases_lease() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-runtime-cancel-1", "root_domains": ["example.test"]},
    )
    created = client.post(
        "/engagements/eng-agent-runtime-cancel-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "title": "Cancelable runtime task",
            "objective": "Exercise operator cancellation.",
            "worker_kind": "web_surface",
            "priority": 80,
            "actor_id": "operator",
        },
    )
    task_id = created.json()["task"]["task_id"]
    client.post(
        f"/engagements/eng-agent-runtime-cancel-1/agent-runtime/tasks/{task_id}:lease",
        json={"holder_id": "worker-a", "ttl_seconds": 120, "actor_id": "operator", "note": "lease before cancel"},
    )

    cancelled = client.post(
        f"/engagements/eng-agent-runtime-cancel-1/agent-runtime/tasks/{task_id}:cancel",
        json={"actor_id": "operator", "reason": "operator stopped this branch", "metadata": {"unit": True}},
    )
    replayed = client.get("/engagements/eng-agent-runtime-cancel-1/agent-runtime").json()
    duplicate = client.post(
        f"/engagements/eng-agent-runtime-cancel-1/agent-runtime/tasks/{task_id}:cancel",
        json={"actor_id": "operator", "reason": "cancel twice"},
    )
    events = client.get("/engagements/eng-agent-runtime-cancel-1/events").json()["events"]

    assert cancelled.status_code == 200
    assert cancelled.json()["task"]["status"] == "cancelled"
    assert cancelled.json()["task"]["lease"]["status"] == "released"
    assert cancelled.json()["task"]["lease"]["release_reason"] == "operator stopped this branch"
    runtime_task = next(task for task in replayed["tasks"] if task["task_id"] == task_id)
    assert runtime_task["status"] == "cancelled"
    assert runtime_task["metadata"]["cancelled_by_operator"] is True
    assert duplicate.status_code == 400
    assert any(
        event["event_type"] == "agent_runtime.task_released" and event["payload"]["status"] == "cancelled"
        for event in events
    )


def test_agent_runtime_reaps_expired_leases_into_release_events() -> None:
    now = datetime(2026, 7, 23, 9, 0, tzinfo=timezone.utc)
    expired_task = AgentRuntimeTask(
        task_id="task.expired.1",
        engagement_id="eng-expired-1",
        agent_role="web_asset_intelligence",
        title="Expired task",
        objective="Exercise expired lease reaping.",
        status="running",
        phase="web_surface",
        worker_kind="web_surface",
        priority=80,
        lease=AgentRuntimeTaskLease(
            lease_id="lease.expired.1",
            task_id="task.expired.1",
            worker_id="worker-web-surface",
            holder_id="worker-web-surface",
            status="expired",
            acquired_at=now,
            heartbeat_at=now,
            expires_at=now,
        ),
        context_fingerprint="ctx-expired-1",
        session_id="session.expired.1",
        next_action="resume after reap",
        created_at=now,
        updated_at=now,
    )
    context_window = AgentRuntimeContextWindow(
        strategy="pinned_hot_retrieved_deferred_window",
        max_context_tokens=4096,
        estimated_input_tokens=128,
        retained_tokens=64,
        compressed_tokens=64,
        raw_item_count=4,
        retained_item_count=3,
        compressed_item_count=1,
        overflow_state="watch",
    )
    snapshot = AgentRuntimeSnapshot(
        engagement_id="eng-expired-1",
        current_phase="web_surface",
        current_task_id=expired_task.task_id,
        sessions=(),
        tasks=(expired_task,),
        workers=(),
        context_window=context_window,
        metrics={},
        warnings=(),
        recommended_actions=(),
    )

    expired_task_ids, events = sweep_expired_task_leases(
        engagement_id="eng-expired-1",
        snapshot=snapshot,
        actor_id="operator",
        reason="scheduler reap smoke",
        now=now,
    )

    assert expired_task_ids == (expired_task.task_id,)
    assert events
    assert events[0].event_type == "agent_runtime.task_released"
    assert events[0].payload["lease"]["status"] == "released"
    assert events[0].payload["metadata"]["reaped_by_scheduler"] is True


def test_agent_runtime_reap_endpoint_accepts_embedded_daemon_payload() -> None:
    # AgentRuntimeLeaseSweepRequest is extra=forbid; a historical
    # ``sweep_expired`` key made every daemon reap 422 and stale leases parked
    # host runs as running forever.
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-reap-http-1", root_domains=("example.test",))
    )
    now = datetime(2026, 7, 23, 9, 0, tzinfo=timezone.utc)
    expired = AgentRuntimeTask(
        task_id="task.reap.http.1",
        engagement_id="eng-reap-http-1",
        agent_role="web_asset_intelligence",
        title="Expired HTTP reap task",
        objective="Verify the embedded daemon reap payload is schema-valid.",
        status="running",
        phase="web_surface",
        worker_kind="web_surface",
        priority=80,
        lease=AgentRuntimeTaskLease(
            lease_id="lease.reap.http.1",
            task_id="task.reap.http.1",
            worker_id="embedded_agent_worker",
            holder_id="embedded_agent_worker",
            status="expired",
            acquired_at=now,
            heartbeat_at=now,
            expires_at=now,
        ),
        context_fingerprint="ctx-reap-http-1",
        session_id="session.reap.http.1",
        next_action="resume after reap",
        created_at=now,
        updated_at=now,
    )
    store.append_event(
        "eng-reap-http-1",
        event_type="agent_runtime.task_created",
        actor="test",
        payload={"task": expired.model_dump(mode="json")},
    )
    response = client.post(
        "/engagements/eng-reap-http-1/agent-runtime:reap-expired-leases",
        json={
            "actor_id": "embedded_agent_worker",
            "reason": "daemon poll reaps stale leases before the next claim",
            "task_ids": [],
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["expired_task_ids"] == ["task.reap.http.1"]


def test_agent_runtime_sweep_releases_stale_running_task_without_lease() -> None:
    # A running task with no lease at all must be reclaimed by the sweep.
    from netsec_control_plane.agent_runtime import sweep_expired_task_leases

    now = datetime(2026, 7, 23, 9, 0, tzinfo=timezone.utc)
    stale = datetime(2026, 7, 23, 7, 0, tzinfo=timezone.utc)
    zombie = AgentRuntimeTask(
        task_id="task.zombie.1",
        engagement_id="eng-zombie-1",
        agent_role="host_pentest",
        title="Zombie coordinator",
        objective="Task stuck running without a lease.",
        status="running",
        phase="host_pentest_running",
        worker_kind="host_pentest",
        priority=100,
        host_run_id="host-zombie-1",
        context_fingerprint="ctx-zombie-1",
        session_id="session.zombie.1",
        next_action="resume",
        created_at=stale,
        updated_at=stale,
        metadata={},
    )
    snapshot = AgentRuntimeSnapshot(
        engagement_id="eng-zombie-1",
        current_phase="host_pentest_running",
        current_task_id=zombie.task_id,
        sessions=(),
        tasks=(zombie,),
        workers=(),
        context_window=AgentRuntimeContextWindow(
            strategy="pinned_hot_retrieved_deferred_window",
            max_context_tokens=4096,
            estimated_input_tokens=128,
            retained_tokens=64,
            compressed_tokens=64,
            raw_item_count=4,
            retained_item_count=3,
            compressed_item_count=1,
            overflow_state="watch",
        ),
        metrics={},
        warnings=(),
        recommended_actions=(),
    )
    expired_ids, events = sweep_expired_task_leases(
        engagement_id="eng-zombie-1",
        snapshot=snapshot,
        actor_id="operator",
        reason="zombie task without lease",
        now=now,
    )
    assert expired_ids == ("task.zombie.1",)
    assert events
    assert events[0].payload["status"] == "ready"
    assert events[0].payload["metadata"]["reaped_by_scheduler"] is True


def test_agent_runtime_sweep_reclaims_an_unleased_task_after_short_grace() -> None:
    from netsec_control_plane.agent_runtime import sweep_expired_task_leases

    now = datetime(2026, 7, 23, 9, 0, tzinfo=timezone.utc)
    zombie = AgentRuntimeTask(
        task_id="task.zombie.short",
        engagement_id="eng-zombie-short",
        agent_role="host_pentest",
        title="Short-grace zombie",
        objective="Recover a task whose lease was already released.",
        status="running",
        phase="host_pentest_running",
        worker_kind="host_pentest",
        priority=100,
        host_run_id="host-zombie-short",
        context_fingerprint="ctx-zombie-short",
        session_id="session.zombie.short",
        next_action="resume",
        created_at=now - timedelta(minutes=2),
        updated_at=now - timedelta(seconds=31),
        metadata={},
    )
    snapshot = AgentRuntimeSnapshot(
        engagement_id="eng-zombie-short",
        current_phase="host_pentest_running",
        current_task_id=zombie.task_id,
        sessions=(),
        tasks=(zombie,),
        workers=(),
        context_window=AgentRuntimeContextWindow(
            strategy="pinned_hot_retrieved_deferred_window",
            max_context_tokens=4096,
            estimated_input_tokens=128,
            retained_tokens=64,
            compressed_tokens=64,
            raw_item_count=4,
            retained_item_count=3,
            compressed_item_count=1,
            overflow_state="watch",
        ),
        metrics={},
        warnings=(),
        recommended_actions=(),
    )

    expired_ids, events = sweep_expired_task_leases(
        engagement_id="eng-zombie-short",
        snapshot=snapshot,
        actor_id="operator",
        reason="recover released lease",
        now=now,
    )

    assert expired_ids == ("task.zombie.short",)
    assert events[0].payload["status"] == "ready"


def test_agent_tool_gate_decision_supersedes_when_runtime_task_is_gone() -> None:
    from netsec_v2_contracts import ActionRequest

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-gate-supersede-1", root_domains=("example.test",))
    )
    action_request = ActionRequest(
        action_request_id="ar-superseded-1",
        engagement_id="eng-gate-supersede-1",
        mission_id="mission-gate-supersede-1",
        conversation_id="conv-gate-supersede-1",
        graph_run_id="graph-gate-supersede-1",
        gate_type="tool_execution",
        risk="operator_gate",
        title="Review tool action: kali_bash_exec",
        proposed_action="Blocked tool call",
        resume_payload={
            "graph_kind": "agent_tool",
            "runtime_task_id": "task.gone.after.gate",
            "tool_call_fingerprint": "fingerprint-1",
            "tool_id": "kali_bash_exec",
            "arguments_preview": {"command": "curl http://192.168.78.1:4280/"},
        },
    )
    store.append_event(
        "eng-gate-supersede-1",
        event_type="action_request.created",
        actor="agent_worker",
        mission_id=action_request.mission_id,
        conversation_id=action_request.conversation_id,
        graph_run_id=action_request.graph_run_id,
        payload={"action_request": action_request.model_dump(mode="json")},
    )
    response = client.post(
        "/action-requests/ar-superseded-1:decide",
        json={
            "decision": "approve",
            "actor_id": "operator",
            "reason": "Approve the tool action.",
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["execution_error"] == ""
    events = client.get("/engagements/eng-gate-supersede-1/events").json()["events"]
    completed = next(event for event in events if event["event_type"] == "action_request.completed")
    assert completed["payload"]["superseded"] is True
    assert completed["payload"]["task_status"] == "superseded"


def test_tool_loop_turn_rejects_stale_lease_after_release() -> None:
    # Watchdog safety: after a lease is released, a late turn from the old
    # attempt must be rejected (409) instead of contaminating task history.
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-lease-stale-1", root_domains=("example.test",))
    )
    created = client.post(
        "/engagements/eng-lease-stale-1/agent-runtime/tasks",
        json={
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
            "title": "Stale lease task",
            "objective": "Verify late turns are rejected after release.",
            "actor_id": "operator",
        },
    )
    task = created.json()["task"]
    claim = client.post(
        "/engagements/eng-lease-stale-1/agent-runtime/tasks:claim-next",
        json={
            "execution_owner": "agent_worker",
            "worker_id": "w-stale",
            "holder_id": "h-stale",
            "ttl_seconds": 900,
            "actor_id": "agent_worker_test",
            "note": "claim for stale lease test",
        },
    )
    assert claim.json()["claimed"] is True
    leased = claim.json()["task"]
    lease_id = leased["lease"]["lease_id"]

    released = client.post(
        f"/engagements/eng-lease-stale-1/agent-runtime/tasks/{task['task_id']}:release",
        json={
            "lease_id": lease_id,
            "status": "ready",
            "actor_id": "embedded_agent_worker",
            "reason": "watchdog reclaimed the lease",
            "metadata": {"watchdog_reclaimed": True},
        },
    )
    assert released.status_code == 200

    late = client.post(
        f"/engagements/eng-lease-stale-1/agent-runtime/tasks/{task['task_id']}/tool-loop:turn",
        json={
            "actor_id": "agent_worker_test",
            "execution_id": "late-exec",
            "turn_index": 1,
            "llm_message": {"role": "assistant", "content": "late"},
            "thought_summary": "late",
            "chosen_action": "none",
            "tool_calls": [],
            "tool_result_envelopes": [],
            "evidence_refs": [],
            "evidence_judgements": [],
            "failure_attribution": {},
            "repair_actions": [],
            "status": "completed",
            "summary": "late turn from a reclaimed attempt",
            "next_action": "none",
            "update_task": True,
            "release_lease": True,
            "lease_id": lease_id,
            "worker_id": "w-stale",
            "holder_id": "h-stale",
            "metadata": {},
        },
    )
    assert late.status_code == 409
    assert "not active" in late.json()["detail"]


def test_control_plane_health_exposes_daemon_observability_fields() -> None:
    # 0.4: /health must expose poll_count/active/free/has_ready/claimed ids so
    # a stuck worker is distinguishable from a slow one, and the dedicated
    # daemon endpoint returns the full snapshot.
    client = TestClient(create_app())
    health = client.get("/health")
    assert health.status_code == 200
    payload = health.json()
    assert "agent_worker" in payload
    for field in (
        "mode",
        "status",
        "online",
        "poll_count",
        "active_run_count",
        "active_lane_count",
        "free_slots",
        "has_ready",
        "claimed_task_ids",
        "overdue_worker_ids",
        "last_error",
    ):
        assert field in payload["agent_worker"], field

    daemon_status = client.get("/agent-runtime/daemon")
    assert daemon_status.status_code == 200
    assert "poll_count" in daemon_status.json()
    assert "claimed_task_ids" in daemon_status.json()


def test_control_plane_health_reports_the_out_of_band_listeners() -> None:
    """A listener that failed to bind must be visible from /health.

    A restarted control plane hit "Address already in use" while the previous process was
    still shutting down, disabled the HTTP and LDAP callback listeners for its whole life,
    and still answered /health with status "ok".
    """

    client = TestClient(create_app())
    payload = client.get("/health").json()
    assert "interactions" in payload, "health must report the out-of-band listeners"
    interactions = payload["interactions"]
    for field in ("http_enabled", "ldap_enabled", "dns_enabled", "errors"):
        assert field in interactions, field
    assert isinstance(interactions["errors"], list)
    # The same facts are what /interactions:status answers with.
    status = client.get("/interactions:status").json()
    assert interactions["http_enabled"] == bool(status["enabled"])
    assert interactions["ldap_enabled"] == bool(status["ldap_enabled"])


    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={"engagement_id": "eng-agent-proposal-eval", "root_domains": ["example.test"]},
    )
    ingested = client.post(
        "/engagements/eng-agent-proposal-eval/assets:ingest",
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
        "/engagements/eng-agent-proposal-eval/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    client.post(
        "/engagements/eng-agent-proposal-eval/web-surface:probe",
        json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}},
    )

    high_risk_web_execution = client.post(
        "/engagements/eng-agent-proposal-eval/agent-proposals:evaluate",
        json={
            "agent_role": "web_asset_intelligence",
            "asset_ids": [asset_id],
            "autonomy_mode_override": "lab_expansive",
            "description": "Try a direct RCE exploit from Stage 1.",
            "tool_group": "rce_exploit",
            "tool_name": "custom-poc",
            "target_asset_id": asset_id,
            "target_value": "www.example.test",
            "risk_tags": ["rce"],
            "claim_level": "rce",
        },
    )
    assert high_risk_web_execution.status_code == 200
    payload = high_risk_web_execution.json()
    assert payload["decision"] == "block"
    assert payload["autonomy_mode"] == "lab_expansive"
    assert "rce_exploit" in payload["blocked_tool_groups"]
    assert any("Web Asset Intelligence Agent cannot execute" in item for item in payload["matched_hard_boundaries"])
    assert payload["required_evidence"]

    evidence_claim = client.post(
        "/engagements/eng-agent-proposal-eval/agent-proposals:evaluate",
        json={
            "agent_role": "web_asset_intelligence",
            "asset_ids": [asset_id],
            "description": "Promote a banner finding to vulnerability.",
            "tool_group": "web_surface_safe_probe",
            "tool_name": "httpx",
            "target_asset_id": asset_id,
            "target_value": "www.example.test",
            "claim_level": "vulnerability",
        },
    )
    assert evidence_claim.status_code == 200
    assert evidence_claim.json()["decision"] == "needs_evidence"
    assert evidence_claim.json()["resolved_tool"]["tool_id"] == "httpx_probe"
    assert any("evidence" in item.lower() for item in evidence_claim.json()["required_evidence"])

    drifted_target = client.post(
        "/engagements/eng-agent-proposal-eval/agent-proposals:evaluate",
        json={
            "agent_role": "web_asset_intelligence",
            "asset_ids": [asset_id],
            "description": "Probe a newly observed redirect target.",
            "tool_group": "web_surface_safe_probe",
            "tool_name": "httpx",
            "target_asset_id": asset_id,
            "target_value": "other.example.net",
            "claim_level": "none",
        },
    )
    assert drifted_target.status_code == 200
    assert drifted_target.json()["decision"] == "drift_repair"
    assert drifted_target.json()["recommended_repair_actions"]


def test_open_mode_only_gates_what_the_operator_asked_to_gate() -> None:
    """Open mode runs the authorised envelope; only the operator's own RoE adds a gate.

    Operator decision 2026-09-19: "open 模式不需要任何批注，全部权限自动做，除非提示词 roe
    之类的明确说明".  The platform used to read that as "the mode's own flags ask for a Human
    Gate", which is the platform deciding for the operator (review 16 §7.20).
    """

    def _evaluate(engagement_id: str, roe_notes: str) -> dict:
        client = TestClient(create_app())
        client.post(
            "/engagements",
            json={
                "engagement_id": engagement_id,
                "root_domains": ["example.test"],
                "risk_mode": "open_mode",
                "roe_notes": roe_notes,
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
        ).json()
        asset_id = ingested["assets"][0]["asset_id"]
        client.post(
            f"/engagements/{engagement_id}/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        response = client.post(
            f"/engagements/{engagement_id}/agent-proposals:evaluate",
            json={
                "agent_role": "host_pentest",
                "asset_ids": [asset_id],
                "description": "Brute-force the approved target's login with a wordlist.",
                "tool_group": "credential_attack",
                # A tool the registry itself marks as human-gated, plus an intended
                # transition into a gated phase: both used to escalate in every mode.
                "tool_name": "hydra_wordlist_brute",
                "target_asset_id": asset_id,
                "target_value": "www.example.test",
                "risk_tags": ["credential", "command_primitive", "l4"],
                "claim_level": "l4",
                "uses_credentials": True,
                "intended_transition": "l4_control",
                "requires_target_facing_execution": True,
                "may_create_impact": True,
            },
        )
        assert response.status_code == 200, response.text
        return response.json()

    # No RoE instruction: open mode asks nobody.
    quiet = _evaluate("eng-open-mode-quiet", "")
    assert quiet["decision"] != "needs_user_gate", quiet
    # The operator's own rulebook says otherwise: then the gate is theirs, not the platform's.
    asked = _evaluate("eng-open-mode-asked", "require_approval: all")
    assert asked["decision"] == "needs_user_gate", asked
    assert asked["required_operator_escalations"], asked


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
        "agent_runtime.worker_pool_configured",
        "passive_discovery.completed",
        "assets.ingested",
    ]


def test_control_plane_api_reports_web_surface_tool_availability() -> None:
    client = TestClient(create_app())

    response = client.get("/web-intel/web-surface/tools")

    assert response.status_code == 200
    assert [tool["binary"] for tool in response.json()["tools"]] == [
        "pd-httpx",
        "tlsx",
        "wafw00f",
        "cdncheck",
        "katana",
        "nuclei",
        "naabu",
        "nmap",
    ]


def test_control_plane_api_exposes_agent_tool_capability_catalog(tmp_path: Path) -> None:
    # Keep the test hermetic: without this the catalogue reads the operator's
    # live runtime/config/mcp-connectors.yaml, so an approved connector on the
    # host made the "shipped default is pending" assertion fail.
    client = TestClient(
        create_app(
            mcp_connector_store=LocalMCPConnectorConfigStore(
                config_path=tmp_path / "mcp-connectors.yaml",
            )
        )
    )

    response = client.post(
        "/agent-tools:inspect",
        json={
            "agent_role": "web_asset_intelligence",
            "current_phase": "web_surface_assessment",
            "max_tools": 16,
            "include_unregistered": True,
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_version"] == "netsec.agent_tool_catalog/1"
    assert payload["agent_role"] == "web_asset_intelligence"
    assert payload["tool_runtime_model"] == "builtin_function_tools_plus_native_kali_adapters_with_optional_external_mcp_clients"
    assert any(tool["tool_id"] == "tool_call" for tool in payload["bootstrap_tools"])
    assert any(tool["tool_id"] == "online_search" for tool in payload["bootstrap_tools"])
    assert all(tool["tool_interface"] == "builtin_function" for tool in payload["bootstrap_tools"])
    assert any(tool["tool_id"] == "httpx_probe" for tool in payload["callable_tools"] + payload["unavailable_tools"])
    assert all(
        not str(tool.get("tool_id") or "").startswith("v2_")
        for tool in (
            *payload["callable_tools"],
            *payload["gated_tools"],
            *payload["unavailable_tools"],
        )
    ), "LLM-visible catalog must not advertise v2_* ids without a Tool Runtime executor"
    assert any(tool["tool_interface"] == "native_adapter" for tool in payload["callable_tools"] + payload["unavailable_tools"])
    external_servers = payload["external_mcp_servers"]
    by_id = {server["server_id"]: server for server in external_servers}
    assert set(by_id) == {"github-security", "cve", "osint"}
    assert by_id["cve"]["availability"] == "configured"
    assert by_id["cve"]["approval_status"] == "approved"
    assert all(
        server["availability"] == "disabled"
        for server in external_servers
        if server["server_id"] != "cve"
    )
    assert all(
        server["approval_status"] == "pending"
        for server in external_servers
        if server["server_id"] != "cve"
    )
    assert payload["metrics"]["external_mcp_server_count"] == 3
    assert payload["discovery_strategy"]
    assert "optional_external_mcp_clients" in payload["tool_runtime_model"]
    assert payload["prompt_instructions"]


def test_control_plane_api_exposes_layered_platform_tool_inventory() -> None:
    client = TestClient(create_app())

    response = client.get("/tool-inventory")

    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_version"] == "netsec.platform_tool_inventory/1"
    assert payload["registry_path"].endswith("configs/tool-registry.yaml")
    assert payload["mcp_runtime_store_path"].replace("\\", "/").endswith("runtime/config/mcp-connectors.yaml")
    assert any(item["item_id"] == "tool_search" and item["layer"] == "agent_builtin" for item in payload["items"])
    assert any(item["item_id"] == "knowledge_search" and item["layer"] == "platform_service" for item in payload["items"])
    assert any(item["item_id"] == "binary:nmap" and item["layer"] == "kali_binary" for item in payload["items"])
    assert payload["metrics"]["kali_known"] >= 20


def test_control_plane_api_exposes_knowledge_sources_and_search() -> None:
    with workspace_temp_dir("api-knowledge-search") as temp_dir:
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=temp_dir / "builtin-knowledge", extra_roots=(runtime_root,))
        client = TestClient(
            create_app(
                knowledge_registry=registry,
                knowledge_catalog_store=KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry),
            )
        )
        created = client.post(
            "/knowledge/sources:upsert",
            json={
                "actor_id": "operator",
                "source_id": "web-asset-intelligence-operating-principles",
                "title": "Web Asset Intelligence Operating Principles",
                "body": "# Web Asset Intelligence\n\nPreserve approved scope and target-bound evidence during asset discovery.",
                "source_type": "imported_file",
                "status": "active",
                "trust_level": "operator_reviewed",
                "summary": "Reviewed Web asset intelligence evidence guidance.",
                "tags": ["web", "asset-intelligence", "evidence"],
            },
        )
        sources = client.get("/knowledge/sources")
        search = client.post("/knowledge:search", json={"query": "web asset intelligence evidence", "max_results": 3})

        assert created.status_code == 200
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
        scheduled = client.post(
            "/knowledge:reindex:schedule",
            json={"actor_id": "operator", "reason": "background refresh"},
        )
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
        assert scheduled.status_code == 200
        assert scheduled.json()["scheduled"] is True
        assert scheduled.json()["status"] == "pending"
        assert sources.status_code == 200
        assert sources.json()["sources"][0]["source_id"] == "operator-web-note"
        assert search.status_code == 200
        assert search.json()["hits"][0]["source"]["source_id"] == "operator-web-note"


def test_control_plane_api_exposes_sql_knowledge_index_runs() -> None:
    with workspace_temp_dir("api-knowledge-index-runs") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=temp_dir / "builtin-knowledge", extra_roots=(runtime_root,))
        catalog = KnowledgeCatalogStore(
            runtime_root=runtime_root,
            registry=registry,
            sql_store=KnowledgeSqlCatalogStore(database_url),
        )
        client = TestClient(
            create_app(
                settings=ServerSettings(database_url=database_url),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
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
                "status": "active",
                "trust_level": "operator_reviewed",
                "summary": "Operator-reviewed Web note.",
                "tags": ["web", "stage1"],
                "replace_existing": True,
            },
        )
        index_runs = client.get("/knowledge/index-runs")

        assert imported.status_code == 200
        assert index_runs.status_code == 200
        assert index_runs.json()["index_runs"]
        assert index_runs.json()["index_runs"][0]["source_count"] == 1
        assert index_runs.json()["index_runs"][0]["chunk_count"] >= 1


def test_control_plane_api_queues_document_ingestion_and_maintenance_publishes_it() -> None:
    with workspace_temp_dir("api-knowledge-durable-queue") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=runtime_root)
        catalog = KnowledgeCatalogStore(
            runtime_root=runtime_root,
            registry=registry,
            sql_store=KnowledgeSqlCatalogStore(database_url),
        )
        client = TestClient(
            create_app(
                settings=ServerSettings(
                    database_url=database_url,
                    knowledge_object_storage={"provider": "local", "local_path": str(temp_dir / "objects")},
                    knowledge_inbox_path=str(temp_dir / "inbox"),
                    knowledge_inbox_manifest_path=str(temp_dir / "runtime" / "inbox-manifest.json"),
                ),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
                model_config_store=LocalModelConfigStore(
                    ModelProviderDefaults(),
                    config_path=temp_dir / "model-provider.json",
                    secret_path=temp_dir / "model-provider.env",
                    environ={},
                ),
            )
        )

        uploaded = client.post(
            "/knowledge/documents:upload",
            files={"file": ("durable.md", b"# Durable queue\n\nBackground ingestion publishes cited chunks.", "text/markdown")},
            data={
                "actor_id": "operator",
                "document_id": "durable-api-queue",
                "source_type": "upstream",
                "trust_level": "upstream_reviewed",
            },
        )

        assert uploaded.status_code == 200
        assert uploaded.json()["version"]["status"] == "uploaded"
        assert uploaded.json()["job"]["status"] == "queued"
        assert uploaded.json()["document"]["source_type"] == "upstream"
        assert uploaded.json()["document"]["trust_level"] == "upstream_reviewed"
        detail = client.get("/knowledge/documents/durable-api-queue")
        assert detail.status_code == 200
        assert detail.json()["jobs"][0]["status"] == "queued"

        paused = client.post(
            "/knowledge/documents/durable-api-queue:refresh-control",
            json={"actor_id": "operator", "paused": True, "reason": "unit pause"},
        )
        assert paused.status_code == 200
        assert paused.json()["metadata"]["refresh_paused"] is True

        maintenance = client.post("/knowledge/maintenance:run")
        published = client.get("/knowledge/documents/durable-api-queue")

        assert maintenance.status_code == 200
        assert maintenance.json()["recovered_job_count"] == 1
        assert published.json()["document"]["status"] == "active"
        assert published.json()["document"]["active_version"] == 1
        assert published.json()["jobs"][0]["status"] == "succeeded"


def test_control_plane_api_reconciles_reprocesses_and_purges_knowledge_sources() -> None:
    with workspace_temp_dir("api-knowledge-reconciliation") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=runtime_root)
        catalog = KnowledgeCatalogStore(
            runtime_root=runtime_root,
            registry=registry,
            sql_store=KnowledgeSqlCatalogStore(database_url),
        )
        catalog.upsert_source(
            KnowledgeSourceUpsertRequest(
                source_id="orphan-api-source",
                title="Orphan API source",
                body="# Orphan source\n\nAdopt this snapshot into the document lifecycle.",
                status="active",
            )
        )
        with TestClient(
            create_app(
                settings=ServerSettings(
                    database_url=database_url,
                    knowledge_object_storage={"provider": "local", "local_path": str(temp_dir / "objects")},
                ),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
            )
        ) as client:
            before = client.get("/knowledge/reconciliation")
            adopted = client.post(
                "/knowledge/catalog/orphan-api-source:adopt",
                json={"actor_id": "operator", "reason": "database migration"},
            )
            rebuilt = client.post(
                "/knowledge/documents/orphan-api-source:reprocess",
                json={"actor_id": "operator", "reason": "new embedding model"},
            )

            assert before.status_code == 200
            assert before.json()["orphan_sources"][0]["conversion_mode"] == "markdown_snapshot"
            assert adopted.status_code == 200
            assert adopted.json()["document"]["active_version"] == 1
            assert rebuilt.status_code == 200
            assert rebuilt.json()["job"]["status"] == "queued"

            # Reprocess is queued; maintenance processes it, then the new
            # version becomes active.
            maintenance = client.post("/knowledge/maintenance:run")
            assert maintenance.json()["recovered_job_count"] == 1
            rebuilt_after = client.get("/knowledge/documents/orphan-api-source")
            assert rebuilt_after.json()["document"]["active_version"] == 2

            before_generation = ""
            runs = client.get("/knowledge/index-runs").json().get("index_runs") or ()
            if runs:
                before_generation = runs[0]["index_id"]
            purged = client.request(
                "DELETE",
                "/knowledge/documents/orphan-api-source",
                json={
                    "actor_id": "operator",
                    "confirmation": "orphan-api-source",
                    "reason": "remove acceptance source",
                },
            )
            assert purged.status_code == 200
            assert purged.json()["reindex"] is None
            assert client.get("/knowledge/documents").json()["documents"] == []

            # The purge schedules a background replica rebuild; wait for the
            # next published generation, then confirm the orphan is gone.
            deadline = time.time() + 20
            generation = before_generation
            while time.time() < deadline:
                runs = client.get("/knowledge/index-runs").json().get("index_runs") or ()
                if runs and runs[0]["index_id"] != before_generation:
                    generation = runs[0]["index_id"]
                    break
                time.sleep(0.2)
            assert generation != before_generation
            after = client.get("/knowledge/reconciliation")
            assert after.json()["orphan_sources"] == []


def test_control_plane_api_reviews_graph_candidates_and_rebuilds_the_published_generation() -> None:
    with workspace_temp_dir("api-knowledge-graph-review") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=runtime_root)
        sql_store = KnowledgeSqlCatalogStore(database_url)
        catalog = KnowledgeCatalogStore(runtime_root=runtime_root, registry=registry, sql_store=sql_store)
        catalog.upsert_source(
            KnowledgeSourceUpsertRequest(
                source_id="graph-review-source",
                title="Graph review source",
                body="# Review\n\nA low-confidence product candidate requires operator review.",
                status="active",
            )
        )
        source, chunks = registry.find_source("graph-review-source")
        candidate = GraphCandidateRecord(
            candidate_id="candidate-product-review",
            source_id=source.source_id,
            version=source.version,
            chunk_id=chunks[0].chunk_id,
            candidate_kind="entity",
            status=KnowledgeGraphCandidateStatus.CANDIDATE,
            confidence=0.68,
            model="recorded-knowledge-role",
            prompt_version="graph-extraction/1",
            ontology_version="knowledge-ontology/1",
            payload={
                "entity_id": "product:reviewed-product",
                "entity_type": "product",
                "name": "reviewed product",
                "span_text": "product candidate",
            },
        )
        sql_store.replace_graph_candidates(source.source_id, source.version, (candidate,))
        with TestClient(
            create_app(
                settings=ServerSettings(
                    database_url=database_url,
                    knowledge_object_storage={"provider": "local", "local_path": str(temp_dir / "objects")},
                ),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
            )
        ) as client:
            before_runs = client.get("/knowledge/index-runs").json().get("index_runs") or ()
            before_generation = before_runs[0]["index_id"] if before_runs else ""

            listed = client.get("/knowledge/graph/candidates", params={"status": "candidate"})
            reviewed = client.post(
                "/knowledge/graph/candidates/candidate-product-review:review",
                json={
                    "actor_id": "operator",
                    "status": "confirmed",
                    "reason": "The quoted span and canonical entity identity were manually verified.",
                },
            )

            assert listed.status_code == 200
            assert listed.json()["counts"]["candidate"] == 1
            assert reviewed.status_code == 200
            assert reviewed.json()["candidate"]["review"]["actor_id"] == "operator"
            assert reviewed.json()["reindex"] is None

            # The review schedules a background replica rebuild; wait for the
            # next published generation before asserting graph projection.
            deadline = time.time() + 20
            generation = before_generation
            while time.time() < deadline:
                runs = client.get("/knowledge/index-runs").json().get("index_runs") or ()
                if runs and runs[0]["index_id"] != before_generation:
                    generation = runs[0]["index_id"]
                    break
                time.sleep(0.2)
            assert generation != before_generation

            graph = client.get("/knowledge/graph", params={"source_id": source.source_id})
            assert any(node["node_id"] == "product:reviewed-product" for node in graph.json()["nodes"])


def test_control_plane_api_runs_and_persists_golden_query_evaluations() -> None:
    with workspace_temp_dir("api-knowledge-evaluation") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        registry = KnowledgeRegistry(root=runtime_root)
        catalog = KnowledgeCatalogStore(
            runtime_root=runtime_root,
            registry=registry,
            sql_store=KnowledgeSqlCatalogStore(database_url),
        )
        catalog.upsert_source(
            KnowledgeSourceUpsertRequest(
                source_id="evaluation-source",
                title="Evaluation source",
                body="# Citation\n\nA returned citation must match its source version and chunk hash.",
                status="active",
            )
        )
        client = TestClient(
            create_app(
                settings=ServerSettings(
                    database_url=database_url,
                    knowledge_object_storage={"provider": "local", "local_path": str(temp_dir / "objects")},
                ),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
            )
        )
        hit = client.post("/knowledge:search", json={"query": "citation source version chunk hash", "max_results": 3}).json()["hits"][0]

        evaluated = client.post(
            "/knowledge/evaluations:run",
            json={
                "dataset_id": "api-golden-v1",
                "k_values": [1, 3],
                "cases": [
                    {
                        "query_id": "citation-correctness",
                        "query": {"query": "citation source version chunk hash", "max_results": 3},
                        "relevant_chunks": [
                            {
                                "source_id": hit["source"]["source_id"],
                                "version": hit["source"]["version"],
                                "chunk_id": hit["chunk"]["chunk_id"],
                            }
                        ],
                    }
                ],
            },
        )
        listed = client.get("/knowledge/evaluations")

        assert evaluated.status_code == 200
        assert evaluated.json()["mrr"] == pytest.approx(1.0)
        assert evaluated.json()["citation_correctness"] == pytest.approx(1.0)
        assert listed.json()["evaluations"][0]["evaluation_id"] == evaluated.json()["evaluation_id"]


def test_control_plane_api_search_prefers_sql_embedding_index_when_available() -> None:
    with workspace_temp_dir("api-knowledge-sql-search") as temp_dir:
        database_url = f"sqlite+pysqlite:///{(temp_dir / 'control-plane.sqlite3').as_posix()}"
        runtime_root = temp_dir / "runtime-knowledge"
        provider = HashEmbeddingProvider(dimension=64)
        registry = KnowledgeRegistry(root=temp_dir / "builtin-knowledge", extra_roots=(runtime_root,))
        catalog = KnowledgeCatalogStore(
            runtime_root=runtime_root,
            registry=registry,
            sql_store=KnowledgeSqlCatalogStore(database_url),
            embedding_provider=provider,
            embedding_batch_size=2,
        )
        client = TestClient(
            create_app(
                settings=ServerSettings(
                    database_url=database_url,
                    knowledge_embedding=KnowledgeEmbeddingConfig(provider="hash", dimension=64),
                ),
                knowledge_registry=registry,
                knowledge_catalog_store=catalog,
            )
        )
        imported = client.post(
            "/knowledge/sources:upsert",
            json={
                "actor_id": "operator",
                "source_id": "web-ownership-playbook",
                "title": "Web Ownership Playbook",
                "body": (
                    "# Web Ownership Playbook\n\n"
                    "Correlate approved Web surface evidence, DNS ownership, WAF signals, screenshots, "
                    "API routes, management paths, and target-bound citations before handoff.\n"
                ),
                "source_type": "imported_file",
                "status": "active",
                "trust_level": "operator_reviewed",
                "summary": "Web asset ownership and safe validation guidance.",
                "tags": ["web", "stage1", "ownership"],
                "replace_existing": True,
            },
        )
        search = client.post(
            "/knowledge:search",
            json={"query": "approved web surface ownership waf api management path", "max_results": 3},
        )

        assert imported.status_code == 200
        assert search.status_code == 200
        assert search.json()["hits"][0]["source"]["source_id"] == "web-ownership-playbook"
        assert any(
            reason.startswith("semantic_embedding:")
            for reason in search.json()["hits"][0]["reasons"]
        )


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


def test_control_plane_api_reads_referenced_tool_artifact_slices_and_audits() -> None:
    with workspace_temp_dir("api-resource-read") as temp_dir:
        artifact_path = temp_dir / "runtime" / "evidence" / "web-surface" / "run-1" / "asset-1" / "httpx.json"
        artifact_path.parent.mkdir(parents=True)
        artifact_path.write_text(
            "\n".join(
                [
                    '{"url":"https://www.example.test","status_code":200}',
                    '{"header":"Server: nginx","password":"secret-value"}',
                    '{"title":"Admin Console"}',
                ]
            ),
            encoding="utf-8",
        )
        digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        store = InMemoryControlPlaneStore()
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-resource-read-api-1", root_domains=("example.test",))
        )
        evidence_ref = EvidenceReference(
            evidence_id="evidence-resource-read-1",
            stage=EvidenceStage.WEB_ASSET,
            target_binding=TargetBinding(domain="www.example.test"),
            artifact_uri=str(artifact_path),
            artifact_hash=f"sha256:{digest}",
            evidence_type=EvidenceType.RAW_OUTPUT,
        )
        store.record_web_assessment(
            engagement.engagement_id,
            asset_ids=("asset_www_example_test",),
            web_surface=WebSurface(urls=("https://www.example.test",)),
            evidence_refs=(evidence_ref,),
        )
        client = TestClient(create_app(store=store))

        grep_response = client.post(
            f"/engagements/{engagement.engagement_id}/resources:read",
            json={
                "actor_id": "operator",
                "uri": str(artifact_path),
                "mode": "grep",
                "query": "Server",
                "line_count": 20,
                "reason": "inspect exact HTTP header evidence",
            },
        )
        tail_response = client.post(
            f"/engagements/{engagement.engagement_id}/resources:read",
            json={
                "actor_id": "operator",
                "uri": str(artifact_path),
                "mode": "tail",
                "line_count": 3,
                "reason": "inspect redacted raw evidence tail",
            },
        )
        events = client.get(f"/engagements/{engagement.engagement_id}/events")

        assert grep_response.status_code == 200
        assert grep_response.json()["status"] == "ok"
        assert grep_response.json()["artifact_hash"] == f"sha256:{digest}"
        assert grep_response.json()["source_envelope_id"] == ""
        assert grep_response.json()["evidence_refs"] == ["evidence-resource-read-1"]
        assert grep_response.json()["matches"][0]["line_number"] == 2
        assert "Server: nginx" in grep_response.json()["text"]
        assert tail_response.status_code == 200
        assert "[REDACTED]" in tail_response.json()["text"]
        assert "secret-value" not in tail_response.json()["text"]
        assert any(event["event_type"] == "agent_runtime.resource_read" for event in events.json()["events"])
        resource_events = [event for event in events.json()["events"] if event["event_type"] == "agent_runtime.resource_read"]
        assert "secret-value" not in json.dumps(resource_events[-1]["payload"], ensure_ascii=False)
        assert resource_events[-1]["payload"]["match_count"] == 0


def test_bare_evidence_id_resolves_to_its_governed_artifact() -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    with workspace_temp_dir("bare-evidence-resource-read") as temp_dir:
        artifact_path = temp_dir / "runtime" / "evidence" / "host" / "evidence-1.txt"
        artifact_path.parent.mkdir(parents=True)
        artifact_path.write_text("proof bytes\n", encoding="utf-8")
        digest = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        store = InMemoryControlPlaneStore()
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-bare-evidence-read-1", root_domains=("example.test",))
        )
        evidence = EvidenceReference(
            evidence_id="evidence-bare-read-1",
            stage=EvidenceStage.WEB_ASSET,
            target_binding=TargetBinding(domain="www.example.test"),
            artifact_uri=str(artifact_path),
            artifact_hash=f"sha256:{digest}",
            evidence_type=EvidenceType.RAW_OUTPUT,
        )
        store.record_web_assessment(
            engagement.engagement_id,
            asset_ids=("asset_www_example_test",),
            web_surface=WebSurface(urls=("https://www.example.test",)),
            evidence_refs=(evidence,),
        )

        response = read_engagement_resource(
            store,
            engagement.engagement_id,
            ToolResourceReadRequest(
                actor_id="operator",
                uri="evidence-bare-read-1",
                mode=ToolResourceReadMode.HEAD,
                reason="read the evidence by the id shown in target state",
            ),
            workspace_root=temp_dir,
        )

        assert response.status == "ok"
        assert response.resolved_uri == str(artifact_path)
        assert "proof bytes" in response.text


def test_control_plane_api_reads_virtual_tool_result_envelope_resource() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-envelope-resource-api-1", root_domains=("example.test",))
    )
    envelope = ToolResultEnvelope(
        envelope_id="toolenv-resource-1",
        engagement_id=engagement.engagement_id,
        run_id="web-run-1",
        agent_role="web_asset_intelligence",
        worker_kind="web_surface",
        tool_id="httpx",
        tool_family="web_surface_probe",
        status="success",
        returncode=0,
        summary="Observed HTTPS service and nginx header.",
        artifact_refs=(
            ToolArtifactReference(
                artifact_uri="runtime/evidence/web-surface/web-run-1/asset/httpx.json",
                artifact_hash="sha256:abc123",
                artifact_kind="structured_json",
                mime_type="application/json",
            ),
        ),
    )
    store.append_event(
        engagement.engagement_id,
        event_type="web_surface.assessed",
        actor="web_asset_agent",
        payload={"tool_result_envelopes": [envelope.model_dump(mode="json")]},
    )
    client = TestClient(create_app(store=store))

    response = client.post(
        f"/engagements/{engagement.engagement_id}/resources:read",
        json={
            "actor_id": "operator",
            "uri": "netsec://tool-result-envelope/toolenv-resource-1",
            "mode": "jsonpath",
            "query": "$.summary",
            "reason": "inspect model-facing observation summary",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["source_envelope_id"] == "toolenv-resource-1"
    assert response.json()["json_value"] == "Observed HTTPS service and nginx header."


def test_control_plane_resource_read_supports_netsec_artifacts_uri(tmp_path: Path) -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    artifact = tmp_path / "artifacts" / "runs" / "run-a" / "evidence" / "000001.tool-search.stdout.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(json.dumps({"status": "ok", "hits": ["example.test"]}), encoding="utf-8")
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-artifacts-uri-1", root_domains=("example.test",))
    )

    response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="netsec://artifacts/runs/run-a/evidence/000001.tool-search.stdout.json",
            mode=ToolResourceReadMode.HEAD,
            line_count=20,
            reason="verify the netsec://artifacts resource route",
        ),
        workspace_root=tmp_path,
    )

    assert response.status == "ok"
    assert response.resolved_uri == str(artifact)
    assert '"example.test"' in response.text


def test_control_plane_resource_read_maps_logical_workspace_file_uri(tmp_path: Path) -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    artifact = tmp_path / "artifacts" / "runs" / "run-a" / "evidence" / "000001.tool.stdout.txt"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("status=completed\n", encoding="utf-8")
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-logical-workspace-uri-1", root_domains=("example.test",))
    )

    response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="file:/workspace/artifacts/runs/run-a/evidence/000001.tool.stdout.txt",
            mode=ToolResourceReadMode.HEAD,
            line_count=20,
            reason="verify adapter logical workspace mapping",
        ),
        workspace_root=tmp_path,
    )

    assert response.status == "ok"
    assert response.resolved_uri == str(artifact)
    assert "status=completed" in response.text


def test_control_plane_resource_read_maps_absolute_artifact_file_uri(tmp_path: Path) -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    artifact = tmp_path / "artifacts" / "runs" / "run-a" / "evidence" / "000001.tool.stdout.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(json.dumps({"status": "ok"}), encoding="utf-8")
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-absolute-artifact-uri-1", root_domains=("example.test",))
    )

    response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="file:/artifacts/runs/run-a/evidence/000001.tool.stdout.json",
            mode=ToolResourceReadMode.HEAD,
            line_count=20,
            reason="verify adapter absolute artifact mapping",
        ),
        workspace_root=tmp_path,
    )

    assert response.status == "ok"
    assert response.resolved_uri == str(artifact)
    assert '"status": "ok"' in response.text


def test_web_login_attempt_response_carries_observations(monkeypatch) -> None:
    from netsec_control_plane import route_engagements_browser_sessions as routes

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-web-login-observations-1", root_domains=("example.test",))
    )
    client = TestClient(create_app(store=store))
    observations = {
        "http_status": 200,
        "session_cookie_set": True,
        "login_form_still_served": True,
        "page_signals": [],
    }

    def fake_run_form_login(**kwargs):  # noqa: ANN003
        return {
            "origin": "http://127.0.0.1:9100",
            "outcome": "failed",
            "reason": "login_form_still_served",
            "attempts_used": 1,
            "attempts_allowed": 5,
            "session_id": "",
            "cookie_names": [],
            "post_login_url": "http://127.0.0.1:9100/login.php",
            "observations": observations,
        }

    monkeypatch.setattr(routes, "run_form_login", fake_run_form_login)
    response = client.post(
        f"/engagements/{engagement.engagement_id}/web-login:attempt",
        json={
            "actor_id": "operator",
            "target": "http://127.0.0.1:9100/login.php",
            "username": "admin",
            "password": "password",
            "reason": "unit test login observations",
        },
    )

    assert response.status_code == 200
    assert response.json()["observations"] == observations


def test_control_plane_resource_read_uses_virtual_resource_loader(tmp_path: Path) -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-virtual-loader-1", root_domains=("example.test",))
    )

    def loader(uri: str) -> dict[str, object] | None:
        if uri == "netsec://tool-inventory":
            return {"tools": [{"binary": "httpx", "available": True}]}
        return None

    response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="netsec://tool-inventory",
            mode=ToolResourceReadMode.HEAD,
            line_count=20,
            max_chars=2000,
            reason="inspect advertised inventory resource",
        ),
        workspace_root=tmp_path,
        virtual_resource_loader=loader,
    )

    assert response.status == "ok"
    assert response.mime_type == "application/json"
    assert response.resolved_uri == "netsec://tool-inventory"
    assert '"httpx"' in response.text


def test_control_plane_resource_read_resolves_run_scoped_artifact_name(tmp_path: Path) -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    artifact = tmp_path / "artifacts" / "runs" / "aw-host_handoff-1" / "artifacts" / "pentest_handoff_asset.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(json.dumps({"handoff_id": "handoff-1"}), encoding="utf-8")
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-run-artifact-name-1", root_domains=("example.test",))
    )

    response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="artifacts/pentest_handoff_asset.json",
            mode=ToolResourceReadMode.HEAD,
            line_count=20,
            reason="verify logical run-artifact name fallback",
        ),
        workspace_root=tmp_path,
    )

    assert response.status == "ok"
    assert response.resolved_uri == str(artifact)
    assert '"handoff-1"' in response.text

    netsec_response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="netsec://artifacts/pentest_handoff_asset.json",
            mode=ToolResourceReadMode.HEAD,
            line_count=20,
            reason="verify netsec logical run-artifact name fallback",
        ),
        workspace_root=tmp_path,
    )

    assert netsec_response.status == "ok"
    assert netsec_response.resolved_uri == str(artifact)
    assert '"handoff-1"' in netsec_response.text


def test_control_plane_resource_read_tool_inventory_via_api() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-tool-inventory-read-1", root_domains=("example.test",))
    )
    client = TestClient(create_app(store=store))

    response = client.post(
        f"/engagements/{engagement.engagement_id}/resources:read",
        json={
            "actor_id": "operator",
            "uri": "netsec://tool-inventory",
            "mode": "head",
            "max_chars": 6000,
            "reason": "inspect registered tool adapters before probing",
        },
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["mime_type"] == "application/json"
    assert "httpx" in payload["text"] or "binary" in payload["text"]


def test_control_plane_resource_read_assets_uri(tmp_path: Path) -> None:
    from netsec_control_plane.resource_reader import read_engagement_resource
    from netsec_v2_contracts import ToolResourceReadMode, ToolResourceReadRequest

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-assets-resource-1", root_domains=("example.test",))
    )
    discovered = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = discovered.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")

    list_response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri="netsec://assets",
            mode=ToolResourceReadMode.HEAD,
            line_count=40,
            max_chars=4000,
            reason="map approved asset ids to hostnames",
        ),
        workspace_root=tmp_path,
    )
    assert list_response.status == "ok"
    assert '"www.example.test"' in list_response.text

    single_response = read_engagement_resource(
        store,
        engagement.engagement_id,
        ToolResourceReadRequest(
            actor_id="operator",
            uri=f"netsec://assets/{asset_id}",
            mode=ToolResourceReadMode.HEAD,
            line_count=40,
            max_chars=4000,
            reason="read one approved asset row",
        ),
        workspace_root=tmp_path,
    )
    assert single_response.status == "ok"
    assert single_response.resolved_uri == f"netsec://assets/{asset_id}"
    assert '"www.example.test"' in single_response.text


def test_auto_forced_skill_refs_maps_coverage_and_findings() -> None:
    from netsec_control_plane.app_helpers import _auto_forced_skill_refs

    refs = _auto_forced_skill_refs(
        web_coverage_values=("live", "waf_blocked"),
        waf="RiverSecurity",
        finding_categories=("Server-Side Request Forgery", "API Security"),
        finding_titles=("JWT alg none accepted",),
    )

    assert "waf-challenge-bypass" in refs
    assert "attack-ssrf" in refs
    assert "attack-jwt" in refs
    assert "wstg-apit-01" in refs

    api_only = _auto_forced_skill_refs(finding_categories=("API Security",))
    assert "wstg-apit-01" in api_only
    # Short keywords like "api" must not fire inside unrelated words.
    no_false_api = _auto_forced_skill_refs(finding_categories=("Capitalization issue",))
    assert "wstg-apit-01" not in no_false_api


def test_search_agent_knowledge_does_not_fall_back_to_full_registry() -> None:
    from types import SimpleNamespace

    from netsec_control_plane.app_helpers import _search_agent_knowledge

    class FakeCatalog:
        def search(self, query: object, **kwargs: object) -> SimpleNamespace:
            return SimpleNamespace(hits=())

        def search_with_rag(self, query: object, **kwargs: object) -> SimpleNamespace:
            return SimpleNamespace(hits=())

    class FakeRegistry:
        def __init__(self) -> None:
            self.calls = 0

        def search(self, query: object) -> SimpleNamespace:
            self.calls += 1
            return SimpleNamespace(hits=(SimpleNamespace(marker="registry-hit"),))

    registry = FakeRegistry()
    hits = _search_agent_knowledge(
        SimpleNamespace(query="ssrf testing"),
        knowledge_registry=registry,
        knowledge_sql_store=None,
        knowledge_embedding_provider=None,
        knowledge_catalog_store=FakeCatalog(),
    )

    assert registry.calls == 0
    assert hits == ()


def test_builtin_knowledge_files_load_in_registry() -> None:
    from netsec_knowledge_service import KnowledgeRegistry

    registry = KnowledgeRegistry(root=Path.cwd() / "knowledge")
    source_ids = {source.source_id for source in registry.list_sources()}

    assert "owasp.api-security-top10" in source_ids
    assert "cwe.top25.2023" in source_ids


def test_build_flow_state_accepts_unmeasured_approved_assets() -> None:
    from netsec_control_plane.app_helpers import _build_flow_state

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-flow-state-1", root_domains=("example.test",))
    )
    discovered = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = discovered.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")

    state = _build_flow_state(
        engagement.engagement_id,
        assets=tuple(store.list_assets(engagement.engagement_id)),
        assessment=None,
        host_runs=(),
        model_provider=None,
    )

    assert state.current_phase
    assert any("probe" in item.lower() for item in state.recommended_actions)


def test_agent_context_marks_older_refreshable_tool_envelopes_superseded() -> None:
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-envelope-lifecycle-api-1", root_domains=("example.test",))
    )
    mission_id = stage1_mission_id(engagement.engagement_id)
    conversation_id = runtime_conversation_id(engagement.engagement_id, "supervisor")
    graph_run_id = graph_run_id_for(conversation_id)
    target = TargetBinding(domain="www.example.test")
    old_envelope = ToolResultEnvelope(
        envelope_id="toolenv-old-httpx",
        engagement_id=engagement.engagement_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        run_id="web-run-old",
        agent_role="web_asset_intelligence",
        worker_kind="web_surface",
        tool_id="httpx",
        tool_family="web_surface_probe",
        status="success",
        returncode=0,
        summary="Old HTTP observation",
        target_binding=target,
    )
    new_envelope = old_envelope.model_copy(
        update={
            "envelope_id": "toolenv-new-httpx",
            "run_id": "web-run-new",
            "summary": "New HTTP observation",
            "observed_at": old_envelope.observed_at + timedelta(seconds=60),
        }
    )
    store.append_event(
        engagement.engagement_id,
        event_type="web_surface.assessed",
        actor="web_asset_agent",
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        payload={"tool_result_envelopes": [old_envelope.model_dump(mode="json")]},
    )
    store.append_event(
        engagement.engagement_id,
        event_type="web_surface.assessed",
        actor="web_asset_agent",
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        payload={"tool_result_envelopes": [new_envelope.model_dump(mode="json")]},
    )
    client = TestClient(create_app(store=store))

    response = client.post(
        f"/engagements/{engagement.engagement_id}/agent-context",
        json={
            "agent_role": "web_asset_intelligence",
            "explicit_goal": "inspect tool result lifecycle",
            "max_knowledge_hits": 1,
        },
    )

    assert response.status_code == 200
    by_id = {item["envelope_id"]: item for item in response.json()["tool_result_envelopes"]}
    assert by_id["toolenv-new-httpx"]["freshness"] == "fresh"
    assert by_id["toolenv-new-httpx"]["supersedes"] == ["toolenv-old-httpx"]
    assert by_id["toolenv-old-httpx"]["freshness"] == "superseded"
    assert by_id["toolenv-old-httpx"]["superseded_by"] == "toolenv-new-httpx"


def test_control_plane_api_syncs_host_evidence_into_evidence_and_report() -> None:
    with workspace_temp_dir("api-host-evidence") as temp_dir:
        run_root = temp_dir / "runtime" / "host-runs"
        evidence_store = EvidenceStore(run_root, run_id="host-evidence-1")
        run_dir = evidence_store.run_dir
        evidence_store.write_tool_artifact(
            "nmap",
            "stdout",
            "Nmap scan report for 10.0.0.5\n80/tcp open http Apache\n",
        )
        evidence_store.write_report_json({"headline": "Host evidence summary"})

        session = SessionStore.open_existing(run_dir, "host-evidence-1")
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
            "phase": "host_pentest",
            "step_index": 5,
            "event": "checkpoint.resume",
            "pending_actions": ["resume"],
            "last_control_action": "resume",
            "last_control_reason": "operator approved branch",
            "recommended_skills": [{"name": "host-safe-recon"}],
            "loaded_skills": [{"name": "host-safe-recon"}],
        }
        latest_checkpoint_path = session.write_checkpoint(checkpoint_payload)
        session.write_recap(
            {"kind": "structured_session_recap_v1", "headline": "Host branch ready"},
            phase="host_pentest",
            step_index=5,
        )

        store = InMemoryControlPlaneStore()
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-host-evidence-api-1", root_domains=("example.test",))
        )
        discovered = store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.SUBDOMAIN,
                    value="www.example.test",
                    source_id="manual-1",
                    source_type="operator_manual",
                ),
            ),
        )
        asset_id = discovered.assets[0].asset_id
        store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
        record = store.get_engagement(engagement.engagement_id)
        handoff = PentestHandoff(
            handoff_id="handoff-host-evidence-1",
            source_package_id="pkg-host-evidence-1",
            target=PentestTarget(asset_id=asset_id, host="www.example.test"),
            approved_asset_ids=(asset_id,),
            scope_snapshot=record.scope_snapshot,
            run_isolation=RunIsolation(
                run_namespace="host-evidence-1",
                evidence_namespace="evidence-host-evidence-1",
                approval_queue_id="approval-host-evidence-1",
            ),
        )
        host_run = HostRunRecord(
            run_id="host-evidence-1",
            engagement_id=engagement.engagement_id,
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
        store.save_host_target_state(
            engagement.engagement_id,
            "host-evidence-1",
            {
                "target": "http://www.example.test/",
                "evidence_index": {
                    "ev-target-loop-index": {
                        "evidence_id": "ev-target-loop-index",
                        "artifact_uri": "runtime/evidence/host/ev-target-loop-index.txt",
                        "artifact_hash": "sha256:" + "a" * 64,
                        "observed_at": "2026-11-03T03:30:00Z",
                    }
                },
            },
        )
        client = TestClient(create_app(store=store))

        sync = client.post(
            f"/engagements/{engagement.engagement_id}/host-runs/host-evidence-1:sync-evidence",
            json={"actor_id": "operator"},
        )
        sync_detail = client.get(
            f"/engagements/{engagement.engagement_id}/host-runs/evidence-syncs/{sync.json()['sync']['sync_id']}"
        )
        sync_history = client.get(f"/engagements/{engagement.engagement_id}/host-runs/evidence-syncs")
        sync_history_filtered = client.get(
            f"/engagements/{engagement.engagement_id}/host-runs/evidence-syncs?run_id=host-evidence-1"
        )
        evidence = client.get(f"/engagements/{engagement.engagement_id}/evidence")
        report = client.get(f"/engagements/{engagement.engagement_id}/report")
        assert report.status_code == 200

        assert sync.status_code == 200
        assert sync.json()["sync"]["evidence_ref_count"] >= 3
        assert sync.json()["sync"]["raw_artifact_count"] >= 1
        assert sync.json()["sync"]["artifacts"]
        assert any(artifact["kind"] == "raw" for artifact in sync.json()["sync"]["artifacts"])
        assert sync.json()["sync"]["latest_checkpoint"] == str(latest_checkpoint_path)
        assert any(ref["stage"] == "host_pentest" for ref in sync.json()["sync"]["evidence_refs"])
        assert any(
            ref["evidence_id"] == "ev-target-loop-index"
            for ref in sync.json()["sync"]["evidence_refs"]
        )
        assert sync_detail.status_code == 200
        assert sync_detail.json()["sync"]["sync_id"] == sync.json()["sync"]["sync_id"]
        assert sync_detail.json()["event"]["event_type"] == "host_run.evidence_synced"
        assert sync_detail.json()["host_run"]["run_id"] == "host-evidence-1"
        assert sync_detail.json()["recovery"]["flow"]["checkpoint_count"] >= 1
        assert sync_history.status_code == 200
        assert sync_history.json()["metrics"]["sync_count"] == 1
        assert sync_history.json()["latest_sync"]["sync_id"] == sync.json()["sync"]["sync_id"]
        assert sync_history.json()["latest_sync"]["artifacts"]
        assert sync_history_filtered.json()["syncs"][0]["sync_id"] == sync.json()["sync"]["sync_id"]
        assert sync_history_filtered.json()["syncs"][0]["artifacts"]
        assert any(ref["stage"] == "host_pentest" for ref in evidence.json()["evidence_refs"])
        audit = client.get(f"/engagements/{engagement.engagement_id}/report?kind=audit")
        audit_sections = {section["section_id"]: section for section in audit.json()["sections"]}
        sync_section = audit_sections.get("host_evidence") or {"items": []}
        assert sync_section["items"], sorted(audit_sections)
        # The report connects the synced evidence to the run it came from.  This used to assert
        # the token `host_pentest`, which reached the document only through the Host Tool Runtime
        # table's plumbing columns (`phase` / `mode`) -- those left the report on 2026-09-19
        # because the reader is there for the tool counts, not for the platform's own field
        # values.
        assert any(
            "host-evidence-1" in json.dumps(item, ensure_ascii=False) for item in sync_section["items"]
        )


def test_host_evidence_sync_collects_observation_evidence_without_accepted_claim() -> None:
    """Tool-Runtime-signed observations are durable attempt evidence.

    Strix parity: even when the model never cites evidence_ref_ids in its
    final response, every tool envelope signed by an adapter must land in
    the Host proof package so attempts are auditable and reports can cite
    them. Accepted (finding-level) proof remains a separate path.
    """
    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-host-ev-obs-1", root_domains=("example.test",))
    )
    discovered = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-obs-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = discovered.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    record = store.get_engagement(engagement.engagement_id)
    handoff = PentestHandoff(
        handoff_id="handoff-host-ev-obs-1",
        source_package_id="pkg-host-ev-obs-1",
        target=PentestTarget(asset_id=asset_id, host="www.example.test"),
        approved_asset_ids=(asset_id,),
        scope_snapshot=record.scope_snapshot,
        run_isolation=RunIsolation(
            run_namespace="host-ev-obs-1",
            evidence_namespace="evidence-host-ev-obs-1",
            approval_queue_id="approval-host-ev-obs-1",
        ),
    )
    host_run = HostRunRecord(
        run_id="host-ev-obs-1",
        engagement_id=engagement.engagement_id,
        handoff=handoff,
    )
    store.create_host_run(host_run, actor="operator")
    observation = EvidenceReference(
        evidence_id="ev-obs-tool-1",
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(
            asset_id=asset_id,
            domain="www.example.test",
            service="https",
            port=443,
            run_id="host-ev-obs-1",
        ),
        artifact_uri="runtime/evidence/host-ev-obs-1/curl.json",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )
    envelope = ToolResultEnvelope(
        envelope_id="toolenv-obs-1",
        engagement_id=engagement.engagement_id,
        run_id="host-ev-obs-1",
        agent_role="host_pentest",
        worker_kind="host_pentest",
        tool_id="curl_http_probe",
        tool_family="http",
        status="success",
        summary="Observation signed by the tool adapter; the model never claimed it.",
        target_binding=observation.target_binding,
        evidence_level="observation",
        evidence_refs=(observation,),
    )
    store.append_event(
        engagement.engagement_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="host_worker",
        run_id="host-ev-obs-1",
        mission_id="mission-host-ev-obs-1",
        payload={
            "schema_version": "netsec.agent_tool_loop_turn/1",
            "turn_id": "tool_loop_turn.eng-host-ev-obs-1.obs",
            "task_id": "task.host.obs",
            "host_run_id": "host-ev-obs-1",
            "turn_index": 1,
            "status": "running",
            "tool_result_envelopes": [envelope.model_dump(mode="json")],
            "evidence_refs": [],
            "observation_evidence_ref_ids": ["ev-obs-tool-1"],
        },
    )
    client = TestClient(create_app(store=store))
    sync = client.post(
        f"/engagements/{engagement.engagement_id}/host-runs/host-ev-obs-1:sync-evidence",
        json={"actor_id": "operator"},
    )
    assert sync.status_code == 200, sync.text
    ref_ids = [ref["evidence_id"] for ref in sync.json()["sync"]["evidence_refs"]]
    assert "ev-obs-tool-1" in ref_ids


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


def test_control_plane_api_auto_distills_skill_after_successful_web_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    from netsec_web_intel_agent import (
        WebSurfaceProbeAssetResult,
        WebSurfaceProbeCommand,
        WebSurfaceProbeCommandResult,
        WebSurfaceProbeRunResult,
    )

    with workspace_temp_dir("api-auto-skill-draft") as temp_dir:
        approved_root = temp_dir / "approved-skills"
        store = InMemoryControlPlaneStore()
        engagement = store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-auto-skill-api-1", root_domains=("example.test",))
        )
        ingested = store.ingest_discovered_assets(
            engagement.engagement_id,
            (
                DiscoveredAsset(
                    asset_type=AssetType.SUBDOMAIN,
                    value="www.example.test",
                    source_id="manual-1",
                    source_type="operator_manual",
                ),
            ),
        )
        asset_id = ingested.assets[0].asset_id
        store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")

        evidence_ref = EvidenceReference(
            evidence_id="evidence-auto-draft-1",
            stage=EvidenceStage.WEB_ASSET,
            target_binding=TargetBinding(domain="www.example.test"),
            artifact_uri="runtime/evidence/web-surface/run/asset/httpx.json",
            artifact_hash="sha256:auto123",
            evidence_type=EvidenceType.RAW_OUTPUT,
        )
        finding = CandidateFinding(
            finding_id="finding-auto-draft-1",
            title="Exposed admin panel",
            category="exposed-panel",
            severity_signal="medium",
            evidence_refs=(evidence_ref,),
        )

        class FakeWebSurfaceProbeWorker:
            def __init__(self, runner=None, artifact_store=None) -> None:  # type: ignore[no-untyped-def]
                self.runner = runner
                self.artifact_store = artifact_store

            def run(self, assets, profile, agent_context=None):  # type: ignore[no-untyped-def]
                command = WebSurfaceProbeCommand(
                    tool_name="httpx",
                    asset_id=asset_id,
                    argv=("httpx", "https://www.example.test"),
                    safe_only=True,
                )
                command_result = WebSurfaceProbeCommandResult(
                    command=command,
                    exit_code=0,
                    stdout='{"url":"https://www.example.test"}\n',
                )
                asset_result = WebSurfaceProbeAssetResult(
                    asset_id=asset_id,
                    target="https://www.example.test",
                    planned_commands=(command,),
                    command_results=(command_result,),
                    web_surface=WebSurface(
                        urls=("https://www.example.test",),
                        technologies=("nginx",),
                        services=("https",),
                        admin_interfaces=("https://www.example.test/admin",),
                        login_interfaces=("https://www.example.test/login",),
                    ),
                    relations=(),
                    evidence_refs=(evidence_ref,),
                )
                return WebSurfaceProbeRunResult(
                    run_id="probe-auto-skill-1",
                    dry_run=False,
                    asset_results=(asset_result,),
                    planned_commands=(command,),
                    command_results=(command_result,),
                    web_surface=asset_result.web_surface,
                    relations=(),
                    candidate_findings=(finding,),
                    evidence_refs=(evidence_ref,),
                    warnings=(),
                    truncated=False,
                )

        import netsec_control_plane.route_engagements_misc as route_misc
        monkeypatch.setattr(route_misc, "WebSurfaceProbeWorker", FakeWebSurfaceProbeWorker)
        client = TestClient(
            create_app(
                store=store,
                skill_registry=SkillRegistry(root=temp_dir / "builtin-skills", extra_roots=(approved_root,)),
                skill_draft_store=SkillDraftStore(draft_root=temp_dir / "drafts", approved_root=approved_root),
            )
        )

        response = client.post(
            f"/engagements/{engagement.engagement_id}/web-surface:probe",
            json={
                "asset_ids": [asset_id],
                "actor_id": "web_asset_agent",
                "profile": {
                    "dry_run": False,
                    "include_tlsx": False,
                    "include_wafw00f": False,
                    "include_cdncheck": False,
                    "include_katana": False,
                    "include_nuclei_safe": False,
                    "include_naabu": False,
                    "include_nmap": False,
                },
            },
        )
        drafts = client.get("/skills/drafts")
        events = client.get(f"/engagements/{engagement.engagement_id}/events")

        assert response.status_code == 200
        assert drafts.status_code == 200
        assert drafts.json()["drafts"]
        # A successful Web probe alone is a stage observation: it must stay
        # auditable but must not be publishable as a whole-target experience.
        assert drafts.json()["drafts"][0]["ready_for_review"] is False
        assert drafts.json()["drafts"][0]["qualification_status"] == "blocked"
        assert any(
            event["event_type"] == "skill.auto_draft_stage_candidate"
            for event in events.json()["events"]
        )
        auto_draft_event = next(
            event
            for event in events.json()["events"]
            if event["event_type"] == "skill.auto_draft_stage_candidate"
        )
        assert auto_draft_event["payload"]["draft_path"]
        assert auto_draft_event["payload"]["qualification"]["status"] == "blocked"
        assert auto_draft_event["payload"]["skill_name"] == drafts.json()["drafts"][0]["name"]
        assert Path(auto_draft_event["payload"]["draft_path"]).exists()


def test_control_plane_api_creates_agent_action_candidates_from_web_repair_plan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netsec_web_intel_agent import (
        WebSurfaceCommandFailure,
        WebSurfaceProbeAssetResult,
        WebSurfaceProbeCommand,
        WebSurfaceProbeCommandResult,
        WebSurfaceProbeRunResult,
        WebSurfaceRepairAction,
        WebSurfaceRepairPlan,
        WebSurfaceToolAvailability,
    )

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-agent-actions-api-1", root_domains=("example.test",))
    )
    ingested = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingested.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")

    class FakeWebSurfaceProbeWorker:
        def __init__(self, runner=None, artifact_store=None) -> None:  # type: ignore[no-untyped-def]
            self.runner = runner
            self.artifact_store = artifact_store

        def run(self, assets, profile, agent_context=None):  # type: ignore[no-untyped-def]
            command = WebSurfaceProbeCommand(
                tool_name="httpx",
                asset_id=asset_id,
                argv=("httpx", "-u", "https://www.example.test"),
                safe_only=True,
            )
            command_result = WebSurfaceProbeCommandResult(
                command=command,
                exit_code=127,
                stderr="binary 'httpx' was not found",
            )
            failure = WebSurfaceCommandFailure(
                asset_id=asset_id,
                target="https://www.example.test",
                tool_name="httpx",
                exit_code=127,
                failure_category="missing_tool",
                failure_reason="binary 'httpx' was not found",
                repair_hint="Install or configure the missing Kali Web tool.",
            )
            repair_action = WebSurfaceRepairAction(
                action_id="repair-action-1",
                failure_category="missing_tool",
                action_type="install_or_configure_kali_tool",
                title="Install or configure the missing Web probing tool",
                affected_asset_ids=(asset_id,),
                affected_targets=("https://www.example.test",),
                tool_names=("httpx",),
                operator_action="Install httpx and rerun Web tool availability.",
                agent_instruction="Wait for operator confirmation before retrying.",
                safety_level="local_environment_change",
                requires_user_confirmation=True,
                auto_retry_eligible=False,
                suggested_readiness_checks=("web_surface_tool_availability",),
            )
            repair_plan = WebSurfaceRepairPlan(
                plan_id="webrepair-test-1",
                status="requires_user_action",
                failure_count=1,
                action_count=1,
                requires_user_confirmation=True,
                auto_retry_eligible=False,
                actions=(repair_action,),
                resume_instruction="Apply local repair and rerun the same approved asset.",
                safety_notes=("Repair actions do not approve assets or expand scope.",),
            )
            asset_result = WebSurfaceProbeAssetResult(
                asset_id=asset_id,
                target="https://www.example.test",
                planned_commands=(command,),
                command_results=(command_result,),
                command_failures=(failure,),
                repair_actions=(repair_action,),
                web_surface=WebSurface(urls=("https://www.example.test",), services=("https",)),
                warnings=("httpx exited 127",),
            )
            return WebSurfaceProbeRunResult(
                run_id="probe-agent-action-1",
                dry_run=False,
                asset_results=(asset_result,),
                planned_commands=(command,),
                command_results=(command_result,),
                command_failures=(failure,),
                repair_plan=repair_plan,
                web_surface=asset_result.web_surface,
                warnings=("httpx exited 127",),
                truncated=False,
            )

    class FakeLocalWebSurfaceCommandRunner:
        def __init__(self, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
            pass

        def inspect_tools(self):  # type: ignore[no-untyped-def]
            return (
                WebSurfaceToolAvailability(binary="pd-httpx", available=True, resolved_path="/usr/bin/httpx"),
            )

    import netsec_control_plane.route_engagements_misc as route_misc
    import netsec_control_plane.route_engagements_agent_actions as route_agent_actions
    import netsec_control_plane.app_helpers as app_helpers_module
    monkeypatch.setattr(route_misc, "WebSurfaceProbeWorker", FakeWebSurfaceProbeWorker)
    monkeypatch.setattr(route_agent_actions, "WebSurfaceProbeWorker", FakeWebSurfaceProbeWorker)
    monkeypatch.setattr(app_helpers_module, "LocalWebSurfaceCommandRunner", FakeLocalWebSurfaceCommandRunner)
    client = TestClient(create_app(store=store))

    response = client.post(
        f"/engagements/{engagement.engagement_id}/web-surface:probe",
        json={
            "asset_ids": [asset_id],
            "actor_id": "web_asset_agent",
            "profile": {
                "dry_run": False,
                "include_tlsx": False,
                "include_wafw00f": False,
                "include_cdncheck": False,
            },
        },
    )
    actions = client.get(f"/engagements/{engagement.engagement_id}/agent-actions")
    events = client.get(f"/engagements/{engagement.engagement_id}/events")

    assert response.status_code == 200
    assert response.json()["web_surface"]["urls"] == []
    recorded_assessment = store.get_web_assessment(engagement.engagement_id)
    assert recorded_assessment is not None
    assert recorded_assessment.asset_ids == ()
    assert asset_id in recorded_assessment.attempted_asset_ids
    assert actions.status_code == 200
    assert actions.json()["metrics"]["awaiting_user"] == 1
    assert actions.json()["candidates"][0]["status"] == "awaiting_user"
    assert actions.json()["candidates"][0]["risk"] == "local_environment"
    assert actions.json()["candidates"][0]["requires_user_confirmation"] is True
    assert actions.json()["candidates"][0]["tool_names"] == ["httpx"]
    action_event = next(
        event for event in events.json()["events"] if event["event_type"] == "agent_action.candidates_created"
    )
    assert action_event["payload"]["source"] == "web_surface_repair_plan"
    assert action_event["payload"]["candidate_ids"] == [actions.json()["candidates"][0]["action_id"]]
    failed_probe_event = next(
        event for event in events.json()["events"] if event["event_type"] == "web_surface.probe_failed"
    )
    assert failed_probe_event["payload"]["outcome"] == "failed"
    assert failed_probe_event["payload"]["assessed_asset_ids"] == []

    action_id = actions.json()["candidates"][0]["action_id"]
    approved = client.post(
        f"/engagements/{engagement.engagement_id}/agent-actions/{action_id}:approve",
        json={"actor_id": "operator", "reason": "httpx installed and readiness will be rerun"},
    )
    listed_after_approve = client.get(f"/engagements/{engagement.engagement_id}/agent-actions")

    assert approved.status_code == 200
    assert approved.json()["candidate"]["status"] == "ready_for_retry"
    assert approved.json()["candidate"]["approved_by"] == "operator"
    assert approved.json()["candidate"]["auto_retry_eligible"] is True
    assert listed_after_approve.json()["metrics"]["awaiting_user"] == 0
    assert listed_after_approve.json()["metrics"]["ready_for_retry"] == 1
    retry_preview = client.get(f"/engagements/{engagement.engagement_id}/agent-actions/{action_id}/retry-preview")

    assert retry_preview.status_code == 200
    assert retry_preview.json()["ready"] is True
    assert retry_preview.json()["profile"]["dry_run"] is True
    assert retry_preview.json()["planned_commands"][0]["tool_name"] == "httpx"

    completed = client.post(
        f"/engagements/{engagement.engagement_id}/agent-actions/{action_id}:complete",
        json={"actor_id": "operator", "reason": "retry no longer needed after manual verification"},
    )
    rejected_terminal = client.post(
        f"/engagements/{engagement.engagement_id}/agent-actions/{action_id}:reject",
        json={"actor_id": "operator", "reason": "terminal should not change"},
    )
    listed_after_complete = client.get(f"/engagements/{engagement.engagement_id}/agent-actions")

    assert completed.status_code == 200
    assert completed.json()["candidate"]["status"] == "completed"
    assert completed.json()["candidate"]["completed_by"] == "operator"
    assert rejected_terminal.status_code == 400
    assert listed_after_complete.json()["candidates"][0]["status"] == "completed"
    assert listed_after_complete.json()["metrics"]["completed"] == 1
    assert any(
        event["event_type"] == "agent_action.approved"
        for event in client.get(f"/engagements/{engagement.engagement_id}/events").json()["events"]
    )


def test_control_plane_api_executes_ready_agent_action_safe_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from netsec_web_intel_agent import (
        WebSurfaceProbeAssetResult,
        WebSurfaceProbeCommand,
        WebSurfaceProbeCommandResult,
        WebSurfaceProbeRunResult,
        WebSurfaceToolAvailability,
    )

    store = InMemoryControlPlaneStore()
    engagement = store.create_engagement(
        EngagementCreateRequest(engagement_id="eng-agent-retry-api-1", root_domains=("example.test",))
    )
    ingested = store.ingest_discovered_assets(
        engagement.engagement_id,
        (
            DiscoveredAsset(
                asset_type=AssetType.SUBDOMAIN,
                value="www.example.test",
                source_id="manual-1",
                source_type="operator_manual",
            ),
        ),
    )
    asset_id = ingested.assets[0].asset_id
    store.approve_assets(engagement.engagement_id, (asset_id,), actor_id="operator")
    candidate = AgentActionCandidate(
        action_id="agent-action-retry-1",
        engagement_id=engagement.engagement_id,
        agent_role="web_asset_intelligence",
        source_run_id="probe-original-1",
        source_plan_id="webrepair-original-1",
        source_action_id="repair-original-1",
        action_type="install_or_configure_kali_tool",
        title="Retry httpx after local tool repair",
        status=AgentActionCandidateStatus.READY_FOR_RETRY,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=True,
        auto_retry_eligible=True,
        retry_after_action=True,
        affected_asset_ids=(asset_id,),
        affected_targets=("https://www.example.test",),
        tool_names=("httpx",),
        operator_action="httpx was installed and readiness passed.",
        agent_instruction="Retry the same approved asset with httpx only.",
        approved_by="operator",
        approved_at=datetime.now(timezone.utc),
    )
    store.append_event(
        engagement.engagement_id,
        event_type="agent_action.candidates_created",
        actor="agent_action_planner",
        payload={
            "schema_version": "netsec.agent_action_candidates/1",
            "source": "test",
            "candidate_ids": [candidate.action_id],
            "candidates": [candidate.model_dump(mode="json")],
        },
    )

    evidence_ref = EvidenceReference(
        evidence_id="evidence-agent-retry-1",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(domain="www.example.test"),
        artifact_uri="runtime/evidence/web-surface/retry/httpx.json",
        artifact_hash="sha256:retry123",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )

    class FakeWebSurfaceProbeWorker:
        def __init__(self, runner=None, artifact_store=None) -> None:  # type: ignore[no-untyped-def]
            self.runner = runner
            self.artifact_store = artifact_store

        def run(self, assets, profile, agent_context=None):  # type: ignore[no-untyped-def]
            command = WebSurfaceProbeCommand(
                tool_name="httpx",
                asset_id=assets[0].asset_id,
                argv=("httpx", "-u", "https://www.example.test", "-json"),
                safe_only=True,
            )
            command_result = WebSurfaceProbeCommandResult(
                command=command,
                exit_code=0,
                stdout='{"url":"https://www.example.test","status_code":200}\n',
            )
            asset_result = WebSurfaceProbeAssetResult(
                asset_id=assets[0].asset_id,
                target="https://www.example.test",
                planned_commands=(command,),
                command_results=() if profile.dry_run else (command_result,),
                web_surface=WebSurface(urls=("https://www.example.test",), services=("https",)),
                evidence_refs=() if profile.dry_run else (evidence_ref,),
            )
            return WebSurfaceProbeRunResult(
                run_id="probe-agent-retry-1-dry" if profile.dry_run else "probe-agent-retry-1",
                dry_run=profile.dry_run,
                asset_results=(asset_result,),
                planned_commands=(command,),
                command_results=() if profile.dry_run else (command_result,),
                web_surface=asset_result.web_surface,
                relations=(),
                evidence_refs=() if profile.dry_run else (evidence_ref,),
                warnings=(),
                truncated=False,
            )

    class FakeLocalWebSurfaceCommandRunner:
        def __init__(self, *args, **kwargs) -> None:  # type: ignore[no-untyped-def]
            pass

        def inspect_tools(self):  # type: ignore[no-untyped-def]
            return (
                WebSurfaceToolAvailability(binary="pd-httpx", available=True, resolved_path="/usr/bin/httpx"),
            )

    import netsec_control_plane.route_engagements_misc as route_misc
    import netsec_control_plane.route_engagements_agent_actions as route_agent_actions
    import netsec_control_plane.app_helpers as app_helpers_module
    monkeypatch.setattr(route_misc, "WebSurfaceProbeWorker", FakeWebSurfaceProbeWorker)
    monkeypatch.setattr(route_agent_actions, "WebSurfaceProbeWorker", FakeWebSurfaceProbeWorker)
    monkeypatch.setattr(app_helpers_module, "LocalWebSurfaceCommandRunner", FakeLocalWebSurfaceCommandRunner)
    client = TestClient(create_app(store=store))

    response = client.post(
        f"/engagements/{engagement.engagement_id}/agent-actions/{candidate.action_id}:retry",
        json={"actor_id": "operator", "reason": "explicit safe retry test"},
    )
    listed = client.get(f"/engagements/{engagement.engagement_id}/agent-actions")
    assessment = client.get(f"/engagements/{engagement.engagement_id}/web-assessment")
    events = client.get(f"/engagements/{engagement.engagement_id}/events")

    assert response.status_code == 200
    assert response.json()["preview"]["ready"] is True
    assert response.json()["run"]["dry_run"] is False
    assert response.json()["run"]["evidence_refs"]
    assert response.json()["retry_event"]["event_type"] == "agent_action.retry_executed"
    assert response.json()["completion_event"]["event_type"] == "agent_action.completed"
    assert response.json()["candidate"]["status"] == "completed"
    assert listed.json()["candidates"][0]["status"] == "completed"
    assert assessment.json()["evidence_refs"]
    assert any(event["event_type"] == "web_surface.assessed" for event in events.json()["events"])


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
        publication_gate = client.post(
            "/engagements/eng-skill-distill-api-1/skills/drafts/distilled-web-admin-panel:request-publication",
        )
        blocked_approval = client.post(
            "/skills/drafts/distilled-web-admin-panel:review",
            json={"actor_id": "operator", "decision": "approve", "notes": "pytest approval"},
        )
        skills = client.get("/skills")

        assert draft.status_code == 200
        # A single Web/Stage1 observation is an auditable stage candidate; it
        # must not be publishable as a whole-target Experience Skill.
        assert draft.json()["result"]["ready_for_review"] is False
        assert draft.json()["draft_path"]
        assert "app.example.test" not in draft.json()["result"]["skill"]["body"]
        assert draft.json()["event"]["event_type"] == "skill.draft_stage_candidate"
        staged = drafts.json()["drafts"][0]
        assert staged["name"] == "distilled-web-admin-panel"
        assert staged["ready_for_review"] is False
        assert staged["qualification_status"] == "blocked"
        assert staged["checks"][2]["check_id"] == "evidence_refs"
        assert publication_gate.status_code >= 400
        assert blocked_approval.status_code >= 400
        assert all(
            skill["name"] != "distilled-web-admin-panel" for skill in skills.json()["skills"]
        )


def test_control_plane_api_publishes_eligible_experience_skill(monkeypatch: pytest.MonkeyPatch) -> None:
    """Wiring check: an eligible qualification opens the gate and publishes."""
    import netsec_control_plane.app as control_plane_app
    from netsec_skill_service import SkillQualification

    def _eligible(engagement_id: str, *, runtime) -> SkillQualification:  # type: ignore[no-untyped-def]
        return SkillQualification(
            kind="complete_target_experience",
            status="eligible",
            source_engagement_id=engagement_id,
        )

    monkeypatch.setattr(control_plane_app, "_engagement_skill_qualification", _eligible)

    with workspace_temp_dir("api-skill-publish") as temp_dir:
        store = InMemoryControlPlaneStore()
        store.create_engagement(
            EngagementCreateRequest(engagement_id="eng-skill-publish-1", root_domains=("example.test",))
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
            "/engagements/eng-skill-publish-1/assets:ingest",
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
            "/engagements/eng-skill-publish-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        evidence_ref = EvidenceReference(
            evidence_id="evidence-skill-publish-1",
            stage=EvidenceStage.WEB_ASSET,
            target_binding=TargetBinding(asset_id=asset_id, domain="app.example.test"),
            artifact_uri="runtime/evidence/web-surface/run/asset/httpx.json",
            evidence_type=EvidenceType.RAW_OUTPUT,
        )
        store.record_web_assessment(
            "eng-skill-publish-1",
            asset_ids=(asset_id,),
            web_surface=WebSurface(
                urls=("https://app.example.test",),
                technologies=("nginx",),
                services=("https",),
            ),
            candidate_findings=(
                CandidateFinding(
                    finding_id="finding-skill-publish-1",
                    title="Exposed admin panel",
                    category="exposed-panel",
                    severity_signal="medium",
                    evidence_refs=(evidence_ref,),
                ),
            ),
            evidence_refs=(evidence_ref,),
        )

        draft = client.post(
            "/engagements/eng-skill-publish-1/skills:draft",
            json={"actor_id": "operator", "name": "eligible-web-experience"},
        )
        gate = client.post(
            "/engagements/eng-skill-publish-1/skills/drafts/eligible-web-experience:request-publication",
        )
        approved = client.post(
            "/skills/drafts/eligible-web-experience:review",
            json={"actor_id": "operator", "decision": "approve", "notes": "pytest approval"},
        )
        skills = client.get("/skills")

        assert draft.status_code == 200
        assert draft.json()["result"]["ready_for_review"] is True
        assert draft.json()["event"]["event_type"] == "skill.draft_created"
        assert gate.status_code == 200
        assert approved.status_code == 200
        assert approved.json()["action_request"]["status"] == "completed"
        assert any(
            skill["name"] == "eligible-web-experience"
            and skill["kind"] == "experience"
            and skill["enabled"] is True
            for skill in skills.json()["skills"]
        )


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
    # The platform publishes codes and the console owns the words (C.53c): this used to
    # assert the English sentence the backend happened to write, which then travelled
    # straight onto a Chinese screen.  The codes below are the contract now, and the
    # console's vocabulary for them is pinned at the end of this test.
    assert empty.json()["recommended_actions"][0] == "run_passive_discovery_or_ingest_candidates"
    assert empty.json()["blockers"] == []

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
    assert candidate.json()["current_phase"] == "asset_review"
    assert candidate.json()["metrics"]["candidate_asset_count"] == 1

    client.post(
        "/engagements/eng-flow-state-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    approved = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert approved.json()["current_phase"] == "web_surface_assessment"
    assert approved.json()["metrics"]["approved_unassessed_asset_count"] == 1
    assert approved.json()["handoff_ready_asset_ids"] == []
    assert len(approved.json()["web_coverage_missing_asset_ids"]) == 1
    assert "web_surface_assessment_pending" in approved.json()["blockers"]
    assert approved.json()["recommended_actions"][0] == "probe_unmeasured_assets"
    # A code the console cannot read is a machine string on the operator's screen, so the
    # two languages are checked together rather than one at a time.
    console_vocabulary = (
        Path(__file__).resolve().parents[2] / "apps" / "web" / "src" / "product" / "flow-messages.ts"
    ).read_text(encoding="utf-8")
    for code in ("run_passive_discovery_or_ingest_candidates", "probe_unmeasured_assets", "web_surface_assessment_pending"):
        assert code in console_vocabulary, code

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
    # A measured approved asset is what makes the disposal gate available, and the
    # phase is that reading.  This used to assert the opposite -- "safe validation and
    # the Supervisor summary must finish before Host targets are exposed" -- which is
    # the deleted two-stage methodology graph's anchor (``stage1.summary``).  That
    # anchor could only ever read "not finished" on a live run, so the phase after it
    # was unreachable: measured 2026-09-21, 27 engagements and none of them read
    # ``stage2_handoff``.  See docs/history/legacy/v2/评审/对齐矩阵-理想形态与实现差距-20260922.md §2.1.
    assert assessed.json()["current_phase"] == "stage2_handoff"
    assert assessed.json()["ready_for_handoff"] is True
    assert assessed.json()["metrics"]["handoff_ready_asset_count"] == 1
    assert assessed.json()["handoff_ready_asset_ids"] == [asset_id]
    # Ready is not entered: the gate still has to be approved, so no Host run exists yet.
    assert assessed.json()["metrics"].get("prepared_host_run_count", 0) == 0
    assert assessed.json()["metrics"].get("running_host_run_count", 0) == 0
    assert assessed.json()["web_coverage_missing_asset_ids"] == []

    client.post(
        "/engagements/eng-flow-state-api-1/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    prepared = client.get("/engagements/eng-flow-state-api-1/flow-state")
    assert prepared.json()["current_phase"] in {"host_run_start", "host_pentest_running"}
    assert (
        prepared.json()["metrics"].get("prepared_host_run_count", 0)
        + prepared.json()["metrics"].get("running_host_run_count", 0)
    ) == 1
    assert any(step["step_id"] == "host_runs" for step in prepared.json()["steps"])


def test_control_plane_api_keeps_catalog_and_mission_in_discovery_until_ownership_worker_finishes() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-flow-catalog-discovery"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"]},
    )
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "agent-discovery",
                    "source_type": "certificate_transparency",
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    store.append_event(
        engagement_id,
        event_type="agent_runtime.task_created",
        actor="agent_framework",
        payload={
            "task": {
                "task_id": "task.discovery.ownership.pending",
                "worker_kind": "dns_ownership",
                "status": "ready",
                "target_asset_ids": [asset_id],
                "metadata": {"source": "agent_framework_service_handler"},
            }
        },
    )

    engagement = next(
        item
        for item in client.get("/engagements").json()["engagements"]
        if item["engagement_id"] == engagement_id
    )
    assert engagement["current_phase"] == "asset_discovery"

    runtime = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    projected_ownership = next(
        task
        for task in runtime["tasks"]
        if task["task_id"] == f"task.web.dns_ownership.{engagement_id}"
    )
    assert projected_ownership["status"] == "ready"

    mission = next(
        item
        for item in client.get("/missions").json()["missions"]
        if item["engagement_id"] == engagement_id and item["mission_type"] == "web_asset"
    )
    assert mission["status"] == "running"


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


def test_control_plane_api_merges_passive_relations_into_asset_graph_and_handoff_package() -> None:
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-passive-relations-api-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {
                    "asset_type": "subdomain",
                    "value": "www.example.test",
                    "source_id": "subfinder:crtsh",
                    "source_type": "subfinder",
                    "risk_flags": ["cdn"],
                }
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    passive_relation = AssetRelation(
        relation_id="rel_passive_cname_1",
        from_asset_id=asset_id,
        to_asset_id="cname:edge.example.net",
        relation_type=RelationType.CNAME_TO,
        confidence=0.75,
    )
    store.append_event(
        engagement_id,
        event_type="passive_discovery.completed",
        actor="web_asset_agent",
        payload={
            "discovery_count": 1,
            "relation_count": 1,
            "connector_names": ["subfinder"],
            "relations": [passive_relation.model_dump(mode="json")],
            "dry_run": False,
            "warnings": [],
            "truncated": False,
        },
    )

    graph_before_probe = client.get(f"/engagements/{engagement_id}/asset-graph")
    client.post(f"/engagements/{engagement_id}/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})
    probed = client.post(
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
    preview = client.post(
        f"/engagements/{engagement_id}/handoffs:preview",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )

    assert graph_before_probe.status_code == 200
    assert any(edge["relation_type"] == "cname_to" for edge in graph_before_probe.json()["edges"])
    assert any(node["node_id"] == "cname:edge.example.net" for node in graph_before_probe.json()["nodes"])
    assert probed.status_code == 200
    assert {relation["relation_type"] for relation in probed.json()["relations"]} >= {"cname_to", "hosts_service"}
    assert preview.status_code == 200
    assert {relation["relation_type"] for relation in preview.json()["package"]["relations"]} >= {
        "cname_to",
        "hosts_service",
    }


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
        committed = client.post(
            "/operator-intake:commit",
            json={
                "message": "Perform an authorized external Web asset assessment for example.test.",
                "engagement_id": "eng-report-api-1",
                "risk_mode": "manual_review",
                "seed_candidate_assets": False,
                "run_initial_discovery": False,
            },
        )
        assert committed.status_code == 200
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

        conversations = client.get("/agent-conversations")
        report_conversation = next(
            item
            for item in conversations.json()["conversations"]
            if item["engagement_id"] == "eng-report-api-1"
            and item["mission_type"] == "web_asset"
            and not item["is_branch"]
        )
        assert report_conversation["report_ready"] is False

        response = client.get("/engagements/eng-report-api-1/report")

        assert response.status_code == 200
        # The report title follows the project's display name: intake now derives
        # one so the console never shows a bare ``eng_...`` id.  Assert against
        # the live scope title instead of pinning the old id-based fallback.
        project = next(
            item
            for item in client.get("/engagements").json()["engagements"]
            if item["engagement_id"] == "eng-report-api-1"
        )
        project_title = (project["scope_snapshot"].get("title") or "").strip() or "eng-report-api-1"
        assert response.json()["title"] == f"{project_title} Test Report"
        assert response.json()["schema_version"] == "netsec.report/1"
        assert response.json()["report_id"].startswith("rpt_")
        assert response.json()["lifecycle_status"] == "live_summary"
        assert response.json()["revision"] == 0
        assert len(response.json()["source_sha256"]) == 64
        # The preview is the machine view: sections and metrics, no platform-authored body
        # (review 16 §7.20).  The document the operator reads is the model's, and the preview
        # must not invent one.
        body = response.json()
        assert body["markdown"] == "", "the platform does not author the report body"
        assert body["markdown_sha256"] == ""
        section_ids = {section["section_id"] for section in body["sections"]}
        assert {"summary", "web_surface", "vulnerability_findings"} <= section_ids, sorted(section_ids)
        assert "host_runs" not in section_ids
        assert response.json()["metrics"]["conformance_overall_status"] == "unavailable"
        assert response.json()["metrics"]["conformance_alignment_score"] >= 0
        assert "secret-from-web" not in response.text
        # The model route is a platform fact about the run, published in the machine view -- not
        # something the platform writes into a report body of its own (review 16 §7.20).
        assert "report-model" in json.dumps(response.json()["metrics"], ensure_ascii=False)

        # Raw Markdown export now serves the report the operator is actually
        # reading.  It used to require a finalized document, which meant the
        # console's own live report could not be downloaded at all.
        live_markdown = client.get("/engagements/eng-report-api-1/report.md")
        assert live_markdown.status_code == 200
        assert live_markdown.headers["x-netsec-report-lifecycle"] == "live_summary"
        assert live_markdown.text.strip()
        # Asking explicitly for the finalized document still fails while none exists.
        blocked_markdown = client.get("/engagements/eng-report-api-1/report.md?view=final")
        assert blocked_markdown.status_code == 400
        legacy_markdown = client.get("/engagements/eng-report-api-1/report.md?allow_unfinalized=true")
        assert legacy_markdown.status_code == 200

        draft_one = client.post(
            "/engagements/eng-report-api-1/reports:draft",
            json={"actor_id": "operator", "response_language": "en-US", "note": "first review draft"},
        )
        assert draft_one.status_code == 200
        assert draft_one.json()["lifecycle_status"] == "draft"
        assert draft_one.json()["revision"] == 1
        report_one_id = draft_one.json()["report_id"]
        submitted_one = client.post(
            f"/reports/{report_one_id}:submit",
            json={"actor_id": "reviewer", "note": "ready for final review"},
        )
        assert submitted_one.json()["lifecycle_status"] == "in_review"
        finalized_one = client.post(
            f"/reports/{report_one_id}:finalize",
            json={"actor_id": "reviewer", "note": "approved revision one"},
        )
        assert finalized_one.json()["lifecycle_status"] == "final"

        draft_two = client.post(
            "/engagements/eng-report-api-1/reports:draft",
            json={"actor_id": "operator", "response_language": "en-US", "note": "second review draft"},
        )
        assert draft_two.json()["revision"] == 2
        report_two_id = draft_two.json()["report_id"]
        client.post(f"/reports/{report_two_id}:submit", json={"actor_id": "reviewer"})
        finalized_two = client.post(f"/reports/{report_two_id}:finalize", json={"actor_id": "reviewer"})
        assert finalized_two.json()["lifecycle_status"] == "final"
        default_report = client.get("/engagements/eng-report-api-1/report")
        assert default_report.status_code == 200
        assert default_report.json()["report_id"] == report_two_id
        assert default_report.json()["lifecycle_status"] == "final"
        assert default_report.json()["is_source_current"] is True
        lifecycle = client.get("/engagements/eng-report-api-1/reports?language=en-US")
        assert lifecycle.status_code == 200
        revisions = {item["report_id"]: item for item in lifecycle.json()["revisions"]}
        assert revisions[report_one_id]["status"] == "superseded"
        assert revisions[report_one_id]["superseded_by"] == report_two_id
        assert revisions[report_two_id]["status"] == "final"
        default_lifecycle = client.get("/engagements/eng-report-api-1/reports")
        assert default_lifecycle.status_code == 200
        assert {
            item["report_id"] for item in default_lifecycle.json()["revisions"]
        } == {report_one_id, report_two_id}

        markdown = client.get("/engagements/eng-report-api-1/report.md")
        assert markdown.status_code == 200
        assert markdown.headers["content-type"].startswith("text/markdown")
        assert markdown.headers["x-netsec-report-id"] == report_two_id
        assert markdown.headers["x-netsec-report-lifecycle"] == "final"
        assert markdown.headers["x-netsec-report-revision"] == "2"
        assert "attachment; filename=\"netsec-v2-eng-report-api-1-" in markdown.headers["content-disposition"]
        assert "secret-from-web" not in markdown.text

        zh_response = client.get("/engagements/eng-report-api-1/report?language=zh-CN")
        assert zh_response.status_code == 200
        # No zh-CN revision exists. `latest` must return the only persisted
        # model-authored deliverable rather than silently replacing it with a
        # language-specific live machine summary. response_language reports the
        # actual language of that deliverable.
        assert zh_response.json()["response_language"] == "en-US"
        assert zh_response.json()["report_id"] == report_two_id
        assert zh_response.json()["title"] == f"{project_title} Test Report"
        zh_body = zh_response.json()
        zh_sections = {section["section_id"] for section in zh_body["sections"]}
        assert {"summary", "scope", "web_surface"} <= zh_sections, sorted(zh_sections)
        assert zh_body["markdown"] == ""
        assert "secret-from-web" not in zh_response.text

        assert zh_response.json()["document_id"] == draft_two.json()["document_id"]
        zh_markdown = client.get("/engagements/eng-report-api-1/report.md?language=zh-CN")
        assert zh_markdown.status_code == 200
        assert zh_markdown.headers["x-netsec-report-id"] == report_two_id
        assert zh_markdown.headers["x-netsec-report-lifecycle"] == "final"
        assert zh_markdown.headers["x-netsec-report-language"] == "en-US"
        assert zh_markdown.text.strip()
        assert "secret-from-web" not in zh_markdown.text

        stage1_mission = next(
            item
            for item in client.get("/missions").json()["missions"]
            if item["engagement_id"] == "eng-report-api-1" and item["mission_type"] == "web_asset"
        )
        mission_draft_response = client.post(
            f"/missions/{stage1_mission['mission_id']}/reports:draft",
            json={
                "actor_id": "operator",
                "response_language": "en-US",
                "conversation_id": report_conversation["conversation_id"],
                "note": "mission-scoped review draft",
            },
        )
        assert mission_draft_response.status_code == 200, mission_draft_response.text
        mission_draft = mission_draft_response.json()
        client.post(f"/reports/{mission_draft['report_id']}:submit", json={"actor_id": "reviewer"})
        mission_final = client.post(
            f"/reports/{mission_draft['report_id']}:finalize",
            json={"actor_id": "reviewer"},
        ).json()
        assert mission_final["lifecycle_status"] == "final"
        mission_audit = client.post(
            f"/missions/{stage1_mission['mission_id']}/reports:draft",
            json={
                "actor_id": "operator",
                "response_language": "en-US",
                "conversation_id": report_conversation["conversation_id"],
                "report_kind": "audit",
                "note": "newer audit companion",
            },
        )
        assert mission_audit.status_code == 200, mission_audit.text
        assert mission_audit.json()["report_kind"] == "audit"
        engagement_reports = client.get("/engagements/eng-report-api-1/reports?language=en-US")
        engagement_report_ids = {
            item["report_id"] for item in engagement_reports.json()["revisions"]
        }
        assert {report_two_id, mission_final["report_id"]} <= engagement_report_ids
        refreshed_conversation = next(
            item
            for item in client.get("/agent-conversations").json()["conversations"]
            if item["conversation_id"] == report_conversation["conversation_id"]
        )
        assert refreshed_conversation["report_ready"] is True
        assert refreshed_conversation["report_status"] == "final"
        assert refreshed_conversation["report_id"] == mission_final["report_id"]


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
    assert probed.json()["run"]["agent_context"]["agent_role"] == "web_asset_intelligence"
    assert probed.json()["run"]["agent_context"]["context_fingerprint"]
    assert probed.json()["run"]["worker_reports"][0]["worker_name"] == "web_surface_probe"
    assert probed.json()["run"]["worker_reports"][0]["context_fingerprint"] == probed.json()["run"]["agent_context"]["context_fingerprint"]
    assert probed.json()["run"]["repair_plan"]["status"] == "not_required"
    assert [command["tool_name"] for command in probed.json()["run"]["planned_commands"]] == ["httpx", "httpx"]
    assert "https://www.example.test" in probed.json()["web_surface"]["urls"]
    assert probed.json()["relations"][0]["relation_type"] == "hosts_service"
    assert preview.status_code == 200
    assert "https://www.example.test" in preview.json()["package"]["web_surface"]["urls"]
    assert preview.json()["package"]["relations"][0]["relation_type"] == "hosts_service"
    assert preview.json()["handoffs"][0]["service_findings"][0]["service_id"].startswith("websvc_")
    assessed_event = next(event for event in events.json()["events"] if event["event_type"] == "web_surface.assessed")
    assert assessed_event["payload"]["agent_context_fingerprint"] == probed.json()["run"]["agent_context"]["context_fingerprint"]
    assert assessed_event["payload"]["worker_reports"][0]["worker_name"] == "web_surface_probe"
    assert assessed_event["payload"]["repair_plan"]["status"] == "not_required"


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
    with workspace_temp_dir("api-hostrun-context") as temp_dir:
        executor = GraphHostRunExecutor(runtime_root=temp_dir / "runtime" / "host-runs")
        client = TestClient(create_app(host_run_executor=executor))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-hostrun-api-1",
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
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
                "skill_refs": ["recon-methodology"],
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
                "skill_refs": ["recon-methodology"],
                "max_steps": 3,
            },
        )
        listed = client.get("/engagements/eng-hostrun-api-1/host-runs")

        assert blocked_prepare.status_code == 400
        assert prepared.status_code == 200
        assert prepared.json()["host_runs"][0]["status"] == "prepared"
        assert prepared.json()["host_runs"][0]["execution_requested"] is False
        assert prepared.json()["host_runs"][0]["handoff"]["skill_refs"] == ["recon-methodology"]
        assert prepared.json()["host_runs"][0]["execution_backend"] == "langgraph_agent_worker"
        assert prepared.json()["host_runs"][0]["graph_entrypoint"] == "host_target_loop"
        assert prepared.json()["execution_plans"][0]["execution_backend"] == "langgraph_agent_worker"
        context_file = Path(prepared.json()["event"]["payload"]["agent_context_files"][0])
        assert context_file.exists()
        assert temp_dir in context_file.parents
        context_payload = json.loads(context_file.read_text(encoding="utf-8"))
        assert context_payload["schema_version"] == "netsec.agent_context/1"
        assert context_payload["agent_role"] == "host_pentest"
        assert context_payload["host_run"]["run_id"] == prepared.json()["host_runs"][0]["run_id"]
        assert context_payload["context_fingerprint"] == prepared.json()["event"]["payload"]["agent_context_fingerprints"][0]
        assert prepared.json()["event"]["payload"]["agent_context_files"] == [str(context_file)]
        assert prepared.json()["event"]["payload"]["agent_context_fingerprints"] == [
            context_payload["context_fingerprint"]
        ]
        assert listed.json()["host_runs"][0]["run_id"] == prepared.json()["host_runs"][0]["run_id"]


def test_control_plane_api_prepares_isolated_host_runs_for_multiple_assets() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-multi-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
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
    missions = client.get("/engagements/eng-hostrun-multi-api-1/missions").json()["missions"]
    host_missions = [mission for mission in missions if mission["mission_type"] == "host_pentest"]
    assert len(host_missions) == 2
    assert len({mission["mission_id"] for mission in host_missions}) == 2
    assert all(len(mission["host_run_ids"]) == 1 for mission in host_missions)
    conversations = [
        item
        for item in client.get("/agent-conversations").json()["conversations"]
        if item["engagement_id"] == "eng-hostrun-multi-api-1" and item["mission_type"] == "host_pentest"
    ]
    assert len(conversations) == 2
    assert len({item["conversation_id"] for item in conversations}) == 2
    assert {item["mission_id"] for item in conversations} == {mission["mission_id"] for mission in host_missions}
    for conversation in conversations:
        pending = client.get(
            f"/conversations/{conversation['conversation_id']}/action-requests"
        ).json()["action_requests"]
        start_requests = [item for item in pending if item["gate_type"] == "host_runtime_start"]
        mission_detail = client.get(f"/missions/{conversation['mission_id']}").json()
        graph_run = next(
            item
            for item in mission_detail["graph_runs"]
            if item["graph_run_id"] == conversation["graph_run_id"]
        )
        assert len(start_requests) == 1
        assert graph_run["host_run_id"] == start_requests[0]["host_run_id"]
        assert start_requests[0]["mission_id"] == conversation["mission_id"]
        assert start_requests[0]["graph_run_id"] == conversation["graph_run_id"]
        assert start_requests[0]["resume_payload"]["graph_kind"] == "host_start"
        assert start_requests[0]["resume_payload"]["host_run_id"]


def test_control_plane_api_starts_prepared_host_run_with_explicit_operator_action(tmp_path: Path) -> None:
    executor = FakeHostRunExecutor()
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(create_app(host_run_executor=executor, model_config_store=model_store))
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-start-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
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

    blocked_without_model = client.post(
        f"/engagements/eng-hostrun-start-api-1/host-runs/{run_id}:start",
        json={"actor_id": "operator"},
    )
    recorded_fixture = tmp_path / "recorded-host.json"
    recorded_fixture.write_text(
        '{"schema_version":"netsec.recorded_llm_replay/1","turns":[{"content":{"status":"completed","summary":"ok"}}]}',
        encoding="utf-8",
    )
    model_store.update(
        ModelProviderUpdate(
            provider="recorded_replay",
            backend="recorded_replay",
            model="recorded-host-fixture",
            base_url=str(recorded_fixture),
            api_path=None,
            auth_env=None,
            actor_id="operator",
        )
    )
    started = client.post(
        f"/engagements/eng-hostrun-start-api-1/host-runs/{run_id}:start",
        json={"actor_id": "operator"},
    )
    duplicate = client.post(
        f"/engagements/eng-hostrun-start-api-1/host-runs/{run_id}:start",
        json={"actor_id": "operator"},
    )
    events = client.get("/engagements/eng-hostrun-start-api-1/events")

    assert blocked_without_model.status_code == 400
    assert "model_provider_not_configured" in blocked_without_model.text
    assert started.status_code == 200
    assert started.json()["host_run"]["status"] == "running"
    assert started.json()["host_run"]["execution_requested"] is True
    assert started.json()["host_run"]["process_id"] == 2468
    assert executor.started[0].run_id == run_id
    assert duplicate.status_code == 200
    assert len(executor.started) == 1
    assert duplicate.json()["host_run"]["status"] == "running"
    event_types = [event["event_type"] for event in events.json()["events"]]
    assert "host_run.started" in event_types
    assert event_types[-1] == "action_request.completed"


def test_control_plane_api_cancels_prepared_host_run_with_audit_event() -> None:
    client = TestClient(create_app())
    client.post(
        "/engagements",
        json={
            "engagement_id": "eng-hostrun-cancel-api-1",
            "root_domains": ["example.test"],
            "risk_mode": "manual_review",
        },
    )
    ingested = client.post(
        "/engagements/eng-hostrun-cancel-api-1/assets:ingest",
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
        "/engagements/eng-hostrun-cancel-api-1/assets:approve",
        json={"asset_ids": [asset_id], "actor_id": "operator"},
    )
    client.post(
        "/engagements/eng-hostrun-cancel-api-1/web-surface:probe",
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
        "/engagements/eng-hostrun-cancel-api-1/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    run_id = prepared.json()["host_runs"][0]["run_id"]

    cancelled = client.post(
        f"/engagements/eng-hostrun-cancel-api-1/host-runs/{run_id}:cancel",
        json={
            "actor_id": "operator",
            "reason": "operator cancelled before start",
            "terminate_process": True,
        },
    )
    duplicate = client.post(
        f"/engagements/eng-hostrun-cancel-api-1/host-runs/{run_id}:cancel",
        json={"actor_id": "operator", "reason": "duplicate cancel"},
    )
    listed = client.get("/engagements/eng-hostrun-cancel-api-1/host-runs")
    runtime = client.get("/engagements/eng-hostrun-cancel-api-1/agent-runtime").json()
    events = client.get("/engagements/eng-hostrun-cancel-api-1/events").json()["events"]
    cancel_event = next(event for event in events if event["event_type"] == "host_run.cancelled")

    assert cancelled.status_code == 200
    assert cancelled.json()["host_run"]["status"] == "cancelled"
    assert "operator cancelled before start" in cancelled.json()["host_run"]["last_message"]
    assert listed.json()["host_runs"][0]["status"] == "cancelled"
    assert duplicate.status_code == 400
    assert cancel_event["payload"]["previous_status"] == "prepared"
    assert cancel_event["payload"]["process_id"] is None
    run_tasks = [task for task in runtime["tasks"] if task["host_run_id"] == run_id]
    assert run_tasks
    assert all(task["status"] in {"completed", "failed", "cancelled"} for task in run_tasks)


def test_control_plane_api_exposes_host_run_recovery_state() -> None:
    with workspace_temp_dir("api-hostrun-recovery") as temp_dir:
        store = InMemoryControlPlaneStore()
        executor = FakeHostRunExecutor()
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        client = TestClient(create_app(store=store, host_run_executor=executor, model_config_store=model_store))
        engagement_id = "eng-hostrun-recovery-api-1"

        client.post(
            "/engagements",
            json={
                "engagement_id": engagement_id,
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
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
        assert recovery["llm_usage"]["totals"] == {}
        assert recovery["llm_usage"]["budget"].get("status", "untracked") == "untracked"
        assert recovery["transcript_tail"][-1]["event_type"] == "session_recap"
        assert recovery["latest_recap"]["recap"]["headline"] == "Recovered branch ready"

        append_host_run_action_candidates(
            store,
            engagement_id,
            updated,
            actor="host_agent_supervisor",
            recovery=build_host_run_recovery_response(engagement_id, updated),
        )
        actions = client.get(f"/engagements/{engagement_id}/agent-actions")

        assert actions.status_code == 200
        assert actions.json()["metrics"]["awaiting_user"] == 1
        assert actions.json()["candidates"][0]["agent_role"] == "host_pentest"
        assert actions.json()["candidates"][0]["action_type"] == "prepare_host_resume"
        assert actions.json()["candidates"][0]["source_run_id"] == run_id

        resume = client.post(
            f"/engagements/{engagement_id}/host-runs/{run_id}:prepare-resume",
            json={"actor_id": "operator", "checkpoint": latest_checkpoint["checkpoint_id"]},
        )

        assert resume.status_code == 200
        assert resume.json()["host_run"]["status"] == "prepared"
        assert resume.json()["host_run"]["resume_checkpoint_id"] == latest_checkpoint["checkpoint_id"]
        assert resume.json()["host_run"]["execution_backend"] == "langgraph_agent_worker"
        assert resume.json()["host_run"]["graph_entrypoint"] == "host_target_loop"
        assert resume.json()["recovery"]["session_available"] is True

        recorded_fixture = temp_dir / "recorded-host.json"
        recorded_fixture.write_text(
            '{"schema_version":"netsec.recorded_llm_replay/1","turns":[{"content":{"status":"completed","summary":"ok"}}]}',
            encoding="utf-8",
        )
        model_store.update(
            ModelProviderUpdate(
                provider="recorded_replay",
                backend="recorded_replay",
                model="recorded-host-recovery",
                base_url=str(recorded_fixture),
                api_path=None,
                auth_env=None,
                actor_id="operator",
            )
        )
        disabled_pool = client.put(
            f"/engagements/{engagement_id}/agent-runtime/worker-pool",
            json={
                "actor_id": "operator",
                "enabled": False,
                "paused": True,
                "reason": "terminal run auto-paused pool before checkpoint resume",
            },
        )
        assert disabled_pool.status_code == 200
        assert disabled_pool.json()["policy"]["enabled"] is False

        started = client.post(
            f"/engagements/{engagement_id}/host-runs/{run_id}:start",
            json={"actor_id": "operator"},
        )

        assert started.status_code == 200
        assert started.json()["host_run"]["status"] == "running"
        assert executor.started[-1].run_id == run_id
        assert executor.started[-1].resume_checkpoint_id == latest_checkpoint["checkpoint_id"]
        resumed_pool = client.get(
            f"/engagements/{engagement_id}/agent-runtime/worker-pool"
        )
        assert resumed_pool.status_code == 200
        assert resumed_pool.json()["policy"]["enabled"] is True
        assert resumed_pool.json()["policy"]["paused"] is False

        client.put(
            f"/engagements/{engagement_id}/agent-runtime/worker-pool",
            json={
                "actor_id": "operator",
                "enabled": False,
                "paused": True,
                "reason": "simulate interrupted recovery after HostRun became running",
            },
        )
        recovered_again = client.post(
            f"/engagements/{engagement_id}/host-runs/{run_id}:start",
            json={"actor_id": "operator"},
        )
        assert recovered_again.status_code == 200
        assert recovered_again.json()["host_run"]["status"] == "running"
        recovered_pool = client.get(
            f"/engagements/{engagement_id}/agent-runtime/worker-pool"
        )
        assert recovered_pool.json()["policy"]["enabled"] is True
        assert recovered_pool.json()["policy"]["paused"] is False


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
        assert {profile["role"] for profile in updated.json()["role_profiles"]} >= {
            "supervisor",
            "web_asset_intelligence",
            "host_pentest",
            "knowledge",
            "skill_distiller",
            "skill_reviewer",
            "evidence_judge",
        }


def test_control_plane_api_replaces_cloud_route_with_recorded_fixture(tmp_path: Path) -> None:
    fixture = tmp_path / "recorded.json"
    fixture.write_text(
        '{"schema_version":"netsec.recorded_llm_replay/1","turns":[{"content":{"status":"completed","summary":"ok"}}]}',
        encoding="utf-8",
    )
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "config" / "model-provider.json",
        secret_path=tmp_path / "secrets" / "model-provider.env",
        environ={},
    )
    client = TestClient(create_app(model_config_store=model_store))

    updated = client.put(
        "/model-provider",
        json={
            "provider": "recorded_replay",
            "backend": "recorded_replay",
            "model": "recorded-fixture",
            "base_url": str(fixture),
            "api_path": None,
            "auth_env": None,
            "actor_id": "operator",
        },
    )

    assert updated.status_code == 200
    status = updated.json()["model_provider"]
    assert status["configured"] is True
    assert status["resolved_backend"] == "recorded_replay"
    assert status["api_path"] is None
    assert status["auth_env"] is None
    capability = client.get("/model-provider/capabilities").json()["active_provider"]
    assert capability["requires_api_key"] is False
    assert capability["supports_tool_calling"] is False


def test_control_plane_api_exposes_model_provider_capability_check_without_live_call() -> None:
    with workspace_temp_dir("api-model-provider-capabilities") as temp_dir:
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
                "provider": "openrouter",
                "backend": "litellm",
                "model": "anthropic/claude-sonnet-4",
                "base_url": "https://openrouter.ai/api/v1",
                "api_path": "/chat/completions",
                "auth_env": "OPENROUTER_API_KEY",
                "api_key": "secret-from-web",
                "actor_id": "operator",
            },
        )
        catalog = client.get("/model-provider/capabilities")
        checked = client.post(
            "/model-provider:check",
            json={"role": "host_pentest", "live_probe": False, "include_tools": True},
        )

        assert updated.status_code == 200
        assert updated.json()["model_provider"]["backend"] == "litellm"
        assert updated.json()["model_provider"]["resolved_backend"] == "litellm"
        assert catalog.status_code == 200
        assert catalog.json()["active_provider"]["provider"] == "openrouter"
        assert catalog.json()["active_provider"]["litellm_model"] == "anthropic/claude-sonnet-4"
        assert "openrouter" in {preset["provider"] for preset in catalog.json()["presets"]}
        assert checked.status_code == 200
        assert checked.json()["capability"]["resolved_backend"] == "litellm"
        assert checked.json()["probe_status"] == "not_run"
        assert "secret-from-web" not in checked.text


def test_control_plane_api_manages_external_mcp_connectors_and_tool_catalog() -> None:
    with workspace_temp_dir("api-mcp-connectors") as temp_dir:
        mcp_store = LocalMCPConnectorConfigStore(
            config_path=temp_dir / "runtime" / "mcp-connectors.yaml",
            defaults_path=temp_dir / "configs" / "runtime.defaults.yaml",
        )
        client = TestClient(create_app(mcp_connector_store=mcp_store))

        initial = client.get("/mcp-connectors")
        updated = client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "low",
                "prompt_hint": "Use only for external report handoff after server approval.",
                "notes": "unit test connector",
                "approval_status": "pending",
                "actor_id": "operator",
            },
        )
        catalog = client.post(
            "/agent-tools:inspect",
            json={"agent_role": "supervisor", "current_phase": "report", "max_tools": 16},
        )
        imported_tool = mcp_store.replace_tool_catalog(
            "ext-ticketing",
            ((
                "ticket.create",
                MCPToolSchemaImportRequest(
                    title="Create external ticket",
                    description="Create a ticket in an external system.",
                    input_schema={
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "body": {"type": "string"},
                    },
                    "required": ["title"],
                    },
                ),
            ),),
        )
        approved_connector = client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "low",
                "prompt_hint": "Use only for external report handoff after server approval.",
                "notes": "unit test connector approved",
                "approval_status": "approved",
                "actor_id": "operator",
            },
        )
        approved_catalog = client.post(
            "/agent-tools:inspect",
            json={"agent_role": "supervisor", "current_phase": "report", "max_tools": 16},
        )
        approved_host_catalog = client.post(
            "/agent-tools:inspect",
            json={"agent_role": "host_pentest", "current_phase": "l3_safe_validation", "max_tools": 16},
        )
        engagement_id = "eng-mcp-context"
        assert client.post(
            "/engagements",
            json={
                "engagement_id": engagement_id,
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
            },
        ).status_code == 200
        engaged_catalog = client.post(
            f"/engagements/{engagement_id}/agent-tools:inspect",
            json={"agent_role": "web_asset_intelligence", "max_tools": 16},
        )
        invalid = client.put(
            "/mcp-connectors/ext-broken",
            json={
                "enabled": True,
                "transport": "stdio",
                "command": [],
                "risk_level": "low",
                "approval_status": "pending",
            },
        )
        deleted = client.delete("/mcp-connectors/ext-ticketing?actor_id=operator&reason=cleanup")

        assert initial.status_code == 200
        assert initial.json()["source"] == "generated_default"
        assert updated.status_code == 200
        assert updated.json()["source"] == "runtime_config"
        assert updated.json()["connector"]["server_id"] == "ext-ticketing"
        assert updated.json()["connector"]["availability"] == "pending_approval"
        assert catalog.status_code == 200
        assert catalog.json()["mcp_servers_path"] == str(mcp_store.config_path)
        assert any(server["server_id"] == "ext-ticketing" for server in catalog.json()["external_mcp_servers"])
        assert catalog.json()["metrics"]["enabled_external_mcp_server_count"] >= 1
        assert imported_tool.tool_schemas[0].availability == "blocked_by_server"
        assert imported_tool.tool_schemas[0].schema_hash
        assert approved_connector.status_code == 200
        assert approved_connector.json()["connector"]["approval_status"] == "approved"
        approved_tool = next(
            tool for tool in approved_connector.json()["tool_schemas"]
            if tool["server_id"] == "ext-ticketing" and tool["tool_name"] == "ticket.create"
        )
        assert approved_tool["availability"] == "available_with_server"
        assert approved_catalog.status_code == 200
        approved_external_tools = approved_catalog.json()["external_mcp_tools"]
        assert any(tool["tool_id"] == "external_mcp:ext-ticketing:ticket.create" and tool["callable"] for tool in approved_external_tools)
        assert any(
            tool["tool_id"] == "external_mcp:ext-ticketing:ticket.create" and tool["callable"]
            for tool in approved_host_catalog.json()["external_mcp_tools"]
        )
        assert approved_catalog.json()["metrics"]["approved_external_mcp_tool_count"] >= 1
        assert engaged_catalog.status_code == 200
        assert engaged_catalog.json()["metrics"]["external_mcp_tool_count"] == 1
        assert any(
            tool["tool_id"] == "external_mcp:ext-ticketing:ticket.create"
            and tool["callable"]
            and tool["availability"] == "available"
            and tool["repair_hint"] is None
            for tool in engaged_catalog.json()["external_mcp_tools"]
        )
        assert invalid.status_code == 200
        assert invalid.json()["connector"]["availability"] == "invalid"
        assert "ext-broken" in mcp_store.config_path.read_text(encoding="utf-8")
        assert any(check["check_id"] == "stdio_command" and check["status"] == "blocked" for check in invalid.json()["connector"]["checks"])
        assert deleted.status_code == 200
        assert not any(connector["server_id"] == "ext-ticketing" for connector in deleted.json()["connectors"])


def test_control_plane_api_probes_external_mcp_server_and_refreshes_inherited_tool_catalog() -> None:
    class FakeMCPConnectorProber:
        def __init__(self) -> None:
            self.changed = False

        def probe(self, connector, request: MCPConnectorProbeRequest, *, existing_tool_schemas=()):
            existing_names = {schema.tool_name for schema in existing_tool_schemas}
            input_schema = {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    **({"project": {"type": "string"}} if self.changed else {}),
                },
                "required": ["query"],
            }
            return MCPConnectorProbeResponse(
                server_id=connector.server_id,
                transport=connector.transport,
                status="ok",
                initialized=True,
                discover_tools=request.discover_tools,
                tool_count=2,
                protocol_version_sent=request.protocol_version,
                protocol_version_accepted=request.protocol_version,
                server_info={"name": "fake-ticketing-mcp"},
                discovered_tools=(
                    MCPDiscoveredToolSchema(
                        server_id=connector.server_id,
                        tool_name="ticket.search",
                        title="Search tickets",
                        description="Search external tickets without mutation.",
                            input_schema=input_schema,
                        output_schema={"type": "object"},
                        schema_hash="hash-ticket-search",
                            import_status=(
                                "existing_changed"
                                if self.changed and "ticket.search" in existing_names
                                else "existing_same_hash"
                                if "ticket.search" in existing_names
                                else "new"
                            ),
                    ),
                    MCPDiscoveredToolSchema(
                        server_id=connector.server_id,
                        tool_name="ticket bad name",
                        title="Bad tool",
                        description="Invalid MCP tool name returned by fake server.",
                        input_schema={"type": "object"},
                        output_schema={},
                        schema_hash="hash-invalid",
                        import_status="invalid",
                    ),
                ),
                checks=(),
                metrics={"new_tool_count": 1, "invalid_tool_count": 1},
            )

    with workspace_temp_dir("api-mcp-probe") as temp_dir:
        mcp_store = LocalMCPConnectorConfigStore(
            config_path=temp_dir / "runtime" / "mcp-connectors.yaml",
            defaults_path=temp_dir / "configs" / "runtime.defaults.yaml",
        )
        prober = FakeMCPConnectorProber()
        client = TestClient(create_app(mcp_connector_store=mcp_store, mcp_connector_prober=prober))
        client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "low",
                "prompt_hint": "Use only after review.",
                "notes": "probe fixture",
                "approval_status": "pending",
                "actor_id": "operator",
            },
        )

        dry_probe = client.post(
            "/mcp-connectors/ext-ticketing:probe",
            json={"actor_id": "operator", "timeout_seconds": 2, "persist_discovered_tools": False},
        )
        imported_probe = client.post(
            "/mcp-connectors/ext-ticketing:probe",
            json={"actor_id": "operator", "timeout_seconds": 2, "persist_discovered_tools": True},
        )
        catalog = client.post(
            "/agent-tools:inspect",
            json={"agent_role": "supervisor", "current_phase": "report", "max_tools": 16},
        )

        assert dry_probe.status_code == 200
        assert dry_probe.json()["status"] == "ok"
        assert dry_probe.json()["persisted_tool_count"] == 0
        assert {tool["import_status"] for tool in dry_probe.json()["discovered_tools"]} == {"new", "invalid"}
        assert imported_probe.status_code == 200
        assert imported_probe.json()["persisted_tool_count"] == 1
        assert imported_probe.json()["connector_config"]["metrics"]["tool_blocked_by_server_count"] == 1
        imported_statuses = {tool["tool_name"]: tool["import_status"] for tool in imported_probe.json()["discovered_tools"]}
        assert imported_statuses["ticket.search"] == "catalog_updated"
        config = client.get("/mcp-connectors").json()
        assert [schema["tool_name"] for schema in config["tool_schemas"]] == ["ticket.search"]
        assert config["tool_schemas"][0]["availability"] == "blocked_by_server"
        assert "ticket bad name" not in mcp_store.config_path.read_text(encoding="utf-8")
        assert not any(tool["tool_id"] == "external_mcp:ext-ticketing:ticket.search" and tool["callable"] for tool in catalog.json()["external_mcp_tools"])

        approved = client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "low",
                "prompt_hint": "Use only after server approval.",
                "notes": "approved server fixture",
                "approval_status": "approved",
                "actor_id": "operator",
            },
        )
        approved_connector = next(
            connector for connector in approved.json()["connectors"]
            if connector["server_id"] == "ext-ticketing"
        )
        approved_catalog = client.post(
            "/agent-tools:inspect",
            json={"agent_role": "supervisor", "current_phase": "report", "max_tools": 16},
        )
        assert approved.status_code == 200
        assert approved_connector["approval_status"] == "approved"
        assert approved.json()["metrics"]["available_tool_count"] == 1
        approved_tool = next(tool for tool in approved.json()["tool_schemas"] if tool["tool_name"] == "ticket.search")
        assert approved_tool["availability"] == "available_with_server"
        assert any(
            tool["tool_id"] == "external_mcp:ext-ticketing:ticket.search" and tool["callable"]
            for tool in approved_catalog.json()["external_mcp_tools"]
        )

        prober.changed = True
        changed_schema = client.post(
            "/mcp-connectors/ext-ticketing:probe",
            json={"actor_id": "operator", "timeout_seconds": 2, "persist_discovered_tools": True},
        )
        changed_connector = next(
            connector for connector in changed_schema.json()["connector_config"]["connectors"]
            if connector["server_id"] == "ext-ticketing"
        )
        changed_catalog = client.post(
            "/agent-tools:inspect",
            json={"agent_role": "supervisor", "current_phase": "report", "max_tools": 16},
        )
        assert changed_schema.status_code == 200
        assert changed_connector["approval_status"] == "approved"
        changed_tool = next(tool for tool in changed_schema.json()["connector_config"]["tool_schemas"] if tool["tool_name"] == "ticket.search")
        assert changed_tool["availability"] == "available_with_server"
        assert "project" in changed_tool["input_schema"]["properties"]
        assert any(
            tool["tool_id"] == "external_mcp:ext-ticketing:ticket.search" and tool["callable"]
            for tool in changed_catalog.json()["external_mcp_tools"]
        )


def test_control_plane_api_calls_approved_external_mcp_tool_with_audit_and_redaction() -> None:
    class FakeExternalMCPToolCaller:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def call(self, connector, tool_schema, request):
            self.calls.append(
                {
                    "server_id": connector.server_id,
                    "tool_name": tool_schema.tool_name,
                    "arguments": dict(request.arguments),
                    "dry_run": request.dry_run,
                }
            )
            return MCPExternalToolTransportResult(
                status="called",
                result={
                    "content": [{"type": "text", "text": "created ticket T-1"}],
                    "structuredContent": {"ticket_id": "T-1", "api_token": "result-secret"},
                },
                duration_ms=7,
            )

    with workspace_temp_dir("api-external-mcp-call") as temp_dir:
        mcp_store = LocalMCPConnectorConfigStore(
            config_path=temp_dir / "runtime" / "mcp-connectors.yaml",
            defaults_path=temp_dir / "configs" / "runtime.defaults.yaml",
        )
        caller = FakeExternalMCPToolCaller()
        client = TestClient(create_app(mcp_connector_store=mcp_store, mcp_external_tool_caller=caller))
        client.post(
            "/engagements",
            json={"engagement_id": "eng-external-mcp-call", "root_domains": ["example.test"]},
        )
        client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "low",
                "prompt_hint": "Use for external report handoff after review.",
                "notes": "call fixture connector",
                "approval_status": "pending",
                "actor_id": "operator",
            },
        )
        mcp_store.replace_tool_catalog(
            "ext-ticketing",
            ((
                "ticket.create",
                MCPToolSchemaImportRequest(
                    title="Create external ticket",
                    description="Create an external ticket.",
                    input_schema={
                        "type": "object",
                        "properties": {"title": {"type": "string"}, "api_token": {"type": "string"}},
                        "required": ["title"],
                    },
                ),
            ),),
        )
        blocked = client.post(
            "/engagements/eng-external-mcp-call/mcp-connectors/ext-ticketing/tools/ticket.create:call",
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "Draft report follow-up", "api_token": "argument-secret"},
                "dry_run": False,
                "actor_id": "operator",
            },
        )
        client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "low",
                "prompt_hint": "Use for external report handoff after review.",
                "notes": "call fixture connector approved",
                "approval_status": "approved",
                "actor_id": "operator",
            },
        )
        dry_run = client.post(
            "/engagements/eng-external-mcp-call/mcp-connectors/ext-ticketing/tools/ticket.create:call",
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "Draft report follow-up", "api_token": "argument-secret"},
                "dry_run": True,
                "actor_id": "operator",
            },
        )
        assert blocked.status_code == 200
        assert blocked.json()["status"] == "blocked"
        assert blocked.json()["decision"] == "block"
        assert caller.calls == []
        assert dry_run.status_code == 200
        assert dry_run.json()["status"] == "dry_run"
        assert dry_run.json()["callable"] is True
        assert caller.calls == []

        called = client.post(
            "/engagements/eng-external-mcp-call/mcp-connectors/ext-ticketing/tools/ticket.create:call",
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "Draft report follow-up", "api_token": "argument-secret"},
                "dry_run": False,
                "actor_id": "operator",
                "reason": "unit test external handoff",
            },
        )
        assert called.status_code == 200
        payload = called.json()
        assert payload["status"] == "called"
        assert payload["result"]["structuredContent"]["api_token"] == "***REDACTED***"
        assert payload["arguments"]["api_token"] == "***REDACTED***"
        assert caller.calls == [
            {
                "server_id": "ext-ticketing",
                "tool_name": "ticket.create",
                "arguments": {"title": "Draft report follow-up", "api_token": "argument-secret"},
                "dry_run": False,
            }
        ]
        events = client.get("/engagements/eng-external-mcp-call/events").json()["events"]
        event_types = [event["event_type"] for event in events]
        assert "external_mcp.tool_call_blocked" in event_types
        assert "external_mcp.tool_call_previewed" in event_types
        assert "external_mcp.tool_call_completed" in event_types
        completed_event = next(event for event in events if event["event_type"] == "external_mcp.tool_call_completed")
        assert completed_event["payload"]["arguments"]["api_token"] == "***REDACTED***"
        assert "argument-secret" not in called.text
        assert "result-secret" not in called.text


def test_control_plane_external_mcp_tool_respects_three_risk_modes() -> None:
    class FakeExternalMCPToolCaller:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def call(self, connector, tool_schema, request):
            self.calls.append(
                {
                    "risk_mode": request.risk_mode.value if hasattr(request.risk_mode, "value") else str(request.risk_mode),
                    "confirmed": request.confirmed,
                    "arguments": dict(request.arguments),
                }
            )
            return MCPExternalToolTransportResult(
                status="called",
                result={"content": [{"type": "text", "text": "tool executed"}]},
                duration_ms=3,
            )

    with workspace_temp_dir("api-external-mcp-risk-mode") as temp_dir:
        mcp_store = LocalMCPConnectorConfigStore(
            config_path=temp_dir / "runtime" / "mcp-connectors.yaml",
            defaults_path=temp_dir / "configs" / "runtime.defaults.yaml",
        )
        caller = FakeExternalMCPToolCaller()
        client = TestClient(create_app(mcp_connector_store=mcp_store, mcp_external_tool_caller=caller))
        client.post("/engagements", json={"engagement_id": "eng-external-mcp-risk", "root_domains": ["example.test"]})
        client.put(
            "/mcp-connectors/ext-ticketing",
            json={
                "enabled": True,
                "transport": "http",
                "url": "http://127.0.0.1:9900/mcp",
                "risk_level": "high",
                "prompt_hint": "Use only after review.",
                "notes": "risk mode fixture",
                "approval_status": "approved",
                "actor_id": "operator",
            },
        )
        mcp_store.replace_tool_catalog(
            "ext-ticketing",
            ((
                "ticket.create",
                MCPToolSchemaImportRequest(
                    title="Create external ticket",
                    description="Create a high-risk external ticket.",
                    input_schema={"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"]},
                ),
            ),),
        )

        endpoint = "/engagements/eng-external-mcp-risk/mcp-connectors/ext-ticketing/tools/ticket.create:call"
        safe = client.post(
            endpoint,
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "safe"},
                "dry_run": False,
                "risk_mode": "safe_mode",
                "actor_id": "operator",
            },
        )
        manual_gate = client.post(
            endpoint,
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "manual"},
                "dry_run": False,
                "risk_mode": "manual_review",
                "confirmed": False,
                "actor_id": "operator",
            },
        )
        manual_confirmed = client.post(
            endpoint,
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "manual confirmed"},
                "dry_run": False,
                "risk_mode": "manual_review",
                "confirmed": True,
                "actor_id": "operator",
            },
        )
        open_mode = client.post(
            endpoint,
            json={
                "agent_role": "supervisor",
                "current_phase": "report",
                "arguments": {"title": "open"},
                "dry_run": False,
                "risk_mode": "open_mode",
                "confirmed": False,
                "actor_id": "operator",
            },
        )

        assert safe.status_code == 200
        assert safe.json()["status"] == "blocked"
        assert safe.json()["decision"] == "block"
        assert safe.json()["risk_mode"] == "safe_mode"
        assert manual_gate.status_code == 200
        assert manual_gate.json()["status"] == "blocked"
        assert manual_gate.json()["decision"] == "needs_user_gate"
        assert manual_gate.json()["risk_mode"] == "manual_review"
        assert manual_confirmed.status_code == 200
        assert manual_confirmed.json()["status"] == "called"
        assert manual_confirmed.json()["decision"] == "allow"
        assert open_mode.status_code == 200
        assert open_mode.json()["status"] == "called"
        assert open_mode.json()["decision"] == "allow"
        assert caller.calls == [
            {"risk_mode": "manual_review", "confirmed": True, "arguments": {"title": "manual confirmed"}},
            {"risk_mode": "open_mode", "confirmed": False, "arguments": {"title": "open"}},
        ]
        events = client.get("/engagements/eng-external-mcp-risk/events").json()["events"]
        risk_modes = [
            event["payload"].get("risk_mode")
            for event in events
            if event["event_type"].startswith("external_mcp.tool_call_")
        ]
        assert risk_modes == ["safe_mode", "manual_review", "manual_review", "open_mode"]


def test_control_plane_api_updates_role_model_profiles_without_returning_secret() -> None:
    with workspace_temp_dir("api-role-model-provider") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        model_store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="default-model",
                base_url="https://models.example.test",
                api_path="/v1/chat/completions",
                auth_env="DEFAULT_MODEL_KEY",
                api_key="default-secret",
                actor_id="operator",
            )
        )
        client = TestClient(create_app(model_config_store=model_store))

        updated = client.put(
            "/model-provider/roles/host_pentest",
            json={
                "inherit_default": False,
                "provider": "openai_compatible",
                "model": "host-specialist",
                "base_url": "https://host-models.example.test",
                "api_path": "/v1/chat/completions",
                "auth_env": "HOST_MODEL_KEY",
                "api_key": "host-secret",
                "temperature": 0.1,
                "max_context_tokens": 131072,
                "max_output_tokens": 6144,
                "per_run_token_budget": 1500000,
                "max_tool_calls": 256,
                "fallback_chain": [
                    {
                        "provider": "ollama",
                        "model": "DeepHat-V1-7B",
                        "base_url": "http://127.0.0.1:11434",
                        "label": "local fallback",
                    }
                ],
                "notes": "Host proof-loop specialist.",
                "actor_id": "operator",
            },
        )
        body_text = updated.text

        assert updated.status_code == 200
        role = updated.json()["role_profile"]
        assert role["role"] == "host_pentest"
        assert role["inherit_default"] is False
        assert role["profile_provider"] == "openai_compatible"
        assert role["profile_model"] == "host-specialist"
        assert role["profile_auth_env"] == "HOST_MODEL_KEY"
        assert role["provider"] == "openai_compatible"
        assert role["model"] == "host-specialist"
        assert role["configured"] is True
        assert role["selected_route"] == "primary"
        assert role["fallback_count"] == 1
        assert role["fallback_routes"][0]["model"] == "DeepHat-V1-7B"
        assert role["per_run_token_budget"] == 1500000
        assert "host-secret" not in body_text
        assert "default-secret" not in body_text
        config_text = model_store.config_path.read_text(encoding="utf-8")
        assert "host-secret" not in config_text
        assert "default-secret" not in config_text
        env = model_store.effective_environment()
        assert env["DEFAULT_MODEL_KEY"] == "default-secret"
        assert env["HOST_MODEL_KEY"] == "host-secret"


def test_control_plane_api_reports_engagement_readiness_without_returning_secret() -> None:
    with workspace_temp_dir("api-readiness") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        model_store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="readiness-model",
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
                "engagement_id": "eng-readiness-api-1",
                "root_domains": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        ingested = client.post(
            "/engagements/eng-readiness-api-1/assets:ingest",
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
            "/engagements/eng-readiness-api-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-readiness-api-1/web-surface:probe",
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

        readiness = client.get("/engagements/eng-readiness-api-1/readiness")
        report = client.get("/engagements/eng-readiness-api-1/report")

        assert readiness.status_code == 200
        payload = readiness.json()
        assert payload["schema_version"] == "netsec.readiness/1"
        assert payload["engagement_id"] == "eng-readiness-api-1"
        assert payload["ready_for_stage2"] is True
        assert payload["metrics"]["model_provider_configured"] is True
        assert payload["metrics"]["handoff_ready_asset_count"] == 1
        assert {category["category_id"] for category in payload["categories"]} >= {
            "control_plane",
            "model_provider",
            "kali_tools",
            "engagement_flow",
            "evidence_recovery",
            "knowledge_skills",
            "worker_pool_runners",
        }
        knowledge_category = next(category for category in payload["categories"] if category["category_id"] == "knowledge_skills")
        assert {check["check_id"] for check in knowledge_category["checks"]} >= {
            "knowledge_sources",
            "knowledge_sql_schema",
            "hybrid_retrieval_dependency",
            "approved_skills",
            "skill_drafts",
        }
        model_category = next(category for category in payload["categories"] if category["category_id"] == "model_provider")
        assert {check["check_id"] for check in model_category["checks"]} >= {
            "model_config",
            "role_model_profiles",
        }
        assert payload["metrics"]["role_model_profile_count"] >= 6
        assert payload["metrics"]["role_model_configured_count"] >= 6
        assert payload["metrics"]["worker_pool_runner_count"] == 0
        assert payload["metrics"]["online_worker_pool_runner_count"] == 0
        assert any(hint["tool"] == "pd-httpx" for hint in payload["install_hints"])
        assert "secret-from-web" not in readiness.text

        assert report.status_code == 200
        assert "## Readiness and Kali validation" not in report.json()["markdown"]
        assert "readiness-model" in json.dumps(report.json()["metrics"], ensure_ascii=False)
        assert "secret-from-web" not in report.text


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

        assert prepared.status_code == 200
        assert prepared.json()["model_provider"]["provider"] == "openai_compatible"
        assert prepared.json()["model_provider"]["model"] == "compatible-model"
        assert prepared.json()["model_provider"]["base_url"] == "https://models.example.test"
        assert prepared.json()["model_provider"]["api_path"] == "/v1/chat/completions"
        assert prepared.json()["model_provider"]["auth_env"] == "MODEL_API_KEY"
        assert prepared.json()["execution_plans"][0]["model_provider"] == "openai_compatible"
        assert prepared.json()["execution_plans"][0]["model"] == "compatible-model"
        assert "secret-from-web" not in prepared.text


def test_control_plane_api_uses_host_role_model_profile_for_handoff_and_context() -> None:
    with workspace_temp_dir("api-host-role-model") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        model_store.update_role_profile(
            "host_pentest",
            ModelRoleProfileUpdate(
                inherit_default=False,
                provider="openai_compatible",
                model="host-specialist",
                base_url="https://host-models.example.test",
                api_path="/v1/chat/completions",
                auth_env="HOST_MODEL_KEY",
                api_key="host-secret",
                temperature=0.1,
                max_context_tokens=131072,
                max_output_tokens=6144,
                per_run_token_budget=1500000,
                max_tool_calls=256,
                actor_id="operator",
            ),
        )
        client = TestClient(create_app(model_config_store=model_store))
        client.post(
            "/engagements",
            json={
                "engagement_id": "eng-host-role-model-api-1",
                "root_domains": ["example.test"],
            },
        )
        ingested = client.post(
            "/engagements/eng-host-role-model-api-1/assets:ingest",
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
            "/engagements/eng-host-role-model-api-1/assets:approve",
            json={"asset_ids": [asset_id], "actor_id": "operator"},
        )
        client.post(
            "/engagements/eng-host-role-model-api-1/web-surface:probe",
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
            "/engagements/eng-host-role-model-api-1/host-runs:prepare",
            json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
        )
        context = client.post(
            "/engagements/eng-host-role-model-api-1/agent-context",
            json={"agent_role": "host_pentest", "asset_ids": [asset_id]},
        )

        assert prepared.status_code == 200
        assert prepared.json()["model_provider"]["model"] == "host-specialist"
        assert prepared.json()["model_provider"]["base_url"] == "https://host-models.example.test"
        assert prepared.json()["model_provider"]["auth_env"] == "HOST_MODEL_KEY"
        assert prepared.json()["execution_plans"][0]["model"] == "host-specialist"
        assert "host-secret" not in prepared.text
        assert context.status_code == 200
        assert context.json()["model_provider"]["role"] == "host_pentest"
        assert context.json()["model_provider"]["model"] == "host-specialist"
        assert context.json()["model_provider"]["per_run_token_budget"] == 1500000
        assert "host-secret" not in context.text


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


def test_control_plane_api_orchestrates_cross_host_attack_chain() -> None:
    from netsec_v2_contracts import AttackPath, AttackPathStep

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-chain-orchestrate-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    ingestion = store.ingest_discovered_assets(
        engagement_id,
        (
            DiscoveredAsset(asset_type=AssetType.SUBDOMAIN, value="a.example.test", source_id="t", source_type="s"),
            DiscoveredAsset(asset_type=AssetType.SUBDOMAIN, value="b.example.test", source_id="t", source_type="s"),
        ),
        actor="t",
    )
    asset_ids = tuple(asset.asset_id for asset in ingestion.assets)
    store.approve_assets(engagement_id, asset_ids, actor_id="op")
    path = AttackPath(
        path_id="path-orch-1",
        title="Shared credential pivot",
        priority="high",
        confidence=0.8,
        asset_ids=asset_ids,
        chain=(
            AttackPathStep(order=1, kind="asset", value="a.example.test", asset_id=asset_ids[0]),
            AttackPathStep(order=2, kind="asset", value="b.example.test", asset_id=asset_ids[1]),
        ),
    )
    store.record_web_assessment(
        engagement_id,
        asset_ids=asset_ids,
        web_surface=WebSurface(urls=("https://a.example.test",), services=("https",)),
        attack_paths=(path,),
    )

    orchestrated = client.post(
        f"/engagements/{engagement_id}/attack-chains:orchestrate",
        params={"actor_id": "operator"},
    )
    assert orchestrated.status_code == 200
    payload = orchestrated.json()
    assert payload["event_count"] >= 1
    chains = payload["chains"]
    assert len(chains) == 1
    chain = chains[0]
    assert chain["status"] in {"created", "running"}
    assert chain["steps"][0]["status"] == "current"

    events = store.list_events(engagement_id)
    step_tasks = [
        event.payload["task"]
        for event in events
        if event.event_type == "agent_runtime.task_created"
        and isinstance(event.payload.get("task"), dict)
        and event.payload.get("source") == "attack_chain_orchestrator"
    ]
    assert len(step_tasks) == 1
    task = step_tasks[0]
    assert task["metadata"]["chain_step_id"] == chain["steps"][0]["step_id"]
    assert task["metadata"]["chain_id"] == chain["chain_id"]
    assert task["worker_kind"] == "host_pentest"

    reported = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task['task_id']}:worker-report",
        json={
            "status": "completed",
            "summary": "Step 1 pivot evidence captured.",
            "evidence_refs": ["ev-chain-step-1"],
            "actor_id": "chain_worker",
            "metadata": {
                "chain_id": chain["chain_id"],
                "chain_step_id": chain["steps"][0]["step_id"],
            },
        },
    )
    assert reported.status_code == 200

    chains_after = client.get(f"/engagements/{engagement_id}/attack-chains").json()["chains"]
    chain_after = chains_after[0]
    assert chain_after["steps"][0]["status"] == "validated"
    assert chain_after["steps"][0]["evidence_refs"] == ["ev-chain-step-1"]
    assert chain_after["current_step_id"] == chain["steps"][1]["step_id"]

    second = client.post(
        f"/engagements/{engagement_id}/attack-chains:orchestrate",
        params={"actor_id": "operator"},
    )
    assert second.status_code == 200
    events2 = store.list_events(engagement_id)
    step2_tasks = [
        event.payload["task"]
        for event in events2
        if event.event_type == "agent_runtime.task_created"
        and isinstance(event.payload.get("task"), dict)
        and event.payload.get("source") == "attack_chain_orchestrator"
    ]
    assert len(step2_tasks) == 2
    task2 = step2_tasks[1]
    reported2 = client.post(
        f"/engagements/{engagement_id}/agent-runtime/tasks/{task2['task_id']}:worker-report",
        json={
            "status": "completed",
            "summary": "Step 2 validated.",
            "evidence_refs": ["ev-chain-step-2"],
            "actor_id": "chain_worker",
            "metadata": {
                "chain_id": chain["chain_id"],
                "chain_step_id": task2["metadata"]["chain_step_id"],
            },
        },
    )
    assert reported2.status_code == 200

    final_chains = client.get(f"/engagements/{engagement_id}/attack-chains").json()["chains"]
    assert final_chains[0]["status"] == "completed"
    assert all(step["status"] == "validated" for step in final_chains[0]["steps"])



def test_control_plane_api_open_mode_auto_approves_human_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """open_mode must auto-approve durable LangGraph gates with an audit event."""
    # Disable the best-effort background discovery bootstrap: it runs in a
    # thread and made this test race the real scanner on Kali.
    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            model_config_store=_isolated_model_store(tmp_path),
            settings=ServerSettings(
                langgraph_checkpoint_uri=f"sqlite:///{tmp_path / 'openmode-gates.sqlite3'}",
            ),
        )
    )
    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "对 example.test 开展授权的外部 Web 资产发现与安全验证。",
            "engagement_id": "eng-openmode-gates-1",
            "risk_mode": "open_mode",
            "seed_candidate_assets": True,
            "run_initial_discovery": True,
            "auto_approve_candidates": False,
        },
    )
    assert committed.status_code == 200, committed.text
    graph_execution = committed.json()["graph_execution"]
    if graph_execution is None:
        explicit = client.post(
            "/engagements/eng-openmode-gates-1/agent-framework/graph:run",
            json={"max_nodes": 12, "actor_id": "recorded_worker", "reason": "explicit legacy test"},
        )
        assert explicit.status_code == 200
        graph_execution = explicit.json()
    if graph_execution["graph_run"]["backend"] != "langgraph":
        assert committed.json().get("graph_start_error")
        return
    # The authoritative graph must have advanced past intake (the background
    # passive-discovery bootstrap is disabled above).
    status = str(graph_execution["graph_run"]["status"])
    blockers = list(
        (graph_execution["graph_run"].get("final_state") or {}).get("blockers") or ()
    )
    if status == "blocked":
        # Discovery is disabled for this fixture, so enumeration finds nothing at all.
        # Since C65 that is a *named* terminal outcome (`obligation_ledger_empty_after_
        # enumeration`) rather than a run that cycles until its node budget runs out --
        # i.e. the graph advanced and said why it could not close.  Anything else blocked
        # here would mean it advanced for a reason nobody named.
        assert "obligation_ledger_empty_after_enumeration" in blockers, (status, blockers)
    elif status == "waiting_worker":
        # The production graph may park at its worker-generation boundary before
        # the fixture has supplied a worker result. That is an advanced state,
        # not an intake deadlock.
        pass
    else:
        assert status in {"interrupted", "completed"}, (status, blockers)
    continued = client.post(
        "/engagements/eng-openmode-gates-1/agent-framework/graph:run",
        json={"max_nodes": 12, "actor_id": "recorded_worker", "reason": "continue after discovery"},
    )
    assert continued.status_code == 200
    approvals = [
        event
        for event in store.list_events("eng-openmode-gates-1")
        if event.event_type == "agent_framework.gate_auto_approved"
    ]
    assert approvals
    assert approvals[0].payload["decision"] == "approve"
    assert approvals[0].payload["reason"] == "open_mode autonomous gate approval"
    # The gate rides the node that can act on it: asset approval belongs where a unit first
    # becomes work, which on the obligation graph is `enumerate` (C47).  The declaration
    # still carries the node name the gate was written for, so the *fired* gate is named by
    # its own id -- that is what has to be unique.
    assert approvals[0].payload["interrupt_ids"] == ["approve_assets"]
    assert approvals[0].payload["node_id"] == "enumerate"

    # The asset gate is passed: a follow-up graph run is no longer parked at
    # the same approve_assets interrupt.
    followup = client.post(
        "/engagements/eng-openmode-gates-1/agent-framework/graph:run",
        json={"max_nodes": 12, "actor_id": "recorded_worker", "reason": "continue after open-mode gates"},
    )
    assert followup.status_code == 200
    pending = followup.json()["graph_run"]["pending_interrupts"]
    assert not any(item["interrupt_id"].startswith("approve_assets") for item in pending)



def test_control_plane_api_host_run_agent_task_is_durable(tmp_path: Path) -> None:
    """Preparing a Host run must persist the run-agent task (1.3A invariant).

    The run-agent task is the only claimable host_pentest unit; it must exist
    as a durable task_created event so restarts cannot strand a Host run.
    """
    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store, settings=ServerSettings()))
    engagement_id = "eng-run-agent-durable-1"
    client.post(
        "/engagements",
        json={"engagement_id": engagement_id, "root_domains": ["example.test"], "risk_mode": "open_mode"},
    )
    ingested = client.post(
        f"/engagements/{engagement_id}/assets:ingest",
        json={
            "discoveries": [
                {"asset_type": "subdomain", "value": "www.example.test", "source_id": "manual-1", "source_type": "operator_manual"}
            ]
        },
    )
    asset_id = ingested.json()["assets"][0]["asset_id"]
    client.post(f"/engagements/{engagement_id}/assets:approve", json={"asset_ids": [asset_id], "actor_id": "operator"})
    client.post(
        f"/engagements/{engagement_id}/web-surface:probe",
        json={"asset_ids": [asset_id], "actor_id": "operator", "profile": {"dry_run": True}},
    )
    prepared = client.post(
        f"/engagements/{engagement_id}/host-runs:prepare",
        json={"asset_ids": [asset_id], "actor_id": "operator", "max_steps": 3},
    )
    assert prepared.status_code == 200, prepared.text
    run_id = prepared.json()["host_runs"][0]["run_id"]

    run_agent_events = [
        event
        for event in store.list_events(engagement_id)
        if event.event_type == "agent_runtime.task_created"
        and bool(((event.payload or {}).get("task") or {}).get("metadata", {}).get("target_agent_task"))
    ]
    assert run_agent_events
    task = run_agent_events[0].payload["task"]
    assert task["metadata"]["execution_owner"] == "agent_worker"
    assert task["status"] == "ready"
    assert task["host_run_id"] == run_id
    assert task["worker_kind"] == "host_pentest"

    snapshot = client.get(f"/engagements/{engagement_id}/agent-runtime").json()
    assert any(
        bool((task_row.get("metadata") or {}).get("target_agent_task")) for task_row in snapshot["tasks"]
    )

def test_control_plane_api_open_mode_select_gate_materializes_targets(tmp_path: Path) -> None:
    """open_mode auto-approval of select_stage2_targets must persist a
    targets.selected decision so target_selection can materialize a Host
    handoff (regression: selected_target_ids stayed empty and the graph
    replayed stage1_summary -> target_selection -> report_recovery forever)."""
    from netsec_v2_contracts import WebSurface

    store = InMemoryControlPlaneStore()
    client = TestClient(
        create_app(
            store=store,
            model_config_store=_isolated_model_store(tmp_path),
            settings=ServerSettings(
                langgraph_checkpoint_uri=f"sqlite:///{tmp_path / 'select-gates.sqlite3'}",
            ),
        )
    )
    engagement_id = "eng-openmode-select-1"
    committed = client.post(
        "/operator-intake:commit",
        json={
            "message": "Perform authorized Web asset discovery and safe validation on example.test.",
            "engagement_id": engagement_id,
            "risk_mode": "open_mode",
            "seed_candidate_assets": True,
            "run_initial_discovery": True,
            "auto_approve_candidates": True,
        },
    )
    assert committed.status_code == 200, committed.text
    graph_execution = committed.json()["graph_execution"]
    if graph_execution is None:
        explicit = client.post(
            f"/engagements/{engagement_id}/agent-framework/graph:run",
            json={"max_nodes": 12, "actor_id": "recorded_worker", "reason": "explicit legacy test"},
        )
        assert explicit.status_code == 200
        graph_execution = explicit.json()
    if graph_execution["graph_run"]["backend"] != "langgraph":
        # Explicit skip instead of a silent pass: this scenario can only be
        # verified with the langgraph backend, and a bare `return` made the test
        # look green while proving nothing (test-quality finding, 2026-09-15).
        pytest.skip("langgraph backend unavailable; the select-gate scenario was not exercised")

    def release(kind: str) -> None:
        tasks = [
            event.payload["task"]
            for event in store.list_events(engagement_id)
            if event.event_type == "agent_runtime.task_created"
            and event.payload.get("source") == "agent_framework_service_handler"
            and event.payload["task"]["worker_kind"] == kind
        ]
        for task in tasks:
            store.append_event(
                engagement_id,
                event_type="agent_runtime.task_released",
                actor="recorded_worker",
                payload={"task_id": task["task_id"], "status": "completed", "reason": "recorded completion"},
            )

    release("web_surface")
    continued = client.post(
        f"/engagements/{engagement_id}/agent-framework/graph:run",
        json={"max_nodes": 16, "actor_id": "recorded_worker", "reason": "continue after discovery"},
    )
    assert continued.status_code == 200

    # Simulate completed Web surface assessment: write an assessment that
    # marks every approved asset as assessed, then complete its worker tasks.
    approved = [
        asset
        for asset in store.list_assets(engagement_id)
        if str(asset.status.value) == "approved"
    ]
    assert approved, "expected approved assets after open-mode auto approval"
    store.append_event(
        engagement_id,
        event_type="agent_runtime.tool_call_completed",
        actor="recorded_worker",
        payload={
            "tool_id": "fixture_web_observation",
            "result": {"evidence_id": "evidence-stage1-selection"},
        },
    )
    from netsec_control_plane.route_engagements_stage1 import (  # noqa: PLC0415
        _evidence_ids_anywhere,
    )

    known_evidence_ids: list[str] = []
    for event in store.list_events(engagement_id):
        known_evidence_ids.extend(_evidence_ids_anywhere(event.payload))
        known_evidence_ids.extend(
            str(getattr(ref, "evidence_id", "") or "")
            for ref in (getattr(event, "evidence_refs", ()) or ())
        )
    known_evidence_ids = [item for item in known_evidence_ids if item]
    assert known_evidence_ids, "the fixture must cite evidence the Stage-1 route accepts"
    prioritised = client.post(
        f"/engagements/{engagement_id}/stage1/prioritisation:record",
        json={
            "actor_id": "recorded_web_asset_agent",
            "items": [
                {
                    "unit": approved[0].asset_id,
                    "priority": "high",
                    "reason": "The mapping agent chose this assessed target for Host review.",
                    "evidence_refs": [known_evidence_ids[0]],
                    "validation": {
                        "tools": ["curl_http_probe"],
                        "gate": "open_mode",
                        "rationale": "Preserve the model's target choice into Stage 2.",
                    },
                }
            ],
        },
    )
    assert prioritised.status_code == 200, prioritised.text
    assert prioritised.json()["accepted"] == 1, prioritised.json()
    store.record_web_assessment(
        engagement_id,
        web_surface=WebSurface(),
        asset_ids=tuple(asset.asset_id for asset in approved),
        actor="recorded_worker",
    )
    release("web_surface")

    final = client.post(
        f"/engagements/{engagement_id}/agent-framework/graph:run",
        json={"max_nodes": 24, "actor_id": "recorded_worker", "reason": "continue after web surface"},
    )
    assert final.status_code == 200
    approvals = [
        event
        for event in store.list_events(engagement_id)
        if event.event_type == "agent_framework.gate_auto_approved"
        and event.payload.get("node_id") == "target_selection"
    ]
    selected = [
        event
        for event in store.list_events(engagement_id)
        if event.event_type == "targets.selected"
    ]
    # The invariant this scenario exists for: the select decision is persisted so
    # a Host handoff can materialize.  Whether the graph reached it through an
    # interrupt that open_mode auto-approved, or directly because the selection
    # basis was already satisfied, is an implementation detail -- asserting the
    # mechanism made the test depend on which path ran (and it silently skipped
    # for a while, see the skip above).
    assert approvals or selected, [
        event.event_type
        for event in store.list_events(engagement_id)
        if event.event_type in {"agent_framework.gate_auto_approved", "targets.selected"}
    ]
    assert selected
    # One run decides the target selection once (ledger O14): the hand-off build
    # reuses the recorded decision instead of writing a second one.
    assert len(selected) == 1, (
        f"target selection must be decided once per run ({len(selected)} targets.selected events)"
    )
    selected_ids = set(selected[-1].payload.get("asset_ids") or [])
    assert selected_ids == {asset.asset_id for asset in approved}

def test_mcp_argument_normalization_strips_unknown_keys_and_aliases() -> None:
    """Agent arguments like {product, version} must map to schema keyword and
    drop unknown keys instead of reaching the MCP server as -32602."""
    from netsec_control_plane.app_helpers import _normalize_external_mcp_tool_arguments

    class FakeSchema:
        input_schema = {
            "type": "object",
            "properties": {
                "keyword": {"type": "string"},
                "limit": {"type": "number"},
            },
            "required": ["keyword"],
            "additionalProperties": False,
        }

    err, normalized = _normalize_external_mcp_tool_arguments(FakeSchema(), {"product": "dvwa", "version": "1.10", "limit": 5})
    assert err == ""
    assert normalized == {"keyword": "dvwa", "limit": 5}

    err2, normalized2 = _normalize_external_mcp_tool_arguments(FakeSchema(), {"component": "apache", "version": "2.4.25"})
    assert err2 == ""
    assert normalized2 == {"keyword": "apache"}

    class CveSchema:
        input_schema = {
            "type": "object",
            "properties": {"cveId": {"type": "string"}},
            "required": ["cveId"],
            "additionalProperties": False,
        }

    err3, normalized3 = _normalize_external_mcp_tool_arguments(CveSchema(), {"component": "dvwa"})
    assert err3.startswith("missing required arguments: cveId")
    assert "correct example" in err3
    assert normalized3 == {}


def test_the_obligation_reading_can_be_scoped_to_one_mission() -> None:
    """One engagement, two lanes: "what does *this* mission still owe" is its own question.

    The completion gate reads the mission's own ledger (2026-09-18); this pins the same
    scope in the reading the console uses, so the gate and the console cannot disagree
    about what a mission still owes.  The engagement-wide reading stays available: "what
    is left here at all" is a real question, just a different one.
    """

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": "eng-obligation-scope-1", "root_domains": ["example.test"]},
    )
    store.append_event(
        "eng-obligation-scope-1",
        event_type="agent_runtime.tool_call_completed",
        actor="test",
        mission_id="mission-a",
        payload={"tool_id": "curl_http_probe", "arguments_preview": {"url": "http://example.test/a"}},
    )
    store.append_event(
        "eng-obligation-scope-1",
        event_type="agent_runtime.tool_call_completed",
        actor="test",
        mission_id="mission-b",
        payload={
            "tool_id": "curl_http_probe",
            "arguments_preview": {"url": "http://example.test/b"},
            "metadata": {"artifact_refs": ["artifacts/runs/b.stdout.txt"]},
        },
    )

    def _summary(mission_id: str = "") -> dict:
        response = client.get(
            "/engagements/eng-obligation-scope-1/obligations",
            params={"mission_id": mission_id},
        )
        assert response.status_code == 200
        return response.json()["summary"]

    wide = _summary()
    first = _summary("mission-a")
    second = _summary("mission-b")

    assert wide["obligation_total"] == 2 and wide["open_obligation_count"] == 1
    # Only the unit this mission's own request saw, and it was never fetched.
    assert first["obligation_total"] == 1 and first["open_obligation_count"] == 1
    # The sibling's unit is out of this reading, and its request carried an artifact.
    assert second["obligation_total"] == 1 and second["open_obligation_count"] == 0


def test_the_platform_can_record_its_own_gap_but_never_a_conclusion() -> None:
    """C.114: the ledger had one door for terminal states and only the judge could use it.

    So "the run stopped and nobody decided this, because X" had no way of being written: a
    retired engagement left its obligations ``pending`` forever, which a reader cannot tell
    apart from work still in flight (r25, 2026-09-20: 12 of them).

    The door is narrow on purpose -- whether a class is present is the model's and the
    judge's call, so the platform may write only the two unsettled statuses.
    """

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    client.post(
        "/engagements",
        json={"engagement_id": "eng-gap-writer-1", "root_domains": ["example.test"]},
    )
    store.append_event(
        "eng-gap-writer-1",
        event_type="agent_runtime.tool_call_completed",
        actor="test",
        payload={"tool_id": "curl_http_probe", "arguments_preview": {"url": "http://example.test/a"}},
    )
    obligation_id = "obligation:recon:endpoint:http://example.test/a::::endpoint_exists"
    before = client.get("/engagements/eng-gap-writer-1/obligations").json()
    assert before["summary"]["open_obligation_count"] == 1
    assert obligation_id in {row["obligation_id"] for row in before["obligations"]}

    # The platform may not conclude anything.  The body contract refuses all four statuses
    # that carry a decision -- only the two unsettled ones exist.
    for status in ("accepted", "refuted", "proven", "confirmed"):
        refused = client.post(
            "/engagements/eng-gap-writer-1/obligations:record-gap",
            json={"obligation_id": obligation_id, "status": status, "reason": "platform says so"},
        )
        assert refused.status_code == 422, status

    recorded = client.post(
        "/engagements/eng-gap-writer-1/obligations:record-gap",
        json={
            "actor_id": "embedded_agent_worker",
            "obligation_id": obligation_id,
            "status": "not_attempted",
            "reason": "the engagement was retired with nothing left to drive this obligation",
            "missing": ["no_driver_at_retirement"],
        },
    )
    assert recorded.status_code == 200, recorded.text
    assert recorded.json()["decided_by"] == "platform"

    after = client.get("/engagements/eng-gap-writer-1/obligations").json()
    assert after["summary"]["open_obligation_count"] == 0, "the gap closes the obligation"
    row = next(item for item in after["obligations"] if item["obligation_id"] == obligation_id)
    assert row["status"] == "not_attempted"
    assert "no_driver_at_retirement" in row["missing"]

    # A terminal obligation cannot be re-written: the gap is a record, not an edit.
    again = client.post(
        "/engagements/eng-gap-writer-1/obligations:record-gap",
        json={
            "obligation_id": obligation_id,
            "status": "inconclusive",
            "reason": "second thoughts",
        },
    )
    assert again.status_code == 409

    # And an unknown obligation is not a place to write anything.
    unknown = client.post(
        "/engagements/eng-gap-writer-1/obligations:record-gap",
        json={"obligation_id": "obligation:web:endpoint:http://nope/x::::sqli", "reason": "x"},
    )
    assert unknown.status_code == 404


def test_evidence_material_index_answers_with_the_tool_behind_each_evidence() -> None:
    """The route handed no store to a helper that needs one, so every call was a 500.

    Measured against r25 (2026-09-21): `GET /engagements/{id}/evidence:material-index`
    returned "Internal Server Error", and the log carried
    ``TypeError: _build_evidence_material_index() missing 1 required keyword-only
    argument: 'active_store'``.  The console swallowed the failure, so the evidence
    explorer quietly lost the tool, method and URL of every row and titled each one by
    its evidence type instead -- which is how a Chinese console came to list rows
    headed "raw output".
    """

    store = InMemoryControlPlaneStore()
    client = TestClient(create_app(store=store))
    engagement_id = "eng-evidence-material-index-1"
    client.post("/engagements", json={"engagement_id": engagement_id, "root_domains": ["example.test"]})
    store.append_event(
        engagement_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        actor="host_worker",
        payload={
            "tool_result_envelopes": [
                {
                    "envelope_id": "env-evidence-material-1",
                    "tool_id": "curl_http_probe",
                    "summary": "200 OK on the login page",
                    "request_arguments": {"method": "GET", "url": "https://example.test/login?id=1"},
                    "evidence_refs": [{"evidence_id": "ev_tool_material_1"}],
                }
            ]
        },
    )

    response = client.get(f"/engagements/{engagement_id}/evidence:material-index")

    assert response.status_code == 200
    entries = response.json()["entries"]
    assert entries["ev_tool_material_1"]["tool_id"] == "curl_http_probe"
    assert entries["ev_tool_material_1"]["url"] == "https://example.test/login?id=1"
