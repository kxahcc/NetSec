from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from agent.tools.assessment_planning_pack import build_assessment_planning_pack  # noqa: E402
from netsec_control_plane.runtime_v3_admission import (  # noqa: E402
    AdmissionBlockedError,
    AdmissionLimits,
    RuntimeV3AdmissionService,
)
from netsec_control_plane.runtime_v3_capability_results import (  # noqa: E402
    normalize_observation,
)
from netsec_control_plane.runtime_v3_host_resources import (  # noqa: E402
    HostResourceSnapshot,
)
from netsec_control_plane.runtime_v3_assessment_models import (  # noqa: E402
    AssessmentPlanCreateRequest,
    PlanProposalCreateRequest,
    PlanProposalIntent,
    TriggerConditionKind,
    TriggerRuleDefinition,
    WorkItemCreateRequest,
)
from netsec_control_plane.runtime_v3_assessment_errors import (  # noqa: E402
    AssessmentConflictError,
    AssessmentOperationError,
)
from netsec_control_plane.runtime_v3_assessment_capability import (  # noqa: E402
    build_assessment_planning_handler,
)
from netsec_control_plane.runtime_v3_assessment_registry import (  # noqa: E402
    assert_workflow_free,
    coverage_blueprint,
    perspective_ids,
)
from netsec_control_plane.runtime_v3_assessment_service import (  # noqa: E402
    RuntimeV3AssessmentService,
)
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectCreateRequest,
    ProjectRiskMode,
    ProjectResourcePolicy,
    ProjectScopeSnapshot,
    ResourceSelection,
    ResourceSelectionMode,
    WorkSessionCreateRequest,
    WorkSessionKind,
)
from netsec_control_plane.runtime_v3_product_schema import (  # noqa: E402
    PRODUCT_SCHEMA_VERSION,
)
from netsec_control_plane.runtime_v3_product_service import (  # noqa: E402
    RuntimeV3ProductService,
)
from netsec_control_plane.runtime_v3_product_store import (  # noqa: E402
    RuntimeV3ProductStore,
)
from netsec_control_plane.runtime_v3_project_relations import (  # noqa: E402
    build_project_relation_projection,
)
from netsec_control_plane.runtime_v3_resource_inventory import (  # noqa: E402
    ResourceInventory,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    ModelVisibleContext,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


def _catalog() -> SimpleNamespace:
    packs = (
        ("recon", ("recon.dns.resolve", "recon.tls.inspect", "recon.tcp.probe", "recon.http.probe")),
        ("recon-results", ("recon.nmap.xml.inspect",)),
        ("web-api", ("web.http.request", "api.http.request")),
        ("api-schema", ("api.openapi.inspect",)),
    )
    return SimpleNamespace(
        capability_packs=tuple(
            SimpleNamespace(
                pack_id=pack_id,
                capabilities=tuple(
                    SimpleNamespace(capability_id=capability_id)
                    for capability_id in capability_ids
                ),
            )
            for pack_id, capability_ids in packs
        ),
        environments=(SimpleNamespace(profile_id="kali-full"),),
        presets=(
            SimpleNamespace(
                preset_id="assessment",
                allowed_target_contexts=("lab", "live", "competition"),
                allowed_continuity_modes=("single_run", "sustained"),
            ),
        ),
        roles=(
            SimpleNamespace(
                role="reconnaissance_analyst",
                profile_id="runtime-v3-recon-agent",
            ),
        ),
        adapters=(),
        task_types=("general", "recon", "web"),
    )


def _inventory() -> ResourceInventory:
    return ResourceInventory(
        capability_packs=("recon", "recon-results", "web-api", "api-schema"),
        environment_profiles=("kali-full",),
        skills=(),
        mcp_connectors=(),
        knowledge_collections=(),
        default_capability_packs=("recon", "recon-results", "web-api", "api-schema"),
        default_environment_profile="kali-full",
        environment_allowed_packs=(
            ("kali-full", ("recon", "recon-results", "web-api", "api-schema")),
        ),
    )


def _services(tmp_path: Path) -> tuple[RuntimeV3ProductService, RuntimeV3AssessmentService, RuntimeV3SQLiteStore]:
    db_path = tmp_path / "runtime.sqlite3"
    product_store = RuntimeV3ProductStore(db_path)
    runtime_store = RuntimeV3SQLiteStore(db_path)
    catalog = _catalog()
    inventory = _inventory()
    product_service = RuntimeV3ProductService(
        runtime_store=runtime_store,
        product_store=product_store,
        model_catalog_provider=lambda: catalog,
        inventory_provider=lambda: inventory,
    )

    def fake_start_run(**kwargs: object) -> dict[str, object]:
        work_session_id = str(kwargs.get("work_session_id") or "")
        metadata = dict(kwargs.get("metadata") or {})
        metadata["project_id"] = kwargs["project_id"]
        metadata["work_session_id"] = work_session_id
        metadata["source_kind"] = kwargs.get("source_kind") or "professional_task"
        run_id = f"run-{len(runtime_store.scan_runs()) + 1}"
        runtime_store.create_run(
            run_id,
            TaskSpec(
                task_id=f"task-{run_id}",
                objective=str(kwargs["objective"]),
                task_type=str(kwargs.get("task_type") or "general"),
                target=str(kwargs.get("target") or "example.test"),
                capability_packs=tuple(kwargs.get("capability_packs") or ()),
                metadata=metadata,
            ),
        )
        runtime_store.set_run_status(run_id, RunStatus.RUNNING)
        runtime_store.append_event(run_id, RunEventType.RUN_STARTED, {})
        return {
            "run_id": run_id,
            "task_id": f"task-{run_id}",
            "operation_id": "",
            "config_snapshot_id": str(kwargs.get("metadata", {}).get("config_snapshot_id") or ""),
            "capability_packs": list(kwargs.get("capability_packs") or ()),
            "environment_profile": str(kwargs.get("environment_profile") or ""),
        }

    product_service.attach_start_run(fake_start_run)
    assessment_service = RuntimeV3AssessmentService(product_service=product_service)
    return product_service, assessment_service, runtime_store


def _create_project(
    product_service: RuntimeV3ProductService,
    *,
    project_id: str = "proj-v41",
    focus: tuple[str, ...] = ("attack_surface",),
) -> None:
    product_service.create_project(
        ProjectCreateRequest(
            project_id=project_id,
            title="V4.1 foundation",
            targets=("example.test",),
            risk_mode=ProjectRiskMode.MANUAL_REVIEW,
            assessment_focus=focus,
        )
    )


def test_product_schema_v4_to_v6_is_additive_and_preserves_old_snapshot(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "v4.sqlite3"
    scope = ProjectScopeSnapshot(
        snapshot_id="scope-old",
        project_id="proj-old",
        title="Legacy v4 project",
        allowed_roots=("example.test",),
        risk_mode=ProjectRiskMode.MANUAL_REVIEW,
    )
    policy = ProjectResourcePolicy(
        capability_packs=ResourceSelection(mode=ResourceSelectionMode.NONE),
        environment_profiles=ResourceSelection(mode=ResourceSelectionMode.NONE),
        skills=ResourceSelection(mode=ResourceSelectionMode.NONE),
        mcp_connectors=ResourceSelection(mode=ResourceSelectionMode.NONE),
        knowledge_collections=ResourceSelection(mode=ResourceSelectionMode.NONE),
    )
    with sqlite3.connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute(
            "CREATE TABLE runtime_v3_product_schema (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO runtime_v3_product_schema(key, value) VALUES('schema_version', ?)",
            ("netsec.runtime_v3_product_schema/4",),
        )
        connection.execute(
            """
            CREATE TABLE runtime_v3_project_snapshots (
                project_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                config_snapshot_id TEXT NOT NULL UNIQUE,
                scope_snapshot_id TEXT NOT NULL,
                scope_json TEXT NOT NULL,
                resource_policy_json TEXT NOT NULL,
                policy_sha256 TEXT NOT NULL,
                config_sha256 TEXT NOT NULL,
                previous_config_snapshot_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                actor_id TEXT NOT NULL DEFAULT 'platform',
                reason TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (project_id, version)
            )
            """
        )
        connection.execute(
            """
            INSERT INTO runtime_v3_project_snapshots
            (project_id, version, config_snapshot_id, scope_snapshot_id, scope_json,
             resource_policy_json, policy_sha256, config_sha256,
             previous_config_snapshot_id, created_at, actor_id, reason)
            VALUES (?, 1, ?, ?, ?, ?, ?, ?, '', ?, 'operator', 'legacy')
            """,
            (
                "proj-old",
                "projcfg-old",
                "scope-old",
                scope.model_dump_json(),
                policy.model_dump_json(),
                "a" * 64,
                "b" * 64,
                "2026-12-01T00:00:00+00:00",
            ),
        )

    store = RuntimeV3ProductStore(db_path)
    assert PRODUCT_SCHEMA_VERSION == "netsec.runtime_v3_product_schema/11"
    assert store.schema_version() == PRODUCT_SCHEMA_VERSION
    with store._connection() as connection:
        columns = {
            str(row["name"])
            for row in connection.execute(
                "PRAGMA table_info(runtime_v3_project_snapshots)"
            ).fetchall()
        }
    assert "assessment_focus_json" in columns
    with store._connection() as connection:
        tables = {
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    assert "runtime_v3_trigger_rules" in tables
    assert "runtime_v3_trigger_dispatches" in tables
    assert "runtime_v3_target_locks" in tables
    restored = store.get_config_snapshot("proj-old", "projcfg-old")
    assert restored.assessment_focus == ()
    assert restored.config_sha256 == "b" * 64


def test_registry_is_typed_and_workflow_free() -> None:
    assert "attack_surface" in perspective_ids()
    blueprint = coverage_blueprint("attack_surface.v1")
    assert blueprint.blueprint_id == "attack_surface.v1"
    assert {item.dimension_id for item in blueprint.dimensions} >= {
        "dns_resolution",
        "reverse_dns",
        "tcp_services",
        "tls_certificate",
        "http_endpoint",
        "browser_surface",
    }
    assert_workflow_free({"metadata": {"allowed": "ok"}})
    with pytest.raises(ValueError, match="workflow"):
        assert_workflow_free({"metadata": {"tool_sequence": ["recon.dns.resolve"]}})


def test_trigger_rule_contract_is_frozen_without_execution_controls() -> None:
    manual = TriggerRuleDefinition(
        project_id="proj-v41",
        work_item_id="wi-1",
    )
    assert manual.enabled is False
    assert manual.requires_confirmation is True
    scheduled = TriggerRuleDefinition(
        project_id="proj-v41",
        template_id="attack_surface_baseline",
        condition_kind=TriggerConditionKind.TIME,
        interval_seconds=3600,
    )
    assert scheduled.max_runs_per_day == 4
    with pytest.raises(ValueError, match="exactly one"):
        TriggerRuleDefinition(
            project_id="proj-v41",
            work_item_id="wi-1",
            template_id="attack_surface_baseline",
        )
    with pytest.raises(ValueError, match="interval_seconds"):
        TriggerRuleDefinition(
            project_id="proj-v41",
            work_item_id="wi-1",
            condition_kind=TriggerConditionKind.TIME,
        )
    with pytest.raises(ValueError, match="direct execution"):
        TriggerRuleDefinition(
            project_id="proj-v41",
            work_item_id="wi-1",
            metadata={"commands": ["nmap example.test"]},
        )
    with pytest.raises(ValueError, match="workflow"):
        TriggerRuleDefinition(
            project_id="proj-v41",
            work_item_id="wi-1",
            metadata={"steps": [{"action": "scan"}]},
        )


def test_every_installed_capability_declares_output_kinds(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path / "workspace")
    capabilities = {
        capability["capability_id"]: capability
        for pack in registry.installed_pack_manifests
        for capability in pack.get("capabilities", [])
    }
    assert len(capabilities) == 119
    assert all(capability.get("output_kinds") for capability in capabilities.values())
    assert capabilities["recon.dns.resolve"]["output_kinds"] == ["dns_records"]
    assert capabilities["web.http.request"]["output_kinds"] == ["http_response"]
    assert capabilities["repair.patch.apply"]["output_kinds"] == ["workspace_patch"]


def test_attack_surface_output_kinds_match_real_normalizers(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path / "workspace")
    outputs = {
        capability["capability_id"]: set(capability.get("output_kinds") or ())
        for pack in registry.installed_pack_manifests
        for capability in pack.get("capabilities", [])
    }
    fixtures = (
        (
            "recon.dns.resolve",
            "dns_records",
            {"host": "example.test", "addresses": ["192.0.2.10"]},
        ),
        (
            "recon.dns.reverse",
            "dns_reverse",
            {"address": "192.0.2.10", "hostname": "host.example.test"},
        ),
        (
            "recon.tls.inspect",
            "tls_certificate",
            {
                "host": "example.test",
                "port": 443,
                "dns_names": ["example.test", "www.example.test"],
                "certificate": {"serialNumber": "AB12"},
            },
        ),
        (
            "recon.tcp.probe",
            "tcp_probe",
            {"host": "192.0.2.10", "port": 443, "reachable": True},
        ),
        (
            "recon.nmap.xml.inspect",
            "recon_nmap_xml",
            {
                "hosts": [
                    {
                        "addresses": [{"address": "192.0.2.10"}],
                        "hostnames": [{"name": "example.test"}],
                        "ports": [
                            {
                                "port": 443,
                                "protocol": "tcp",
                                "state": {"state": "open"},
                                "service": {"name": "https"},
                            }
                        ],
                    }
                ]
            },
        ),
        (
            "web.http.request",
            "http_response",
            {"url": "https://example.test/login", "status": 200},
        ),
        (
            "web.browser.inspect",
            "browser",
            {"url": "https://example.test/login"},
        ),
        (
            "api.schema.inspect",
            "api_schema",
            {"operations": [{"method": "get", "path": "/health"}]},
        ),
        (
            "recon.rdap.lookup",
            "recon_rdap_record",
            {
                "query": "example.test",
                "object_type": "domain",
                "record": {
                    "handle": "DOM-1",
                    "statuses": ["active"],
                    "entities": [{"organizations": ["Example Org"]}],
                },
            },
        ),
        (
            "recon.asn.inspect",
            "recon_asn_record",
            {
                "asn": "AS64500",
                "query": "AS64500",
                "record": {
                    "name": "EXAMPLE-NET",
                    "cidrs": ["192.0.2.0/24"],
                    "entities": [{"organizations": ["Example Org"]}],
                },
            },
        ),
        (
            "osint.source.registry.lookup",
            "osint_source_registry",
            {
                "subject": "example.test",
                "registry_loaded": True,
                "matches": [
                    {
                        "domain": "example.test",
                        "organization": "Example Official",
                        "source_type": "official",
                        "reputation": 0.9,
                        "vetted": True,
                    }
                ],
            },
        ),
        (
            "api.websocket.receive",
            "api_websocket_transcript",
            {"url": "wss://example.test/ws", "frame_count": 1, "total_bytes": 5},
        ),
        (
            "api.websocket.exchange",
            "api_websocket_transcript",
            {
                "url": "wss://example.test/ws",
                "sent_count": 1,
                "frame_count": 1,
                "total_bytes": 5,
            },
        ),
        (
            "api.grpc.health",
            "api_grpc_health",
            {"target": "example.test:443", "health_status": "SERVING", "rpc_status": "OK"},
        ),
        (
            "api.grpc.invoke",
            "api_grpc_response",
            {
                "target": "example.test:443",
                "method": "example.v1.Echo/Echo",
                "rpc_status": "OK",
                "response": {"text": "ok"},
            },
        ),
        (
            "crypto.hash.identify",
            "crypto_hash_analysis",
            {"length": 64, "candidates": [{"algorithm": "sha256"}]},
        ),
        (
            "crypto.classical.analyze",
            "crypto_classical_analysis",
            {"input_length": 40, "candidates": [{"method": "caesar", "score": 0.9}]},
        ),
        (
            "crypto.xor.analyze",
            "crypto_xor_analysis",
            {"ciphertext_bytes": 40, "candidates": [{"key_length": 1, "score": 0.8}]},
        ),
        (
            "crypto.z3.solve",
            "crypto_z3_result",
            {"result": "sat", "model_variable_count": 1, "timeout_ms": 500},
        ),
        (
            "crypto.sage.factor",
            "crypto_sage_factorization",
            {"operation": "integer_factorization", "factors": [{"factor": "3", "multiplicity": 1}]},
        ),
        (
            "ad.ldap.query",
            "ad_ldap_query",
            {"host": "example.test", "port": 389, "entries": []},
        ),
        (
            "ad.smb.negotiate.inspect",
            "ad_smb_negotiate",
            {"host": "example.test", "port": 445, "dialect": "SMB 3.1.1"},
        ),
        (
            "ad.kerberos.preflight.inspect",
            "ad_kerberos_preflight",
            {"host": "example.test", "port": 88, "principal": "alice", "realm": "EXAMPLE.TEST"},
        ),
        (
            "ad.winrm.identify",
            "ad_winrm_identify",
            {"url": "http://example.test:5985/wsman", "http_status": 200},
        ),
    )
    for index, (capability_id, kind, payload) in enumerate(fixtures):
        assert kind in outputs[capability_id]
        result = normalize_observation(
            Observation(
                observation_id=f"obs-{index}",
                run_id="run-fixture",
                step=index,
                kind=kind,
                source_capability=capability_id,
                trust_level="capability",
                summary=f"{capability_id} fixture",
                target=str(payload.get("url") or payload.get("host") or "example.test"),
                payload=payload,
            ),
            project_id="proj-v41",
            evidence_ids=(f"ev-{index}",),
        )
        assert result.unclassified is False
        assert result.assets or result.coverage or result.relations
        assert result.evidence_ids == (f"ev-{index}",)

    expected_relations = {
        "recon.dns.reverse": "resolves_to",
        "recon.tls.inspect": "certificate_covers",
        "recon.tcp.probe": "exposes_service",
        "web.http.request": "hosted_on",
    }
    for capability_id, relation_type in expected_relations.items():
        kind, payload = next(
            (fixture_kind, fixture_payload)
            for fixture_capability, fixture_kind, fixture_payload in fixtures
            if fixture_capability == capability_id
        )
        result = normalize_observation(
            Observation(
                observation_id=f"obs-{capability_id}",
                run_id="run-fixture",
                step=0,
                kind=kind,
                source_capability=capability_id,
                payload=payload,
            ),
            project_id="proj-v41",
        )
        assert relation_type in {item.relation_type for item in result.relations}


def test_plan_work_item_and_proposal_acceptance_are_idempotent(tmp_path: Path) -> None:
    product_service, service, runtime_store = _services(tmp_path)
    _create_project(product_service)
    work_session = product_service.create_work_session(
        WorkSessionCreateRequest(
            project_id="proj-v41",
            kind=WorkSessionKind.AGENT_CHAT,
            title="Plan discussion",
        )
    )

    plan_view = service.create_plan(
        "proj-v41",
        AssessmentPlanCreateRequest(
            title="Attack surface baseline",
            objective="Map the authorized attack surface.",
            assessment_focus=("attack_surface",),
            coverage_blueprint_refs=("attack_surface.v1",),
        ),
        actor_id="operator",
    )
    assert plan_view.plan.plan_id.startswith("plan_")
    assert plan_view.status.value == "empty"

    proposal_request = PlanProposalCreateRequest(
        project_id="proj-v41",
        work_session_id=work_session.session.work_session_id,
        run_id="",
        action_id="action-1",
        observation_id="obs-1",
        intent=PlanProposalIntent.SAVE_WORK_ITEM,
        target_plan_id=plan_view.plan.plan_id,
        title="DNS and service baseline",
        objective="Collect an explicit attack-surface baseline.",
        assessment_focus=("attack_surface",),
        template_id="attack_surface_baseline",
        coverage_blueprint_refs=("attack_surface.v1",),
        agent_profile_id="runtime-v3-recon-agent",
        resource_scope_targets=("example.test",),
    )
    proposal = service.create_plan_proposal(proposal_request)
    duplicate = service.create_plan_proposal(proposal_request)
    assert duplicate.proposal.proposal_id == proposal.proposal.proposal_id

    accepted = service.accept_plan_proposal(
        proposal.proposal.proposal_id,
        actor_id="operator",
    )
    assert accepted.created_object_kind == "work_item"
    assert accepted.work_item is not None
    assert accepted.work_item.item.origin.value == "agent_proposal"
    assert accepted.work_item.item.plan_id == plan_view.plan.plan_id
    repeated = service.accept_plan_proposal(
        proposal.proposal.proposal_id,
        actor_id="operator",
    )
    assert repeated.created_object_id == accepted.created_object_id
    assert len(service.list_work_items("proj-v41")) == 1
    assert runtime_store.scan_runs() == ()

    launch = service.launch_work_item(
        accepted.created_object_id,
        actor_id="operator",
    )
    assert launch.run_id.startswith("run-")
    repeated_launch = service.launch_work_item(
        accepted.created_object_id,
        actor_id="operator",
    )
    assert repeated_launch.run_id == launch.run_id
    assert repeated_launch.idempotent is True
    assert len(runtime_store.scan_runs()) == 1
    launched_task = runtime_store.task(launch.run_id)
    assert launched_task.metadata["coverage_blueprint_refs"] == [
        "attack_surface.v1"
    ]
    assert launched_task.metadata["coverage_rubric"]
    assert {
        item["dimension_id"]
        for item in launched_task.metadata["coverage_rubric"]
    } >= {"dns_resolution", "tcp_services", "http_endpoint"}


def test_admission_enforces_global_project_and_session_limits(tmp_path: Path) -> None:
    db_path = tmp_path / "admission.sqlite3"
    runtime_store = RuntimeV3SQLiteStore(db_path)

    def add_run(run_id: str, project_id: str, session_id: str, status: RunStatus) -> None:
        runtime_store.create_run(
            run_id,
            TaskSpec(
                task_id=f"task-{run_id}",
                objective="Admission fixture",
                metadata={
                    "project_id": project_id,
                    "work_session_id": session_id,
                },
            ),
        )
        runtime_store.set_run_status(run_id, status)

    add_run("run-1", "proj-a", "ws-a1", RunStatus.RUNNING)
    add_run("run-2", "proj-a", "ws-a2", RunStatus.PAUSED)
    add_run("run-3", "proj-b", "ws-b1", RunStatus.RUNNING)
    add_run("run-terminal", "proj-b", "ws-b2", RunStatus.SUCCEEDED)
    service = RuntimeV3AdmissionService(
        runtime_store=runtime_store,
        limits=AdmissionLimits(
            max_active_runs_global=3,
            max_active_runs_per_project=2,
            max_active_runs_per_session=1,
        ),
    )
    snapshot = service.snapshot(project_id="proj-a", work_session_id="ws-a1")
    assert snapshot["active_global"] == 3
    assert snapshot["active_project"] == 2
    assert snapshot["active_session"] == 1
    with pytest.raises(AdmissionBlockedError) as exc:
        service.ensure_can_start(project_id="proj-a", work_session_id="ws-a1")
    assert exc.value.code == "capacity_blocked"
    assert exc.value.details["blocked_scope"] == "session"

    with pytest.raises(AdmissionBlockedError) as global_exc:
        RuntimeV3AdmissionService(
            runtime_store=runtime_store,
            limits=AdmissionLimits(
                max_active_runs_global=3,
                max_active_runs_per_project=3,
                max_active_runs_per_session=2,
            ),
        ).ensure_can_start(project_id="proj-c", work_session_id="ws-c1")
    assert global_exc.value.details["blocked_scope"] == "global"


def test_default_admission_is_resource_aware_not_a_small_count_cap(
    tmp_path: Path,
) -> None:
    runtime_store = RuntimeV3SQLiteStore(tmp_path / "resource-admission.sqlite3")
    for index in range(3):
        runtime_store.create_run(
            f"run-resource-{index}",
            TaskSpec(
                task_id=f"task-resource-{index}",
                objective="Resource-aware fixture",
                metadata={
                    "project_id": "proj-resource",
                    "work_session_id": f"ws-{index}",
                    "environment_profile": "kali-full",
                    "resource_reservation": {
                        "cpu_cores": 0.5,
                        "memory_mb": 512,
                        "workspace_mb": 2048,
                    },
                },
            ),
        )
        runtime_store.set_run_status(f"run-resource-{index}", RunStatus.RUNNING)
    snapshot = HostResourceSnapshot(
        cpu_cores=16,
        load_average_1m=0.5,
        memory_total_mb=32 * 1024,
        memory_available_mb=24 * 1024,
        disk_total_mb=200 * 1024,
        disk_free_mb=150 * 1024,
        source="fixture",
        available=True,
    )
    service = RuntimeV3AdmissionService(
        runtime_store=runtime_store,
        resource_probe=lambda _profile: snapshot,
    )
    state = service.ensure_can_start(
        project_id="proj-resource",
        work_session_id="ws-new",
    )
    assert state["limits"]["max_active_runs_global"] == 0
    assert state["limits"]["max_active_runs_per_project"] == 0
    assert state["active_project"] == 3
    assert state["remaining_run_slots"] > 0
    assert state["reserved"]["cpu_cores"] == 1.5

    low_memory = HostResourceSnapshot(
        cpu_cores=8,
        load_average_1m=0.2,
        memory_total_mb=2048,
        memory_available_mb=512,
        disk_total_mb=100 * 1024,
        disk_free_mb=80 * 1024,
        source="fixture",
        available=True,
    )
    low = RuntimeV3AdmissionService(
        runtime_store=runtime_store,
        resource_probe=lambda _profile: low_memory,
    )
    with pytest.raises(AdmissionBlockedError) as resource_exc:
        low.ensure_can_start(
            project_id="proj-resource",
            work_session_id="ws-another",
        )
    assert resource_exc.value.details["blocked_scope"] == "memory"

    with pytest.raises(AdmissionBlockedError) as session_exc:
        service.ensure_can_start(
            project_id="proj-resource",
            work_session_id="ws-0",
        )
    assert session_exc.value.details["blocked_scope"] == "session"


def test_project_relations_merge_only_explicit_structured_edges() -> None:
    dns_one = normalize_observation(
        Observation(
            observation_id="obs-dns-1",
            run_id="run-1",
            step=1,
            kind="dns_records",
            source_capability="recon.dns.resolve",
            target="Example.Test",
            summary="resolved address",
            payload={"host": "Example.Test.", "addresses": ["192.0.2.10"]},
        ),
        project_id="proj-rel",
        evidence_ids=("ev-1",),
    )
    dns_two = normalize_observation(
        Observation(
            observation_id="obs-dns-2",
            run_id="run-2",
            step=1,
            kind="dns_records",
            source_capability="recon.dns.resolve",
            target="example.test",
            summary="resolved again",
            payload={"host": "example.test", "addresses": ["192.0.2.10"]},
        ),
        project_id="proj-rel",
        evidence_ids=("ev-2",),
    )
    web = normalize_observation(
        Observation(
            observation_id="obs-http",
            run_id="run-2",
            step=2,
            kind="http_response",
            source_capability="web.http.request",
            target="https://example.test/login",
            summary="HTTP response",
            payload={"url": "https://example.test/login", "status": 200},
        ),
        project_id="proj-rel",
        evidence_ids=("ev-3",),
    )
    assert [item.relation_type for item in dns_one.relations] == ["resolves_to"]
    assert [item.relation_type for item in web.relations] == ["hosted_on"]
    projection = build_project_relation_projection(
        "proj-rel",
        (dns_one, dns_two, web),
    )
    assert projection.total == 2
    by_type = {item.relation_type: item for item in projection.relations}
    assert by_type["resolves_to"].run_ids == ("run-1", "run-2")
    assert by_type["resolves_to"].evidence_ids == ("ev-1", "ev-2")
    assert by_type["hosted_on"].source_type == "url"
    assert len(projection.projection_sha256) == 64

    empty = normalize_observation(
        Observation(
            observation_id="obs-empty",
            run_id="run-3",
            step=1,
            kind="dns_reverse",
            source_capability="recon.dns.reverse",
            target="192.0.2.10",
            payload={"address": "192.0.2.10", "hostname": "", "aliases": []},
        ),
        project_id="proj-rel",
    )
    assert empty.relations == ()


def test_model_facing_proposal_capability_only_creates_pending_draft(
    tmp_path: Path,
) -> None:
    product_service, service, runtime_store = _services(tmp_path)
    _create_project(product_service)
    work_session = product_service.create_work_session(
        WorkSessionCreateRequest(
            project_id="proj-v41",
            kind=WorkSessionKind.AGENT_CHAT,
            title="Proposal session",
        )
    )
    session_id = work_session.session.work_session_id
    runtime_store.create_run(
        "run-proposal",
        TaskSpec(
            task_id="task-proposal",
            objective="Propose an attack surface assessment.",
            metadata={
                "project_id": "proj-v41",
                "work_session_id": session_id,
                "session_scope_id": "run-proposal",
            },
        ),
    )
    handler = build_assessment_planning_handler(service)
    result = handler(
        {
            "intent": "save_work_item",
            "title": "Attack surface baseline",
            "objective": "Map the authorized surface.",
            "assessment_focus": ["attack_surface"],
            "template_id": "attack_surface_baseline",
            "resource_scope_targets": ["example.test"],
        },
        runtime_store.task("run-proposal"),
        CapabilityProviderKind.INTERNAL_SERVICE,
    )
    assert result["status"] == "ok"
    proposal_id = result["payload"]["proposal_id"]
    assert service.list_work_items("proj-v41") == ()
    assert service.list_plans("proj-v41") == ()
    assert len(runtime_store.scan_runs()) == 1
    accepted = service.accept_plan_proposal(proposal_id, actor_id="operator")
    assert accepted.created_object_kind == "work_item"
    assert len(service.list_work_items("proj-v41")) == 1

    unbound = handler(
        {"intent": "save_work_item", "title": "No project"},
        TaskSpec(task_id="task-unbound", objective="Unbound"),
        CapabilityProviderKind.INTERNAL_SERVICE,
    )
    assert unbound["status"] == "error"
    assert unbound["payload"]["error_code"] == "project_required"


def test_work_item_view_reports_capacity_blocked_from_live_admission(
    tmp_path: Path,
) -> None:
    product_service, service, _runtime_store = _services(tmp_path)
    product_service.admission_service = RuntimeV3AdmissionService(
        runtime_store=product_service.runtime_store,
        limits=AdmissionLimits(
            max_active_runs_global=2,
            max_active_runs_per_project=1,
            max_active_runs_per_session=1,
        ),
    )
    _create_project(product_service)
    first = service.create_work_item(
        "proj-v41",
        WorkItemCreateRequest(
            title="First baseline",
            objective="Run the first baseline.",
            assessment_focus=("attack_surface",),
            resource_scope_targets=("example.test",),
        ),
    )
    second = service.create_work_item(
        "proj-v41",
        WorkItemCreateRequest(
            title="Second baseline",
            objective="Wait for capacity before running.",
            assessment_focus=("attack_surface",),
            resource_scope_targets=("example.test",),
        ),
    )
    service.launch_work_item(first.item.work_item_id)
    refreshed = {item.item.work_item_id: item for item in service.list_work_items("proj-v41")}
    assert refreshed[first.item.work_item_id].status.value == "running"
    assert refreshed[second.item.work_item_id].status.value == "capacity_blocked"


def test_failed_work_item_launch_discards_empty_work_session(
    tmp_path: Path,
) -> None:
    product_service, service, _runtime_store = _services(tmp_path)
    _create_project(product_service)
    item = service.create_work_item(
        "proj-v41",
        WorkItemCreateRequest(
            title="Cleanup baseline",
            objective="Exercise launch failure cleanup.",
            assessment_focus=("attack_surface",),
            resource_scope_targets=("example.test",),
        ),
    )
    original = product_service._start_run
    assert original is not None

    def fail_launch(**_kwargs: object) -> dict[str, object]:
        raise RuntimeError("synthetic launch failure")

    product_service._start_run = fail_launch
    with pytest.raises(RuntimeError, match="synthetic launch failure"):
        service.launch_work_item(item.item.work_item_id)
    assert product_service.product_store.list_work_sessions(project_id="proj-v41") == ()

    product_service._start_run = original
    launched = service.launch_work_item(item.item.work_item_id)
    assert launched.run_id


def test_work_item_launch_revalidates_current_project_scope(
    tmp_path: Path,
) -> None:
    product_service, service, _runtime_store = _services(tmp_path)
    _create_project(product_service)
    item = service.create_work_item(
        "proj-v41",
        WorkItemCreateRequest(
            title="Scoped baseline",
            objective="Verify the live project scope before launch.",
            assessment_focus=("attack_surface",),
            resource_scope_targets=("example.test",),
        ),
    )
    project, _config = product_service.ensure_project("proj-v41")
    narrowed = project.scope_snapshot.model_copy(
        update={"allowed_roots": ("other.test",)}
    )
    product_service.product_store.save_project_authorization(
        "proj-v41",
        narrowed,
    )
    with pytest.raises(AssessmentOperationError) as exc:
        service.launch_work_item(item.item.work_item_id)
    assert exc.value.code == "scope_denied"


def test_pending_proposal_limit_applies_without_a_work_session(
    tmp_path: Path,
) -> None:
    product_service, _service, _runtime_store = _services(tmp_path)
    service = RuntimeV3AssessmentService(
        product_service=product_service,
        max_pending_proposals=1,
    )
    _create_project(product_service)
    service.create_plan_proposal(
        PlanProposalCreateRequest(
            project_id="proj-v41",
            title="First proposal",
            assessment_focus=("attack_surface",),
        )
    )
    with pytest.raises(AssessmentConflictError) as exc:
        service.create_plan_proposal(
            PlanProposalCreateRequest(
                project_id="proj-v41",
                title="Second proposal",
                assessment_focus=("attack_surface",),
            )
        )
    assert exc.value.code == "proposal_limit_reached"


def test_agent_kernel_can_choose_project_scoped_proposal_capability(
    tmp_path: Path,
) -> None:
    product_service, service, runtime_store = _services(tmp_path)
    _create_project(product_service)
    work_session = product_service.create_work_session(
        WorkSessionCreateRequest(
            project_id="proj-v41",
            kind=WorkSessionKind.AGENT_CHAT,
            title="Kernel proposal path",
        )
    )
    task = TaskSpec(
        task_id="task-kernel-proposal",
        objective="Propose an attack-surface baseline for operator review.",
        task_type="general",
        capability_packs=("assessment-planning",),
        metadata={
            "project_id": "proj-v41",
            "work_session_id": work_session.session.work_session_id,
            "session_scope_id": "run-kernel-proposal",
        },
    )
    runtime_store.create_run("run-kernel-proposal", task)

    class ProposalModel:
        phase = 0

        def decide(
            self,
            context: ModelVisibleContext,
            capabilities: tuple[object, ...],
        ) -> AgentAction:
            del context
            active = {str(getattr(item, "capability_id", "")) for item in capabilities}
            assert "assessment.plan.propose" in active
            if self.phase == 0:
                self.phase = 1
                return AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="assessment.plan.propose",
                    arguments={
                        "intent": "save_work_item",
                        "title": "Operator-confirmed baseline",
                        "objective": "Map the authorized attack surface.",
                        "assessment_focus": ["attack_surface"],
                        "template_id": "attack_surface_baseline",
                        "resource_scope_targets": ["example.test"],
                    },
                )
            return AgentAction(
                kind=ActionKind.FINISH,
                finish_reason="pending proposal prepared",
            )

    class AcceptedVerifier:
        def verify(
            self,
            task: TaskSpec,
            action: AgentAction,
            observations: tuple[Observation, ...],
        ) -> VerificationResult:
            del task, action, observations
            return VerificationResult(status="accepted")

    workspace = tmp_path / "kernel-workspace"
    workspace.mkdir()
    pack = build_assessment_planning_pack(
        build_assessment_planning_handler(service)
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        extra_packs=(pack,),
        allowed_pack_ids=("assessment-planning",),
    )
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        policy=PolicyEngine(
            scope=ScopeEnvelope(("example.test",)),
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "kernel-artifacts"),
    )
    result = AgentKernel(
        model=ProposalModel(),
        tools=ToolRuntimeAdapter(runtime),
        capabilities=registry.capabilities_for_task(task),
        verifier=AcceptedVerifier(),
        max_steps=3,
    ).run(task, run_id="run-kernel-proposal")

    assert result.status is RunStatus.SUCCEEDED
    proposals = service.list_plan_proposals("proj-v41")
    assert len(proposals) == 1
    assert proposals[0].proposal.status.value == "pending_confirmation"
    assert proposals[0].proposal.run_id == "run-kernel-proposal"
    assert service.list_plans("proj-v41") == ()
    assert service.list_work_items("proj-v41") == ()
