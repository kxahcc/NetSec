from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.runtime_v3_tool_inventory import (  # noqa: E402
    build_platform_tool_inventory,
)
from netsec_control_plane.model_config import litellm_available  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RESIDENT_BASE_CAPABILITY_IDS,
    CapabilityDependencyStatus,
    CapabilityProviderKind,
)
from tests.unit.runtime_v3_control_plane_support import (  # noqa: E402
    runtime_v3_client,
    runtime_v3_settings,
)


def test_runtime_config_reports_live_sqlite_connection(tmp_path: Path) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        runtime_config = client.get("/runtime-config").json()
        system_status = client.get("/system/status").json()
    finally:
        client.close()

    assert runtime_config["active"]["database"]["mode"] == "sqlite"
    assert runtime_config["active"]["database"]["connected"] is True
    assert runtime_config["active"]["database"]["persistent"] is True
    assert system_status["runtime"]["database_configured"] is True
    assert system_status["runtime"]["database_connected"] is True
    assert system_status["runtime"]["database_mode"] == "sqlite"
    assert "worker_pool_role" not in system_status["runtime"]["agent_execution"]
    assert system_status["model"]["litellm_available"] is litellm_available()
    assert isinstance(system_status["model"]["fallback_active"], bool)


def test_system_status_reports_complete_knowledge_embedding_and_retrieval_state(
    tmp_path: Path,
) -> None:
    settings = runtime_v3_settings(
        tmp_path,
        knowledge_embedding={"provider": "hash", "model": "hash-feature-v1"},
        knowledge_retrieval={"strategy": "hybrid", "graph_expansion_enabled": True},
    )
    client = runtime_v3_client(tmp_path, settings=settings)
    try:
        knowledge = client.get("/system/status").json()["knowledge"]
    finally:
        client.close()

    assert knowledge["embedding_configured"] is True
    assert knowledge["embedding_provider"] == "hash"
    assert knowledge["embedding_model"] == "hash-feature-v1"
    assert knowledge["retrieval_strategy"] == "hybrid"
    assert knowledge["vector_retrieval_backend"] == "python_json_cosine"
    assert all("undefined" not in str(value).lower() for value in knowledge.values())


def test_system_status_keeps_lexical_retrieval_explicit_when_embeddings_are_only_configured(
    tmp_path: Path,
) -> None:
    settings = runtime_v3_settings(
        tmp_path,
        knowledge_embedding={"provider": "hash", "model": "hash-feature-v1"},
    )
    client = runtime_v3_client(tmp_path, settings=settings)
    try:
        knowledge = client.get("/system/status").json()["knowledge"]
    finally:
        client.close()

    assert knowledge["embedding_configured"] is True
    assert knowledge["embedding_provider"] == "hash"
    assert knowledge["embedding_model"] == "hash-feature-v1"
    assert knowledge["retrieval_strategy"] == "bm25"
    assert knowledge["vector_retrieval_backend"] == "disabled"


def test_runtime_config_reports_the_effective_runtime_policy_admission(
    tmp_path: Path,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        saved = client.put(
            "/runtime-v3/runtime-policy",
            json={
                "admission": {
                    "max_active_runs_global": 3,
                    "max_active_runs_per_project": 2,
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
        assert saved.status_code == 200, saved.text
        admission = client.get("/runtime-config").json()["active"]["runtime_v3"][
            "admission"
        ]
        assert admission["max_active_runs_global"] == 3
        assert admission["max_active_runs_per_project"] == 2
        assert admission["max_active_runs_per_session"] == 1
    finally:
        client.close()


def test_tool_inventory_counts_callable_mcp_tools_without_double_counting() -> None:
    connectors = (
        SimpleNamespace(
            server_id="server-ok",
            enabled=True,
            approval_status="approved",
            availability="configured",
            risk_level="low",
            notes="",
        ),
        SimpleNamespace(
            server_id="server-pending",
            enabled=True,
            approval_status="pending",
            availability="pending_approval",
            risk_level="low",
            notes="",
        ),
        SimpleNamespace(
            server_id="server-disabled",
            enabled=False,
            approval_status="approved",
            availability="disabled",
            risk_level="low",
            notes="",
        ),
    )
    tool_schemas = (
        SimpleNamespace(
            server_id="server-ok",
            tool_name="alpha",
            title="alpha",
            description="",
            availability="available_with_server",
        ),
        SimpleNamespace(
            server_id="server-ok",
            tool_name="beta",
            title="beta",
            description="",
            availability="blocked_by_server",
        ),
        SimpleNamespace(
            server_id="server-pending",
            tool_name="gamma",
            title="gamma",
            description="",
            availability="cataloged",
        ),
    )
    store = SimpleNamespace(
        response=lambda: SimpleNamespace(
            connectors=connectors,
            tool_schemas=tool_schemas,
        )
    )

    inventory = build_platform_tool_inventory(
        catalog_provider=lambda: SimpleNamespace(capability_packs=()),
        mcp_config_store=store,
    )
    metrics = inventory["metrics"]
    assert metrics["external_mcp_server_count"] == 3
    assert metrics["external_mcp_total"] == 3
    assert metrics["external_mcp_callable"] == 1
    assert metrics["external_mcp_callable"] <= metrics["external_mcp_total"]

    items = {item["item_id"]: item for item in inventory["items"]}
    assert items["mcp.server.server-ok"]["callable"] is True
    assert items["mcp.tool.server-ok.alpha"]["callable"] is True
    assert items["mcp.tool.server-ok.beta"]["callable"] is False
    assert items["mcp.tool.server-pending.gamma"]["callable"] is False


def test_tool_inventory_reports_mcp_credential_blocked_tools_honestly() -> None:
    connector = SimpleNamespace(
        server_id="github-security",
        enabled=True,
        approval_status="approved",
        availability="configured",
        risk_level="high",
        notes="",
    )
    tool_schemas = (
        SimpleNamespace(
            server_id="github-security",
            tool_name="repo_scan",
            title="Scan repository",
            description="Scan a repository.",
            availability="available_with_server",
            callable=True,
            credential_mode="ready",
            credential_source="declared",
            credential_providers=("github",),
            required_credentials=("GITHUB_TOKEN",),
            optional_credentials=(),
            missing_credentials=(),
        ),
        SimpleNamespace(
            server_id="github-security",
            tool_name="secret_scan",
            title="Scan secrets",
            description="Scan repository secrets.",
            availability="blocked_by_credentials",
            callable=False,
            credential_mode="blocked",
            credential_source="declared",
            credential_providers=("github",),
            required_credentials=("GITHUB_TOKEN",),
            optional_credentials=(),
            missing_credentials=("GITHUB_TOKEN",),
        ),
        SimpleNamespace(
            server_id="github-security",
            tool_name="unknown_operation",
            title="Unknown operation",
            description="Unclassified operation.",
            availability="blocked_by_credentials",
            callable=False,
            credential_mode="unverified",
            credential_source="unclassified",
            credential_providers=(),
            required_credentials=(),
            optional_credentials=(),
            missing_credentials=(),
        ),
    )
    store = SimpleNamespace(
        response=lambda: SimpleNamespace(
            connectors=(connector,),
            tool_schemas=tool_schemas,
        )
    )

    inventory = build_platform_tool_inventory(
        catalog_provider=lambda: SimpleNamespace(
            capability_packs=(),
            builtin_capabilities=(),
        ),
        mcp_config_store=store,
    )

    metrics = inventory["metrics"]
    assert metrics["external_mcp_total"] == 3
    assert metrics["external_mcp_callable"] == 1
    assert metrics["external_mcp_ready"] == 1
    assert metrics["external_mcp_blocked"] == 1
    assert metrics["external_mcp_unverified"] == 1
    items = {item["item_id"]: item for item in inventory["items"]}
    blocked = items["mcp.tool.github-security.secret_scan"]
    assert blocked["callable"] is False
    assert blocked["availability"] == "blocked_by_credentials"
    assert blocked["credential_mode"] == "blocked"
    assert blocked["missing_credentials"] == ["GITHUB_TOKEN"]


def test_tool_inventory_projects_mcp_once_and_separates_builtins() -> None:
    connectors = (
        SimpleNamespace(
            server_id="server-ok",
            enabled=True,
            approval_status="approved",
            availability="configured",
            risk_level="low",
            notes="",
        ),
    )
    tool_schemas = (
        SimpleNamespace(
            server_id="server-ok",
            tool_name="alpha",
            title="alpha",
            description="",
            availability="available_with_server",
        ),
    )
    store = SimpleNamespace(
        response=lambda: SimpleNamespace(
            connectors=connectors,
            tool_schemas=tool_schemas,
        )
    )
    catalog = SimpleNamespace(
        capability_packs=(
            SimpleNamespace(
                pack_id="mcp",
                capabilities=(
                    SimpleNamespace(
                        capability_id="mcp.server-ok.alpha",
                        domains=("mcp",),
                        description="MCP adapter copy",
                        risk="medium",
                        metadata={},
                        provider_chain=(
                            CapabilityProviderKind.REMOTE_MCP,
                        ),
                    ),
                ),
            ),
            SimpleNamespace(
                pack_id="native-test",
                capabilities=(
                    SimpleNamespace(
                        capability_id="web.http.request",
                        domains=("web",),
                        description="resident HTTP",
                        risk="low",
                        metadata={},
                        provider_chain=(
                            CapabilityProviderKind.PYTHON_RUNTIME,
                        ),
                    ),
                    SimpleNamespace(
                        capability_id="recon.dns.resolve",
                        domains=("recon",),
                        description="specialist adapter",
                        risk="low",
                        metadata={},
                        provider_chain=(
                            CapabilityProviderKind.PYTHON_RUNTIME,
                        ),
                    ),
                ),
            ),
        ),
        builtin_capabilities=(
            SimpleNamespace(
                capability_id="capability.search",
                domains=("core",),
                description="search packs",
                risk="low",
                model_hidden=False,
                provider_chain=("internal_service",),
            ),
            SimpleNamespace(
                capability_id="mutation.verify_cleanup",
                domains=("core", "mutation"),
                description="verify cleanup",
                risk="low",
                model_hidden=True,
                provider_chain=("internal_service",),
            ),
        ),
    )

    inventory = build_platform_tool_inventory(
        catalog_provider=lambda: catalog,
        mcp_config_store=store,
    )
    items = {item["item_id"]: item for item in inventory["items"]}

    assert "mcp.server-ok.alpha" not in items
    assert items["mcp.tool.server-ok.alpha"]["layer"] == "external_mcp"
    assert items["web.http.request"]["layer"] == "agent_builtin"
    assert items["recon.dns.resolve"]["layer"] == "native_adapter"
    assert items["capability.search"]["layer"] == "agent_builtin"
    assert items["capability.search"]["visible_to_llm"] is True
    assert items["mutation.verify_cleanup"]["visible_to_llm"] is False
    assert inventory["metrics"]["builtin_total"] == 3
    assert inventory["metrics"]["adapter_total"] == 1
    assert inventory["metrics"]["external_mcp_total"] == 1
    item_ids = [item["item_id"] for item in inventory["items"]]
    assert len(item_ids) == len(set(item_ids))


def test_production_tool_inventory_exposes_all_builtin_core_capabilities(
    tmp_path: Path,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        created = client.post(
            "/runtime-v3/projects",
            json={
                "project_id": "tool-inventory-project",
                "title": "Tool inventory",
                "targets": ["example.test"],
                "risk_mode": "manual_review",
            },
        )
        assert created.status_code == 201, created.text
        catalog = client.get(
            "/runtime-v3/projects/tool-inventory-project/catalog"
        ).json()
        inventory = client.get("/tool-inventory").json()
    finally:
        client.close()

    expected_builtins = set(RESIDENT_BASE_CAPABILITY_IDS) | {
        "mutation.verify_cleanup"
    }
    catalog_builtins = {
        item["capability_id"] for item in catalog["builtin_capabilities"]
    }
    items = {item["item_id"]: item for item in inventory["items"]}
    builtin_ids = {
        item["item_id"]
        for item in inventory["items"]
        if item["layer"] == "agent_builtin"
    }

    assert catalog_builtins == expected_builtins
    assert builtin_ids == expected_builtins
    assert inventory["metrics"]["builtin_total"] == len(expected_builtins)
    for capability_id in (
        "capability.search",
        "artifact.read",
        "skill.search",
    ):
        assert items[capability_id]["layer"] == "agent_builtin"
        assert items[capability_id]["visible_to_llm"] is True
    assert items["mutation.verify_cleanup"]["layer"] == "agent_builtin"
    assert items["mutation.verify_cleanup"]["visible_to_llm"] is False
    assert items["web.http.request"]["layer"] == "agent_builtin"
    assert not any(
        item["layer"] == "native_adapter" and item["source"] == "mcp"
        for item in inventory["items"]
    )
    assert len(items) == len(inventory["items"])


def test_tool_inventory_reflects_capability_dependency_preflight() -> None:
    catalog = SimpleNamespace(
        capability_packs=(
            SimpleNamespace(
                pack_id="native-test",
                capabilities=(
                    SimpleNamespace(
                        capability_id="fixture.available",
                        domains=("fixture",),
                        description="available fixture",
                        risk="low",
                        metadata={"binary": "nmap"},
                        provider_chain=(CapabilityProviderKind.NATIVE_PROCESS,),
                    ),
                    SimpleNamespace(
                        capability_id="fixture.unverified",
                        domains=("fixture",),
                        description="unverified fixture",
                        risk="low",
                        metadata={},
                        provider_chain=(CapabilityProviderKind.CONTAINER_PROCESS,),
                    ),
                    SimpleNamespace(
                        capability_id="fixture.unavailable",
                        domains=("fixture",),
                        description="unavailable fixture",
                        risk="low",
                        metadata={},
                        provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
                    ),
                ),
            ),
        )
    )
    preflight = (
        SimpleNamespace(
            capability_id="fixture.available",
            status="available",
            reason="",
            selected_provider=CapabilityProviderKind.NATIVE_PROCESS,
            binary="nmap",
            dependencies=(
                CapabilityDependencyStatus(
                    provider=CapabilityProviderKind.NATIVE_PROCESS,
                    kind="binary",
                    name="nmap",
                    status="available",
                    detail="required binary is installed",
                ),
            ),
        ),
        SimpleNamespace(
            capability_id="fixture.unverified",
            status="unverified",
            reason="binary availability is verified by the container provider",
            selected_provider=CapabilityProviderKind.CONTAINER_PROCESS,
            binary="tool",
            dependencies=(
                CapabilityDependencyStatus(
                    provider=CapabilityProviderKind.CONTAINER_PROCESS,
                    kind="binary",
                    name="tool",
                    status="unverified",
                    detail="verified inside the container",
                ),
            ),
        ),
        SimpleNamespace(
            capability_id="fixture.unavailable",
            status="unavailable",
            reason="required Python module is not installed: z3",
            selected_provider=CapabilityProviderKind.PYTHON_RUNTIME,
            binary="",
            dependencies=(
                CapabilityDependencyStatus(
                    provider=CapabilityProviderKind.PYTHON_RUNTIME,
                    kind="python_module",
                    name="z3",
                    status="unavailable",
                    detail="required Python module is not installed: z3",
                ),
            ),
        ),
    )
    inventory = build_platform_tool_inventory(
        catalog_provider=lambda: catalog,
        capability_preflight_provider=lambda: preflight,
    )
    items = {item["item_id"]: item for item in inventory["items"]}
    assert items["fixture.available"]["callable"] is True
    assert items["fixture.unverified"]["callable"] is True
    assert items["fixture.unavailable"]["callable"] is False
    assert items["fixture.unavailable"]["visible_to_llm"] is False
    assert items["fixture.unavailable"]["availability"] == "missing"
    assert "z3" in items["fixture.unavailable"]["repair_hint"]
    assert items["fixture.available"]["binary"] == "nmap"
    assert items["fixture.available"]["runtime_provider"] == "native_process"
    assert items["fixture.available"]["dependencies"][0]["name"] == "nmap"
    assert items["fixture.available"]["dependencies"][0]["status"] == "available"
    assert items["fixture.unverified"]["binary"] == "tool"
    assert items["fixture.unverified"]["runtime_provider"] == "container_process"
    assert items["fixture.unverified"]["dependencies"][0]["status"] == "unverified"
    assert items["fixture.unavailable"]["binary"] == ""
    assert items["fixture.unavailable"]["runtime_provider"] == "python_runtime"
    assert items["fixture.unavailable"]["dependencies"][0]["name"] == "z3"
    assert items["fixture.unavailable"]["dependencies"][0]["status"] == "unavailable"
    metrics = inventory["metrics"]
    assert metrics["adapter_total"] == 3
    assert metrics["adapter_callable"] == 2
    assert metrics["missing_count"] == 1


def test_tool_inventory_environment_profile_reaches_preflight_provider() -> None:
    catalog = SimpleNamespace(
        capability_packs=(
            SimpleNamespace(
                pack_id="environment-fixture",
                capabilities=(
                    SimpleNamespace(
                        capability_id="fixture.environment",
                        domains=("fixture",),
                        description="environment fixture",
                        risk="low",
                        metadata={"binary": "tool"},
                        provider_chain=(CapabilityProviderKind.NATIVE_PROCESS,),
                    ),
                ),
            ),
        )
    )
    calls: list[str] = []

    def provider(environment_profile: str):
        calls.append(environment_profile)
        return (
            SimpleNamespace(
                capability_id="fixture.environment",
                status="unverified",
                reason="binary availability is verified by the remote SSH provider",
                selected_provider=CapabilityProviderKind.NATIVE_PROCESS,
                binary="tool",
                dependencies=(
                    CapabilityDependencyStatus(
                        provider=CapabilityProviderKind.NATIVE_PROCESS,
                        kind="binary",
                        name="tool",
                        status="unverified",
                        detail="owned by the remote VM",
                    ),
                ),
            ),
        )

    inventory = build_platform_tool_inventory(
        catalog_provider=lambda: catalog,
        capability_preflight_provider=provider,
        environment_profile="remote-vm",
    )

    assert calls == ["remote-vm"]
    assert inventory["environment_profile"] == "remote-vm"
    assert inventory["items"][0]["dependencies"][0]["detail"] == "owned by the remote VM"


def test_settings_locale_sources_have_no_retired_v2_action_copy() -> None:
    assert not (
        ROOT / "apps" / "web" / "src" / "features" / "settings" / "settings-action-codes.ts"
    ).exists()
    assert not (ROOT / "apps" / "web" / "src" / "locales" / "reviewLabels.ts").exists()
    assert not (ROOT / "apps" / "web" / "src" / "locales" / "asmDepth.ts").exists()
    web_src = ROOT / "apps" / "web" / "src"
    locale_sources = [web_src / "i18n.tsx", *sorted((web_src / "locales").glob("*.ts"))]
    for source_path in locale_sources:
        source = source_path.read_text(encoding="utf-8")
        for retired in (
            "runtimeV3.cockpit.",
            "backToAgentCockpit",
            "noEngagement",
            "engagementIdOptional",
            "Agent Worker",
            "Worker 池",
            "worker_pool_role",
            '"governance.',
            '"settings.preflight.',
            '"settings.remediation.',
            '"settings.readiness.',
            '"session.cockpit.',
        ):
            assert retired not in source, (source_path.relative_to(ROOT), retired)
