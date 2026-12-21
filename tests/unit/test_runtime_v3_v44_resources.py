from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
for relative in ("packages/contracts", "services/control_plane", "services/knowledge", "services/skills"):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectResourcePolicy,
    ResourceSelection,
    ResourceSelectionMode,
)
from netsec_control_plane.runtime_v3_resource_catalog import (  # noqa: E402
    build_project_resource_matrix,
    build_unified_resource_catalog,
    collect_unified_resource_catalog,
)


def _policy(*, skills: ResourceSelection, mcp: ResourceSelection) -> ProjectResourcePolicy:
    return ProjectResourcePolicy(
        capability_packs=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST,
            ids=("web-api", "missing-pack"),
        ),
        environment_profiles=ResourceSelection(
            mode=ResourceSelectionMode.ALL_INSTALLED,
        ),
        skills=skills,
        mcp_connectors=mcp,
        knowledge_collections=ResourceSelection(
            mode=ResourceSelectionMode.NONE,
        ),
    )


def _mcp(server_id: str, **overrides):
    payload = {
        "server_id": server_id,
        "title": server_id,
        "description": f"{server_id} connector",
        "version": "1.0.0",
        "source": "runtime_config",
        "transport": "http",
        "risk_level": "low",
        "enabled": True,
        "approval_status": "approved",
        "availability": "configured",
        "credentials": ({"required": True, "configured": True},),
        "tools": ("lookup",),
        "check_issues": ("ok:http_url",),
        "capability_summary": "Read-only lookup",
        "updated_at": "2026-12-20T08:00:00Z",
        "command": ("--token", "MCP_SECRET_DO_NOT_EXPOSE"),
        "url": "https://private.example.test/mcp?token=MCP_SECRET_DO_NOT_EXPOSE",
    }
    payload.update(overrides)
    return payload


def test_v44_catalog_classifies_health_and_never_exposes_mcp_secrets() -> None:
    project = SimpleNamespace(project_id="proj-a")
    policy = _policy(
        skills=ResourceSelection(mode=ResourceSelectionMode.NONE),
        mcp=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST,
            ids=("available",),
        ),
    )
    connectors = (
        _mcp("available"),
        _mcp(
            "pending",
            approval_status="pending",
            availability="pending_approval",
            tools=("pending_tool",),
        ),
        _mcp(
            "disabled",
            enabled=False,
            availability="disabled",
            tools=("disabled_tool",),
        ),
        _mcp(
            "missing-creds",
            credentials=({"required": True, "configured": False},),
            tools=("needs_key",),
        ),
        _mcp(
            "rejected",
            approval_status="rejected",
            availability="pending_approval",
            tools=("rejected_tool",),
        ),
        _mcp("no-tools", tools=()),
    )
    view = build_unified_resource_catalog(
        mcp_connectors=connectors,
        projects=((project, policy),),
    )
    items = {item.resource_id: item for item in view.mcp_connectors}

    assert items["available"].health == "available"
    assert items["available"].project_usage_count == 1
    assert items["available"].project_ids == ("proj-a",)
    assert items["pending"].health == "pending_approval"
    assert "pending_approval" in items["pending"].issue_codes
    assert items["disabled"].health == "disabled"
    assert items["missing-creds"].health == "degraded"
    assert "credentials_missing" in items["missing-creds"].issue_codes
    assert items["rejected"].health == "blocked"
    assert "rejected" in items["rejected"].issue_codes
    assert items["no-tools"].health == "degraded"
    assert "tool_catalog_empty" in items["no-tools"].issue_codes

    serialized = json.dumps(view.model_dump(mode="json"), ensure_ascii=False)
    assert "MCP_SECRET_DO_NOT_EXPOSE" not in serialized
    assert "private.example.test" not in serialized
    assert view.metrics.mcp_connectors == 6
    assert view.metrics.healthy_items == 1
    assert view.metrics.attention_items == 5


def test_v44_skills_and_knowledge_preserve_status_and_metadata() -> None:
    project = SimpleNamespace(project_id="proj-b")
    policy = _policy(
        skills=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST,
            ids=("alpha", "draft-skill"),
        ),
        mcp=ResourceSelection(mode=ResourceSelectionMode.NONE),
    )
    skills = (
        {"name": "alpha", "version": "1.2.0", "status": "approved", "enabled": True, "summary": "alpha"},
        {"name": "disabled-skill", "version": "1.0.0", "status": "approved", "enabled": False, "summary": "disabled"},
        {"name": "draft-skill", "version": "0.1.0", "status": "draft", "enabled": True, "summary": "draft"},
        {"name": "deprecated-skill", "version": "0.9.0", "status": "deprecated", "enabled": True, "summary": "old"},
        {"name": "rejected-skill", "version": "0.2.0", "status": "rejected", "enabled": True, "summary": "bad"},
    )
    knowledge = (
        {
            "source": {
                "source_id": "kb-active",
                "title": "Active KB",
                "summary": "ready",
                "version": "1.0.0",
                "source_type": "builtin",
                "status": "active",
                "tags": ("web",),
                "updated_at": "2026-12-20T08:00:00Z",
                "knowledge_graph": {
                    "entities": ({"name": "a"}, {"name": "b"}),
                    "relations": ({"subject": "a", "predicate": "uses", "object": "b"},),
                },
            },
            "chunk_count": 4,
            "ttl_state": "fresh",
        },
        {
            "source": {
                "source_id": "kb-stale",
                "title": "Stale KB",
                "status": "active",
            },
            "chunk_count": 3,
            "ttl_state": "stale",
        },
        {
            "source": {
                "source_id": "kb-empty",
                "title": "Empty KB",
                "status": "active",
            },
            "chunk_count": 0,
            "ttl_state": "fresh",
        },
        {
            "source": {
                "source_id": "kb-draft",
                "title": "Draft KB",
                "status": "draft",
            },
            "chunk_count": 1,
            "ttl_state": "fresh",
        },
        {
            "source": {
                "source_id": "kb-rejected",
                "title": "Rejected KB",
                "status": "rejected",
            },
            "chunk_count": 1,
            "ttl_state": "fresh",
        },
    )
    view = build_unified_resource_catalog(
        skills=skills,
        knowledge_entries=knowledge,
        projects=((project, policy),),
    )
    skill_items = {item.resource_id: item for item in view.skills}
    assert skill_items["alpha"].health == "available"
    assert skill_items["alpha"].project_usage_count == 1
    assert skill_items["disabled-skill"].health == "disabled"
    assert skill_items["draft-skill"].health == "pending_approval"
    assert skill_items["deprecated-skill"].health == "degraded"
    assert skill_items["rejected-skill"].health == "blocked"

    knowledge_items = {
        item.resource_id: item for item in view.knowledge_collections
    }
    assert knowledge_items["kb-active"].health == "available"
    assert knowledge_items["kb-active"].metadata["graph_entities"] == 2
    assert knowledge_items["kb-active"].metadata["graph_relations"] == 1
    assert knowledge_items["kb-stale"].health == "degraded"
    assert "stale" in knowledge_items["kb-stale"].issue_codes
    assert knowledge_items["kb-empty"].health == "degraded"
    assert "no_indexed_chunks" in knowledge_items["kb-empty"].issue_codes
    assert knowledge_items["kb-draft"].health == "pending_approval"
    assert knowledge_items["kb-rejected"].health == "blocked"


def test_v44_retrieval_summary_and_projection_hash_are_stable() -> None:
    first = build_unified_resource_catalog(
        knowledge_retrieval_strategy="bm25",
        knowledge_graph_expansion_enabled=True,
        generated_at=datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc),
    )
    second = build_unified_resource_catalog(
        knowledge_retrieval_strategy="bm25",
        knowledge_graph_expansion_enabled=True,
        generated_at=datetime(2026, 12, 21, 8, 0, tzinfo=timezone.utc),
    )
    assert first.knowledge_retrieval.strategy == "bm25"
    assert first.knowledge_retrieval.graph_expansion_enabled is True
    assert first.knowledge_retrieval.default_requires_embeddings is False
    assert first.projection_sha256 == second.projection_sha256
    assert len(first.projection_sha256) == 64

    hybrid = build_unified_resource_catalog(
        knowledge_retrieval_strategy="hybrid",
    )
    assert hybrid.knowledge_retrieval.strategy == "hybrid"
    assert "embedding_provider_unavailable" in hybrid.knowledge_retrieval.issue_codes
    assert hybrid.knowledge_retrieval.default_requires_embeddings is True


def test_v44_project_matrix_reflects_policy_inventory_and_missing_ids() -> None:
    policy = _policy(
        skills=ResourceSelection(mode=ResourceSelectionMode.NONE),
        mcp=ResourceSelection(
            mode=ResourceSelectionMode.ALLOWLIST,
            ids=("mcp-b", "mcp-missing"),
        ),
    ).model_copy(
        update={
            "knowledge_collections": ResourceSelection(
                mode=ResourceSelectionMode.ALL_INSTALLED,
            )
        }
    )
    config = SimpleNamespace(
        resource_policy=policy,
        config_snapshot_id="cfg-1",
        version=3,
        policy_sha256="a" * 64,
    )
    inventory = SimpleNamespace(
        ids_for=lambda category: {
            "capability_packs": ("web-api", "recon"),
            "environment_profiles": ("kali-full",),
            "skills": ("alpha",),
            "mcp_connectors": ("mcp-a", "mcp-b"),
            "knowledge_collections": ("kb-a",),
        }[category]
    )
    matrix = build_project_resource_matrix(
        "proj-c",
        "Project C",
        config,
        inventory,
        generated_at=datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc),
    )
    categories = {item.category: item for item in matrix.categories}
    assert matrix.read_only is True
    assert matrix.edit_workspace == "projects"
    assert categories["capability_packs"].effective_ids == ("web-api",)
    assert categories["capability_packs"].disabled_ids == ("recon",)
    assert categories["capability_packs"].missing_ids == ("missing-pack",)
    assert categories["skills"].mode == "none"
    assert categories["skills"].effective_ids == ()
    assert categories["skills"].disabled_ids == ("alpha",)
    assert categories["mcp_connectors"].effective_ids == ("mcp-b",)
    assert categories["mcp_connectors"].disabled_ids == ("mcp-a",)
    assert categories["mcp_connectors"].missing_ids == ("mcp-missing",)
    assert categories["knowledge_collections"].effective_ids == ("kb-a",)


def test_v44_collector_reads_source_truth_and_redacts_commands() -> None:
    connector = SimpleNamespace(
        server_id="live-mcp",
        enabled=True,
        approval_status="approved",
        availability="configured",
        transport="stdio",
        risk_level="medium",
        prompt_hint="Use cited tools",
        notes="",
        command=("server", "--secret=DO_NOT_LEAK"),
        url=None,
        checks=(SimpleNamespace(status="ok", check_id="stdio_command"),),
        credentials=(SimpleNamespace(required=True, configured=True),),
        updated_at="2026-12-20T08:00:00Z",
    )
    mcp_store = SimpleNamespace(
        response=lambda: SimpleNamespace(
            connectors=(connector,),
            tool_schemas=(
                SimpleNamespace(server_id="live-mcp", tool_name="lookup"),
                SimpleNamespace(server_id="live-mcp", tool_name="fetch"),
            ),
            source="runtime_config",
        )
    )
    skill = SimpleNamespace(
        name="recon-skill",
        title="Recon Skill",
        summary="Recon workflow guidance",
        version="1.0.0",
        kind="plugin",
        status="approved",
        risk="safe_mode",
        tags=("recon",),
        allowed_tools=("dns.lookup",),
        applies_to={},
        updated_at="2026-12-20T08:00:00Z",
    )
    skill_registry = SimpleNamespace(
        list_skills=lambda **_kwargs: (skill,),
        is_enabled=lambda _name: True,
    )
    source = SimpleNamespace(
        source_id="kb-main",
        title="Main Knowledge",
        summary="reference",
        version="1.0.0",
        source_type="builtin",
        status="active",
        trust_level="builtin_reviewed",
        tags=("web",),
        updated_at="2026-12-20T08:00:00Z",
        knowledge_graph=SimpleNamespace(
            model_dump=lambda **_kwargs: {"entities": [], "relations": []}
        ),
        ttl_state=lambda: "fresh",
    )
    knowledge_store = SimpleNamespace(
        retrieval_strategy="hybrid",
        graph_expansion_enabled=True,
        embedding_provider=object(),
        reranker=None,
        list_catalog=lambda **_kwargs: (
            SimpleNamespace(source=source, chunk_count=5, managed=True, reindexed_at=None),
        ),
    )
    view = collect_unified_resource_catalog(
        mcp_config_store=mcp_store,
        skill_registry=skill_registry,
        knowledge_catalog_store=knowledge_store,
    )
    assert view.mcp_connectors[0].tools == ("fetch", "lookup")
    assert view.skills[0].resource_id == "recon-skill"
    assert view.knowledge_collections[0].resource_id == "kb-main"
    assert view.knowledge_retrieval.strategy == "hybrid"
    assert view.knowledge_retrieval.semantic_provider_available is True
    assert "reranker_optional_unavailable" in view.knowledge_retrieval.issue_codes
    serialized = json.dumps(view.model_dump(mode="json"), ensure_ascii=False)
    assert "DO_NOT_LEAK" not in serialized
