"""Build the V4.4 unified resource catalog and project matrix from live stores."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from .runtime_v3_product_models import ResourceSelectionMode
from .runtime_v3_product_utils import canonical_sha256
from .runtime_v3_resource_catalog_models import (
    KnowledgeRetrievalSummary,
    ProjectResourceMatrixCategory,
    ProjectResourceMatrixView,
    ResourceCatalogItem,
    ResourceCatalogMetrics,
    UnifiedResourceCatalogView,
)


_CATEGORY_ORDER = (
    "capability_packs",
    "environment_profiles",
    "skills",
    "mcp_connectors",
    "knowledge_collections",
)


def _as_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    return tuple(str(item) for item in value if str(item).strip())


def _project_ids_for(
    projects: Iterable[tuple[Any, Any]],
    category: str,
    resource_id: str,
) -> tuple[str, ...]:
    project_ids: list[str] = []
    for project, config in projects:
        policy = getattr(config, "resource_policy", config)
        selection = getattr(policy, category)
        selected = (
            selection.mode is ResourceSelectionMode.ALL_INSTALLED
            or (
                selection.mode is ResourceSelectionMode.ALLOWLIST
                and resource_id in selection.ids
            )
        )
        if selected:
            project_ids.append(str(project.project_id))
    return tuple(sorted(set(project_ids)))


def _mcp_item(
    connector: Mapping[str, Any],
    projects: Iterable[tuple[Any, Any]],
) -> ResourceCatalogItem:
    server_id = str(connector.get("server_id") or "")
    enabled = bool(connector.get("enabled"))
    approval = str(connector.get("approval_status") or "pending")
    availability = str(connector.get("availability") or "disabled")
    credentials = tuple(connector.get("credentials") or ())
    missing_required = any(
        bool(row.get("required", True)) and not bool(row.get("configured"))
        for row in credentials
        if isinstance(row, Mapping)
    )
    configured_count = sum(
        1 for row in credentials
        if isinstance(row, Mapping) and bool(row.get("configured"))
    )
    check_issues = _as_tuple(connector.get("check_issues"))
    tools = _as_tuple(connector.get("tools"))
    issues: list[str] = []
    if not enabled:
        issues.append("disabled")
    if approval == "rejected":
        issues.append("rejected")
    if availability == "invalid":
        issues.append("invalid_config")
    elif approval not in {"approved", "rejected"}:
        issues.append("pending_approval")
    if missing_required:
        issues.append("credentials_missing")
    if enabled and approval == "approved" and not tools:
        issues.append("tool_catalog_empty")
    if any("blocked" in item for item in check_issues):
        issues.append("validation_blocked")
    elif any("warn" in item for item in check_issues):
        issues.append("validation_warning")

    if availability == "invalid" or approval == "rejected" or "validation_blocked" in issues:
        health = "blocked"
    elif not enabled or availability == "disabled":
        health = "disabled"
    elif approval != "approved" or availability == "pending_approval":
        health = "pending_approval"
    elif missing_required or "validation_warning" in issues or "tool_catalog_empty" in issues:
        health = "degraded"
    else:
        health = "available"

    project_ids = _project_ids_for(projects, "mcp_connectors", server_id)
    return ResourceCatalogItem(
        resource_kind="mcp_connector",
        resource_id=server_id,
        title=str(connector.get("title") or server_id),
        description=str(connector.get("description") or ""),
        version=str(connector.get("version") or ""),
        source=str(connector.get("source") or ""),
        status=approval,
        health=health,  # type: ignore[arg-type]
        enabled=enabled,
        capability_summary=str(connector.get("capability_summary") or ""),
        tags=tuple(
            item
            for item in (
                str(connector.get("transport") or ""),
                str(connector.get("risk_level") or ""),
            )
            if item
        ),
        tools=tools,
        issue_codes=tuple(dict.fromkeys(issues)),
        project_ids=project_ids,
        project_usage_count=len(project_ids),
        last_updated_at=connector.get("last_probe_at") or connector.get("updated_at"),
        metadata={
            "transport": str(connector.get("transport") or ""),
            "risk_level": str(connector.get("risk_level") or ""),
            "approval_status": approval,
            "availability": availability,
            "tool_count": len(tools),
            "credential_configured_count": configured_count,
            "credential_missing_required": missing_required,
            "check_issues": list(check_issues),
        },
    )


def _skill_item(
    skill: Mapping[str, Any],
    projects: Iterable[tuple[Any, Any]],
) -> ResourceCatalogItem:
    skill_id = str(skill.get("name") or "")
    status = str(skill.get("status") or "")
    enabled = bool(skill.get("enabled", True))
    issues: list[str] = []
    if status == "rejected":
        health = "blocked"
        issues.append("rejected")
    elif not enabled:
        health = "disabled"
        issues.append("disabled")
    elif status == "draft":
        health = "pending_approval"
        issues.append("draft")
    elif status == "deprecated":
        health = "degraded"
        issues.append("deprecated")
    elif status != "approved":
        health = "degraded"
        issues.append("unrecognized_status")
    else:
        health = "available"
    project_ids = _project_ids_for(projects, "skills", skill_id)
    allowed_tools = _as_tuple(skill.get("allowed_tools"))
    return ResourceCatalogItem(
        resource_kind="skill",
        resource_id=skill_id,
        title=str(skill.get("title") or skill_id),
        description=str(skill.get("description") or ""),
        version=str(skill.get("version") or ""),
        source=str(skill.get("source") or ""),
        status=status,
        health=health,  # type: ignore[arg-type]
        enabled=enabled,
        capability_summary=str(skill.get("summary") or ""),
        tags=_as_tuple(skill.get("tags")),
        tools=allowed_tools,
        issue_codes=tuple(issues),
        project_ids=project_ids,
        project_usage_count=len(project_ids),
        last_updated_at=skill.get("updated_at"),
        metadata={
            "kind": str(skill.get("kind") or "plugin"),
            "risk": str(skill.get("risk") or ""),
            "allowed_tools": list(allowed_tools),
            "applies_to": dict(skill.get("applies_to") or {}),
        },
    )


def _knowledge_item(
    entry: Mapping[str, Any],
    projects: Iterable[tuple[Any, Any]],
) -> ResourceCatalogItem:
    source = entry.get("source") if isinstance(entry.get("source"), Mapping) else {}
    source_id = str(source.get("source_id") or "")
    status = str(source.get("status") or "")
    ttl_state = str(source.get("ttl_state") or entry.get("ttl_state") or "not_applicable")
    chunk_count = int(entry.get("chunk_count") or 0)
    issues: list[str] = []
    if status == "rejected":
        health = "blocked"
        issues.append("rejected")
    elif status == "disabled":
        health = "disabled"
        issues.append("disabled")
    elif status == "draft":
        health = "pending_approval"
        issues.append("draft")
    elif status == "deprecated":
        health = "degraded"
        issues.append("deprecated")
    elif ttl_state in {"expired", "stale"}:
        health = "degraded"
        issues.append(ttl_state)
    elif chunk_count <= 0:
        health = "degraded"
        issues.append("no_indexed_chunks")
    else:
        health = "available"
    graph = source.get("knowledge_graph") if isinstance(source.get("knowledge_graph"), Mapping) else {}
    project_ids = _project_ids_for(projects, "knowledge_collections", source_id)
    last_updated = source.get("updated_at") or entry.get("reindexed_at")
    return ResourceCatalogItem(
        resource_kind="knowledge_collection",
        resource_id=source_id,
        title=str(source.get("title") or source_id),
        description=str(source.get("summary") or ""),
        version=str(source.get("version") or ""),
        source=str(source.get("source_type") or ""),
        status=status,
        health=health,  # type: ignore[arg-type]
        enabled=status == "active",
        capability_summary=str(source.get("summary") or ""),
        tags=_as_tuple(source.get("tags")),
        tools=(),
        issue_codes=tuple(issues),
        project_ids=project_ids,
        project_usage_count=len(project_ids),
        last_updated_at=last_updated,
        metadata={
            "source_type": str(source.get("source_type") or ""),
            "trust_level": str(source.get("trust_level") or ""),
            "chunk_count": chunk_count,
            "ttl_state": ttl_state,
            "managed": bool(entry.get("managed")),
            "graph_entities": len(graph.get("entities") or ()),
            "graph_relations": len(graph.get("relations") or ()),
        },
    )


def build_unified_resource_catalog(
    *,
    mcp_connectors: Iterable[Mapping[str, Any]] = (),
    skills: Iterable[Mapping[str, Any]] = (),
    knowledge_entries: Iterable[Mapping[str, Any]] = (),
    knowledge_retrieval_strategy: str = "",
    knowledge_graph_expansion_enabled: bool = False,
    knowledge_semantic_provider_available: bool = False,
    knowledge_reranker_available: bool = False,
    projects: Iterable[tuple[Any, Any]] = (),
    generated_at: datetime | None = None,
) -> UnifiedResourceCatalogView:
    now = generated_at or datetime.now(timezone.utc)
    project_list = tuple(projects)
    mcp_items = tuple(sorted(
        (
            item
            for item in (_mcp_item(row, project_list) for row in mcp_connectors)
            if item.resource_id
        ),
        key=lambda item: item.resource_id,
    ))
    skill_items = tuple(sorted(
        (
            item
            for item in (_skill_item(row, project_list) for row in skills)
            if item.resource_id
        ),
        key=lambda item: item.resource_id,
    ))
    knowledge_items = tuple(sorted(
        (
            item
            for item in (
                _knowledge_item(row, project_list)
                for row in knowledge_entries
            )
            if item.resource_id
        ),
        key=lambda item: item.resource_id,
    ))
    all_items = (*mcp_items, *skill_items, *knowledge_items)
    healthy = sum(item.health == "available" for item in all_items)
    strategy = str(knowledge_retrieval_strategy or "").strip().lower()
    if strategy not in {"bm25", "hybrid"}:
        strategy = "unavailable"
    retrieval_issues: list[str] = []
    if strategy == "hybrid" and not knowledge_semantic_provider_available:
        retrieval_issues.append("embedding_provider_unavailable")
    if strategy == "hybrid" and not knowledge_reranker_available:
        retrieval_issues.append("reranker_optional_unavailable")
    view = UnifiedResourceCatalogView(
        generated_at=now,
        metrics=ResourceCatalogMetrics(
            mcp_connectors=len(mcp_items),
            skills=len(skill_items),
            knowledge_collections=len(knowledge_items),
            healthy_items=healthy,
            attention_items=len(all_items) - healthy,
            project_count=len(project_list),
        ),
        knowledge_retrieval=KnowledgeRetrievalSummary(
            strategy=strategy,  # type: ignore[arg-type]
            graph_expansion_enabled=bool(knowledge_graph_expansion_enabled),
            default_requires_embeddings=strategy == "hybrid",
            semantic_provider_available=bool(knowledge_semantic_provider_available),
            reranker_available=bool(knowledge_reranker_available),
            issue_codes=tuple(retrieval_issues),
        ),
        mcp_connectors=mcp_items,
        skills=skill_items,
        knowledge_collections=knowledge_items,
    )
    return view.model_copy(update={"projection_sha256": _view_hash(view)})


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def _text(value: Any) -> str:
    if value is None:
        return ""
    return str(getattr(value, "value", value)).strip()


def _mcp_source_records(store: Any | None) -> tuple[dict[str, Any], ...]:
    if store is None:
        return ()
    response = store
    responder = getattr(store, "response", None)
    if callable(responder):
        response = responder()
    if response is None:
        return ()
    connectors = _field(response, "connectors", ()) or ()
    tool_schemas = _field(response, "tool_schemas", ()) or ()
    response_source = _text(_field(response, "source", ""))
    tools_by_server: dict[str, list[str]] = {}
    for schema in tool_schemas:
        server_id = _text(_field(schema, "server_id", ""))
        tool_name = _text(_field(schema, "tool_name", ""))
        if server_id and tool_name:
            tools_by_server.setdefault(server_id, []).append(tool_name)
    records: list[dict[str, Any]] = []
    for connector in connectors:
        server_id = _text(_field(connector, "server_id", ""))
        if not server_id:
            continue
        check_issues: list[str] = []
        for check in _field(connector, "checks", ()) or ():
            status = _text(_field(check, "status", ""))
            check_id = _text(_field(check, "check_id", ""))
            if status:
                check_issues.append(
                    f"{status}:{check_id}" if check_id else status
                )
        credentials = tuple(
            {
                "required": bool(_field(row, "required", True)),
                "configured": bool(_field(row, "configured", False)),
            }
            for row in (_field(connector, "credentials", ()) or ())
        )
        mapped_tools = _as_tuple(_field(connector, "tools", ()) or ())
        tools = mapped_tools or tuple(
            sorted(set(tools_by_server.get(server_id, ())))
        )
        prompt_hint = _text(_field(connector, "prompt_hint", ""))
        notes = _text(_field(connector, "notes", ""))
        records.append(
            {
                "server_id": server_id,
                "title": server_id,
                "description": prompt_hint or notes,
                "capability_summary": notes or prompt_hint,
                "version": _text(_field(connector, "version", "")),
                "source": _text(
                    _field(connector, "source", response_source)
                ),
                "transport": _text(_field(connector, "transport", "")),
                "risk_level": _text(_field(connector, "risk_level", "")),
                "enabled": bool(_field(connector, "enabled", False)),
                "approval_status": _text(
                    _field(connector, "approval_status", "pending")
                ),
                "availability": _text(
                    _field(connector, "availability", "disabled")
                ),
                "credentials": credentials,
                "tools": tools,
                "check_issues": tuple(check_issues),
                "updated_at": _field(connector, "updated_at", None),
                "last_probe_at": _field(connector, "last_probe_at", None),
            }
        )
    return tuple(records)


def _skill_source_records(registry: Any | None) -> tuple[dict[str, Any], ...]:
    if registry is None:
        return ()
    list_skills = getattr(registry, "list_skills", None)
    if not callable(list_skills):
        return ()
    from netsec_skill_service import SkillStatus

    records = list_skills(
        statuses=tuple(SkillStatus),
        include_disabled=True,
    )
    is_enabled = getattr(registry, "is_enabled", None)
    mapped: list[dict[str, Any]] = []
    for skill in records:
        name = _text(_field(skill, "name", ""))
        if not name:
            continue
        kind = _text(_field(skill, "kind", "plugin")) or "plugin"
        applies_to = _field(skill, "applies_to", {})
        dump = getattr(applies_to, "model_dump", None)
        if callable(dump):
            applies_to = dump(mode="json")
        mapped.append(
            {
                "name": name,
                "title": _text(_field(skill, "title", "")) or name,
                "description": _text(_field(skill, "summary", "")),
                "summary": _text(_field(skill, "summary", "")),
                "version": _text(_field(skill, "version", "")),
                "status": _text(_field(skill, "status", "")),
                "enabled": (
                    bool(is_enabled(name)) if callable(is_enabled) else True
                ),
                "source": (
                    "distilled_experience"
                    if kind == "experience"
                    else "local_directory"
                ),
                "kind": kind,
                "risk": _text(_field(skill, "risk", "")),
                "tags": _field(skill, "tags", ()) or (),
                "allowed_tools": _field(skill, "allowed_tools", ()) or (),
                "applies_to": (
                    applies_to if isinstance(applies_to, Mapping) else {}
                ),
                "updated_at": _field(skill, "updated_at", None),
            }
        )
    return tuple(mapped)


def _knowledge_source_records(store: Any | None) -> tuple[dict[str, Any], ...]:
    if store is None:
        return ()
    list_catalog = getattr(store, "list_catalog", None)
    if not callable(list_catalog):
        return ()
    from netsec_knowledge_service import KnowledgeStatus

    entries = list_catalog(
        statuses=tuple(KnowledgeStatus),
        include_expired=True,
    )
    records: list[dict[str, Any]] = []
    for entry in entries:
        source = _field(entry, "source", None)
        if source is None:
            continue
        source_id = _text(_field(source, "source_id", ""))
        if not source_id:
            continue
        ttl_state_fn = getattr(source, "ttl_state", None)
        ttl_state = (
            _text(ttl_state_fn())
            if callable(ttl_state_fn)
            else _text(_field(entry, "ttl_state", "not_applicable"))
        )
        graph = _field(source, "knowledge_graph", {}) or {}
        graph_dump = getattr(graph, "model_dump", None)
        if callable(graph_dump):
            graph = graph_dump(mode="json")
        records.append(
            {
                "source": {
                    "source_id": source_id,
                    "title": _text(_field(source, "title", "")) or source_id,
                    "summary": _text(_field(source, "summary", "")),
                    "version": _text(_field(source, "version", "")),
                    "source_type": _text(_field(source, "source_type", "")),
                    "status": _text(_field(source, "status", "")),
                    "trust_level": _text(_field(source, "trust_level", "")),
                    "tags": _field(source, "tags", ()) or (),
                    "updated_at": _field(source, "updated_at", None),
                    "knowledge_graph": (
                        graph if isinstance(graph, Mapping) else {}
                    ),
                },
                "chunk_count": max(
                    0, int(_field(entry, "chunk_count", 0) or 0)
                ),
                "managed": bool(_field(entry, "managed", False)),
                "reindexed_at": _field(entry, "reindexed_at", None),
                "ttl_state": ttl_state or "not_applicable",
            }
        )
    return tuple(records)


def collect_unified_resource_catalog(
    *,
    mcp_config_store: Any | None = None,
    skill_registry: Any | None = None,
    knowledge_catalog_store: Any | None = None,
    projects: Iterable[tuple[Any, Any]] = (),
    generated_at: datetime | None = None,
) -> UnifiedResourceCatalogView:
    """Read the three source-of-truth stores without copying mutable resources."""

    strategy = _text(
        _field(knowledge_catalog_store, "retrieval_strategy", "")
    )
    graph_expansion = bool(
        _field(knowledge_catalog_store, "graph_expansion_enabled", False)
    )
    semantic_provider_available = bool(
        strategy == "hybrid"
        and _field(knowledge_catalog_store, "embedding_provider", None) is not None
    )
    reranker_available = bool(
        strategy == "hybrid"
        and _field(knowledge_catalog_store, "reranker", None) is not None
    )
    return build_unified_resource_catalog(
        mcp_connectors=_mcp_source_records(mcp_config_store),
        skills=_skill_source_records(skill_registry),
        knowledge_entries=_knowledge_source_records(knowledge_catalog_store),
        knowledge_retrieval_strategy=strategy,
        knowledge_graph_expansion_enabled=graph_expansion,
        knowledge_semantic_provider_available=semantic_provider_available,
        knowledge_reranker_available=reranker_available,
        projects=projects,
        generated_at=generated_at,
    )


def build_project_resource_matrix(
    project_id: str,
    project_title: str,
    config: Any,
    inventory: Any,
    *,
    generated_at: datetime | None = None,
) -> ProjectResourceMatrixView:
    now = generated_at or datetime.now(timezone.utc)
    categories: list[ProjectResourceMatrixCategory] = []
    for category in _CATEGORY_ORDER:
        policy = getattr(config, "resource_policy", config)
        selection = getattr(policy, category)
        installed = tuple(sorted(set(inventory.ids_for(category))))
        selected = tuple(sorted(set(selection.ids)))
        if selection.mode is ResourceSelectionMode.ALL_INSTALLED:
            effective = installed
        elif selection.mode is ResourceSelectionMode.ALLOWLIST:
            effective = tuple(sorted(set(selected) & set(installed)))
        else:
            effective = ()
        disabled = tuple(sorted(set(installed) - set(effective)))
        missing = tuple(sorted(set(selected) - set(installed)))
        categories.append(ProjectResourceMatrixCategory(
            category=category,
            mode=selection.mode.value,
            selected_ids=selected,
            installed_ids=installed,
            effective_ids=effective,
            disabled_ids=disabled,
            missing_ids=missing,
        ))
    view = ProjectResourceMatrixView(
        project_id=project_id,
        project_title=project_title,
        config_snapshot_id=config.config_snapshot_id,
        config_version=config.version,
        policy_sha256=config.policy_sha256,
        generated_at=now,
        categories=tuple(categories),
        read_only=True,
        edit_workspace="projects",
    )
    return view.model_copy(update={"projection_sha256": _view_hash(view)})


def _view_hash(model: Any) -> str:
    return canonical_sha256(
        model.model_dump(mode="json", exclude={"generated_at", "projection_sha256"})
    )


__all__ = [
    "build_project_resource_matrix",
    "build_unified_resource_catalog",
    "collect_unified_resource_catalog",
]
