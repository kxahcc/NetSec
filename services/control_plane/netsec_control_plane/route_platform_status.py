"""Shared operational status, capability inventory and model pricing routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import Query

from .model_pricing import load_model_pricing
from .model_config import litellm_available
from .runtime_status import build_runtime_metadata, database_runtime_status
from .runtime_v3_tool_inventory import build_platform_tool_inventory


def register_platform_status_routes(
    app: Any,
    *,
    active_settings: Any,
    active_model_config_store: Any,
    active_knowledge_catalog_store: Any,
    active_mcp_connector_store: Any,
    active_skill_registry: Any,
    product_store: Any,
    catalog_provider: Any,
    capability_preflight_provider: Any = None,
    database_engine: Any = None,
) -> None:
    def _inventory(environment_profile: str = "") -> dict[str, Any]:
        return build_platform_tool_inventory(
            catalog_provider=catalog_provider,
            mcp_config_store=active_mcp_connector_store,
            capability_preflight_provider=capability_preflight_provider,
            environment_profile=environment_profile,
        )

    @app.get("/system/status")
    def system_status(refresh: bool = False) -> dict[str, Any]:
        del refresh
        model_status = active_model_config_store.get_status()
        try:
            role_statuses = tuple(active_model_config_store.list_role_statuses())
        except Exception:  # noqa: BLE001 - status must remain readable
            role_statuses = ()
        fallback_active = any(
            str(getattr(item, "selected_route", "primary") or "primary")
            != "primary"
            for item in role_statuses
        )
        try:
            knowledge_entries = active_knowledge_catalog_store.list_catalog()
        except Exception:  # noqa: BLE001 - status must remain readable
            knowledge_entries = ()
        try:
            connectors = tuple(
                getattr(active_mcp_connector_store.response(), "connectors", ()) or ()
            )
        except Exception:  # noqa: BLE001
            connectors = ()
        try:
            skills = active_skill_registry.list_skills()
        except Exception:  # noqa: BLE001
            skills = ()
        try:
            project_count = len(product_store.list_projects())
        except Exception:  # noqa: BLE001
            project_count = 0
        try:
            inventory = _inventory()
        except Exception as exc:  # noqa: BLE001
            inventory = {
                "metrics": {},
                "warnings": [f"capability inventory unavailable: {type(exc).__name__}"],
            }
        metrics = inventory.get("metrics") or {}
        embedding_configured = (
            active_settings.knowledge_embedding.provider != "disabled"
        )
        semantic_retrieval_enabled = (
            embedding_configured
            and active_settings.knowledge_retrieval.strategy == "hybrid"
        )
        database_status = database_runtime_status(
            active_settings.database_url,
            engine=database_engine,
            embedding_enabled=semantic_retrieval_enabled,
        )
        return {
            "schema_version": "netsec.system_status/3",
            "status": "ok",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "runtime": {
                "database_configured": database_status.configured,
                "database_connected": database_status.connected,
                "database_mode": database_status.mode,
                "runtime_v3": {
                    "status": "active",
                    "database_path": active_settings.runtime_v3_database_path,
                },
                "agent_execution": {
                    "primary_runtime": "runtime_v3_agent_kernel",
                    "normal_task_owner": "runtime_v3_run_manager",
                },
                "build": build_runtime_metadata(),
            },
            "model": {
                "configured": bool(model_status.configured),
                "provider": model_status.provider,
                "model": model_status.model,
                "fallback_active": fallback_active,
                "litellm_available": litellm_available(),
            },
            "knowledge": {
                "source_count": len(tuple(knowledge_entries)),
                "embedding_configured": embedding_configured,
                "embedding_provider": active_settings.knowledge_embedding.provider,
                "embedding_model": active_settings.knowledge_embedding.model,
                "vector_retrieval_backend": database_status.vector_retrieval_backend,
                "retrieval_strategy": active_settings.knowledge_retrieval.strategy,
            },
            "tools": {
                **metrics,
                "adapter_total": metrics.get("adapter_total", 0),
                "adapter_callable": metrics.get("adapter_callable", 0),
                "builtin_callable": metrics.get("builtin_callable", 0),
                "missing_count": metrics.get("missing_count", 0),
            },
            "skills": {"installed": len(tuple(skills))},
            "mcp_connectors": {"installed": len(connectors)},
            "projects": {"count": project_count},
            "recommended_actions": [],
            "warnings": list(inventory.get("warnings") or ()),
        }

    @app.get("/tool-inventory")
    def tool_inventory(
        refresh: bool = False,
        environment_profile: str = Query(default="", max_length=160),
    ) -> dict[str, Any]:
        del refresh
        return _inventory(environment_profile)

    @app.get("/model-pricing")
    def model_pricing_catalog() -> dict[str, Any]:
        pricing = load_model_pricing()
        raw_models = pricing.get("models") if isinstance(pricing.get("models"), dict) else {}
        families = pricing.get("provider_family") if isinstance(pricing.get("provider_family"), dict) else {}
        default = pricing.get("default") if isinstance(pricing.get("default"), dict) else {}

        def normalized(name: str, entry: dict[str, Any]) -> dict[str, Any]:
            out = {"model": name, **entry}
            out.setdefault("status", "current")
            family = families.get(str(out.get("family") or "")) or {}
            for key in ("input", "output", "cache_hit"):
                value = out.get(key)
                if value is None:
                    value = family.get(key)
                if value is None:
                    value = default.get(key)
                if value is not None:
                    out[key] = value
            return out

        return {
            "schema_version": "netsec.model_pricing/1",
            "currency": str(pricing.get("currency") or "USD"),
            "unit": str(pricing.get("unit") or "per_1m_tokens"),
            "default": default,
            "provider_family": families,
            "models": [
                normalized(str(name), dict(entry))
                for name, entry in raw_models.items()
                if isinstance(entry, dict) and str(entry.get("status") or "current") == "current"
            ],
        }

