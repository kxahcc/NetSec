"""Project the installed Runtime V3 capability catalog into the Settings view."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from netsec_runtime_v3_contracts import is_resident_base_capability

from netsec_execution_service import (
    invoke_capability_preflight,
    load_local_tool_installations,
)


def build_platform_tool_inventory(
    *,
    catalog_provider: Any,
    mcp_config_store: Any | None = None,
    capability_preflight_provider: Callable[[], Any] | None = None,
    environment_profile: str = "",
    installation_manifest_path: str | None = None,
) -> dict[str, Any]:
    """Return a read-only inventory of installed V3 capabilities and MCP tools."""

    catalog = catalog_provider()
    installation_catalog = load_local_tool_installations(
        installation_manifest_path
    )
    installation_by_tool = installation_catalog["by_tool"]

    def installation_fields(binary_name: str) -> dict[str, Any]:
        record = installation_by_tool.get(str(binary_name or "").strip())
        if record is None:
            return {
                "installation_origin": "",
                "installation_version": "",
                "installation_path": "",
                "installation_upstream": "",
                "managed_install": False,
            }
        return {
            "installation_origin": record["installation_origin"],
            "installation_version": record["version"],
            "installation_path": record["resolved_path"] or record["entrypoint"],
            "installation_upstream": record["upstream"],
            "managed_install": record["managed"],
        }
    preflight_by_id: dict[str, Any] = {}
    if callable(capability_preflight_provider):
        try:
            preflight_items = invoke_capability_preflight(
                capability_preflight_provider,
                environment_profile,
            )
            for item in preflight_items or ():
                capability_id = str(getattr(item, "capability_id", "") or "")
                if capability_id:
                    preflight_by_id[capability_id] = item
        except Exception:  # noqa: BLE001 - inventory must remain readable
            preflight_by_id = {}
    items: list[dict[str, Any]] = []
    seen_capabilities: set[str] = set()
    for pack in getattr(catalog, "capability_packs", ()) or ():
        pack_id = str(getattr(pack, "pack_id", "") or "")
        if pack_id == "mcp":
            # External MCP tools are projected from the connector runtime
            # below. The synthetic mcp capability pack is an execution adapter,
            # not a second set of native adapters.
            continue
        for capability in getattr(pack, "capabilities", ()) or ():
            capability_id = str(getattr(capability, "capability_id", "") or "")
            if not capability_id or capability_id in seen_capabilities:
                continue
            seen_capabilities.add(capability_id)
            domains = tuple(getattr(capability, "domains", ()) or ())
            metadata = getattr(capability, "metadata", {}) or {}
            external_cli = (
                bool(getattr(capability, "external_cli", False))
                or (
                    isinstance(metadata, dict)
                    and metadata.get("external_cli") is True
                )
            )
            layer = (
                "external_cli"
                if external_cli
                else (
                    "agent_builtin"
                    if is_resident_base_capability(capability_id)
                    else "native_adapter"
                )
            )
            description = str(getattr(capability, "description", "") or "")
            preflight = preflight_by_id.get(capability_id) if pack_id != "mcp" else None
            preflight_status = str(
                getattr(preflight, "status", "available") or "available"
            )
            unavailable = preflight_status == "unavailable"
            availability_reason = str(getattr(preflight, "reason", "") or "")
            dependency_rows = [
                dependency.model_dump(mode="json")
                for dependency in getattr(preflight, "dependencies", ()) or ()
            ]
            for dependency_row in dependency_rows:
                if dependency_row.get("kind") != "binary":
                    continue
                dependency_row.update(
                    installation_fields(str(dependency_row.get("name") or ""))
                )
            binary = str(getattr(preflight, "binary", "") or "").strip()
            if not binary and isinstance(metadata, dict):
                binary = str(metadata.get("binary") or "").strip()
            provider = getattr(preflight, "selected_provider", None)
            if provider is None:
                providers = tuple(getattr(capability, "provider_chain", ()) or ())
                provider = providers[0] if providers else None
            runtime_provider = str(
                getattr(provider, "value", provider) or ""
            ).strip()
            items.append(
                {
                    "item_id": capability_id,
                    "title": capability_id,
                    "layer": layer,
                    "source": pack_id,
                    "category": domains[0] if domains else "capability",
                    "binary": binary,
                    "runtime_provider": runtime_provider,
                    "availability": (
                        "external_environment"
                        if external_cli
                        else "missing"
                        if unavailable
                        else "available"
                    ),
                    "enabled": True,
                    "registered": True,
                    "callable": True if external_cli else not unavailable,
                    "visible_to_llm": True if external_cli else not unavailable,
                    "resolved_path": None,
                    **installation_fields(binary),
                    "tool_ids": [capability_id],
                    "phases": [],
                    "risk_level": str(getattr(capability, "risk", "") or ""),
                    "notes": description,
                    "repair_hint": (
                        None
                        if external_cli
                        else availability_reason
                        if unavailable
                        else None
                    ),
                    "dependencies": dependency_rows,
                    "external_mcp_server_id": None,
                    "credential_mode": "",
                    "missing_credentials": [],
                }
            )

    for capability in getattr(catalog, "builtin_capabilities", ()) or ():
        capability_id = str(getattr(capability, "capability_id", "") or "")
        if not capability_id or capability_id in seen_capabilities:
            continue
        seen_capabilities.add(capability_id)
        domains = tuple(getattr(capability, "domains", ()) or ())
        description = str(getattr(capability, "description", "") or "")
        preflight = preflight_by_id.get(capability_id)
        preflight_status = str(
            getattr(preflight, "status", "available") or "available"
        )
        unavailable = preflight_status == "unavailable"
        availability_reason = str(getattr(preflight, "reason", "") or "")
        provider = getattr(preflight, "selected_provider", None)
        if provider is None:
            providers = tuple(
                getattr(capability, "provider_chain", ()) or ()
            )
            provider = providers[0] if providers else None
        runtime_provider = str(
            getattr(provider, "value", provider) or ""
        ).strip()
        model_hidden = bool(getattr(capability, "model_hidden", False))
        items.append(
            {
                "item_id": capability_id,
                "title": capability_id,
                "layer": "agent_builtin",
                "source": "runtime_v3_core",
                "category": domains[0] if domains else "core",
                "binary": str(getattr(preflight, "binary", "") or "").strip(),
                "runtime_provider": runtime_provider,
                "availability": "missing" if unavailable else "available",
                "enabled": True,
                "registered": True,
                "callable": not unavailable,
                "visible_to_llm": not unavailable and not model_hidden,
                "resolved_path": None,
                **installation_fields(
                    str(getattr(preflight, "binary", "") or "").strip()
                ),
                "tool_ids": [capability_id],
                "phases": [],
                "risk_level": str(getattr(capability, "risk", "") or ""),
                "notes": description,
                "repair_hint": availability_reason if unavailable else None,
                "external_mcp_server_id": None,
                "credential_mode": "",
                "missing_credentials": [],
            }
        )

    external_servers = 0
    external_callable = 0
    external_ready = 0
    external_degraded = 0
    external_credential_blocked = 0
    external_unverified = 0
    response = getattr(mcp_config_store, "response", lambda: None)() if mcp_config_store else None
    connectors = tuple(getattr(response, "connectors", ()) or ()) if response else ()
    connector_by_id = {
        str(getattr(connector, "server_id", "") or ""): connector
        for connector in connectors
    }
    for server_id, connector in connector_by_id.items():
        enabled = bool(getattr(connector, "enabled", False))
        approved = str(getattr(connector, "approval_status", "")).casefold() == "approved"
        configured = str(getattr(connector, "availability", "")) == "configured"
        callable_now = enabled and approved and configured
        external_servers += 1
        items.append(
            {
                "item_id": f"mcp.server.{server_id}",
                "title": server_id,
                "layer": "external_mcp",
                "source": "runtime/config/mcp-connectors.yaml",
                "category": "mcp",
                "binary": "",
                "runtime_provider": "remote_mcp",
                "availability": (
                    "available"
                    if callable_now
                    else "pending_approval"
                    if enabled and not approved
                    else "disabled"
                ),
                "enabled": enabled,
                "registered": True,
                "callable": callable_now,
                "visible_to_llm": callable_now,
                "resolved_path": None,
                "tool_ids": [],
                "phases": [],
                "risk_level": str(getattr(connector, "risk_level", "") or ""),
                "notes": str(getattr(connector, "notes", "") or ""),
                "repair_hint": None,
                "dependencies": [],
                "external_mcp_server_id": server_id,
                "credential_mode": "",
                "missing_credentials": [],
            }
        )

    external_total = 0
    for schema in getattr(response, "tool_schemas", ()) if response else ():
        server_id = str(getattr(schema, "server_id", "") or "")
        tool_name = str(getattr(schema, "tool_name", "") or "")
        if not server_id or not tool_name:
            continue
        connector = connector_by_id.get(server_id)
        enabled = bool(getattr(connector, "enabled", False)) if connector else False
        approved = (
            str(getattr(connector, "approval_status", "")).casefold() == "approved"
            if connector
            else False
        )
        server_configured = (
            str(getattr(connector, "availability", "")) == "configured"
            if connector
            else False
        )
        tool_available = (
            str(getattr(schema, "availability", "")) == "available_with_server"
        )
        schema_callable = getattr(schema, "callable", None)
        credential_mode = str(getattr(schema, "credential_mode", "") or "")
        credential_source = str(getattr(schema, "credential_source", "") or "")
        if schema_callable is not None and not bool(schema_callable):
            tool_available = False
        callable_now = enabled and approved and server_configured and tool_available
        if credential_mode in {"ready", "public"}:
            external_ready += 1
        elif credential_mode == "degraded":
            external_degraded += 1
        elif credential_mode == "blocked":
            external_credential_blocked += 1
        elif credential_mode == "unverified" or not credential_mode:
            if credential_mode == "unverified":
                external_unverified += 1
        external_total += 1
        external_callable += int(callable_now)
        if callable_now:
            inventory_availability = "available"
        elif credential_mode in {"blocked", "unverified"}:
            inventory_availability = "blocked_by_credentials"
        else:
            inventory_availability = "disabled"
        items.append(
            {
                "item_id": f"mcp.tool.{server_id}.{tool_name}",
                "title": str(getattr(schema, "title", "") or tool_name),
                "layer": "external_mcp",
                "source": server_id,
                "category": "mcp",
                "binary": "",
                "runtime_provider": "remote_mcp",
                "availability": inventory_availability,
                "enabled": enabled,
                "registered": True,
                "callable": callable_now,
                "visible_to_llm": callable_now,
                "resolved_path": None,
                "tool_ids": [f"mcp.{server_id}.{tool_name}"],
                "phases": [],
                "risk_level": "",
                "notes": str(getattr(schema, "description", "") or ""),
                "repair_hint": None,
                "dependencies": [],
                "external_mcp_server_id": server_id,
                "credential_mode": credential_mode,
                "credential_source": credential_source,
                "credential_providers": list(getattr(schema, "credential_providers", ()) or ()),
                "required_credentials": list(getattr(schema, "required_credentials", ()) or ()),
                "optional_credentials": list(getattr(schema, "optional_credentials", ()) or ()),
                "missing_credentials": list(getattr(schema, "missing_credentials", ()) or ()),
            }
        )

    builtins = [item for item in items if item["layer"] == "agent_builtin"]
    adapters = [item for item in items if item["layer"] == "native_adapter"]
    external_cli_items = [item for item in items if item["layer"] == "external_cli"]
    builtin_callable = sum(1 for item in builtins if item["callable"])
    adapter_callable = sum(1 for item in adapters if item["callable"])
    missing_count = len(builtins) + len(adapters) - builtin_callable - adapter_callable
    return {
        "schema_version": "netsec.platform_tool_inventory/2",
        "registry_path": "configs/runtime-v3/defaults.yaml",
        "mcp_catalog_path": "runtime/config/mcp-connectors.yaml",
        "mcp_runtime_store_path": "runtime/config/mcp-connectors.yaml",
        "discovery_strategy": "runtime_v3_capability_catalog",
        "environment_profile": environment_profile or "default",
        "items": items,
        "installation_manifest": {
            "path": installation_catalog["manifest_path"],
            "loaded": installation_catalog["loaded"],
            "schema_version": installation_catalog["schema_version"],
            "count": len(installation_catalog["installations"]),
        },
        "installations": list(installation_catalog["installations"]),
        "warnings": list(installation_catalog["warnings"]),
        "metrics": {
            "builtin_total": len(builtins),
            "builtin_callable": builtin_callable,
            "adapter_total": len(adapters),
            "adapter_callable": adapter_callable,
            "external_mcp_total": external_total,
            "external_mcp_callable": external_callable,
            "external_mcp_ready": external_ready,
            "external_mcp_degraded": external_degraded,
            "external_mcp_blocked": external_credential_blocked,
            "external_mcp_unverified": external_unverified,
            "external_mcp_server_count": external_servers,
            "external_cli_total": len(external_cli_items),
            "external_cli_configured": sum(
                1 for item in external_cli_items if item["callable"]
            ),
            "installation_total": len(installation_catalog["installations"]),
            "missing_count": missing_count,
        },
    }

