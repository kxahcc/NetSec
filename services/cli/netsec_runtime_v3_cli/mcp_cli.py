"""CLI operations for approved external MCP connectors."""

from __future__ import annotations

import json
from typing import Any, Iterable

from .runtime_home import RuntimeHome


def _mcp_modules() -> tuple[Any, ...]:
    try:
        from netsec_control_plane.mcp_config import (
            LocalMCPConnectorConfigStore,
            MCPConnectorUpdate,
        )
        from netsec_control_plane.mcp_operations import probe_mcp_connector
        from netsec_control_plane.mcp_probe import (
            DefaultMCPConnectorProber,
            MCPConnectorProbeRequest,
        )
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "MCP connector commands require the control-plane package. "
            "Install it with: python -m pip install -e '.[control-plane]'"
        ) from exc
    return (
        LocalMCPConnectorConfigStore,
        MCPConnectorUpdate,
        probe_mcp_connector,
        DefaultMCPConnectorProber,
        MCPConnectorProbeRequest,
    )


def mcp_store(home: RuntimeHome) -> Any:
    (store_type, *_rest) = _mcp_modules()
    return store_type(
        config_path=home.mcp_connectors_path,
        defaults_path=home.control_plane_defaults_path,
    )


def _credential_values(values: Iterable[str] | None) -> tuple[str, ...]:
    result: list[str] = []
    for value in values or ():
        result.extend(
            item.strip()
            for item in str(value).split(",")
            if item.strip()
        )
    return tuple(dict.fromkeys(result))


def _command_values(raw: str) -> tuple[str, ...]:
    text = str(raw or "").strip()
    if not text:
        return ()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("--command-json must be a JSON string array") from exc
    if not isinstance(parsed, list) or not parsed:
        raise ValueError("--command-json must be a non-empty JSON string array")
    if any(not isinstance(item, str) or not item.strip() for item in parsed):
        raise ValueError("every --command-json item must be a non-empty string")
    return tuple(item.strip() for item in parsed)


def list_mcp_connectors(home: RuntimeHome) -> dict[str, Any]:
    home.apply_environment()
    return mcp_store(home).response().model_dump(mode="json")


def add_mcp_connector(
    home: RuntimeHome,
    server_id: str,
    args: Any,
) -> dict[str, Any]:
    home.apply_environment()
    _store_type, update_type, *_rest = _mcp_modules()
    transport = str(args.transport)
    command = _command_values(args.command_json)
    url = str(args.url or "").strip() or None
    if transport == "stdio" and not command:
        raise ValueError("stdio MCP connector requires --command-json")
    if transport == "http" and not url:
        raise ValueError("http MCP connector requires --url")
    if transport == "stdio" and url:
        raise ValueError("--url is only valid for transport=http")
    if transport == "http" and command:
        raise ValueError("--command-json is only valid for transport=stdio")
    update = update_type(
        enabled=not bool(args.disabled),
        transport=transport,
        command=command,
        url=url,
        risk_level=str(args.risk_level or "low"),
        credential_env=_credential_values(args.credential_env),
        prompt_hint=str(args.prompt_hint or ""),
        notes=str(args.notes or ""),
        approval_status="approved" if args.approved else "pending",
        actor_id=str(args.actor_id or "operator"),
        reason=str(args.reason or "CLI updated external MCP connector"),
    )
    response = mcp_store(home).upsert(server_id, update)
    connector = next(
        (
            item
            for item in response.connectors
            if item.server_id == server_id
        ),
        None,
    )
    return {
        "schema_version": "netsec.runtime_v3_mcp_connector_saved/1",
        "config_path": response.config_path,
        "catalog_path": response.catalog_path,
        "connector": connector.model_dump(mode="json") if connector else None,
        "warnings": list(response.warnings),
    }


def remove_mcp_connector(
    home: RuntimeHome,
    server_id: str,
    *,
    actor_id: str = "operator",
    reason: str = "CLI removed external MCP connector",
) -> dict[str, Any]:
    home.apply_environment()
    response = mcp_store(home).delete(
        server_id,
        actor_id=actor_id,
        reason=reason,
    )
    return {
        "schema_version": "netsec.runtime_v3_mcp_connector_removed/1",
        "server_id": server_id,
        "config_path": response.config_path,
        "remaining_connector_ids": [
            item.server_id for item in response.connectors
        ],
    }


def probe_connector(
    home: RuntimeHome,
    server_id: str,
    *,
    timeout_seconds: float = 10.0,
    persist: bool = True,
    actor_id: str = "operator",
) -> dict[str, Any]:
    home.apply_environment()
    (
        _store_type,
        _update_type,
        probe_operation,
        prober_type,
        request_type,
    ) = _mcp_modules()
    request = request_type(
        actor_id=actor_id,
        timeout_seconds=float(timeout_seconds),
        discover_tools=True,
        persist_discovered_tools=bool(persist),
        reason="CLI read-only external MCP connector probe",
    )
    return probe_operation(
        store=mcp_store(home),
        prober=prober_type(),
        server_id=server_id,
        request=request,
    ).model_dump(mode="json")


__all__ = [
    "add_mcp_connector",
    "list_mcp_connectors",
    "mcp_store",
    "probe_connector",
    "remove_mcp_connector",
]
