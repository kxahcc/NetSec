from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal, Sequence

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, field_validator

from netsec_runtime_v3_contracts import discover_project_root
from .credential_providers import ToolCredentialVerdict, tool_credential_verdict
from .mcp_secrets import configured_secret_names, connector_credential_rows, normalize_mcp_credential_env, secret_names_for
from .mcp_annotations import normalize_mcp_tool_annotations

MCP_CONNECTOR_SCHEMA_VERSION = "netsec.mcp_connectors/3"
MCP_TRANSPORTS = ("stdio", "http")
MCP_RISK_LEVELS = ("low", "medium", "high")

MCPTransport = Literal["stdio", "http"]
MCPRiskLevel = Literal["low", "medium", "high"]
MCPApprovalStatus = Literal["pending", "approved", "rejected"]


class MCPConnectorDocument(BaseModel):
    """Persisted external MCP connector metadata.

    Saving a connector never launches an external process. The server is the
    trust boundary: tools/list is stored as a read-only catalog and all current
    and future discovered tools inherit the server approval decision.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=160)
    enabled: bool = False
    transport: MCPTransport = "stdio"
    command: tuple[str, ...] = Field(default_factory=tuple)
    url: str | None = None
    risk_level: MCPRiskLevel = "low"
    credential_env: Annotated[tuple[str, ...], BeforeValidator(normalize_mcp_credential_env)] = Field(default_factory=tuple, max_length=32)
    prompt_hint: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=1600)
    approval_status: MCPApprovalStatus = "pending"
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="system", min_length=1, max_length=120)

    @field_validator("server_id")
    @classmethod
    def _validate_server_id(cls, value: str) -> str:
        server_id = value.strip()
        if not server_id:
            raise ValueError("server_id is required")
        allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-")
        if any(char not in allowed for char in server_id):
            raise ValueError("server_id may only contain letters, numbers, dot, underscore, colon or dash")
        return server_id

    @field_validator("command", mode="before")
    @classmethod
    def _coerce_string_tuple(cls, value: object) -> tuple[str, ...]:
        if value in (None, ""):
            return ()
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if isinstance(value, (list, tuple)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        raise ValueError("expected a string list")

    @field_validator("url")
    @classmethod
    def _empty_url_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class MCPToolSchemaDocument(BaseModel):
    """Read-only MCP tools/list catalog entry governed by its parent server.

    The catalog stores only what the server publishes. Approval belongs to
    ``MCPConnectorDocument`` and is never copied to individual tools. An
    approved and enabled server exposes its complete discovered catalog to
    every Agent role and phase.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=160)
    tool_name: str = Field(min_length=1, max_length=200)
    title: str = Field(default="", max_length=240)
    description: str = Field(default="", max_length=2000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: Annotated[dict[str, Any], BeforeValidator(normalize_mcp_tool_annotations)] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=1600)
    imported_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    imported_by: str = Field(default="operator", min_length=1, max_length=120)

    @field_validator("server_id")
    @classmethod
    def _validate_server_id(cls, value: str) -> str:
        return MCPConnectorDocument._validate_server_id(value)

    @field_validator("tool_name")
    @classmethod
    def _validate_tool_name(cls, value: str) -> str:
        tool_name = value.strip()
        if not tool_name:
            raise ValueError("tool_name is required")
        allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-/")
        if any(char not in allowed for char in tool_name):
            raise ValueError("tool_name may only contain letters, numbers, dot, underscore, colon, slash or dash")
        return tool_name

    @field_validator("input_schema", "output_schema", mode="before")
    @classmethod
    def _coerce_schema_object(cls, value: object) -> dict[str, Any]:
        if value in (None, ""):
            return {}
        if isinstance(value, dict):
            return dict(value)
        raise ValueError("schema must be a JSON object")

class MCPConnectorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    transport: MCPTransport = "stdio"
    command: tuple[str, ...] = Field(default_factory=tuple)
    url: str | None = None
    risk_level: MCPRiskLevel = "low"
    credential_env: Annotated[tuple[str, ...], BeforeValidator(normalize_mcp_credential_env)] = Field(default_factory=tuple, max_length=32)
    prompt_hint: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=1600)
    approval_status: MCPApprovalStatus = "pending"
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="update external MCP connector", max_length=800)

    @field_validator("command", mode="before")
    @classmethod
    def _coerce_string_tuple(cls, value: object) -> tuple[str, ...]:
        return MCPConnectorDocument._coerce_string_tuple(value)

    @field_validator("url")
    @classmethod
    def _empty_url_to_none(cls, value: str | None) -> str | None:
        return MCPConnectorDocument._empty_url_to_none(value)


class MCPToolSchemaImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str = Field(default="", max_length=240)
    description: str = Field(default="", max_length=2000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    annotations: Annotated[dict[str, Any], BeforeValidator(normalize_mcp_tool_annotations)] = Field(default_factory=dict)
    notes: str = Field(default="", max_length=1600)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="import external MCP tool schema", max_length=800)

    @field_validator("input_schema", "output_schema", mode="before")
    @classmethod
    def _coerce_schema_object(cls, value: object) -> dict[str, Any]:
        return MCPToolSchemaDocument._coerce_schema_object(value)


class MCPConnectorValidationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str
    status: Literal["ok", "warn", "blocked"]
    summary: str
    remediation: str = ""
    #: The fact the check's words need, when it has one: the command, the endpoint, the tool
    #: name, a count.  The console phrases the check from its id and puts this in the phrase, so
    #: the sentence itself does not have to carry it (and does not reach a Chinese screen).
    detail: str = ""


class MCPConnectorStatus(MCPConnectorDocument):
    availability: Literal["configured", "pending_approval", "disabled", "invalid"] = "disabled"
    source: Literal["runtime_config", "runtime_defaults", "generated_default"] = "generated_default"
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)
    # One row per credential this connector consumes: name, plain-language
    # purpose, where to obtain it, whether it is currently present, and whether
    # the connector can work without it.  Names only - never a value.
    credentials: tuple[dict[str, object], ...] = Field(default_factory=tuple)
    # The services this connector's tools depend on, aggregated from the same
    # provider registry the Credentials page edits, so the MCP page can answer
    # "what does this server need and is it ready?" without a second source.
    services: tuple[dict[str, object], ...] = Field(default_factory=tuple)


class MCPToolSchemaStatus(MCPToolSchemaDocument):
    schema_hash: str
    source: Literal["runtime_config", "runtime_defaults", "generated_default"] = "generated_default"
    availability: Literal[
        "cataloged",
        "available_with_server",
        "blocked_by_server",
        "blocked_by_credentials",
    ] = "cataloged"
    callable: bool = False
    credential_mode: Literal["ready", "degraded", "blocked", "public", "unverified"] = "unverified"
    credential_source: Literal["declared", "auto_detected", "public", "unclassified"] = "unclassified"
    credential_providers: tuple[str, ...] = Field(default_factory=tuple)
    required_credentials: tuple[str, ...] = Field(default_factory=tuple)
    optional_credentials: tuple[str, ...] = Field(default_factory=tuple)
    missing_credentials: tuple[str, ...] = Field(default_factory=tuple)
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)


class MCPConnectorConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MCP_CONNECTOR_SCHEMA_VERSION
    version: float = 3.0
    description: str = "External MCP servers with server-level approval and read-only discovered tool catalogs."
    defaults: dict[str, bool] = Field(
        default_factory=lambda: {
            "require_server_approval": True,
            "audit_events": True,
        }
    )
    connectors: tuple[MCPConnectorDocument, ...] = Field(default_factory=tuple)
    tool_schemas: tuple[MCPToolSchemaDocument, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="system", min_length=1, max_length=120)


class MCPConnectorConfigResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MCP_CONNECTOR_SCHEMA_VERSION
    config_path: str
    defaults_path: str
    catalog_path: str
    source: Literal["runtime_config", "runtime_defaults", "generated_default"]
    connectors: tuple[MCPConnectorStatus, ...] = Field(default_factory=tuple)
    tool_schemas: tuple[MCPToolSchemaStatus, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class MCPConnectorMutationResponse(MCPConnectorConfigResponse):
    connector: MCPConnectorStatus | None = None
    reason: str = ""


class LocalMCPConnectorConfigStore:
    """Editable external MCP connectors backed by ignored runtime YAML.

    Product defaults live under ``connectors.mcp`` in
    ``configs/runtime-v3/control-plane.yaml``.
    Web mutations are written only to runtime/config/mcp-connectors.yaml; the
    committed defaults document is immutable.
    """

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        defaults_path: Path | None = None,
    ) -> None:
        repo_root = discover_project_root(Path(__file__))
        resolved_defaults_path = (
            defaults_path
            or repo_root / "configs" / "runtime-v3" / "control-plane.yaml"
        )
        self.defaults_path = (
            resolved_defaults_path
            if resolved_defaults_path.is_absolute()
            else repo_root / resolved_defaults_path
        )
        resolved_config_path = config_path or _runtime_mcp_store_path(self.defaults_path) or Path("runtime/config/mcp-connectors.yaml")
        self.config_path = (
            resolved_config_path
            if resolved_config_path.is_absolute()
            else repo_root / resolved_config_path
        )
        self._document_cache_key: tuple[str, int, int] | None = None
        self._document_cache: (
            tuple[
                MCPConnectorConfigDocument,
                Literal["runtime_config", "runtime_defaults"],
                tuple[str, ...],
            ]
            | None
        ) = None

    def catalog_path(self) -> str:
        return str(self.config_path if self.config_path.exists() else self.defaults_path)

    def get_connector_document(self, server_id: str) -> MCPConnectorDocument:
        """Return a persisted connector document for runtime/probe operations."""

        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        document, _source, _warnings = self.get_document_with_source()
        return _require_connector(document, normalized_id)

    def list_tool_schema_documents(self, server_id: str | None = None) -> tuple[MCPToolSchemaDocument, ...]:
        """Return persisted external MCP tool schemas, optionally scoped to one connector."""

        document, _source, _warnings = self.get_document_with_source()
        if server_id is None:
            return document.tool_schemas
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        return tuple(tool for tool in document.tool_schemas if tool.server_id == normalized_id)

    def response(self) -> MCPConnectorConfigResponse:
        document, source, warnings = self.get_document_with_source()
        configured = tuple(configured_secret_names())
        statuses = tuple(
            self._status_for(
                connector,
                source=source,
                tool_schemas=document.tool_schemas,
                configured=configured,
            )
            for connector in document.connectors
        )
        tool_statuses = tuple(
            self._tool_status_for(
                tool_schema,
                connectors=statuses,
                source=source,
                configured=configured,
            )
            for tool_schema in document.tool_schemas
        )
        return MCPConnectorConfigResponse(
            config_path=str(self.config_path),
            defaults_path=str(self.defaults_path),
            catalog_path=self.catalog_path(),
            source=source,
            connectors=statuses,
            tool_schemas=tool_statuses,
            metrics={
                "connector_count": len(statuses),
                "enabled_count": sum(1 for item in statuses if item.enabled),
                "configured_count": sum(1 for item in statuses if item.availability == "configured"),
                "invalid_count": sum(1 for item in statuses if item.availability == "invalid"),
                "approved_server_count": sum(1 for item in statuses if item.approval_status == "approved"),
                "tool_schema_count": len(tool_statuses),
                "available_tool_count": sum(1 for item in tool_statuses if item.callable),
                "tool_blocked_by_server_count": sum(1 for item in tool_statuses if item.availability == "blocked_by_server"),
                "tool_blocked_by_credentials_count": sum(
                    1 for item in tool_statuses if item.availability == "blocked_by_credentials"
                ),
                "tool_degraded_count": sum(1 for item in tool_statuses if item.credential_mode == "degraded"),
            },
            warnings=tuple(warnings),
        )

    def upsert(self, server_id: str, update: MCPConnectorUpdate) -> MCPConnectorMutationResponse:
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        document, _source, _warnings = self.get_document_with_source()
        previous = next((item for item in document.connectors if item.server_id == normalized_id), None)
        connectors = [connector for connector in document.connectors if connector.server_id != normalized_id]
        identity_changed = bool(
            previous
            and (
                previous.transport != update.transport
                or previous.command != update.command
                or previous.url != update.url
            )
        )
        approval_status = update.approval_status
        enabled = update.enabled
        if identity_changed and previous and previous.approval_status == "approved":
            approval_status = "pending"
            enabled = False
        connector = MCPConnectorDocument(
            server_id=normalized_id,
            enabled=enabled,
            transport=update.transport,
            command=update.command,
            url=update.url,
            risk_level=update.risk_level,
            prompt_hint=update.prompt_hint,
            notes=update.notes,
            approval_status=approval_status,
            updated_by=update.actor_id,
        )
        connectors.append(connector)
        self._write_document(
            MCPConnectorConfigDocument(
                connectors=tuple(sorted(connectors, key=lambda item: item.server_id)),
                tool_schemas=document.tool_schemas,
                updated_by=update.actor_id,
            )
        )
        response = self.response()
        return MCPConnectorMutationResponse(
            **response.model_dump(mode="python"),
            connector=next((item for item in response.connectors if item.server_id == normalized_id), None),
            reason=update.reason,
        )

    def delete(self, server_id: str, *, actor_id: str = "operator", reason: str = "delete external MCP connector") -> MCPConnectorMutationResponse:
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        document, _source, _warnings = self.get_document_with_source()
        connectors = tuple(connector for connector in document.connectors if connector.server_id != normalized_id)
        tool_schemas = tuple(tool for tool in document.tool_schemas if tool.server_id != normalized_id)
        self._write_document(MCPConnectorConfigDocument(connectors=connectors, tool_schemas=tool_schemas, updated_by=actor_id))
        response = self.response()
        return MCPConnectorMutationResponse(**response.model_dump(mode="python"), connector=None, reason=reason)

    def replace_tool_catalog(
        self,
        server_id: str,
        catalog: tuple[tuple[str, MCPToolSchemaImportRequest], ...],
        *,
        actor_id: str = "operator",
    ) -> MCPConnectorConfigResponse:
        """Replace one server's read-only tools/list snapshot atomically.

        Tool records are discovery cache entries, not independent approval
        objects. Replacing the complete snapshot removes tools that disappeared
        from the server and applies the parent server's approval state to every
        current entry in one write.
        """

        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        document, _source, _warnings = self.get_document_with_source()
        _require_connector(document, normalized_id)
        other_tools = [tool for tool in document.tool_schemas if tool.server_id != normalized_id]
        discovered: list[MCPToolSchemaDocument] = []
        seen: set[str] = set()
        for tool_name, request in catalog:
            normalized_tool = MCPToolSchemaDocument(server_id=normalized_id, tool_name=tool_name).tool_name
            if normalized_tool in seen:
                continue
            seen.add(normalized_tool)
            discovered.append(
                MCPToolSchemaDocument(
                    server_id=normalized_id,
                    tool_name=normalized_tool,
                    title=request.title,
                    description=request.description,
                    input_schema=request.input_schema,
                    output_schema=request.output_schema,
                    annotations=request.annotations,
                    notes=request.notes,
                    imported_by=actor_id,
                )
            )
        normalized_schemas = tuple(sorted((*other_tools, *discovered), key=lambda item: (item.server_id, item.tool_name)))
        self._write_document(
            MCPConnectorConfigDocument(
                connectors=document.connectors,
                tool_schemas=normalized_schemas,
                updated_by=actor_id,
            )
        )
        return self.response()

    def get_document_with_source(
        self,
    ) -> tuple[MCPConnectorConfigDocument, Literal["runtime_config", "runtime_defaults", "generated_default"], tuple[str, ...]]:
        if self.config_path.exists():
            path = self.config_path
            source: Literal["runtime_config", "runtime_defaults"] = "runtime_config"
        elif self.defaults_path.exists():
            path = self.defaults_path
            source = "runtime_defaults"
        else:
            return MCPConnectorConfigDocument(), "generated_default", ("No external MCP connector config file exists yet.",)
        try:
            stat = path.stat()
            cache_key = (str(path), stat.st_mtime_ns, stat.st_size)
        except OSError:
            cache_key = None
        if cache_key is not None and self._document_cache_key == cache_key and self._document_cache is not None:
            document, cached_source, warnings = self._document_cache
            return document, cached_source, warnings
        warnings: list[str] = []
        document = self._read_document(path, source=source, warnings=warnings)
        cached = (document, source, tuple(warnings))
        if cache_key is not None:
            self._document_cache_key = cache_key
            self._document_cache = cached
        return cached
        return MCPConnectorConfigDocument(), "generated_default", ("No external MCP connector config file exists yet.",)

    def _read_document(
        self,
        path: Path,
        *,
        source: Literal["runtime_config", "runtime_defaults"],
        warnings: list[str],
    ) -> MCPConnectorConfigDocument:
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            warnings.append(f"Could not read MCP connector config {path}: {exc}")
            return MCPConnectorConfigDocument()
        if not isinstance(raw, dict):
            warnings.append(f"MCP connector config {path} is not a YAML object.")
            return MCPConnectorConfigDocument()
        document_raw = raw
        if source == "runtime_defaults":
            connectors_root = raw.get("connectors")
            if isinstance(connectors_root, dict) and isinstance(connectors_root.get("mcp"), dict):
                document_raw = connectors_root["mcp"]
        raw_connectors = document_raw.get("servers", document_raw.get("connectors", ()))
        raw_tool_schemas = document_raw.get("tools", document_raw.get("tool_schemas", ()))
        # Committed defaults (runtime-v3/control-plane.yaml) describe servers as a
        # mapping {server_id: {...}}; the editable runtime config uses a list
        # of rows. Normalize the mapping form so both sources parse the same
        # way instead of silently yielding an empty connector list.
        if isinstance(raw_connectors, dict):
            normalized_rows: list[dict[str, Any]] = []
            for server_id, row in raw_connectors.items():
                if isinstance(row, dict):
                    normalized_rows.append({"server_id": str(server_id), **dict(row)})
                else:
                    normalized_rows.append({"server_id": str(server_id)})
            raw_connectors = normalized_rows
        connectors: list[MCPConnectorDocument] = []
        tool_schemas: list[MCPToolSchemaDocument] = []
        if not isinstance(raw_connectors, list):
            warnings.append(f"MCP connector config {path} does not contain a connectors/servers list.")
            raw_connectors = []
        for item in raw_connectors:
            if not isinstance(item, dict):
                warnings.append(f"MCP connector config {path} contains a non-object connector row.")
                continue
            payload = dict(item)
            payload["server_id"] = payload.pop("server_id", payload.pop("id", ""))
            if source == "runtime_defaults":
                payload.setdefault("updated_by", "runtime_defaults")
            try:
                connectors.append(MCPConnectorDocument.model_validate(payload))
            except ValueError as exc:
                warnings.append(f"Invalid MCP connector row in {path}: {exc}")
        if not isinstance(raw_tool_schemas, list):
            warnings.append(f"MCP connector config {path} contains a non-list tools/tool_schemas section.")
            raw_tool_schemas = []
        for item in raw_tool_schemas:
            if not isinstance(item, dict):
                warnings.append(f"MCP connector config {path} contains a non-object tool schema row.")
                continue
            payload = dict(item)
            payload["tool_name"] = payload.pop("tool_name", payload.pop("name", ""))
            try:
                tool_schemas.append(MCPToolSchemaDocument.model_validate(payload))
            except ValueError as exc:
                warnings.append(f"Invalid MCP tool schema row in {path}: {exc}")
        return MCPConnectorConfigDocument(
            version=3.0,
            description=str(document_raw.get("description") or "External MCP servers with server-level approval and read-only discovered tool catalogs."),
            defaults=dict(document_raw.get("defaults") or {
                "require_server_approval": True,
                "audit_events": True,
            }),
            connectors=tuple(connectors),
            tool_schemas=tuple(tool_schemas),
            updated_by=str(document_raw.get("updated_by") or ("runtime_defaults" if source == "runtime_defaults" else "system")),
        )

    def _write_document(self, document: MCPConnectorConfigDocument) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": document.schema_version,
            "version": document.version,
            "description": document.description,
            "defaults": document.defaults,
            "updated_at": document.updated_at.isoformat(),
            "updated_by": document.updated_by,
            "servers": [self._connector_to_yaml(connector) for connector in document.connectors],
            "tools": [self._tool_schema_to_yaml(tool_schema) for tool_schema in document.tool_schemas],
        }
        temp_path = self.config_path.with_suffix(self.config_path.suffix + ".tmp")
        temp_path.write_text(yaml.safe_dump(payload, allow_unicode=True, sort_keys=False), encoding="utf-8")
        temp_path.replace(self.config_path)
        self._document_cache_key = None
        self._document_cache = None

    def _connector_to_yaml(self, connector: MCPConnectorDocument) -> dict[str, object]:
        payload: dict[str, object] = {
            "id": connector.server_id,
            "enabled": connector.enabled,
            "transport": connector.transport,
            "risk_level": connector.risk_level,
            "prompt_hint": connector.prompt_hint,
            "notes": connector.notes,
            "approval_status": connector.approval_status,
            "updated_at": connector.updated_at.isoformat(),
            "updated_by": connector.updated_by,
        }
        if connector.transport == "stdio":
            payload["command"] = list(connector.command)
        if connector.transport == "http":
            payload["url"] = connector.url or ""
        if connector.credential_env:
            payload["credential_env"] = list(connector.credential_env)
        return payload

    def _tool_schema_to_yaml(self, tool_schema: MCPToolSchemaDocument) -> dict[str, object]:
        return {
            "server_id": tool_schema.server_id,
            "name": tool_schema.tool_name,
            "title": tool_schema.title,
            "description": tool_schema.description,
            "input_schema": tool_schema.input_schema,
            "output_schema": tool_schema.output_schema,
            "annotations": dict(tool_schema.annotations),
            "notes": tool_schema.notes,
            "imported_at": tool_schema.imported_at.isoformat(),
            "imported_by": tool_schema.imported_by,
        }

    def _status_for(
        self,
        connector: MCPConnectorDocument,
        *,
        source: Literal["runtime_config", "runtime_defaults", "generated_default"],
        tool_schemas: tuple[MCPToolSchemaDocument, ...] = (),
        configured: Sequence[str] | None = None,
    ) -> MCPConnectorStatus:
        checks = _validate_connector(connector)
        blocked = any(check.status == "blocked" for check in checks)
        availability: Literal["configured", "pending_approval", "disabled", "invalid"]
        if not connector.enabled:
            availability = "disabled"
        elif blocked:
            availability = "invalid"
        elif connector.approval_status != "approved":
            availability = "pending_approval"
        else:
            availability = "configured"
        required_names: set[str] = set(connector.credential_env)
        for schema in tool_schemas:
            if schema.server_id != connector.server_id:
                continue
            verdict = tool_credential_verdict(
                schema.server_id,
                schema.tool_name,
                schema.description or "",
                configured=(),
            )
            required_names.update(verdict.required)
        return MCPConnectorStatus(
            **connector.model_dump(mode="python"),
            availability=availability,
            source=source,
            checks=checks,
            credentials=tuple(
                dict(row)
                for row in connector_credential_rows(
                    connector.server_id,
                    extra_names=connector.credential_env,
                    required_names=tuple(sorted(required_names)),
                )
            ),
            services=self._service_rows_for(
                connector.server_id,
                tool_schemas=tool_schemas,
                configured=configured,
            ),
        )

    def _service_rows_for(
        self,
        server_id: str,
        *,
        tool_schemas: tuple[MCPToolSchemaDocument, ...] = (),
        configured: Sequence[str] | None = None,
    ) -> tuple[dict[str, object], ...]:
        """Aggregate this connector's tools into the services they depend on.

        Both kinds of dependency are listed.  A keyed service (Shodan, GitHub,
        Censys, ...) reports the credential state; a public service (CISA KEV,
        EPSS, OSV, CWE, crt.sh, DNS/whois, the local Kali tooling) reports
        ``public`` because it needs no key at all.  Leaving the public ones out
        made the catalog look like only keyed services existed, and made "which
        service does this tool actually use" unanswerable for half the tools.
        """

        from .credential_providers import PROVIDERS

        schemas = [
            schema
            for schema in tool_schemas
            if schema.server_id == server_id
        ]
        present = set(configured) if configured is not None else set(configured_secret_names())
        aggregated: dict[str, dict[str, object]] = {}
        for schema in schemas:
            verdict = tool_credential_verdict(
                schema.server_id,
                schema.tool_name,
                schema.description or "",
                configured=tuple(present),
            )
            for provider_id in verdict.providers or ():
                provider = PROVIDERS.get(provider_id)
                if provider is None:
                    continue
                row = aggregated.setdefault(
                    provider_id,
                    {
                        "provider_id": provider_id,
                        "label": provider.label,
                        "purpose": provider.purpose,
                        "source_url": provider.source_url,
                        "tool_count": 0,
                        "state": "public" if provider.public else "ready",
                        "missing_keys": [],
                        "public": bool(provider.public),
                    },
                )
                row["tool_count"] = int(row["tool_count"]) + 1
                if provider.public:
                    continue
                missing = list(row["missing_keys"])
                for key in verdict.missing:
                    if key not in missing:
                        missing.append(key)
                row["missing_keys"] = missing
                if verdict.mode == "blocked":
                    row["state"] = "blocked"
                elif verdict.mode == "degraded" and row["state"] != "blocked":
                    row["state"] = "degraded"
        # Blocked first, then degraded, then ready, then the public sources:
        # whatever needs operator action is at the top of the list.
        order = {"blocked": 0, "degraded": 1, "ready": 2, "public": 3}
        return tuple(
            sorted(
                aggregated.values(),
                key=lambda row: (order.get(str(row["state"]), 9), str(row["label"]).lower()),
            )
        )

    def _tool_status_for(
        self,
        tool_schema: MCPToolSchemaDocument,
        *,
        connectors: tuple[MCPConnectorStatus, ...],
        source: Literal["runtime_config", "runtime_defaults", "generated_default"],
        configured: Sequence[str] | None = None,
    ) -> MCPToolSchemaStatus:
        connector = next((item for item in connectors if item.server_id == tool_schema.server_id), None)
        server_checks = _validate_tool_schema(tool_schema, connector)
        blocked_by_server = any(check.status == "blocked" for check in server_checks)
        verdict = tool_credential_verdict(
            tool_schema.server_id,
            tool_schema.tool_name,
            tool_schema.description,
            configured=configured,
        )
        checks = (*server_checks, _credential_check(verdict))
        availability: Literal[
            "cataloged",
            "available_with_server",
            "blocked_by_server",
            "blocked_by_credentials",
        ]
        if blocked_by_server:
            availability = "blocked_by_server"
        elif verdict.mode in {"blocked", "unverified"}:
            availability = "blocked_by_credentials"
        else:
            availability = "available_with_server"
        callable_now = bool(
            availability == "available_with_server"
            and connector is not None
            and connector.enabled
            and connector.approval_status == "approved"
            and connector.availability == "configured"
        )
        return MCPToolSchemaStatus(
            **tool_schema.model_dump(mode="python"),
            schema_hash=_schema_hash(tool_schema),
            source=source,
            availability=availability,
            callable=callable_now,
            credential_mode=verdict.mode,
            credential_source=verdict.source,
            credential_providers=tuple(verdict.providers),
            required_credentials=tuple(verdict.required),
            optional_credentials=tuple(verdict.optional),
            missing_credentials=tuple(verdict.missing),
            checks=checks,
        )


def _validate_connector(connector: MCPConnectorDocument) -> tuple[MCPConnectorValidationCheck, ...]:
    checks: list[MCPConnectorValidationCheck] = []
    has_command = bool(connector.command)
    has_url = bool(connector.url)
    if connector.transport == "stdio":
        checks.append(
            MCPConnectorValidationCheck(
                check_id="stdio_command",
                status="ok" if has_command else ("blocked" if connector.enabled else "warn"),
                summary=(
                    f"stdio connector command starts with {connector.command[0]!r}."
                    if has_command
                    else "stdio connector has no command configured."
                ),
                remediation="Set a command array such as ['npx', '-y', 'server-package'] before enabling.",
            )
        )
    else:
        valid_url = bool(connector.url and connector.url.startswith(("http://", "https://")))
        checks.append(
            MCPConnectorValidationCheck(
                check_id="http_url",
                status="ok" if valid_url else ("blocked" if connector.enabled else "warn"),
                summary=f"http connector URL is {connector.url}." if has_url else "http connector has no URL configured.",
                remediation="Set an http:// or https:// MCP endpoint before enabling.",
            )
        )
    review_ok = connector.approval_status == "approved"
    checks.append(
        MCPConnectorValidationCheck(
            check_id="server_approval",
            status="ok" if review_ok else "warn",
            summary=f"MCP server approval status is {connector.approval_status}.",
            remediation="Probe the server tool catalog, then approve the MCP server before enabling it for Agent use.",
            detail=connector.approval_status,
        )
    )
    # Credential visibility: an operator must be able to see which keys this
    # connector consumes and whether each one is actually present in the file
    # the launcher reads - otherwise "configured in the console" and "used by
    # the process" can drift apart without anybody noticing.  Names only; never
    # the values.
    required_secrets = secret_names_for(connector.server_id, connector.credential_env)
    if required_secrets:
        configured = set(configured_secret_names())
        missing = [name for name in required_secrets if name not in configured]
        checks.append(
            MCPConnectorValidationCheck(
                check_id="credential_configuration",
                status="ok" if not missing else "warn",
                summary=(
                    f"Credentials for {connector.server_id}: "
                    + ", ".join(
                        f"{name}={'configured' if name in configured else 'missing'}"
                        for name in required_secrets
                    )
                    + "."
                ),
                remediation=(
                    "Save the missing key(s) in Settings > Governance & Automation > Secrets; "
                    "the control plane mirrors them into runtime/secrets/mcp-connectors.env, which the "
                    "connector launcher reads. Optional keys only reduce coverage."
                ),
                detail=", ".join(
                    name if name in configured else f"{name} (missing)" for name in required_secrets
                ),
            )
        )
    return tuple(checks)


def _credential_check(verdict: ToolCredentialVerdict) -> MCPConnectorValidationCheck:
    """Translate the tool-level credential verdict into the same check surface.

    Required-key absence blocks the tool; an optional-key absence is a visible
    degradation; an unclassified tool is not silently exposed as callable.
    """

    missing = ", ".join(verdict.missing)
    providers = ", ".join(verdict.providers) or verdict.source
    if verdict.mode == "blocked":
        return MCPConnectorValidationCheck(
            check_id="credential_verdict",
            status="blocked",
            summary=f"Required credential is missing for this tool: {missing}.",
            remediation=(
                "Save the missing key in Settings > Credentials and services, "
                "then refresh the tool inventory."
            ),
            detail=missing,
        )
    if verdict.mode == "unverified":
        return MCPConnectorValidationCheck(
            check_id="credential_verdict",
            status="blocked",
            summary="This tool's credential requirement has not been classified.",
            remediation=(
                "Review the MCP server and declare the needed credential before "
                "making this tool available to the Agent."
            ),
            detail=missing,
        )
    if verdict.mode == "degraded":
        return MCPConnectorValidationCheck(
            check_id="credential_verdict",
            status="warn",
            summary=f"Optional credential is missing; this tool remains usable with reduced coverage: {missing}.",
            remediation=(
                "Configure the optional key in Settings > Credentials and services "
                "to restore full coverage."
            ),
            detail=missing,
        )
    return MCPConnectorValidationCheck(
        check_id="credential_verdict",
        status="ok",
        summary=(
            "This tool uses a public source."
            if verdict.source == "public"
            else "The credential required by this tool is configured."
        ),
        remediation="",
        detail=providers,
    )


def _validate_tool_schema(
    tool_schema: MCPToolSchemaDocument,
    connector: MCPConnectorStatus | None,
) -> tuple[MCPConnectorValidationCheck, ...]:
    checks: list[MCPConnectorValidationCheck] = []
    checks.append(
        MCPConnectorValidationCheck(
            check_id="connector_link",
            status="ok" if connector and connector.availability == "configured" else "blocked",
            summary=(
                f"Connector {tool_schema.server_id} is {connector.availability}."
                if connector
                else f"Connector {tool_schema.server_id} does not exist."
            ),
            detail=tool_schema.server_id,
            remediation="Create, approve, enable and validate the parent MCP server.",
        )
    )
    has_input_object = isinstance(tool_schema.input_schema, dict) and (
        not tool_schema.input_schema or tool_schema.input_schema.get("type") in {None, "object"}
    )
    checks.append(
        MCPConnectorValidationCheck(
            check_id="input_schema_object",
            status="ok" if has_input_object else "blocked",
            summary=(
                "Input schema is an object-compatible JSON schema."
                if has_input_object
                else "Input schema must be a JSON object schema."
            ),
            remediation="Probe the MCP server again so it can publish a valid JSON-schema object.",
        )
    )
    server_approved = bool(
        connector
        and connector.approval_status == "approved"
    )
    checks.append(
        MCPConnectorValidationCheck(
            check_id="server_approval",
            status="ok" if server_approved else "blocked",
            summary=(
                "Tool inherits the approved MCP server trust decision."
                if server_approved
                else "Parent MCP server is not approved for Agent use."
            ),
            remediation="Approve the parent MCP server; its complete discovered tool catalog becomes available together.",
        )
    )
    return tuple(checks)


def _schema_hash(tool_schema: MCPToolSchemaDocument) -> str:
    payload = {
        "server_id": tool_schema.server_id,
        "tool_name": tool_schema.tool_name,
        "input_schema": tool_schema.input_schema,
        "output_schema": tool_schema.output_schema,
        "annotations": tool_schema.annotations,
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _runtime_mcp_store_path(defaults_path: Path) -> Path | None:
    if not defaults_path.exists():
        return None
    try:
        raw = yaml.safe_load(defaults_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return None
    connectors = raw.get("connectors") if isinstance(raw, dict) else None
    mcp = connectors.get("mcp") if isinstance(connectors, dict) else None
    value = mcp.get("config_store") if isinstance(mcp, dict) else None
    return Path(str(value)) if value else None


def _require_connector(document: MCPConnectorConfigDocument, server_id: str) -> MCPConnectorDocument:
    connector = next((item for item in document.connectors if item.server_id == server_id), None)
    if connector is None:
        raise ValueError(f"external MCP connector {server_id!r} does not exist")
    return connector
