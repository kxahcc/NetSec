from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

MCP_CONNECTOR_SCHEMA_VERSION = "netsec-v2-mcp-connectors/1"
MCP_AGENT_ROLES = ("supervisor", "web_asset_intelligence", "host_pentest")
MCP_TRANSPORTS = ("stdio", "http")
MCP_RISK_LEVELS = ("low", "medium", "high")

MCPAgentRole = Literal["supervisor", "web_asset_intelligence", "host_pentest"]
MCPTransport = Literal["stdio", "http"]
MCPRiskLevel = Literal["low", "medium", "high"]
MCPSchemaReviewStatus = Literal["not_started", "pending", "approved", "rejected"]


class MCPConnectorDocument(BaseModel):
    """Persisted external MCP connector metadata.

    This configuration is deliberately metadata-only. Saving a connector never
    launches an external process and never imports concrete tool schemas into an
    Agent prompt. Concrete MCP tools must pass a later schema review step before
    they can become LLM-visible.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=160)
    enabled: bool = False
    transport: MCPTransport = "stdio"
    command: tuple[str, ...] = Field(default_factory=tuple)
    url: str | None = None
    allowed_agent_roles: tuple[MCPAgentRole, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: MCPRiskLevel = "low"
    prompt_hint: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=1600)
    expose_to_llm: bool = False
    require_schema_review: bool = True
    schema_review_status: MCPSchemaReviewStatus = "not_started"
    approved_tool_names: tuple[str, ...] = Field(default_factory=tuple)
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

    @field_validator("command", "phases", "approved_tool_names", mode="before")
    @classmethod
    def _coerce_string_tuple(cls, value: object) -> tuple[str, ...]:
        if value in (None, ""):
            return ()
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if isinstance(value, (list, tuple)):
            return tuple(str(item).strip() for item in value if str(item).strip())
        raise ValueError("expected a string list")

    @field_validator("allowed_agent_roles", mode="before")
    @classmethod
    def _coerce_agent_roles(cls, value: object) -> tuple[MCPAgentRole, ...]:
        if value in (None, ""):
            return ()
        if isinstance(value, str):
            values = (value,)
        elif isinstance(value, (list, tuple)):
            values = value
        else:
            raise ValueError("expected an Agent role list")
        roles: list[MCPAgentRole] = []
        for item in values:
            role = str(item).strip()
            if not role:
                continue
            if role not in MCP_AGENT_ROLES:
                raise ValueError(f"unsupported Agent role {role!r}")
            roles.append(role)  # type: ignore[arg-type]
        return tuple(roles)

    @field_validator("url")
    @classmethod
    def _empty_url_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class MCPToolSchemaDocument(BaseModel):
    """Operator-imported external MCP tool schema pending review."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=160)
    tool_name: str = Field(min_length=1, max_length=200)
    title: str = Field(default="", max_length=240)
    description: str = Field(default="", max_length=2000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    allowed_agent_roles: tuple[MCPAgentRole, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: MCPRiskLevel = "low"
    review_status: MCPSchemaReviewStatus = "pending"
    expose_to_llm: bool = False
    requires_human_gate: bool = False
    requires_policy_decision: bool = False
    notes: str = Field(default="", max_length=1600)
    imported_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    imported_by: str = Field(default="operator", min_length=1, max_length=120)
    reviewed_at: datetime | None = None
    reviewed_by: str = Field(default="", max_length=120)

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

    @field_validator("allowed_agent_roles", mode="before")
    @classmethod
    def _coerce_agent_roles(cls, value: object) -> tuple[MCPAgentRole, ...]:
        return MCPConnectorDocument._coerce_agent_roles(value)

    @field_validator("phases", mode="before")
    @classmethod
    def _coerce_phases(cls, value: object) -> tuple[str, ...]:
        return MCPConnectorDocument._coerce_string_tuple(value)

    @field_validator("input_schema", "output_schema", mode="before")
    @classmethod
    def _coerce_schema_object(cls, value: object) -> dict[str, Any]:
        if value in (None, ""):
            return {}
        if isinstance(value, dict):
            return dict(value)
        raise ValueError("schema must be a JSON object")

    @field_validator("reviewed_at", mode="before")
    @classmethod
    def _empty_reviewed_at_to_none(cls, value: object) -> object | None:
        if value in (None, ""):
            return None
        return value


class MCPConnectorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    transport: MCPTransport = "stdio"
    command: tuple[str, ...] = Field(default_factory=tuple)
    url: str | None = None
    allowed_agent_roles: tuple[MCPAgentRole, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: MCPRiskLevel = "low"
    prompt_hint: str = Field(default="", max_length=1000)
    notes: str = Field(default="", max_length=1600)
    expose_to_llm: bool = False
    require_schema_review: bool = True
    schema_review_status: MCPSchemaReviewStatus = "not_started"
    approved_tool_names: tuple[str, ...] = Field(default_factory=tuple)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="update external MCP connector", max_length=800)

    @field_validator("command", "phases", "approved_tool_names", mode="before")
    @classmethod
    def _coerce_string_tuple(cls, value: object) -> tuple[str, ...]:
        return MCPConnectorDocument._coerce_string_tuple(value)

    @field_validator("allowed_agent_roles", mode="before")
    @classmethod
    def _coerce_agent_roles(cls, value: object) -> tuple[MCPAgentRole, ...]:
        return MCPConnectorDocument._coerce_agent_roles(value)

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
    allowed_agent_roles: tuple[MCPAgentRole, ...] = Field(default_factory=tuple)
    phases: tuple[str, ...] = Field(default_factory=tuple)
    risk_level: MCPRiskLevel = "low"
    review_status: MCPSchemaReviewStatus = "pending"
    expose_to_llm: bool = False
    requires_human_gate: bool = False
    requires_policy_decision: bool = False
    notes: str = Field(default="", max_length=1600)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="import external MCP tool schema", max_length=800)

    @field_validator("allowed_agent_roles", mode="before")
    @classmethod
    def _coerce_agent_roles(cls, value: object) -> tuple[MCPAgentRole, ...]:
        return MCPConnectorDocument._coerce_agent_roles(value)

    @field_validator("phases", mode="before")
    @classmethod
    def _coerce_phases(cls, value: object) -> tuple[str, ...]:
        return MCPConnectorDocument._coerce_string_tuple(value)

    @field_validator("input_schema", "output_schema", mode="before")
    @classmethod
    def _coerce_schema_object(cls, value: object) -> dict[str, Any]:
        return MCPToolSchemaDocument._coerce_schema_object(value)


class MCPToolSchemaReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    review_status: MCPSchemaReviewStatus
    expose_to_llm: bool = False
    risk_level: MCPRiskLevel | None = None
    allowed_agent_roles: tuple[MCPAgentRole, ...] | None = None
    phases: tuple[str, ...] | None = None
    requires_human_gate: bool | None = None
    requires_policy_decision: bool | None = None
    notes: str | None = Field(default=None, max_length=1600)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="review external MCP tool schema", max_length=800)

    @field_validator("allowed_agent_roles", mode="before")
    @classmethod
    def _coerce_optional_agent_roles(cls, value: object) -> tuple[MCPAgentRole, ...] | None:
        if value is None:
            return None
        return MCPConnectorDocument._coerce_agent_roles(value)

    @field_validator("phases", mode="before")
    @classmethod
    def _coerce_optional_phases(cls, value: object) -> tuple[str, ...] | None:
        if value is None:
            return None
        return MCPConnectorDocument._coerce_string_tuple(value)


class MCPConnectorValidationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str
    status: Literal["ok", "warn", "blocked"]
    summary: str
    remediation: str = ""


class MCPConnectorStatus(MCPConnectorDocument):
    availability: Literal["configured", "disabled", "invalid"] = "disabled"
    source: Literal["runtime_config", "runtime_defaults", "generated_default"] = "generated_default"
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)


class MCPToolSchemaStatus(MCPToolSchemaDocument):
    schema_hash: str
    source: Literal["runtime_config", "runtime_defaults", "generated_default"] = "generated_default"
    availability: Literal["pending_review", "approved", "rejected", "blocked"] = "pending_review"
    checks: tuple[MCPConnectorValidationCheck, ...] = Field(default_factory=tuple)


class MCPConnectorConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MCP_CONNECTOR_SCHEMA_VERSION
    version: float = 0.1
    description: str = "Optional external MCP client connectors for NetSec Agent V2."
    defaults: dict[str, bool] = Field(
        default_factory=lambda: {
            "expose_to_llm": False,
            "require_schema_review": True,
            "require_role_allowlist": True,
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


class MCPToolSchemaMutationResponse(MCPConnectorConfigResponse):
    tool_schema: MCPToolSchemaStatus | None = None
    reason: str = ""


class LocalMCPConnectorConfigStore:
    """Editable external MCP connectors backed by ignored runtime YAML.

    Product defaults live under ``connectors.mcp`` in runtime.defaults.yaml.
    Web mutations are written only to runtime/config/mcp-connectors.yaml; the
    committed defaults document is immutable.
    """

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        defaults_path: Path | None = None,
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        resolved_defaults_path = defaults_path or repo_root / "configs" / "runtime.defaults.yaml"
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
        statuses = tuple(self._status_for(connector, source=source) for connector in document.connectors)
        tool_statuses = tuple(
            self._tool_status_for(tool_schema, connectors=statuses, source=source)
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
                "llm_exposed_count": sum(1 for item in statuses if item.expose_to_llm),
                "schema_approved_count": sum(1 for item in statuses if item.schema_review_status == "approved"),
                "tool_schema_count": len(tool_statuses),
                "tool_schema_pending_count": sum(1 for item in tool_statuses if item.review_status in {"not_started", "pending"}),
                "tool_schema_approved_count": sum(1 for item in tool_statuses if item.review_status == "approved"),
                "tool_schema_exposed_count": sum(1 for item in tool_statuses if item.expose_to_llm and item.review_status == "approved"),
            },
            warnings=tuple(warnings),
        )

    def upsert(self, server_id: str, update: MCPConnectorUpdate) -> MCPConnectorMutationResponse:
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        document, _source, _warnings = self.get_document_with_source()
        connectors = [connector for connector in document.connectors if connector.server_id != normalized_id]
        connector = MCPConnectorDocument(
            server_id=normalized_id,
            enabled=update.enabled,
            transport=update.transport,
            command=update.command,
            url=update.url,
            allowed_agent_roles=update.allowed_agent_roles,
            phases=update.phases,
            risk_level=update.risk_level,
            prompt_hint=update.prompt_hint,
            notes=update.notes,
            expose_to_llm=update.expose_to_llm,
            require_schema_review=update.require_schema_review,
            schema_review_status=update.schema_review_status,
            approved_tool_names=update.approved_tool_names,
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

    def upsert_tool_schema(
        self,
        server_id: str,
        tool_name: str,
        request: MCPToolSchemaImportRequest,
    ) -> MCPToolSchemaMutationResponse:
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        normalized_tool = MCPToolSchemaDocument(server_id=normalized_id, tool_name=tool_name).tool_name
        document, _source, _warnings = self.get_document_with_source()
        _require_connector(document, normalized_id)
        tool_schemas = [
            tool for tool in document.tool_schemas
            if not (tool.server_id == normalized_id and tool.tool_name == normalized_tool)
        ]
        tool_schema = MCPToolSchemaDocument(
            server_id=normalized_id,
            tool_name=normalized_tool,
            title=request.title,
            description=request.description,
            input_schema=request.input_schema,
            output_schema=request.output_schema,
            allowed_agent_roles=request.allowed_agent_roles,
            phases=request.phases,
            risk_level=request.risk_level,
            review_status=request.review_status,
            expose_to_llm=request.expose_to_llm,
            requires_human_gate=request.requires_human_gate,
            requires_policy_decision=request.requires_policy_decision,
            notes=request.notes,
            imported_by=request.actor_id,
        )
        tool_schemas.append(tool_schema)
        self._write_document(
            MCPConnectorConfigDocument(
                connectors=document.connectors,
                tool_schemas=tuple(sorted(tool_schemas, key=lambda item: (item.server_id, item.tool_name))),
                updated_by=request.actor_id,
            )
        )
        response = self.response()
        return MCPToolSchemaMutationResponse(
            **response.model_dump(mode="python"),
            tool_schema=_find_tool_status(response, normalized_id, normalized_tool),
            reason=request.reason,
        )

    def review_tool_schema(
        self,
        server_id: str,
        tool_name: str,
        request: MCPToolSchemaReviewRequest,
    ) -> MCPToolSchemaMutationResponse:
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        normalized_tool = MCPToolSchemaDocument(server_id=normalized_id, tool_name=tool_name).tool_name
        document, _source, _warnings = self.get_document_with_source()
        _require_connector(document, normalized_id)
        current = _find_tool_document(document, normalized_id, normalized_tool)
        reviewed = current.model_copy(
            update={
                "review_status": request.review_status,
                "expose_to_llm": request.expose_to_llm,
                "risk_level": request.risk_level or current.risk_level,
                "allowed_agent_roles": request.allowed_agent_roles if request.allowed_agent_roles is not None else current.allowed_agent_roles,
                "phases": request.phases if request.phases is not None else current.phases,
                "requires_human_gate": request.requires_human_gate if request.requires_human_gate is not None else current.requires_human_gate,
                "requires_policy_decision": (
                    request.requires_policy_decision
                    if request.requires_policy_decision is not None
                    else current.requires_policy_decision
                ),
                "notes": request.notes if request.notes is not None else current.notes,
                "reviewed_at": datetime.now(timezone.utc),
                "reviewed_by": request.actor_id,
            }
        )
        tool_schemas = tuple(
            reviewed if tool.server_id == normalized_id and tool.tool_name == normalized_tool else tool
            for tool in document.tool_schemas
        )
        self._write_document(
            MCPConnectorConfigDocument(
                connectors=document.connectors,
                tool_schemas=tool_schemas,
                updated_by=request.actor_id,
            )
        )
        response = self.response()
        return MCPToolSchemaMutationResponse(
            **response.model_dump(mode="python"),
            tool_schema=_find_tool_status(response, normalized_id, normalized_tool),
            reason=request.reason,
        )

    def delete_tool_schema(
        self,
        server_id: str,
        tool_name: str,
        *,
        actor_id: str = "operator",
        reason: str = "delete external MCP tool schema",
    ) -> MCPToolSchemaMutationResponse:
        normalized_id = MCPConnectorDocument(server_id=server_id).server_id
        normalized_tool = MCPToolSchemaDocument(server_id=normalized_id, tool_name=tool_name).tool_name
        document, _source, _warnings = self.get_document_with_source()
        tool_schemas = tuple(
            tool for tool in document.tool_schemas
            if not (tool.server_id == normalized_id and tool.tool_name == normalized_tool)
        )
        self._write_document(
            MCPConnectorConfigDocument(connectors=document.connectors, tool_schemas=tool_schemas, updated_by=actor_id)
        )
        response = self.response()
        return MCPToolSchemaMutationResponse(**response.model_dump(mode="python"), tool_schema=None, reason=reason)

    def get_document_with_source(
        self,
    ) -> tuple[MCPConnectorConfigDocument, Literal["runtime_config", "runtime_defaults", "generated_default"], tuple[str, ...]]:
        warnings: list[str] = []
        if self.config_path.exists():
            return self._read_document(self.config_path, source="runtime_config", warnings=warnings), "runtime_config", tuple(warnings)
        if self.defaults_path.exists():
            return self._read_document(self.defaults_path, source="runtime_defaults", warnings=warnings), "runtime_defaults", tuple(warnings)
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
            version=float(document_raw.get("version", 0.1) or 0.1),
            description=str(document_raw.get("description") or "Optional external MCP client connectors for NetSec Agent V2."),
            defaults=dict(document_raw.get("defaults") or {}),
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

    def _connector_to_yaml(self, connector: MCPConnectorDocument) -> dict[str, object]:
        payload: dict[str, object] = {
            "id": connector.server_id,
            "enabled": connector.enabled,
            "transport": connector.transport,
            "allowed_agent_roles": list(connector.allowed_agent_roles),
            "phases": list(connector.phases),
            "risk_level": connector.risk_level,
            "prompt_hint": connector.prompt_hint,
            "notes": connector.notes,
            "expose_to_llm": connector.expose_to_llm,
            "require_schema_review": connector.require_schema_review,
            "schema_review_status": connector.schema_review_status,
            "approved_tool_names": list(connector.approved_tool_names),
            "updated_at": connector.updated_at.isoformat(),
            "updated_by": connector.updated_by,
        }
        if connector.transport == "stdio":
            payload["command"] = list(connector.command)
        if connector.transport == "http":
            payload["url"] = connector.url or ""
        return payload

    def _tool_schema_to_yaml(self, tool_schema: MCPToolSchemaDocument) -> dict[str, object]:
        return {
            "server_id": tool_schema.server_id,
            "name": tool_schema.tool_name,
            "title": tool_schema.title,
            "description": tool_schema.description,
            "input_schema": tool_schema.input_schema,
            "output_schema": tool_schema.output_schema,
            "allowed_agent_roles": list(tool_schema.allowed_agent_roles),
            "phases": list(tool_schema.phases),
            "risk_level": tool_schema.risk_level,
            "review_status": tool_schema.review_status,
            "expose_to_llm": tool_schema.expose_to_llm,
            "requires_human_gate": tool_schema.requires_human_gate,
            "requires_policy_decision": tool_schema.requires_policy_decision,
            "notes": tool_schema.notes,
            "imported_at": tool_schema.imported_at.isoformat(),
            "imported_by": tool_schema.imported_by,
            "reviewed_at": tool_schema.reviewed_at.isoformat() if tool_schema.reviewed_at else "",
            "reviewed_by": tool_schema.reviewed_by,
        }

    def _status_for(
        self,
        connector: MCPConnectorDocument,
        *,
        source: Literal["runtime_config", "runtime_defaults", "generated_default"],
    ) -> MCPConnectorStatus:
        checks = _validate_connector(connector)
        blocked = any(check.status == "blocked" for check in checks)
        availability: Literal["configured", "disabled", "invalid"]
        if not connector.enabled:
            availability = "disabled"
        elif blocked:
            availability = "invalid"
        else:
            availability = "configured"
        return MCPConnectorStatus(
            **connector.model_dump(mode="python"),
            availability=availability,
            source=source,
            checks=checks,
        )

    def _tool_status_for(
        self,
        tool_schema: MCPToolSchemaDocument,
        *,
        connectors: tuple[MCPConnectorStatus, ...],
        source: Literal["runtime_config", "runtime_defaults", "generated_default"],
    ) -> MCPToolSchemaStatus:
        connector = next((item for item in connectors if item.server_id == tool_schema.server_id), None)
        checks = _validate_tool_schema(tool_schema, connector)
        blocked = any(check.status == "blocked" for check in checks)
        availability: Literal["pending_review", "approved", "rejected", "blocked"]
        if blocked:
            availability = "blocked"
        elif tool_schema.review_status == "approved":
            availability = "approved"
        elif tool_schema.review_status == "rejected":
            availability = "rejected"
        else:
            availability = "pending_review"
        return MCPToolSchemaStatus(
            **tool_schema.model_dump(mode="python"),
            schema_hash=_schema_hash(tool_schema),
            source=source,
            availability=availability,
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
    checks.append(
        MCPConnectorValidationCheck(
            check_id="role_allowlist",
            status="ok" if connector.allowed_agent_roles else "warn",
            summary=(
                f"Allowed roles: {', '.join(connector.allowed_agent_roles)}."
                if connector.allowed_agent_roles
                else "No role allowlist is set; connector will be considered role-agnostic in catalog filtering."
            ),
            remediation="Prefer an explicit role allowlist for production connectors.",
        )
    )
    review_required = connector.require_schema_review
    review_ok = not review_required or connector.schema_review_status == "approved"
    checks.append(
        MCPConnectorValidationCheck(
            check_id="schema_review",
            status="ok" if review_ok else ("blocked" if connector.expose_to_llm else "warn"),
            summary=(
                f"Schema review status is {connector.schema_review_status}; expose_to_llm={connector.expose_to_llm}."
            ),
            remediation="Import and review concrete MCP tool schemas before exposing connector tools to LLM prompts.",
        )
    )
    return tuple(checks)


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
            remediation="Create, enable and validate the parent MCP connector before approving tool schemas.",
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
            remediation="Import a JSON-schema object with properties before review.",
        )
    )
    review_ok = tool_schema.review_status == "approved"
    checks.append(
        MCPConnectorValidationCheck(
            check_id="tool_schema_review",
            status="ok" if review_ok else ("blocked" if tool_schema.expose_to_llm else "warn"),
            summary=f"Tool schema review_status={tool_schema.review_status}; expose_to_llm={tool_schema.expose_to_llm}.",
            remediation="Approve schema review before exposing this external MCP tool to the LLM.",
        )
    )
    if tool_schema.expose_to_llm:
        connector_exposes = bool(connector and connector.expose_to_llm and connector.schema_review_status == "approved")
        checks.append(
            MCPConnectorValidationCheck(
                check_id="connector_exposure_gate",
                status="ok" if connector_exposes else "blocked",
                summary=(
                    "Parent connector exposure gate is approved."
                    if connector_exposes
                    else "Parent connector is not approved for LLM exposure."
                ),
                remediation="Set connector schema_review_status=approved and expose_to_llm=true before exposing tool schemas.",
            )
        )
    return tuple(checks)


def _schema_hash(tool_schema: MCPToolSchemaDocument) -> str:
    payload = {
        "server_id": tool_schema.server_id,
        "tool_name": tool_schema.tool_name,
        "input_schema": tool_schema.input_schema,
        "output_schema": tool_schema.output_schema,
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


def _find_tool_document(
    document: MCPConnectorConfigDocument,
    server_id: str,
    tool_name: str,
) -> MCPToolSchemaDocument:
    tool_schema = next(
        (item for item in document.tool_schemas if item.server_id == server_id and item.tool_name == tool_name),
        None,
    )
    if tool_schema is None:
        raise ValueError(f"external MCP tool schema {server_id}/{tool_name} does not exist")
    return tool_schema


def _find_tool_status(
    response: MCPConnectorConfigResponse,
    server_id: str,
    tool_name: str,
) -> MCPToolSchemaStatus | None:
    return next(
        (item for item in response.tool_schemas if item.server_id == server_id and item.tool_name == tool_name),
        None,
    )
