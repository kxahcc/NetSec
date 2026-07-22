from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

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


class MCPConnectorValidationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    check_id: str
    status: Literal["ok", "warn", "blocked"]
    summary: str
    remediation: str = ""


class MCPConnectorStatus(MCPConnectorDocument):
    availability: Literal["configured", "disabled", "invalid"] = "disabled"
    source: Literal["runtime_config", "example_default", "generated_default"] = "generated_default"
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
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = Field(default="system", min_length=1, max_length=120)


class MCPConnectorConfigResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = MCP_CONNECTOR_SCHEMA_VERSION
    config_path: str
    defaults_path: str
    catalog_path: str
    source: Literal["runtime_config", "example_default", "generated_default"]
    connectors: tuple[MCPConnectorStatus, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class MCPConnectorMutationResponse(MCPConnectorConfigResponse):
    connector: MCPConnectorStatus | None = None
    reason: str = ""


class LocalMCPConnectorConfigStore:
    """Editable external MCP connector config backed by ignored runtime YAML."""

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        defaults_path: Path | None = None,
    ) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        self.config_path = config_path or repo_root / "runtime" / "config" / "mcp-connectors.yaml"
        self.defaults_path = defaults_path or repo_root / "configs" / "mcp_servers.example.yaml"

    def catalog_path(self) -> str:
        return str(self.config_path if self.config_path.exists() else self.defaults_path)

    def response(self) -> MCPConnectorConfigResponse:
        document, source, warnings = self.get_document_with_source()
        statuses = tuple(self._status_for(connector, source=source) for connector in document.connectors)
        return MCPConnectorConfigResponse(
            config_path=str(self.config_path),
            defaults_path=str(self.defaults_path),
            catalog_path=self.catalog_path(),
            source=source,
            connectors=statuses,
            metrics={
                "connector_count": len(statuses),
                "enabled_count": sum(1 for item in statuses if item.enabled),
                "configured_count": sum(1 for item in statuses if item.availability == "configured"),
                "invalid_count": sum(1 for item in statuses if item.availability == "invalid"),
                "llm_exposed_count": sum(1 for item in statuses if item.expose_to_llm),
                "schema_approved_count": sum(1 for item in statuses if item.schema_review_status == "approved"),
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
        self._write_document(MCPConnectorConfigDocument(connectors=connectors, updated_by=actor_id))
        response = self.response()
        return MCPConnectorMutationResponse(**response.model_dump(mode="python"), connector=None, reason=reason)

    def get_document_with_source(
        self,
    ) -> tuple[MCPConnectorConfigDocument, Literal["runtime_config", "example_default", "generated_default"], tuple[str, ...]]:
        warnings: list[str] = []
        if self.config_path.exists():
            return self._read_document(self.config_path, source="runtime_config", warnings=warnings), "runtime_config", tuple(warnings)
        if self.defaults_path.exists():
            return self._read_document(self.defaults_path, source="example_default", warnings=warnings), "example_default", tuple(warnings)
        return MCPConnectorConfigDocument(), "generated_default", ("No external MCP connector config file exists yet.",)

    def _read_document(
        self,
        path: Path,
        *,
        source: Literal["runtime_config", "example_default"],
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
        raw_connectors = raw.get("connectors", raw.get("servers", ()))
        connectors: list[MCPConnectorDocument] = []
        if not isinstance(raw_connectors, list):
            warnings.append(f"MCP connector config {path} does not contain a connectors/servers list.")
            raw_connectors = []
        for item in raw_connectors:
            if not isinstance(item, dict):
                warnings.append(f"MCP connector config {path} contains a non-object connector row.")
                continue
            payload = dict(item)
            payload["server_id"] = payload.pop("server_id", payload.pop("id", ""))
            if source == "example_default":
                payload.setdefault("updated_by", "example")
            try:
                connectors.append(MCPConnectorDocument.model_validate(payload))
            except ValueError as exc:
                warnings.append(f"Invalid MCP connector row in {path}: {exc}")
        return MCPConnectorConfigDocument(
            version=float(raw.get("version", 0.1) or 0.1),
            description=str(raw.get("description") or "Optional external MCP client connectors for NetSec Agent V2."),
            defaults=dict(raw.get("defaults") or {}),
            connectors=tuple(connectors),
            updated_by=str(raw.get("updated_by") or "system"),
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

    def _status_for(
        self,
        connector: MCPConnectorDocument,
        *,
        source: Literal["runtime_config", "example_default", "generated_default"],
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
