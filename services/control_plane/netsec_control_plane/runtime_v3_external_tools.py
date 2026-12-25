"""Operator-configured external CLI tool registry and environment probes."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from agent.kernel.errors import ToolTimeoutError
from agent.providers.providers import LocalProcessRunner
from netsec_execution_service import (
    create_process_runner,
    load_runtime_v3_environment_profile,
)
from netsec_runtime_v3_contracts import (
    EXTERNAL_CLI_TOOLS_SCHEMA_VERSION,
    ExecutionEnvironmentKind,
    ExternalCliToolDocument,
    ExternalCliToolSpec,
)


ROOT = Path(__file__).resolve().parents[3]
COMMITTED_EXTERNAL_TOOLS_PATH = ROOT / "configs" / "runtime-v3" / "external-tools.yaml"
OPERATOR_EXTERNAL_TOOLS_PATH = ROOT / "runtime" / "config" / "external-tools.yaml"
OPERATOR_EXTERNAL_TOOLS_RESPONSE_SCHEMA = "netsec.operator_external_cli_tools/1"


class OperatorExternalCliToolView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool: ExternalCliToolSpec
    source: str = "operator"


class OperatorExternalCliToolsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = OPERATOR_EXTERNAL_TOOLS_RESPONSE_SCHEMA
    config_path: str
    committed_path: str
    tools: tuple[OperatorExternalCliToolView, ...] = ()
    imported_count: int = Field(default=0, ge=0)
    created_count: int = Field(default=0, ge=0)
    replaced_count: int = Field(default=0, ge=0)
    removed_count: int = Field(default=0, ge=0)


class OperatorExternalCliToolUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: ExternalCliToolSpec
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator updated external CLI tool registry", max_length=800)


class OperatorExternalCliToolProbeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: ExternalCliToolSpec
    environment_profile: str = Field(min_length=1, max_length=160)


class OperatorExternalCliToolProbeResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability_id: str
    environment_profile: str
    executable: str
    available: bool
    detail: str = ""
    exit_code: int | None = None


class OperatorExternalCliImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=1_000_000)
    replace: bool = False
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator imported external CLI tools", max_length=800)


def external_tools_paths() -> tuple[Path, Path | None, Path]:
    explicit = os.environ.get("NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG", "").strip()
    if explicit:
        path = Path(explicit)
        return path, None, path
    overlay = os.environ.get("NETSEC_RUNTIME_V3_OPERATOR_EXTERNAL_TOOLS", "").strip()
    operator_path = Path(overlay or OPERATOR_EXTERNAL_TOOLS_PATH)
    return COMMITTED_EXTERNAL_TOOLS_PATH, COMMITTED_EXTERNAL_TOOLS_PATH, operator_path


def _read_document(path: Path, *, required: bool = False) -> ExternalCliToolDocument:
    if not path.exists():
        if required:
            raise ValueError(f"external tool config is missing: {path}")
        return ExternalCliToolDocument()
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"external tool config is unreadable: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise ValueError("external tool config must be an object")
    schema = str(payload.get("schema_version") or "").strip()
    if schema != EXTERNAL_CLI_TOOLS_SCHEMA_VERSION:
        raise ValueError(f"unsupported external tool config schema: {schema or 'missing'}")
    return ExternalCliToolDocument.model_validate(dict(payload))


def _atomic_write_document(path: Path, document: ExternalCliToolDocument) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.stem}.", suffix=".yaml", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            yaml.safe_dump(
                document.model_dump(mode="json"),
                stream,
                allow_unicode=True,
                sort_keys=False,
            )
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _effective_tool_records(
    *,
    operator_path_override: str | Path | None = None,
) -> tuple[tuple[ExternalCliToolSpec, str], ...]:
    committed_path, _configured_path, configured_operator_path = external_tools_paths()
    operator_path = (
        Path(operator_path_override)
        if operator_path_override is not None
        else configured_operator_path
    )
    merged: dict[str, tuple[ExternalCliToolSpec, str]] = {}
    if committed_path.exists():
        committed = _read_document(committed_path, required=True)
        for tool in committed.tools:
            merged[tool.capability_id] = (tool, "committed")
    if operator_path.exists():
        operator = _read_document(operator_path, required=True)
        for tool in operator.tools:
            merged[tool.capability_id] = (tool, "operator")
    return tuple(merged[key] for key in sorted(merged))


def parse_external_cli_import(content: str) -> tuple[ExternalCliToolSpec, ...]:
    """Parse a YAML/JSON declaration bundle without executing imported content."""

    text = str(content or "").strip()
    if not text:
        raise ValueError("external CLI import content is required")
    try:
        payload = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"external CLI import is not valid YAML/JSON: {exc}") from exc
    if isinstance(payload, Mapping) and any(
        str(key).casefold() in {"openapi", "swagger"} for key in payload
    ):
        raise ValueError(
            "OpenAPI catalogs describe HTTP APIs, not CLI executables; "
            "register them through MCP/HTTP adapters or translate them into external CLI tools"
        )
    declared_schema = (
        str(payload.get("schema_version") or "").strip()
        if isinstance(payload, Mapping)
        else ""
    )
    if declared_schema and declared_schema != EXTERNAL_CLI_TOOLS_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported external CLI import schema: {declared_schema}"
        )
    if declared_schema == EXTERNAL_CLI_TOOLS_SCHEMA_VERSION:
        tools = ExternalCliToolDocument.model_validate(dict(payload)).tools
        if not tools:
            raise ValueError("external CLI import contains no tools")
        return tools
    if isinstance(payload, Mapping) and isinstance(payload.get("tools"), list):
        rows = payload["tools"]
    elif isinstance(payload, list):
        rows = payload
    elif isinstance(payload, Mapping) and payload.get("capability_id"):
        rows = [payload]
    else:
        raise ValueError(
            "external CLI import must be a tool object, a tools list, or a versioned external-tool document"
        )
    tools = tuple(ExternalCliToolSpec.model_validate(row) for row in rows)
    if not tools:
        raise ValueError("external CLI import contains no tools")
    ids = [tool.capability_id for tool in tools]
    if len(ids) != len(set(ids)):
        raise ValueError("imported external CLI capability_id values must be unique")
    return tools


def load_external_cli_tools() -> tuple[ExternalCliToolSpec, ...]:
    return tuple(tool for tool, _source in _effective_tool_records())


class ExternalCliToolStore:
    """Atomic operator registry backed by one untracked YAML file."""

    def __init__(self, path: str | Path | None = None) -> None:
        _committed, _configured, default_operator = external_tools_paths()
        self.path = Path(path) if path is not None else default_operator

    def _operator_document(self) -> ExternalCliToolDocument:
        return _read_document(self.path, required=False)

    def _records(self) -> tuple[tuple[ExternalCliToolSpec, str], ...]:
        return _effective_tool_records(operator_path_override=self.path)

    def list_tools(self) -> tuple[OperatorExternalCliToolView, ...]:
        return tuple(
            OperatorExternalCliToolView(tool=tool, source=source)
            for tool, source in self._records()
        )

    def enabled_tools(self) -> tuple[ExternalCliToolSpec, ...]:
        return tuple(
            tool
            for tool, _source in self._records()
            if tool.enabled
        )

    def response(self) -> OperatorExternalCliToolsResponse:
        committed_path, _configured_path, _operator_path = external_tools_paths()
        return OperatorExternalCliToolsResponse(
            config_path=str(self.path),
            committed_path=str(committed_path),
            tools=self.list_tools(),
        )

    def upsert(
        self,
        capability_id: str,
        update: OperatorExternalCliToolUpdate,
    ) -> OperatorExternalCliToolsResponse:
        if update.tool.capability_id != capability_id:
            raise ValueError("external tool path id does not match payload capability_id")
        document = self._operator_document()
        tools = [tool for tool in document.tools if tool.capability_id != capability_id]
        tools.append(update.tool)
        updated = ExternalCliToolDocument(
            schema_version=EXTERNAL_CLI_TOOLS_SCHEMA_VERSION,
            description=document.description,
            tools=tuple(sorted(tools, key=lambda item: item.capability_id)),
            updated_at=datetime.now(timezone.utc),
            updated_by=update.actor_id,
        )
        _atomic_write_document(self.path, updated)
        return self.response()

    def delete(self, capability_id: str) -> OperatorExternalCliToolsResponse:
        document = self._operator_document()
        tools = tuple(tool for tool in document.tools if tool.capability_id != capability_id)
        if len(tools) != len(document.tools) or self.path.exists():
            updated = ExternalCliToolDocument(
                schema_version=EXTERNAL_CLI_TOOLS_SCHEMA_VERSION,
                description=document.description,
                tools=tools,
                updated_at=datetime.now(timezone.utc),
                updated_by="operator",
            )
            _atomic_write_document(self.path, updated)
        return self.response()

    def import_tools(
        self,
        content: str,
        *,
        replace: bool = False,
        actor_id: str = "operator",
    ) -> OperatorExternalCliToolsResponse:
        imported = parse_external_cli_import(content)
        document = self._operator_document()
        existing_ids = {tool.capability_id for tool in document.tools}
        if replace:
            tools = imported
            removed_count = len(existing_ids - {tool.capability_id for tool in imported})
        else:
            merged = {tool.capability_id: tool for tool in document.tools}
            merged.update({tool.capability_id: tool for tool in imported})
            tools = tuple(sorted(merged.values(), key=lambda item: item.capability_id))
            removed_count = 0
        created_count = sum(tool.capability_id not in existing_ids for tool in imported)
        replaced_count = len(imported) - created_count
        updated = ExternalCliToolDocument(
            schema_version=EXTERNAL_CLI_TOOLS_SCHEMA_VERSION,
            description=document.description,
            tools=tools,
            updated_at=datetime.now(timezone.utc),
            updated_by=actor_id,
        )
        _atomic_write_document(self.path, updated)
        return self.response().model_copy(
            update={
                "imported_count": len(imported),
                "created_count": created_count,
                "replaced_count": replaced_count,
                "removed_count": removed_count,
            }
        )


def attach_external_tool_provider(
    manager: Any,
    provider: Callable[[Any], tuple[ExternalCliToolSpec, ...]],
) -> None:
    """Install the runtime tool source without coupling Kernel to config files."""

    manager._external_tool_provider = provider  # noqa: SLF001


def probe_external_cli_tool(
    tool: ExternalCliToolSpec,
    environment_profile: str,
) -> OperatorExternalCliToolProbeResponse:
    environment = load_runtime_v3_environment_profile(environment_profile)
    executable = tool.command[0]
    runner = create_process_runner(environment)
    if runner is None and environment.kind in {
        ExecutionEnvironmentKind.LOCAL_VM,
        ExecutionEnvironmentKind.HYBRID,
    }:
        if isinstance(environment.limits.get("remote_shell"), Mapping):
            raise ValueError("remote_shell profile did not produce an SSH process runner")
        runner = LocalProcessRunner(
            timeout_seconds=float(environment.limits.get("timeout_seconds") or 120)
        )
    if runner is None:
        return OperatorExternalCliToolProbeResponse(
            capability_id=tool.capability_id,
            environment_profile=environment_profile,
            executable=executable,
            available=False,
            detail="selected environment does not expose a process runner for CLI probing",
        )
    if isinstance(runner, LocalProcessRunner):
        found = shutil.which(executable)
        if not found and Path(executable).is_file():
            found = executable
        return OperatorExternalCliToolProbeResponse(
            capability_id=tool.capability_id,
            environment_profile=environment_profile,
            executable=executable,
            available=bool(found),
            detail=found or "executable was not found on the local execution host",
            exit_code=0 if found else 127,
        )
    try:
        result = runner.run(
            [
                "sh",
                "-c",
                'command -v -- "$1" >/dev/null 2>&1',
                "netsec-probe",
                executable,
            ]
        )
    except ToolTimeoutError as exc:
        return OperatorExternalCliToolProbeResponse(
            capability_id=tool.capability_id,
            environment_profile=environment_profile,
            executable=executable,
            available=False,
            detail=str(exc),
        )
    except (OSError, ValueError) as exc:
        return OperatorExternalCliToolProbeResponse(
            capability_id=tool.capability_id,
            environment_profile=environment_profile,
            executable=executable,
            available=False,
            detail=f"probe failed: {type(exc).__name__}: {exc}",
        )
    return OperatorExternalCliToolProbeResponse(
        capability_id=tool.capability_id,
        environment_profile=environment_profile,
        executable=executable,
        available=result.exit_code == 0,
        detail=(
            "executable is discoverable in the selected execution environment"
            if result.exit_code == 0
            else (result.stderr or result.stdout or "executable was not found").strip()[:800]
        ),
        exit_code=int(result.exit_code),
    )


__all__ = [
    "COMMITTED_EXTERNAL_TOOLS_PATH",
    "OPERATOR_EXTERNAL_TOOLS_PATH",
    "ExternalCliToolStore",
    "OperatorExternalCliToolProbeRequest",
    "OperatorExternalCliToolProbeResponse",
    "OperatorExternalCliImportRequest",
    "OperatorExternalCliToolUpdate",
    "OperatorExternalCliToolView",
    "OperatorExternalCliToolsResponse",
    "attach_external_tool_provider",
    "external_tools_paths",
    "load_external_cli_tools",
    "parse_external_cli_import",
    "probe_external_cli_tool",
]
