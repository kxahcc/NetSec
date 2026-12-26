"""Declarative operator-owned CLI tools for Runtime V3 execution environments."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from .base import V3Model
from .models import EffectClass


EXTERNAL_CLI_TOOLS_SCHEMA_VERSION = "netsec.runtime_v3_external_tools/1"
DEFAULT_EXTERNAL_CLI_PACK_ID = "external-cli"

ExternalCliArgumentType = Literal[
    "string",
    "integer",
    "number",
    "boolean",
    "array",
    "object",
]
ExternalCliArgumentMode = Literal["value", "repeat", "switch", "json", "positional"]
ExternalCliInvocationMode = Literal["typed", "argv"]

_CAPABILITY_ID_RE = re.compile(r"^external\.[A-Za-z0-9][A-Za-z0-9_.:-]{0,140}$")
_PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")
_ARGUMENT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,79}$")
_FLAG_RE = re.compile(r"^--?[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")
_JSON_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*$")
_RESULT_TYPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,119}$")


def _clean_text(value: Any, *, label: str, max_length: int = 4096) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label} is required")
    if len(text) > max_length:
        raise ValueError(f"{label} exceeds {max_length} characters")
    if any(char in text for char in ("\x00", "\r", "\n")):
        raise ValueError(f"{label} must not contain control characters")
    return text


def _clean_path(value: Any, *, label: str, allow_empty: bool = True) -> str:
    path = str(value or "").strip()
    if not path and allow_empty:
        return ""
    if not _JSON_PATH_RE.fullmatch(path):
        raise ValueError(f"{label} must be a simple dotted JSON field path")
    return path


def _clean_result_type(value: Any, *, label: str) -> str:
    text = str(value or "").strip()
    if text and not _RESULT_TYPE_RE.fullmatch(text):
        raise ValueError(f"{label} must be a portable result type identifier")
    return text


class ExternalCliAssetProjection(V3Model):
    """Map JSON items to existing project asset records."""

    items_path: str = Field(default="assets", max_length=500)
    asset_type: str = Field(default="", max_length=80)
    asset_type_path: str = Field(default="asset_type", max_length=500)
    value_path: str = Field(default="value", max_length=500)
    attributes_path: str = Field(default="attributes", max_length=500)
    confidence_path: str = Field(default="confidence", max_length=500)

    @model_validator(mode="after")
    def validate_paths(self) -> "ExternalCliAssetProjection":
        object.__setattr__(self, "items_path", _clean_path(self.items_path, label="assets.items_path"))
        object.__setattr__(self, "asset_type_path", _clean_path(self.asset_type_path, label="assets.asset_type_path"))
        object.__setattr__(self, "value_path", _clean_path(self.value_path, label="assets.value_path", allow_empty=False))
        object.__setattr__(self, "attributes_path", _clean_path(self.attributes_path, label="assets.attributes_path"))
        object.__setattr__(self, "confidence_path", _clean_path(self.confidence_path, label="assets.confidence_path"))
        object.__setattr__(self, "asset_type", _clean_result_type(self.asset_type, label="assets.asset_type"))
        if not self.asset_type and not self.asset_type_path:
            raise ValueError("asset projection requires asset_type or asset_type_path")
        return self


class ExternalCliCoverageProjection(V3Model):
    """Map JSON items to existing project coverage records."""

    items_path: str = Field(default="coverage", max_length=500)
    surface: str = Field(default="", max_length=100)
    surface_path: str = Field(default="surface", max_length=500)
    subject_path: str = Field(default="subject", max_length=500)
    state: str = Field(default="", max_length=40)
    state_path: str = Field(default="state", max_length=500)
    summary_path: str = Field(default="summary", max_length=500)
    details_path: str = Field(default="details", max_length=500)

    @model_validator(mode="after")
    def validate_paths(self) -> "ExternalCliCoverageProjection":
        object.__setattr__(self, "items_path", _clean_path(self.items_path, label="coverage.items_path"))
        object.__setattr__(self, "surface_path", _clean_path(self.surface_path, label="coverage.surface_path"))
        object.__setattr__(self, "subject_path", _clean_path(self.subject_path, label="coverage.subject_path", allow_empty=False))
        object.__setattr__(self, "state_path", _clean_path(self.state_path, label="coverage.state_path"))
        object.__setattr__(self, "summary_path", _clean_path(self.summary_path, label="coverage.summary_path"))
        object.__setattr__(self, "details_path", _clean_path(self.details_path, label="coverage.details_path"))
        object.__setattr__(self, "surface", _clean_result_type(self.surface, label="coverage.surface"))
        state = str(self.state or "").strip()
        if state and state not in {"observed", "observed_negative", "unknown", "blocked", "unavailable"}:
            raise ValueError("coverage.state must be a declared coverage state")
        object.__setattr__(self, "state", state)
        if not self.surface and not self.surface_path:
            raise ValueError("coverage projection requires surface or surface_path")
        if not self.state and not self.state_path:
            raise ValueError("coverage projection requires state or state_path")
        return self


class ExternalCliSignalProjection(V3Model):
    """Map JSON items to normalized capability signals."""

    items_path: str = Field(default="signals", max_length=500)
    signal_type: str = Field(default="", max_length=120)
    signal_type_path: str = Field(default="signal_type", max_length=500)
    summary_path: str = Field(default="summary", max_length=500)
    details_path: str = Field(default="details", max_length=500)
    confidence_path: str = Field(default="confidence", max_length=500)

    @model_validator(mode="after")
    def validate_paths(self) -> "ExternalCliSignalProjection":
        object.__setattr__(self, "items_path", _clean_path(self.items_path, label="signals.items_path"))
        object.__setattr__(self, "signal_type_path", _clean_path(self.signal_type_path, label="signals.signal_type_path"))
        object.__setattr__(self, "summary_path", _clean_path(self.summary_path, label="signals.summary_path"))
        object.__setattr__(self, "details_path", _clean_path(self.details_path, label="signals.details_path"))
        object.__setattr__(self, "confidence_path", _clean_path(self.confidence_path, label="signals.confidence_path"))
        object.__setattr__(self, "signal_type", _clean_result_type(self.signal_type, label="signals.signal_type"))
        if not self.signal_type and not self.signal_type_path:
            raise ValueError("signal projection requires signal_type or signal_type_path")
        return self


class ExternalCliRelationProjection(V3Model):
    """Map JSON items to normalized project relationship records."""

    items_path: str = Field(default="relations", max_length=500)
    relation_type: str = Field(default="", max_length=120)
    relation_type_path: str = Field(default="relation_type", max_length=500)
    source_type: str = Field(default="", max_length=80)
    source_type_path: str = Field(default="source_type", max_length=500)
    source_value_path: str = Field(default="source_value", max_length=500)
    target_type: str = Field(default="", max_length=80)
    target_type_path: str = Field(default="target_type", max_length=500)
    target_value_path: str = Field(default="target_value", max_length=500)
    attributes_path: str = Field(default="attributes", max_length=500)
    confidence_path: str = Field(default="confidence", max_length=500)

    @model_validator(mode="after")
    def validate_paths(self) -> "ExternalCliRelationProjection":
        object.__setattr__(self, "items_path", _clean_path(self.items_path, label="relations.items_path"))
        object.__setattr__(self, "relation_type_path", _clean_path(self.relation_type_path, label="relations.relation_type_path"))
        object.__setattr__(self, "source_type_path", _clean_path(self.source_type_path, label="relations.source_type_path"))
        object.__setattr__(self, "source_value_path", _clean_path(self.source_value_path, label="relations.source_value_path", allow_empty=False))
        object.__setattr__(self, "target_type_path", _clean_path(self.target_type_path, label="relations.target_type_path"))
        object.__setattr__(self, "target_value_path", _clean_path(self.target_value_path, label="relations.target_value_path", allow_empty=False))
        object.__setattr__(self, "attributes_path", _clean_path(self.attributes_path, label="relations.attributes_path"))
        object.__setattr__(self, "confidence_path", _clean_path(self.confidence_path, label="relations.confidence_path"))
        object.__setattr__(self, "relation_type", _clean_result_type(self.relation_type, label="relations.relation_type"))
        object.__setattr__(self, "source_type", _clean_result_type(self.source_type, label="relations.source_type"))
        object.__setattr__(self, "target_type", _clean_result_type(self.target_type, label="relations.target_type"))
        if not self.relation_type and not self.relation_type_path:
            raise ValueError("relation projection requires relation_type or relation_type_path")
        if not self.source_type and not self.source_type_path:
            raise ValueError("relation projection requires source_type or source_type_path")
        if not self.target_type and not self.target_type_path:
            raise ValueError("relation projection requires target_type or target_type_path")
        return self


class ExternalCliResultProjection(V3Model):
    """Declarative bounded mapping from parsed CLI JSON to existing result entities."""

    root_path: str = Field(default="", max_length=500)
    assets: ExternalCliAssetProjection = Field(default_factory=ExternalCliAssetProjection)
    coverage: ExternalCliCoverageProjection = Field(default_factory=ExternalCliCoverageProjection)
    signals: ExternalCliSignalProjection = Field(default_factory=ExternalCliSignalProjection)
    relations: ExternalCliRelationProjection = Field(default_factory=ExternalCliRelationProjection)

    @model_validator(mode="after")
    def validate_root(self) -> "ExternalCliResultProjection":
        object.__setattr__(self, "root_path", _clean_path(self.root_path, label="result_projection.root_path"))
        return self


class ExternalCliArgumentSpec(V3Model):
    """One declared model argument mapped to a fixed flag or positional token."""

    name: str = Field(min_length=1, max_length=80)
    flag: str = Field(default="", max_length=80)
    type: ExternalCliArgumentType = "string"
    mode: ExternalCliArgumentMode = "value"
    required: bool = False
    description: str = Field(default="", max_length=1000)
    enum: tuple[str | int | float | bool, ...] = ()
    items_type: ExternalCliArgumentType = "string"
    minimum: float | None = None
    maximum: float | None = None

    @model_validator(mode="before")
    @classmethod
    def infer_mode(cls, value: Any) -> Any:
        if not isinstance(value, Mapping):
            return value
        updated = dict(value)
        if not str(updated.get("mode") or "").strip():
            declared_type = str(updated.get("type") or "string")
            updated["mode"] = {
                "boolean": "switch",
                "array": "repeat",
                "object": "json",
            }.get(declared_type, "value")
        return updated

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        name = str(value or "").strip()
        if not _ARGUMENT_NAME_RE.fullmatch(name):
            raise ValueError("argument name must be a portable identifier")
        return name

    @model_validator(mode="after")
    def validate_mapping(self) -> "ExternalCliArgumentSpec":
        flag = str(self.flag or "").strip()
        if self.mode == "positional":
            if flag:
                raise ValueError("positional arguments must not declare a flag")
            if self.type not in {"string", "integer", "number"}:
                raise ValueError("positional arguments must use a scalar string, integer or number type")
        elif not _FLAG_RE.fullmatch(flag):
            raise ValueError("argument flag must be a fixed -x or --long-option token")
        object.__setattr__(self, "flag", flag)
        if self.mode == "switch" and self.type != "boolean":
            raise ValueError("switch arguments must use type=boolean")
        if self.mode == "repeat" and self.type != "array":
            raise ValueError("repeat arguments must use type=array")
        if self.mode == "json" and self.type != "object":
            raise ValueError("json arguments must use type=object")
        if self.mode == "value" and self.type in {"boolean", "array", "object"}:
            raise ValueError("value arguments must use a scalar type")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("argument minimum cannot exceed maximum")
        if self.enum and self.items_type == "string" and self.type == "array":
            raise ValueError("enum is not supported for array arguments")
        return self

    def schema_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "type": self.type,
            "required": self.required,
        }
        if self.description:
            entry["description"] = self.description
        if self.enum:
            entry["enum"] = list(self.enum)
        if self.minimum is not None:
            entry["minimum"] = self.minimum
        if self.maximum is not None:
            entry["maximum"] = self.maximum
        if self.type == "array":
            entry["items"] = {"type": self.items_type}
        if self.type == "object":
            entry["additionalProperties"] = True
        return entry


class ExternalCliToolSpec(V3Model):
    """Operator-reviewed executable capability without a workflow definition."""

    capability_id: str = Field(min_length=10, max_length=160)
    pack_id: str = Field(default=DEFAULT_EXTERNAL_CLI_PACK_ID, min_length=1, max_length=160)
    title: str = Field(default="", max_length=240)
    description: str = Field(min_length=1, max_length=2000)
    invocation_mode: ExternalCliInvocationMode = "typed"
    read_only_reviewed: bool = False
    command: tuple[str, ...] = Field(min_length=1, max_length=32)
    arguments: tuple[ExternalCliArgumentSpec, ...] = Field(default_factory=tuple, max_length=64)
    domains: tuple[str, ...] = ("external",)
    effect_class: EffectClass = EffectClass.READ_ONLY
    scope_type: Literal["network", "workspace", "resource", "none"] = "network"
    requires_scope: bool = True
    target_argument: str = Field(default="", max_length=80)
    risk: Literal["low", "medium", "high", "critical"] = "medium"
    timeout_seconds: int = Field(default=120, ge=1, le=86400)
    output_mode: Literal["text", "json"] = "text"
    result_projection: ExternalCliResultProjection | None = None
    working_directory: str = Field(default="", max_length=1000)
    enabled: bool = True

    @field_validator("capability_id")
    @classmethod
    def validate_capability_id(cls, value: str) -> str:
        capability_id = str(value or "").strip()
        if not _CAPABILITY_ID_RE.fullmatch(capability_id):
            raise ValueError("external capability_id must start with external. and be portable")
        return capability_id

    @field_validator("pack_id")
    @classmethod
    def validate_pack_id(cls, value: str) -> str:
        pack_id = str(value or "").strip()
        if not _PACK_ID_RE.fullmatch(pack_id):
            raise ValueError("external tool pack_id must be a portable identifier")
        return pack_id

    @field_validator("command")
    @classmethod
    def validate_command(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned = tuple(
            _clean_text(item, label="command argument")
            for item in value
        )
        if cleaned[0].startswith("-"):
            raise ValueError("external command must start with an executable")
        if sum(len(item) for item in cleaned) > 8000:
            raise ValueError("external command exceeds the 8000 character limit")
        return cleaned

    @field_validator("domains")
    @classmethod
    def normalize_domains(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(dict.fromkeys(str(item or "").strip().casefold() for item in value if str(item or "").strip()))
        if any(not _PACK_ID_RE.fullmatch(item) for item in normalized):
            raise ValueError("external tool domains must be portable identifiers")
        return normalized or ("external",)

    @field_validator("working_directory")
    @classmethod
    def validate_working_directory(cls, value: str) -> str:
        raw = str(value or "").strip()
        if not raw:
            return ""
        if "\x00" in raw or "\r" in raw or "\n" in raw:
            raise ValueError("working_directory must not contain control characters")
        normalized = raw.replace("\\", "/")
        if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
            raise ValueError("working_directory must be relative to the task workspace")
        parts = tuple(part for part in normalized.split("/") if part and part != ".")
        if not parts or any(part == ".." for part in parts):
            raise ValueError("working_directory must stay inside the task workspace")
        return "/".join(parts)

    @model_validator(mode="after")
    def validate_tool_contract(self) -> "ExternalCliToolSpec":
        names = [argument.name for argument in self.arguments]
        if len(names) != len(set(names)):
            raise ValueError("external tool argument names must be unique")
        flags = [
            argument.flag
            for argument in self.arguments
            if argument.mode != "positional"
        ]
        if len(flags) != len(set(flags)):
            raise ValueError("external tool argument flags must be unique")
        if self.invocation_mode == "argv":
            if not self.read_only_reviewed:
                raise ValueError(
                    "argv invocation mode requires explicit operator read-only review"
                )
            if self.arguments:
                raise ValueError("argv invocation mode cannot also declare mapped arguments")
            if self.effect_class != EffectClass.READ_ONLY:
                raise ValueError("argv invocation mode is limited to operator-reviewed read_only tools")
            if self.requires_scope or self.scope_type != "none" or self.target_argument:
                raise ValueError("argv invocation mode cannot declare a target scope argument")
            if self.result_projection is not None and self.output_mode != "json":
                raise ValueError("result_projection requires output_mode=json")
            return self
        expected_scope = self.scope_type != "none"
        if self.requires_scope != expected_scope:
            raise ValueError("requires_scope must match scope_type")
        if expected_scope:
            if not self.target_argument:
                raise ValueError("scoped external tools require target_argument")
            target = next(
                (argument for argument in self.arguments if argument.name == self.target_argument),
                None,
            )
            if target is None:
                raise ValueError("target_argument must name a declared argument")
            if not target.required:
                raise ValueError("target_argument must be required")
        elif self.target_argument:
            raise ValueError("scope-free external tools cannot declare target_argument")
        if self.result_projection is not None and self.output_mode != "json":
            raise ValueError("result_projection requires output_mode=json")
        return self

    @property
    def display_title(self) -> str:
        return self.title.strip() or self.capability_id

    def input_schema(self) -> dict[str, Any]:
        if self.invocation_mode == "argv":
            return {
                "argv": {
                    "type": "array",
                    "required": False,
                    "items": {"type": "string"},
                    "description": (
                        "Optional argv tokens appended after the fixed executable prefix. "
                        "No shell is involved; arbitrary shell syntax is not interpreted."
                    ),
                }
            }
        return {argument.name: argument.schema_entry() for argument in self.arguments}


class ExternalCliToolDocument(V3Model):
    schema_version: Literal[
        "netsec.runtime_v3_external_tools/1"
    ] = EXTERNAL_CLI_TOOLS_SCHEMA_VERSION
    description: str = Field(default="", max_length=2000)
    tools: tuple[ExternalCliToolSpec, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_unique_capabilities(self) -> "ExternalCliToolDocument":
        ids = [tool.capability_id for tool in self.tools]
        if len(ids) != len(set(ids)):
            raise ValueError("external CLI document capability_id values must be unique")
        return self
    updated_at: datetime | None = None
    updated_by: str = Field(default="", max_length=120)

    @model_validator(mode="after")
    def validate_unique_tools(self) -> "ExternalCliToolDocument":
        ids = [tool.capability_id for tool in self.tools]
        if len(ids) != len(set(ids)):
            raise ValueError("external tool capability_id values must be unique")
        return self


__all__ = [
    "DEFAULT_EXTERNAL_CLI_PACK_ID",
    "EXTERNAL_CLI_TOOLS_SCHEMA_VERSION",
    "ExternalCliArgumentMode",
    "ExternalCliArgumentSpec",
    "ExternalCliArgumentType",
    "ExternalCliInvocationMode",
    "ExternalCliAssetProjection",
    "ExternalCliCoverageProjection",
    "ExternalCliRelationProjection",
    "ExternalCliResultProjection",
    "ExternalCliSignalProjection",
    "ExternalCliToolDocument",
    "ExternalCliToolSpec",
]
