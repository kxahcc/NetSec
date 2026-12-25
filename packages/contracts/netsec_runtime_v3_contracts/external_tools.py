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
ExternalCliArgumentMode = Literal["value", "repeat", "switch", "json"]

_CAPABILITY_ID_RE = re.compile(r"^external\.[A-Za-z0-9][A-Za-z0-9_.:-]{0,140}$")
_PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")
_ARGUMENT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,79}$")
_FLAG_RE = re.compile(r"^--?[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")


def _clean_text(value: Any, *, label: str, max_length: int = 4096) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"{label} is required")
    if len(text) > max_length:
        raise ValueError(f"{label} exceeds {max_length} characters")
    if any(char in text for char in ("\x00", "\r", "\n")):
        raise ValueError(f"{label} must not contain control characters")
    return text


class ExternalCliArgumentSpec(V3Model):
    """One declared model argument mapped to one fixed CLI flag."""

    name: str = Field(min_length=1, max_length=80)
    flag: str = Field(min_length=2, max_length=80)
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

    @field_validator("flag")
    @classmethod
    def validate_flag(cls, value: str) -> str:
        flag = str(value or "").strip()
        if not _FLAG_RE.fullmatch(flag):
            raise ValueError("argument flag must be a fixed -x or --long-option token")
        return flag

    @model_validator(mode="after")
    def validate_mapping(self) -> "ExternalCliArgumentSpec":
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

    @model_validator(mode="after")
    def validate_tool_contract(self) -> "ExternalCliToolSpec":
        names = [argument.name for argument in self.arguments]
        if len(names) != len(set(names)):
            raise ValueError("external tool argument names must be unique")
        flags = [argument.flag for argument in self.arguments]
        if len(flags) != len(set(flags)):
            raise ValueError("external tool argument flags must be unique")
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
        return self

    @property
    def display_title(self) -> str:
        return self.title.strip() or self.capability_id

    def input_schema(self) -> dict[str, Any]:
        return {argument.name: argument.schema_entry() for argument in self.arguments}


class ExternalCliToolDocument(V3Model):
    schema_version: Literal[
        "netsec.runtime_v3_external_tools/1"
    ] = EXTERNAL_CLI_TOOLS_SCHEMA_VERSION
    description: str = Field(default="", max_length=2000)
    tools: tuple[ExternalCliToolSpec, ...] = Field(default_factory=tuple)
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
    "ExternalCliToolDocument",
    "ExternalCliToolSpec",
]
