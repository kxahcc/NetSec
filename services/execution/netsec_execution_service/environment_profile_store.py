"""Operator overlay storage for Runtime V3 execution environment profiles."""

from __future__ import annotations

import os
import re
import tempfile
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from netsec_runtime_v3_contracts import (
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
)

from .profiles import (
    DEFAULT_PROFILES,
    ENVIRONMENT_PROFILES_SCHEMA_VERSION,
    load_environment_profile_mappings,
    runtime_v3_environment_operator_profiles_path,
    validate_runtime_v3_environment_profile,
)


PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
OPERATOR_RESPONSE_SCHEMA = "netsec.operator_environment_profiles/1"


class OperatorEnvironmentProfilePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(default="", max_length=240)
    description: str = Field(default="", max_length=2000)
    kind: ExecutionEnvironmentKind = ExecutionEnvironmentKind.HYBRID
    environment_id: str = Field(default="", max_length=160)
    workspace: str = Field(default="", max_length=1000)
    network_policy: str = Field(default="operator_trusted", max_length=120)
    filesystem_policy: str = Field(default="run_workspace", max_length=120)
    supports_shell: bool = True
    supports_browser: bool = False
    supports_binary_execution: bool = True
    supports_long_running_process: bool = True
    supports_persistent_workspace: bool = True
    allowed_packs: tuple[str, ...] = ()
    available_providers: tuple[str, ...] = (
        "internal_service",
        "native_process",
        "python_runtime",
    )
    limits: dict[str, Any] = Field(default_factory=dict)

    @field_validator("allowed_packs", "available_providers")
    @classmethod
    def normalize_unique(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(str(item).strip() for item in value if str(item).strip()))


class OperatorEnvironmentProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: OperatorEnvironmentProfilePayload
    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    reason: str = Field(default="operator updated execution environment profile", max_length=800)


class OperatorEnvironmentProfileView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile_id: str
    source: str
    title: str = ""
    description: str = ""
    kind: str
    environment_id: str
    workspace: str = ""
    network_policy: str = ""
    filesystem_policy: str = ""
    supports_shell: bool = False
    supports_browser: bool = False
    supports_binary_execution: bool = False
    supports_long_running_process: bool = False
    supports_persistent_workspace: bool = False
    allowed_packs: tuple[str, ...] = ()
    available_providers: tuple[str, ...] = ()
    limits: dict[str, Any] = Field(default_factory=dict)
    remote_access: str = "local"


class OperatorEnvironmentProfilesResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = OPERATOR_RESPONSE_SCHEMA
    profiles_path: str
    profiles: tuple[OperatorEnvironmentProfileView, ...]
    capability_pack_ids: tuple[str, ...] = ()


def _validate_profile_id(profile_id: str) -> str:
    normalized = str(profile_id or "").strip()
    if not PROFILE_ID_RE.fullmatch(normalized):
        raise ValueError("environment profile id must be a portable identifier")
    return normalized


def _operator_document(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"profiles": {}}
    payload = yaml.safe_load(path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(payload, Mapping):
        raise ValueError("operator environment profile config must be an object")
    schema = str(payload.get("schema_version") or "").strip()
    if schema != ENVIRONMENT_PROFILES_SCHEMA_VERSION:
        raise ValueError(f"unsupported operator environment profile schema: {schema or 'missing'}")
    profiles = payload.get("profiles")
    if not isinstance(profiles, Mapping):
        raise ValueError("operator environment profile config requires a profiles mapping")
    return dict(payload)


def _atomic_write_yaml(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.stem}.", suffix=".yaml", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            yaml.safe_dump(dict(payload), stream, allow_unicode=True, sort_keys=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _remote_access(spec: Any) -> str:
    if isinstance(spec.limits.get("remote_shell"), Mapping):
        return "ssh_remote_vm"
    if spec.kind is ExecutionEnvironmentKind.CONTAINER:
        return "container"
    if spec.kind is ExecutionEnvironmentKind.PLATFORM_SANDBOX:
        return "platform_sandbox"
    if spec.kind is ExecutionEnvironmentKind.REMOTE_MCP:
        return "remote_mcp"
    return "local"


def _profile_view(profile_id: str, spec: Any, *, source: str) -> OperatorEnvironmentProfileView:
    limits = dict(spec.limits)
    allowed_packs = tuple(str(item) for item in limits.pop("allowed_packs", ()) or ())
    providers = tuple(str(item) for item in limits.pop("available_providers", ()) or ())
    return OperatorEnvironmentProfileView(
        profile_id=profile_id,
        source=source,
        title=spec.title,
        description=spec.description,
        kind=spec.kind.value,
        environment_id=spec.environment_id,
        workspace=spec.workspace,
        network_policy=spec.network_policy,
        filesystem_policy=spec.filesystem_policy,
        supports_shell=spec.supports_shell,
        supports_browser=spec.supports_browser,
        supports_binary_execution=spec.supports_binary_execution,
        supports_long_running_process=spec.supports_long_running_process,
        supports_persistent_workspace=spec.supports_persistent_workspace,
        allowed_packs=allowed_packs,
        available_providers=providers,
        limits=limits,
        remote_access=_remote_access(spec),
    )


class EnvironmentProfileStore:
    """Persist operator profiles outside Git while preserving committed defaults."""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        base_profiles_path: str | Path | None = None,
    ) -> None:
        explicit_base = os.environ.get("NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES", "").strip()
        self.base_profiles_path = Path(
            base_profiles_path
            or explicit_base
            or DEFAULT_PROFILES
        )
        self.path = (
            Path(path)
            if path is not None
            else self.base_profiles_path
            if explicit_base
            else runtime_v3_environment_operator_profiles_path()
        )

    def _effective_profiles(self) -> tuple[dict[str, Any], Mapping[str, Any]]:
        operator_profiles = _operator_document(self.path).get("profiles") or {}
        effective: dict[str, Any] = {
            str(profile_id): validate_runtime_v3_environment_profile(
                raw,
                profile_name=str(profile_id),
            )
            for profile_id, raw in load_environment_profile_mappings(
                self.base_profiles_path,
                required=True,
            ).items()
            if isinstance(raw, Mapping)
        }
        for profile_id, raw in operator_profiles.items():
            if not isinstance(raw, Mapping):
                raise ValueError(
                    f"operator environment profile {profile_id!r} must be an object"
                )
            effective[str(profile_id)] = validate_runtime_v3_environment_profile(
                raw,
                profile_name=str(profile_id),
            )
        return effective, operator_profiles

    def list_profiles(self) -> tuple[OperatorEnvironmentProfileView, ...]:
        effective, operator_profiles = self._effective_profiles()
        return tuple(
            _profile_view(
                profile_id,
                spec,
                source="operator" if profile_id in operator_profiles else "committed",
            )
            for profile_id, spec in sorted(effective.items())
        )

    def get_profile(self, profile_id: str) -> ExecutionEnvironmentSpec:
        normalized_id = _validate_profile_id(profile_id)
        effective, _operator_profiles = self._effective_profiles()
        spec = effective.get(normalized_id)
        if spec is None:
            raise ValueError(f"unknown runtime environment profile: {normalized_id}")
        return spec

    def response(self, *, capability_pack_ids: tuple[str, ...] = ()) -> OperatorEnvironmentProfilesResponse:
        return OperatorEnvironmentProfilesResponse(
            profiles_path=str(self.path),
            profiles=self.list_profiles(),
            capability_pack_ids=tuple(sorted(set(capability_pack_ids))),
        )

    def upsert(
        self,
        profile_id: str,
        update: OperatorEnvironmentProfileUpdate,
    ) -> OperatorEnvironmentProfilesResponse:
        normalized_id = _validate_profile_id(profile_id)
        raw = update.profile.model_dump(mode="json")
        raw["allowed_packs"] = list(update.profile.allowed_packs)
        raw["available_providers"] = list(update.profile.available_providers)
        effective, _operator_profiles = self._effective_profiles()
        existing = effective.get(normalized_id)
        if not raw.get("environment_id") and existing is not None:
            raw["environment_id"] = existing.environment_id
        if not raw.get("environment_id"):
            raw["environment_id"] = f"runtime-v3-{normalized_id}"
        candidate = validate_runtime_v3_environment_profile(raw, profile_name=normalized_id)
        for other_id, other in effective.items():
            if other_id == normalized_id:
                continue
            if other.environment_id == candidate.environment_id:
                raise ValueError(
                    f"environment_id {candidate.environment_id!r} is already used by {other_id!r}"
                )
        document = _operator_document(self.path)
        profiles = dict(document.get("profiles") or {})
        profiles[normalized_id] = raw
        document.update(
            {
                "schema_version": ENVIRONMENT_PROFILES_SCHEMA_VERSION,
                "profiles": profiles,
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "updated_by": update.actor_id,
                "last_reason": update.reason,
            }
        )
        _atomic_write_yaml(self.path, document)
        validate_runtime_v3_environment_profile(raw, profile_name=normalized_id)
        return self.response()

    def delete(self, profile_id: str) -> OperatorEnvironmentProfilesResponse:
        normalized_id = _validate_profile_id(profile_id)
        document = _operator_document(self.path)
        profiles = dict(document.get("profiles") or {})
        if normalized_id in profiles:
            profiles.pop(normalized_id)
            document.update(
                {
                    "schema_version": ENVIRONMENT_PROFILES_SCHEMA_VERSION,
                    "profiles": profiles,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            _atomic_write_yaml(self.path, document)
        return self.response()


__all__ = [
    "EnvironmentProfileStore",
    "OperatorEnvironmentProfilePayload",
    "OperatorEnvironmentProfileUpdate",
    "OperatorEnvironmentProfileView",
    "OperatorEnvironmentProfilesResponse",
]
