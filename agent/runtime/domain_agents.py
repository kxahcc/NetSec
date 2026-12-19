"""Declarative domain-facing Agent profiles shared by every runtime surface."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentProfileSpec,
    AgentRoleSummary,
    SkillManifest,
    TaskSpec,
)


DOMAIN_AGENT_SCHEMA_VERSION = "netsec.runtime_v3_domain_agents/2"
LEGACY_DOMAIN_AGENT_SCHEMA_VERSIONS = frozenset(
    {"netsec.runtime_v3_domain_agents/1"}
)
CONFIG_RELATIVE_PATH = Path("configs") / "runtime-v3" / "domain-agents.yaml"
_TASK_TYPES = frozenset(get_args(TaskSpec.model_fields["task_type"].annotation))


def _default_config_path() -> Path:
    configured = os.environ.get("NETSEC_RUNTIME_V3_DOMAIN_AGENT_CONFIG")
    if configured:
        return Path(configured).expanduser().resolve()
    for parent in Path(__file__).resolve().parents:
        candidate = parent / CONFIG_RELATIVE_PATH
        if candidate.is_file():
            return candidate
    return Path(__file__).resolve().parents[2] / CONFIG_RELATIVE_PATH


class DomainAgentSurface(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    task_types: tuple[str, ...] = Field(min_length=1)
    pack_id: str = Field(min_length=1, max_length=160)
    supporting_pack_ids: tuple[str, ...] = Field(default_factory=tuple)
    profile: AgentProfileSpec
    skills: tuple[SkillManifest, ...] = Field(default_factory=tuple)

    @model_validator(mode="after")
    def validate_surface(self) -> DomainAgentSurface:
        unknown = tuple(item for item in self.task_types if item not in _TASK_TYPES)
        if unknown:
            raise ValueError("unknown domain task types: " + ",".join(unknown))
        if len(self.task_types) != len(set(self.task_types)):
            raise ValueError("domain task types must be unique")
        pack_ids = (self.pack_id, *self.supporting_pack_ids)
        if len(pack_ids) != len(set(pack_ids)):
            raise ValueError("domain Agent capability packs must be unique")
        for task_type in self.task_types:
            TaskSpec(
                task_id=f"validate-domain-surface-{task_type}",
                objective="Validate the declarative domain Agent surface.",
                task_type=task_type,
                agent_profile=self.profile,
                skills=self.skills,
            )
        return self


class RoleAliasSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    legacy_role: str = Field(min_length=1, max_length=160)
    legacy_profile_id: str = Field(default="", max_length=160)
    replacement_roles: tuple[str, ...] = Field(min_length=1)
    task_type_mapping: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_alias(self) -> RoleAliasSpec:
        if len(self.replacement_roles) != len(set(self.replacement_roles)):
            raise ValueError("role alias replacement roles must be unique")
        if len(self.replacement_roles) > 1 and not self.task_type_mapping:
            raise ValueError(
                "split role alias requires task_type_mapping for disambiguation"
            )
        normalized_mapping = {
            str(task_type).strip(): str(role).strip()
            for task_type, role in self.task_type_mapping.items()
            if str(task_type).strip() and str(role).strip()
        }
        if len(normalized_mapping) != len(self.task_type_mapping):
            raise ValueError("role alias task_type_mapping contains empty keys or values")
        replacements = set(self.replacement_roles)
        if not set(normalized_mapping.values()).issubset(replacements):
            raise ValueError(
                "role alias task_type_mapping must reference replacement_roles"
            )
        if len(self.replacement_roles) > 1 and set(normalized_mapping.values()) != replacements:
            raise ValueError(
                "split role alias must map every replacement role by task_type"
            )
        if normalized_mapping != self.task_type_mapping:
            return self.model_copy(update={"task_type_mapping": normalized_mapping})
        return self


class RuntimeV3DomainAgentRegistry:
    def __init__(
        self,
        surfaces: tuple[DomainAgentSurface, ...],
        aliases: tuple[RoleAliasSpec, ...] = (),
    ) -> None:
        by_type: dict[str, DomainAgentSurface] = {}
        by_role: dict[str, DomainAgentSurface] = {}
        by_profile: dict[str, DomainAgentSurface] = {}
        profile_ids: set[str] = set()
        roles: set[str] = set()
        for surface in surfaces:
            if surface.profile.profile_id in profile_ids:
                raise ValueError(
                    "domain Agent profile ids must be unique: "
                    + surface.profile.profile_id
                )
            profile_ids.add(surface.profile.profile_id)
            by_profile[surface.profile.profile_id] = surface
            if surface.profile.role in roles:
                raise ValueError(
                    "domain Agent roles must be unique: "
                    + surface.profile.role
                )
            roles.add(surface.profile.role)
            by_role[surface.profile.role] = surface
            for task_type in surface.task_types:
                if task_type in by_type:
                    raise ValueError(
                        f"domain task type has multiple Agent surfaces: {task_type}"
                    )
                by_type[task_type] = surface
        aliases_by_role: dict[str, RoleAliasSpec] = {}
        aliases_by_profile: dict[str, RoleAliasSpec] = {}
        for alias in aliases:
            if alias.legacy_role in roles:
                raise ValueError(
                    "role alias collides with canonical role: " + alias.legacy_role
                )
            if alias.legacy_role in aliases_by_role:
                raise ValueError("duplicate role alias: " + alias.legacy_role)
            unknown = [item for item in alias.replacement_roles if item not in by_role]
            if unknown:
                raise ValueError(
                    "role alias references unknown roles: " + ",".join(unknown)
                )
            if alias.legacy_profile_id:
                if alias.legacy_profile_id in profile_ids:
                    raise ValueError(
                        "role alias profile collides with canonical profile: "
                        + alias.legacy_profile_id
                    )
                if alias.legacy_profile_id in aliases_by_profile:
                    raise ValueError(
                        "duplicate role alias profile: " + alias.legacy_profile_id
                    )
                aliases_by_profile[alias.legacy_profile_id] = alias
            aliases_by_role[alias.legacy_role] = alias
        for alias in aliases:
            for task_type, replacement in alias.task_type_mapping.items():
                replacement_surface = by_role[replacement]
                if task_type not in replacement_surface.task_types:
                    raise ValueError(
                        "role alias task_type is not supported by replacement role: "
                        f"{task_type} -> {replacement}"
                    )
        self._surfaces = tuple(surfaces)
        self._by_task_type = by_type
        self._by_role = by_role
        self._by_profile = by_profile
        self._aliases = tuple(aliases)
        self._aliases_by_role = aliases_by_role
        self._aliases_by_profile = aliases_by_profile

    @property
    def surfaces(self) -> tuple[DomainAgentSurface, ...]:
        return self._surfaces

    @property
    def aliases(self) -> tuple[RoleAliasSpec, ...]:
        return self._aliases

    @property
    def role_names(self) -> tuple[str, ...]:
        return tuple(self._by_role)

    def alias_replacements(self, role: str) -> tuple[str, ...]:
        value = str(role or "").strip()
        alias = self._aliases_by_role.get(value)
        if alias is not None:
            return alias.replacement_roles
        alias = self._aliases_by_profile.get(value)
        return alias.replacement_roles if alias is not None else (value,) if value else ()

    def role_catalog(self) -> tuple[AgentRoleSummary, ...]:
        return tuple(
            AgentRoleSummary(
                role=surface.profile.role,
                profile_id=surface.profile.profile_id,
                domains=surface.profile.domains,
                task_types=surface.task_types,
                summary=" ".join(surface.profile.mission_guidance.split())[:600],
                skills=tuple(item.skill_id for item in surface.skills),
            )
            for surface in self._surfaces
        )

    def resolve(self, task_type: str) -> DomainAgentSurface | None:
        return self._by_task_type.get(task_type)

    def resolve_role(
        self,
        *,
        role: str = "",
        profile_id: str = "",
        task_type: str = "",
    ) -> DomainAgentSurface | None:
        role_value = str(role or "").strip()
        profile_value = str(profile_id or "").strip()
        if not role_value and not profile_value:
            return None

        def _alias_surface(alias: RoleAliasSpec) -> DomainAgentSurface:
            target_role = ""
            task_value = str(task_type or "").strip()
            if task_value:
                target_role = alias.task_type_mapping.get(task_value, "")
                if not target_role and len(alias.replacement_roles) == 1:
                    candidate = self._by_role[alias.replacement_roles[0]]
                    if task_value in candidate.task_types:
                        target_role = candidate.profile.role
            elif len(alias.replacement_roles) == 1:
                target_role = alias.replacement_roles[0]
            if not target_role:
                raise ValueError(
                    f"legacy role {alias.legacy_role!r} is ambiguous; "
                    f"task_type must identify one of {', '.join(alias.replacement_roles)}"
                )
            return self._by_role[target_role]

        role_surface = self._by_role.get(role_value) if role_value else None
        if role_surface is None and role_value:
            role_alias = self._aliases_by_role.get(role_value)
            if role_alias is not None:
                role_surface = _alias_surface(role_alias)
        profile_surface = self._by_profile.get(profile_value) if profile_value else None
        if profile_surface is None and profile_value:
            profile_alias = self._aliases_by_profile.get(profile_value)
            if profile_alias is not None:
                profile_surface = _alias_surface(profile_alias)

        if role_value and role_surface is None:
            raise ValueError(f"unknown Runtime V3 agent role: {role_value}")
        if profile_value and profile_surface is None:
            raise ValueError(
                f"unknown Runtime V3 agent profile: {profile_value}"
            )
        if (
            role_surface is not None
            and profile_surface is not None
            and role_surface is not profile_surface
        ):
            raise ValueError(
                f"agent role {role_value} does not match agent profile {profile_value}"
            )
        return role_surface or profile_surface

    def apply(
        self,
        task: TaskSpec,
        *,
        agent_role: str = "",
        agent_profile_id: str = "",
    ) -> TaskSpec:
        explicit = self.resolve_role(
            role=agent_role,
            profile_id=agent_profile_id,
            task_type=task.task_type,
        )
        if explicit is not None and task.task_type not in explicit.task_types:
            raise ValueError(
                f"agent role {explicit.profile.role} does not support task type "
                f"{task.task_type}"
            )
        if task.agent_profile is not None or task.skills:
            if (
                explicit is not None
                and task.agent_profile is not None
                and task.agent_profile.profile_id != explicit.profile.profile_id
            ):
                raise ValueError(
                    "explicit agent role does not match the adapter task profile"
                )
            return task
        surface = explicit or self.resolve(task.task_type)
        if surface is None:
            return task
        allowed_actions = list(task.allowed_actions)
        if (
            surface.profile.delegation_policy.enabled
            and ActionKind.DELEGATE not in allowed_actions
        ):
            finish_index = (
                allowed_actions.index(ActionKind.FINISH)
                if ActionKind.FINISH in allowed_actions
                else len(allowed_actions)
            )
            allowed_actions.insert(finish_index, ActionKind.DELEGATE)
        return task.model_copy(
            update={
                "agent_profile": surface.profile,
                "skills": surface.skills,
                "allowed_actions": tuple(allowed_actions),
            }
        )


@lru_cache(maxsize=8)
def _load_domain_agent_registry_cached(
    path: str,
    *,
    optional: bool,
) -> RuntimeV3DomainAgentRegistry:
    config_path = Path(path)
    if not config_path.exists():
        if optional:
            return RuntimeV3DomainAgentRegistry(())
        raise FileNotFoundError(config_path)
    payload = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
    if not isinstance(payload, dict):
        raise ValueError("runtime v3 domain Agent config must be an object")
    schema_version = str(payload.get("schema_version") or "")
    if schema_version not in {
        DOMAIN_AGENT_SCHEMA_VERSION,
        *LEGACY_DOMAIN_AGENT_SCHEMA_VERSIONS,
    }:
        raise ValueError("unsupported runtime v3 domain Agent config schema")
    raw_agents = payload.get("agents")
    if not isinstance(raw_agents, (list, tuple)):
        raise ValueError("runtime v3 domain Agent config requires an agents list")
    raw_aliases = payload.get("role_aliases", ())
    if not isinstance(raw_aliases, (list, tuple)):
        raise ValueError("runtime v3 domain Agent role_aliases must be a list")
    if schema_version != DOMAIN_AGENT_SCHEMA_VERSION and raw_aliases:
        raise ValueError("legacy domain Agent schema cannot declare role_aliases")
    return RuntimeV3DomainAgentRegistry(
        tuple(DomainAgentSurface.model_validate(item) for item in raw_agents),
        tuple(RoleAliasSpec.model_validate(item) for item in raw_aliases),
    )


def load_runtime_v3_domain_agents(
    path: str | Path | None = None,
    *,
    optional: bool = False,
) -> RuntimeV3DomainAgentRegistry:
    config_path = Path(path).expanduser().resolve() if path else _default_config_path()
    return _load_domain_agent_registry_cached(
        str(config_path),
        optional=optional,
    )


def default_runtime_v3_domain_agents() -> RuntimeV3DomainAgentRegistry:
    return load_runtime_v3_domain_agents(optional=True)
