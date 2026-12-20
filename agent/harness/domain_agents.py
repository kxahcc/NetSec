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


DOMAIN_AGENT_SCHEMA_VERSION = "netsec.runtime_v3_domain_agents/3"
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


class RuntimeV3DomainAgentRegistry:
    def __init__(
        self,
        surfaces: tuple[DomainAgentSurface, ...],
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
        self._surfaces = tuple(surfaces)
        self._by_task_type = by_type
        self._by_role = by_role
        self._by_profile = by_profile

    @property
    def surfaces(self) -> tuple[DomainAgentSurface, ...]:
        return self._surfaces

    @property
    def role_names(self) -> tuple[str, ...]:
        return tuple(self._by_role)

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
    ) -> DomainAgentSurface | None:
        role_value = str(role or "").strip()
        profile_value = str(profile_id or "").strip()
        if not role_value and not profile_value:
            return None
        role_surface = self._by_role.get(role_value) if role_value else None
        profile_surface = self._by_profile.get(profile_value) if profile_value else None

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
    if schema_version != DOMAIN_AGENT_SCHEMA_VERSION:
        raise ValueError("unsupported runtime v3 domain Agent config schema")
    raw_agents = payload.get("agents")
    if not isinstance(raw_agents, (list, tuple)):
        raise ValueError("runtime v3 domain Agent config requires an agents list")
    if "role_aliases" in payload:
        raise ValueError("retired domain Agent role_aliases are not supported")
    return RuntimeV3DomainAgentRegistry(
        tuple(DomainAgentSurface.model_validate(item) for item in raw_agents)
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
