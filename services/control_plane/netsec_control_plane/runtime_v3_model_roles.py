"""Canonical Runtime V3 model-role catalog.

Runtime V3 does not execute the retired eight-role V2 pipeline. Its model
surface consists of the core execution roles plus the domain Agents declared
by ``configs/runtime-v3/domain-agents.yaml``. Settings, model status APIs and
Runtime V3 execution bindings all consume this catalog so the configured role
and the runtime role cannot drift apart.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field


class RuntimeV3ModelRoleDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str = Field(min_length=1, max_length=120)
    group: Literal["core", "domain"]
    profile_id: str = Field(default="", max_length=160)
    domains: tuple[str, ...] = ()
    task_types: tuple[str, ...] = ()
    summary: str = ""
    skills: tuple[str, ...] = ()
    delegation_enabled: bool = False


class RuntimeV3ModelRoleAlias(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    legacy_role: str = Field(min_length=1, max_length=160)
    legacy_profile_id: str = Field(default="", max_length=160)
    replacement_roles: tuple[str, ...] = Field(min_length=1)
    task_type_mapping: dict[str, str] = Field(default_factory=dict)


CORE_MODEL_ROLES: tuple[str, ...] = (
    "main_agent",
    "evidence_judge",
    "objective_verifier",
)

_CORE_DEFINITIONS: tuple[RuntimeV3ModelRoleDefinition, ...] = (
    RuntimeV3ModelRoleDefinition(
        role="main_agent",
        group="core",
        domains=("general",),
        summary=(
            "Primary Runtime V3 agent. It understands the objective, plans the "
            "investigation, selects capabilities and drives the run to an "
            "evidence-bound result."
        ),
    ),
    RuntimeV3ModelRoleDefinition(
        role="evidence_judge",
        group="core",
        domains=("evidence",),
        summary=(
            "Independent evidence judge. It decides whether target-bound "
            "evidence supports a claim before a finding can become canonical."
        ),
    ),
    RuntimeV3ModelRoleDefinition(
        role="objective_verifier",
        group="core",
        domains=("verification",),
        summary=(
            "Independent objective verifier. It checks whether the requested "
            "deliverable, including an external evaluator verdict, is complete."
        ),
    ),
)


def _configured_domain_agent_path() -> Path:
    configured = str(os.environ.get("NETSEC_RUNTIME_V3_DOMAIN_AGENT_CONFIG") or "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path(__file__).resolve().parents[3] / "configs" / "runtime-v3" / "domain-agents.yaml").resolve()


def _load_role_definitions(path: Path) -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    agents = payload.get("agents")
    if not isinstance(agents, list) or not agents:
        raise ValueError(f"Runtime V3 domain-agent config has no agents list: {path}")

    definitions: list[RuntimeV3ModelRoleDefinition] = list(_CORE_DEFINITIONS)
    seen = {item.role for item in definitions}
    for raw_agent in agents:
        if not isinstance(raw_agent, dict):
            continue
        profile = raw_agent.get("profile")
        if not isinstance(profile, dict):
            continue
        role = str(profile.get("role") or "").strip()
        if not role:
            continue
        if role in seen:
            raise ValueError(f"duplicate Runtime V3 model role in {path}: {role}")
        seen.add(role)

        task_types = tuple(
            str(item).strip()
            for item in (raw_agent.get("task_types") or ())
            if str(item).strip()
        )
        domains = tuple(
            str(item).strip()
            for item in (profile.get("domains") or ())
            if str(item).strip()
        )
        skills = tuple(
            str(item.get("skill_id")).strip()
            for item in (raw_agent.get("skills") or ())
            if isinstance(item, dict) and str(item.get("skill_id") or "").strip()
        )
        delegation = profile.get("delegation_policy")
        delegation_enabled = bool(
            isinstance(delegation, dict) and delegation.get("enabled") is True
        )
        guidance = " ".join(str(profile.get("mission_guidance") or "").split())
        definitions.append(
            RuntimeV3ModelRoleDefinition(
                role=role,
                group="domain",
                profile_id=str(profile.get("profile_id") or "").strip(),
                domains=domains,
                task_types=task_types,
                summary=guidance[:400],
                skills=skills,
                delegation_enabled=delegation_enabled,
            )
        )
    return tuple(definitions)


def _load_role_aliases(path: Path) -> tuple[RuntimeV3ModelRoleAlias, ...]:
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw_aliases = payload.get("role_aliases", ())
    if not isinstance(raw_aliases, (list, tuple)):
        raise ValueError(f"Runtime V3 role_aliases must be a list: {path}")
    return tuple(RuntimeV3ModelRoleAlias.model_validate(item) for item in raw_aliases)


@lru_cache(maxsize=4)
def _cached_role_definitions(path_text: str) -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    return _load_role_definitions(Path(path_text))


@lru_cache(maxsize=4)
def _cached_role_aliases(path_text: str) -> tuple[RuntimeV3ModelRoleAlias, ...]:
    return _load_role_aliases(Path(path_text))


def runtime_v3_model_role_definitions() -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    return _cached_role_definitions(str(_configured_domain_agent_path()))


def load_runtime_v3_model_role_definitions(
    path: str | Path | None = None,
) -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    """Load a catalog from an explicit config path for migrations and tests."""

    resolved = Path(path).expanduser().resolve() if path is not None else _configured_domain_agent_path()
    return _load_role_definitions(resolved)


def runtime_v3_model_role_names() -> tuple[str, ...]:
    return tuple(item.role for item in runtime_v3_model_role_definitions())


def runtime_v3_model_role_aliases() -> tuple[RuntimeV3ModelRoleAlias, ...]:
    return _cached_role_aliases(str(_configured_domain_agent_path()))


def runtime_v3_role_replacements(role: str) -> tuple[str, ...]:
    """Return canonical replacement roles for a legacy domain role name."""

    value = str(role or "").strip()
    if not value:
        return ()
    if value in set(runtime_v3_model_role_names()):
        return (value,)
    for alias in runtime_v3_model_role_aliases():
        if alias.legacy_role == value:
            return alias.replacement_roles
    return ()


def runtime_v3_domain_model_role_names() -> tuple[str, ...]:
    return tuple(
        item.role
        for item in runtime_v3_model_role_definitions()
        if item.group == "domain"
    )


def is_runtime_v3_model_role(role: str) -> bool:
    normalized = str(role or "").strip()
    return bool(normalized) and normalized in set(runtime_v3_model_role_names())
