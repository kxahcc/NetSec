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

from netsec_runtime_v3_contracts import discover_project_root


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
        delegation_enabled=True,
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


@lru_cache(maxsize=8)
def _configured_domain_agent_path_value(configured: str) -> Path:
    if configured:
        return Path(configured).expanduser().resolve()
    return (
        discover_project_root(Path(__file__))
        / "configs"
        / "runtime-v3"
        / "domain-agents.yaml"
    ).resolve()


def _configured_domain_agent_path() -> Path:
    configured = str(os.environ.get("NETSEC_RUNTIME_V3_DOMAIN_AGENT_CONFIG") or "").strip()
    return _configured_domain_agent_path_value(configured)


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


@lru_cache(maxsize=4)
def _cached_role_definitions(path_text: str) -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    return _load_role_definitions(Path(path_text))


@lru_cache(maxsize=4)
def _cached_role_names(path_text: str) -> frozenset[str]:
    return frozenset(item.role for item in _cached_role_definitions(path_text))


def runtime_v3_model_role_definitions() -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    return _cached_role_definitions(str(_configured_domain_agent_path()))


def load_runtime_v3_model_role_definitions(
    path: str | Path | None = None,
) -> tuple[RuntimeV3ModelRoleDefinition, ...]:
    """Load a catalog from an explicit config path for tests and diagnostics."""

    resolved = Path(path).expanduser().resolve() if path is not None else _configured_domain_agent_path()
    return _load_role_definitions(resolved)


def runtime_v3_model_role_names() -> tuple[str, ...]:
    return tuple(item.role for item in runtime_v3_model_role_definitions())


def runtime_v3_domain_model_role_names() -> tuple[str, ...]:
    return tuple(
        item.role
        for item in runtime_v3_model_role_definitions()
        if item.group == "domain"
    )


def is_runtime_v3_model_role(role: str) -> bool:
    normalized = str(role or "").strip()
    return bool(normalized) and normalized in _cached_role_names(
        str(_configured_domain_agent_path())
    )
