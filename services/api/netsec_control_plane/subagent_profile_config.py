"""Operator-editable subagent profile overrides.

Defaults stay in configs/subagent-profiles.yaml (product manifest).  Operator
edits (enabled, budget, tools, objective) are persisted under
runtime/config/subagent-profiles.json and merged over the defaults so a
profile can be disabled or tuned without forking the repository.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .subagent_profiles import SubagentProfile


SUBAGENT_PROFILE_CONFIG_SCHEMA_VERSION = "netsec.subagent_profile_config/1"


class SubagentProfileOverride(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    max_tool_calls: int | None = Field(default=None, ge=1, le=32)
    required_tools: tuple[str, ...] | None = None
    skills: tuple[str, ...] | None = None
    objective_template: str | None = None


class SubagentProfileConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SUBAGENT_PROFILE_CONFIG_SCHEMA_VERSION
    profiles: dict[str, SubagentProfileOverride] = Field(default_factory=dict)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = "system"


class SubagentProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool | None = None
    max_tool_calls: int | None = Field(default=None, ge=1, le=32)
    required_tools: tuple[str, ...] | None = None
    skills: tuple[str, ...] | None = None
    objective_template: str | None = None
    actor_id: str = Field(default="operator", min_length=1, max_length=120)


class SubagentProfileUpdateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = SUBAGENT_PROFILE_CONFIG_SCHEMA_VERSION
    profile_id: str
    saved: SubagentProfileOverride
    effective: dict[str, Any]


class SubagentProfileListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = SUBAGENT_PROFILE_CONFIG_SCHEMA_VERSION
    profiles: tuple[EffectiveSubagentProfile, ...]
    enabled_count: int = 0
    disabled_count: int = 0
    config_path: str = ""


class EffectiveSubagentProfile(BaseModel):
    """Default profile merged with operator overrides."""

    model_config = ConfigDict(extra="forbid")

    profile_id: str
    name: str
    description: str
    skills: tuple[str, ...]
    agent_role: str
    worker_kind: str
    required_tools: tuple[str, ...]
    max_tool_calls: int
    objective_template: str
    phases: tuple[str, ...]
    # Structured completion contract (2.2) surfaced from the profile default;
    # operator overrides do not edit it, but the frontend/settings and spawn
    # path need it to display and enforce the contract.
    result_schema: dict[str, Any] = Field(default_factory=dict)
    # Independent subagent budget (2.3) materialized by the runner; surfaced
    # so the settings page and API can display the effective per-profile caps.
    budget: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    overridden: tuple[str, ...] = Field(default_factory=tuple)


def merge_profile_override(
    profile: SubagentProfile,
    override: SubagentProfileOverride | None,
) -> EffectiveSubagentProfile:
    if override is None:
        return EffectiveSubagentProfile(
            profile_id=profile.profile_id,
            name=profile.name,
            description=profile.description,
            skills=profile.skills,
            agent_role=profile.agent_role,
            worker_kind=profile.worker_kind,
            required_tools=profile.required_tools,
            max_tool_calls=profile.max_tool_calls,
            objective_template=profile.objective_template,
            phases=profile.phases,
            result_schema=profile.result_schema,
            budget=profile.budget_dict(),
            enabled=True,
            overridden=(),
        )
    overridden = tuple(
        field
        for field in ("enabled", "max_tool_calls", "required_tools", "skills", "objective_template")
        if getattr(override, field) is not None
    )
    return EffectiveSubagentProfile(
        profile_id=profile.profile_id,
        name=profile.name,
        description=profile.description,
        skills=override.skills if override.skills is not None else profile.skills,
        agent_role=profile.agent_role,
        worker_kind=profile.worker_kind,
        required_tools=override.required_tools if override.required_tools is not None else profile.required_tools,
        max_tool_calls=override.max_tool_calls if override.max_tool_calls is not None else profile.max_tool_calls,
        objective_template=(
            override.objective_template
            if override.objective_template is not None
            else profile.objective_template
        ),
        phases=profile.phases,
        result_schema=profile.result_schema,
        budget=profile.budget_dict(),
        enabled=True if override.enabled is None else override.enabled,
        overridden=overridden,
    )


class LocalSubagentProfileConfigStore:
    def __init__(self, config_path: str | Path) -> None:
        self.config_path = Path(config_path)

    def get_document(self) -> SubagentProfileConfigDocument:
        if not self.config_path.is_file():
            return SubagentProfileConfigDocument()
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return SubagentProfileConfigDocument()
        try:
            return SubagentProfileConfigDocument.model_validate(data)
        except ValidationError:
            return SubagentProfileConfigDocument()

    def override_for(self, profile_id: str) -> SubagentProfileOverride | None:
        return self.get_document().profiles.get(profile_id)

    def update(
        self,
        profile_id: str,
        request: SubagentProfileUpdate,
    ) -> SubagentProfileUpdateResponse:
        document = self.get_document()
        current = document.profiles.get(profile_id, SubagentProfileOverride())
        changes = request.model_dump(exclude_none=True, exclude={"actor_id"})
        merged = current.model_copy(update=changes)
        document.profiles[profile_id] = merged
        document.updated_at = datetime.now(timezone.utc)
        document.updated_by = request.actor_id
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(document.model_dump(mode="json"), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return SubagentProfileUpdateResponse(
            profile_id=profile_id,
            saved=merged,
            effective={},
        )

    def reset(self, profile_id: str) -> SubagentProfileOverride | None:
        document = self.get_document()
        previous = document.profiles.pop(profile_id, None)
        document.updated_at = datetime.now(timezone.utc)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(document.model_dump(mode="json"), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return previous


def effective_subagent_profiles(
    defaults: tuple[SubagentProfile, ...],
    store: LocalSubagentProfileConfigStore,
) -> tuple[EffectiveSubagentProfile, ...]:
    overrides = store.get_document().profiles
    return tuple(
        merge_profile_override(profile, overrides.get(profile.profile_id))
        for profile in defaults
    )
