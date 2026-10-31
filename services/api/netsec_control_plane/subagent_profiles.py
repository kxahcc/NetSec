"""Subagent profile registry.

Profiles turn "a specialist named by the model" into a system entity with a
stable role, worker contract, suggested skills and tool hints.  The model still
decides *whether* and *what* to spawn; the profile decides *how* that specialist
is assembled (role, output contract, budget, tool guidance).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field


_MAX_SPAWN_OBJECTIVE_CHARS = 4000


class SubagentProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    skills: tuple[str, ...] = Field(default_factory=tuple)
    agent_role: str = "web_asset_intelligence"
    worker_kind: str = "subagent"
    required_tools: tuple[str, ...] = Field(default_factory=tuple)
    max_tool_calls: int = Field(default=6, ge=1, le=32)
    objective_template: str = ""
    phases: tuple[str, ...] = ("subagent",)
    # Structured completion contract (2.2): the control plane validates the
    # subagent's agent_finish payload against this schema before the result is
    # reported to the parent.  Empty dict means no extra contract beyond the
    # base request validation.
    result_schema: dict[str, Any] = Field(default_factory=dict)
    # Independent budget (2.3): 0 means "inherit the role/worker default" for
    # that dimension.  The runner materializes these as per-task caps (turn,
    # token, wall-clock) and a durable TTL across leases; exhaustion of an
    # explicitly configured budget fails the subagent and reports a structured
    # failure to the parent instead of retrying forever.
    max_turns: int = Field(default=0, ge=0, le=256)
    max_total_turns: int = Field(default=0, ge=0, le=1024)
    max_tokens: int = Field(default=0, ge=0)
    max_wall_clock_seconds: float = Field(default=0.0, ge=0.0)
    max_tool_wall_clock_seconds: float = Field(default=0.0, ge=0.0)
    ttl_seconds: int = Field(default=0, ge=0, le=86400)

    def budget_dict(self) -> dict[str, Any]:
        return {
            "max_turns": self.max_turns,
            "max_total_turns": self.max_total_turns,
            "max_tokens": self.max_tokens,
            "max_wall_clock_seconds": self.max_wall_clock_seconds,
            "max_tool_wall_clock_seconds": self.max_tool_wall_clock_seconds,
            "ttl_seconds": self.ttl_seconds,
        }


class SubagentProfileRegistry:
    def __init__(self, profiles: tuple[SubagentProfile, ...] = ()) -> None:
        self._profiles = {profile.profile_id: profile for profile in profiles}

    @classmethod
    def from_yaml(cls, path: str | Path) -> "SubagentProfileRegistry":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        profiles = tuple(
            SubagentProfile.model_validate(item)
            for item in (data.get("profiles") or ())
            if isinstance(item, dict)
        )
        return cls(profiles)

    def get(self, profile_id: str) -> SubagentProfile | None:
        return self._profiles.get(profile_id)

    def list(self) -> tuple[SubagentProfile, ...]:
        return tuple(self._profiles.values())


def apply_profile_to_spawn(
    profile: SubagentProfile,
    *,
    requested_name: str,
    requested_task: str,
    requested_skills: tuple[str, ...],
    requested_agent_role: str,
    requested_worker_kind: str,
) -> dict[str, Any]:
    """Merge a profile into spawn parameters.

    The profile is authoritative for role/worker-kind/name/objective shape;
    the model's task text is appended as the concrete instruction and its
    skills are merged (profile skills first) so a specialist still carries its
    certified method references.
    """

    objective = requested_task.strip()
    if profile.objective_template:
        objective = f"{profile.objective_template.strip()}\n\nAgent task:\n{objective}"
    if len(objective) > _MAX_SPAWN_OBJECTIVE_CHARS:
        objective = objective[: _MAX_SPAWN_OBJECTIVE_CHARS - 3].rstrip() + "..."
    return {
        "name": requested_name.strip() or profile.name,
        "task": objective,
        "skills": tuple(dict.fromkeys((*profile.skills, *requested_skills)))[:5],
        "agent_role": requested_agent_role if requested_agent_role not in {"", "subagent"} else profile.agent_role,
        "worker_kind": requested_worker_kind if requested_worker_kind not in {"", "subagent"} else profile.worker_kind,
        "result_schema": profile.result_schema,
        "priority": 55,
        "metadata": {
            "subagent_profile": profile.profile_id,
            "profile_required_tools": list(profile.required_tools),
            "profile_max_tool_calls": profile.max_tool_calls,
            "subagent_budget": profile.budget_dict(),
        },
    }
