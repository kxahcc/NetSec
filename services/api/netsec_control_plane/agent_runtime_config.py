"""Operator-editable Agent runtime configuration.

The embedded Agent Worker daemon reads these bounds on every poll, so changes
take effect live without restarting the control plane.  External systemd
workers keep their own per-service flags and are documented separately.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError


AGENT_RUNTIME_CONFIG_SCHEMA_VERSION = "netsec.agent_runtime_config/1"


class AgentRuntimeConfigDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = AGENT_RUNTIME_CONFIG_SCHEMA_VERSION
    max_tasks_per_engagement: int = Field(default=4, ge=1, le=64)
    max_parallel_tasks_per_engagement: int = Field(default=4, ge=1, le=16)
    max_turns_per_task: int = Field(default=16, ge=1, le=64)
    max_total_turns_per_task: int = Field(default=360, ge=1, le=500)
    enable_knowledge_default: bool = True
    enable_agent_reranker_default: bool = True
    enable_agent_query_rewrite_default: bool = True
    max_knowledge_hits: int = Field(default=6, ge=1, le=10)
    max_forced_skills: int = Field(default=3, ge=0, le=8)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_by: str = "system"


class AgentRuntimeConfigUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_tasks_per_engagement: int | None = Field(default=None, ge=1, le=64)
    max_parallel_tasks_per_engagement: int | None = Field(default=None, ge=1, le=16)
    max_turns_per_task: int | None = Field(default=None, ge=1, le=64)
    max_total_turns_per_task: int | None = Field(default=None, ge=1, le=500)
    enable_knowledge_default: bool | None = None
    enable_agent_reranker_default: bool | None = None
    enable_agent_query_rewrite_default: bool | None = None
    max_knowledge_hits: int | None = Field(default=None, ge=1, le=10)
    max_forced_skills: int | None = Field(default=None, ge=0, le=8)
    actor_id: str = Field(default="operator", min_length=1, max_length=120)


class AgentRuntimeConfigMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = AGENT_RUNTIME_CONFIG_SCHEMA_VERSION
    saved: AgentRuntimeConfigDocument
    restart_required: bool = False
    changed_fields: tuple[str, ...]


class AgentRuntimeConfigResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = AGENT_RUNTIME_CONFIG_SCHEMA_VERSION
    config: AgentRuntimeConfigDocument
    config_path: str = ""
    source: Literal["persisted", "defaults"] = "defaults"


class LocalAgentRuntimeConfigStore:
    """Persist operator edits under runtime/config (git-ignored)."""

    def __init__(self, config_path: str | Path) -> None:
        self.config_path = Path(config_path)

    def get_document(self) -> AgentRuntimeConfigDocument:
        if not self.config_path.is_file():
            return AgentRuntimeConfigDocument()
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return AgentRuntimeConfigDocument()
        try:
            return AgentRuntimeConfigDocument.model_validate(data)
        except ValidationError:
            return AgentRuntimeConfigDocument()

    def update(self, request: AgentRuntimeConfigUpdate) -> AgentRuntimeConfigMutationResponse:
        current = self.get_document()
        changes = request.model_dump(exclude_none=True, exclude={"actor_id"})
        updated = current.model_copy(
            update={
                **changes,
                "updated_at": datetime.now(timezone.utc),
                "updated_by": request.actor_id,
            }
        )
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(updated.model_dump(mode="json"), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return AgentRuntimeConfigMutationResponse(
            saved=updated,
            changed_fields=tuple(sorted(changes)),
        )

    def effective_limits(
        self,
        *,
        fallback_max_tasks: int,
        fallback_max_parallel: int,
        fallback_max_turns: int,
        fallback_max_total_turns: int,
    ) -> tuple[int, int, int, int]:
        document = self.get_document()
        return (
            document.max_tasks_per_engagement or fallback_max_tasks,
            document.max_parallel_tasks_per_engagement or fallback_max_parallel,
            document.max_turns_per_task or fallback_max_turns,
            document.max_total_turns_per_task or fallback_max_total_turns,
        )


def load_agent_runtime_limits(
    config_path: str | Path | None,
    *,
    fallback_max_tasks: int,
    fallback_max_parallel: int,
    fallback_max_turns: int,
    fallback_max_total_turns: int,
) -> tuple[int, int, int, int]:
    """Read persisted limits without raising when the file is absent/corrupt."""

    if not config_path:
        return (
            fallback_max_tasks,
            fallback_max_parallel,
            fallback_max_turns,
            fallback_max_total_turns,
        )
    try:
        return LocalAgentRuntimeConfigStore(config_path).effective_limits(
            fallback_max_tasks=fallback_max_tasks,
            fallback_max_parallel=fallback_max_parallel,
            fallback_max_turns=fallback_max_turns,
            fallback_max_total_turns=fallback_max_total_turns,
        )
    except Exception:  # noqa: BLE001 - runtime bounds must never crash the daemon.
        return (
            fallback_max_tasks,
            fallback_max_parallel,
            fallback_max_turns,
            fallback_max_total_turns,
        )
