"""Durable ChallengeSession schema and lifecycle status types."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


SESSION_SCHEMA_VERSION = "netsec.runtime_v3_challenge_session/1"


class SessionStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLING = "cancelling"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_SESSION_STATUSES = frozenset(
    {
        SessionStatus.SUCCEEDED,
        SessionStatus.PARTIAL,
        SessionStatus.FAILED,
        SessionStatus.CANCELLED,
    }
)


class SessionRetention(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    keep_workspace_on_terminal: bool = False
    keep_artifacts_on_terminal: bool = True
    keep_database_on_terminal: bool = True


class ChallengeSessionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = SESSION_SCHEMA_VERSION
    session_id: str
    challenge_id: str
    source_path: str
    status: SessionStatus
    isolation_root: str
    retention: SessionRetention = Field(default_factory=SessionRetention)
    created_at: str
    updated_at: str
    wall_deadline_at: str = ""
    paused_at: str = ""
    compensate_paused_wall_time: bool = False
    result: dict[str, Any] = Field(default_factory=dict)
    error: str = ""
    workspace_seed: dict[str, str] = Field(default_factory=dict)


__all__ = [
    "ChallengeSessionRecord",
    "SESSION_SCHEMA_VERSION",
    "SessionRetention",
    "SessionStatus",
    "TERMINAL_SESSION_STATUSES",
]
