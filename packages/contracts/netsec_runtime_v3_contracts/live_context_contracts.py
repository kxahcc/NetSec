from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from .base import V3Model


LIVE_CONTEXT_POLICY_SCHEMA_VERSION = "netsec.runtime_v3_live_policy/1"


class LivePolicyStatus(StrEnum):
    ACTIVE = "active"
    PAUSED = "paused"
    EXPIRED = "expired"


class LiveMutationMode(StrEnum):
    READ_ONLY = "read_only"
    APPROVAL_REQUIRED = "approval_required"
    AUTHORIZED = "authorized"


class LiveRawExecutionMode(StrEnum):
    BLOCKED = "blocked"
    APPROVAL_REQUIRED = "approval_required"
    AUTHORIZED = "authorized"


def _aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class LiveContextPolicy(V3Model):
    """Frozen platform authority for a live-target Run."""

    schema_version: Literal["netsec.runtime_v3_live_policy/1"] = (
        LIVE_CONTEXT_POLICY_SCHEMA_VERSION
    )
    policy_id: str = Field(min_length=1, max_length=240)
    engagement_id: str = Field(default="", max_length=240)
    status: LivePolicyStatus = LivePolicyStatus.ACTIVE
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    allowed_http_methods: tuple[str, ...] = Field(
        default_factory=lambda: ("GET", "HEAD", "OPTIONS")
    )
    mutation_mode: LiveMutationMode = LiveMutationMode.READ_ONLY
    raw_execution_mode: LiveRawExecutionMode = LiveRawExecutionMode.BLOCKED
    destructive_max_score: int = Field(default=1, ge=0, le=4)
    allow_authenticated: bool = False
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    approval_ttl_seconds: int = Field(default=900, ge=1, le=86400)
    notes: str = Field(default="", max_length=1000)

    @model_validator(mode="after")
    def validate_policy(self) -> LiveContextPolicy:
        methods = tuple(
            dict.fromkeys(
                item.strip().upper()
                for item in self.allowed_http_methods
                if item and item.strip()
            )
        )
        if not methods:
            raise ValueError("live policy requires at least one allowed HTTP method")
        if any(len(item) > 20 or not item.isalpha() for item in methods):
            raise ValueError("live policy HTTP methods must be alphabetic tokens")
        if (self.time_window_start is None) != (self.time_window_end is None):
            raise ValueError("live policy time window requires both start and end")
        if self.time_window_start is not None and self.time_window_end is not None:
            if _aware_utc(self.time_window_end) <= _aware_utc(self.time_window_start):
                raise ValueError("live policy time window end must be after start")
        scope = tuple(dict.fromkeys(item.strip() for item in self.scope_targets if item.strip()))
        denied = tuple(
            dict.fromkeys(item.strip() for item in self.denied_patterns if item.strip())
        )
        for pattern in denied:
            if len(pattern) > 200:
                raise ValueError("live policy denied pattern exceeds 200 characters")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid live policy denied pattern: {exc}") from exc
        if methods != self.allowed_http_methods or scope != self.scope_targets or denied != self.denied_patterns:
            return self.model_copy(
                update={
                    "allowed_http_methods": methods,
                    "scope_targets": scope,
                    "denied_patterns": denied,
                }
            )
        return self

    @classmethod
    def conservative_default(cls, *, engagement_id: str = "") -> LiveContextPolicy:
        return cls(
            policy_id="live-conservative-default",
            engagement_id=engagement_id,
            status=LivePolicyStatus.ACTIVE,
            mutation_mode=LiveMutationMode.READ_ONLY,
            raw_execution_mode=LiveRawExecutionMode.BLOCKED,
            allowed_http_methods=("GET", "HEAD", "OPTIONS"),
            destructive_max_score=1,
            allow_authenticated=False,
            notes=(
                "Conservative live default: structured read-only calls only; "
                "mutations, authentication and raw execution require an explicit policy."
            ),
        )


class ModelVisibleLiveContext(V3Model):
    """Bounded policy projection that is safe to place in the stable prompt."""

    policy_status: Literal["active", "paused", "expired"]
    scope_targets: tuple[str, ...] = Field(default_factory=tuple)
    denied_patterns: tuple[str, ...] = Field(default_factory=tuple)
    allowed_http_methods: tuple[str, ...] = Field(default_factory=tuple)
    mutation_mode: Literal["read_only", "approval_required", "authorized"]
    raw_execution_mode: Literal["blocked", "approval_required", "authorized"]
    destructive_max_score: int = Field(ge=0, le=4)
    allow_authenticated: bool
    time_window_start: datetime | None = None
    time_window_end: datetime | None = None
    approval_ttl_seconds: int = Field(ge=1, le=86400)
    notes: str = Field(default="", max_length=600)
