"""Resolve project, WorkSession and Run memory limits without widening authority."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from netsec_runtime_v3_contracts import MemoryProfilePolicy

from .runtime_v3_product_models import ProjectConfigSnapshot
from .runtime_v3_work_session_execution_models import MemoryExecutionPolicy
from .runtime_v3_work_session_models import WorkSessionExecutionDefaults


_MODE_RANK = {"disabled": 0, "read": 1, "read_write": 2}
_TRACKED_FIELDS = (
    "mode",
    "max_records",
    "working_ttl_seconds",
    "work_session_ttl_seconds",
    "project_ttl_seconds",
)


@dataclass(frozen=True)
class ResolvedRunMemoryPolicy:
    policy: MemoryProfilePolicy
    sources: dict[str, str]

    def metadata(self) -> dict[str, Any]:
        return {
            "policy": self.policy.model_dump(mode="json"),
            "sources": dict(self.sources),
        }


def _apply_override(
    base: MemoryProfilePolicy,
    override: MemoryExecutionPolicy | None,
    *,
    stage: str,
    source: str,
    sources: dict[str, str],
) -> MemoryProfilePolicy:
    if override is None:
        return base
    mode = override.mode if override.mode is not None else base.mode
    if _MODE_RANK[mode] > _MODE_RANK[base.mode]:
        raise ValueError(
            f"{stage} memory mode must stay inside the inherited ceiling"
        )
    max_records = (
        override.max_records
        if override.max_records is not None
        else base.max_records
    )
    if max_records > base.max_records:
        raise ValueError(
            f"{stage} max_records must stay inside the inherited ceiling"
        )
    working_ttl = (
        override.working_ttl_seconds
        if override.working_ttl_seconds is not None
        else base.working_ttl_seconds
    )
    if working_ttl > base.working_ttl_seconds:
        raise ValueError(
            f"{stage} working TTL must stay inside the inherited ceiling"
        )
    session_ttl = (
        override.work_session_ttl_seconds
        if override.work_session_ttl_seconds is not None
        else base.work_session_ttl_seconds
    )
    if session_ttl > base.work_session_ttl_seconds:
        raise ValueError(
            f"{stage} work-session TTL must stay inside the inherited ceiling"
        )
    project_ttl = (
        override.project_ttl_seconds
        if override.project_ttl_seconds is not None
        else base.project_ttl_seconds
    )
    if project_ttl > base.project_ttl_seconds:
        raise ValueError(
            f"{stage} project TTL must stay inside the inherited ceiling"
        )
    for field in _TRACKED_FIELDS:
        if getattr(override, field) is not None:
            sources[field] = source
    return MemoryProfilePolicy(
        mode=mode,
        max_records=max_records,
        working_ttl_seconds=working_ttl,
        work_session_ttl_seconds=session_ttl,
        project_ttl_seconds=project_ttl,
    )


def validate_memory_execution_defaults(
    defaults: MemoryExecutionPolicy,
    *,
    project_config: ProjectConfigSnapshot,
) -> None:
    """Fail closed when a WorkSession attempts to widen the project policy."""

    _apply_override(
        project_config.memory_policy.as_profile_policy(),
        defaults,
        stage="session",
        source="session_default",
        sources={},
    )


def resolve_run_memory_policy(
    *,
    project_config: ProjectConfigSnapshot,
    session_defaults: WorkSessionExecutionDefaults | None = None,
    requested: MemoryExecutionPolicy | None = None,
) -> ResolvedRunMemoryPolicy:
    """Resolve and freeze one Run memory ceiling inside project/session limits."""

    sources = {field: "project_default" for field in _TRACKED_FIELDS}
    policy = project_config.memory_policy.as_profile_policy()
    if session_defaults is not None:
        policy = _apply_override(
            policy,
            session_defaults.memory_policy,
            stage="session",
            source="session_default",
            sources=sources,
        )
    policy = _apply_override(
        policy,
        requested,
        stage="run",
        source="run_override",
        sources=sources,
    )
    return ResolvedRunMemoryPolicy(policy=policy, sources=sources)


__all__ = [
    "ResolvedRunMemoryPolicy",
    "resolve_run_memory_policy",
    "validate_memory_execution_defaults",
]
