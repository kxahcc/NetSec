"""Row codec and immutable snapshot insertion for project configuration."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

from .runtime_v3_product_models import (
    ProjectConfigSnapshot,
    ProjectMemoryPolicy,
    ProjectModelPolicy,
    ProjectResourcePolicy,
    ProjectScopeSnapshot,
    utc_now,
)
from .runtime_v3_product_store_helpers import json_load, parse_dt
from .runtime_v3_product_utils import canonical_json, canonical_sha256


def project_config_from_row(row: Mapping[str, Any]) -> ProjectConfigSnapshot:
    raw_focus = (
        str(row["assessment_focus_json"] or "[]")
        if "assessment_focus_json" in row.keys()
        else "[]"
    )
    return ProjectConfigSnapshot(
        project_id=str(row["project_id"]),
        config_snapshot_id=str(row["config_snapshot_id"]),
        version=int(row["version"]),
        scope_snapshot=ProjectScopeSnapshot.model_validate(
            json.loads(row["scope_json"])
        ),
        resource_policy=ProjectResourcePolicy.model_validate(
            json.loads(row["resource_policy_json"])
        ),
        assessment_focus=tuple(
            str(item) for item in (json_load(raw_focus, []) or ())
        ),
        default_environment_profile=(
            str(row["default_environment_profile"] or "")
            if "default_environment_profile" in row.keys()
            else ""
        ),
        model_policy=model_policy_from_row(row),
        memory_policy=memory_policy_from_row(row),
        policy_sha256=str(row["policy_sha256"]),
        config_sha256=str(row["config_sha256"]),
        previous_config_snapshot_id=str(row["previous_config_snapshot_id"] or ""),
        created_at=parse_dt(str(row["created_at"])),
        actor_id=str(row["actor_id"] or "platform"),
        reason=str(row["reason"] or ""),
    )


def model_policy_from_row(row: Mapping[str, Any]) -> ProjectModelPolicy:
    raw = (
        str(row["model_policy_json"] or "{}")
        if "model_policy_json" in row.keys()
        else "{}"
    )
    return ProjectModelPolicy.model_validate(json_load(raw, {}) or {})


def memory_policy_from_row(row: Mapping[str, Any]) -> ProjectMemoryPolicy:
    raw = (
        str(row["memory_policy_json"] or "{}")
        if "memory_policy_json" in row.keys()
        else "{}"
    )
    return ProjectMemoryPolicy.model_validate(json_load(raw, {}) or {})


def insert_project_config_snapshot(
    connection: sqlite3.Connection,
    *,
    project_id: str,
    version: int,
    scope_snapshot: ProjectScopeSnapshot,
    resource_policy: ProjectResourcePolicy,
    assessment_focus: tuple[str, ...] = (),
    default_environment_profile: str = "",
    model_policy: ProjectModelPolicy | None = None,
    memory_policy: ProjectMemoryPolicy | None = None,
    previous_config_snapshot_id: str,
    actor_id: str,
    reason: str,
) -> ProjectConfigSnapshot:
    snapshot_id = f"projcfg_{uuid4().hex}"
    created_at = utc_now()
    normalized_focus = tuple(sorted(set(assessment_focus)))
    normalized_default_environment = str(default_environment_profile or "").strip()
    effective_model_policy = model_policy or ProjectModelPolicy()
    effective_memory_policy = memory_policy or ProjectMemoryPolicy()
    scope_json = canonical_json(scope_snapshot)
    policy_json = canonical_json(resource_policy)
    focus_json = canonical_json(normalized_focus)
    model_policy_json = canonical_json(effective_model_policy)
    memory_policy_json = canonical_json(effective_memory_policy)
    policy_sha = canonical_sha256(resource_policy)
    config_sha = canonical_sha256({
        "scope": scope_snapshot,
        "resource_policy": resource_policy,
        "assessment_focus": normalized_focus,
        "default_environment_profile": normalized_default_environment,
        "model_policy": effective_model_policy,
        "memory_policy": effective_memory_policy,
    })
    connection.execute(
        """
        INSERT INTO runtime_v3_project_snapshots
        (project_id, version, config_snapshot_id,
         scope_snapshot_id, scope_json, resource_policy_json,
         assessment_focus_json, default_environment_profile,
         model_policy_json, memory_policy_json, policy_sha256, config_sha256,
         previous_config_snapshot_id, created_at, actor_id, reason)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            project_id, version, snapshot_id, scope_snapshot.snapshot_id,
            scope_json, policy_json, focus_json, normalized_default_environment,
            model_policy_json, memory_policy_json, policy_sha, config_sha,
            previous_config_snapshot_id,
            created_at.isoformat(), actor_id, reason[:1000],
        ),
    )
    return ProjectConfigSnapshot(
        project_id=project_id,
        config_snapshot_id=snapshot_id,
        version=version,
        scope_snapshot=scope_snapshot,
        resource_policy=resource_policy,
        assessment_focus=normalized_focus,
        default_environment_profile=normalized_default_environment,
        model_policy=effective_model_policy,
        memory_policy=effective_memory_policy,
        policy_sha256=policy_sha,
        config_sha256=config_sha,
        previous_config_snapshot_id=previous_config_snapshot_id,
        created_at=created_at,
        actor_id=actor_id,
        reason=reason,
    )


__all__ = [
    "insert_project_config_snapshot",
    "memory_policy_from_row",
    "model_policy_from_row",
    "project_config_from_row",
]
