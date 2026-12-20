"""Project authorization to Runtime V3 live-policy adapter."""

from __future__ import annotations

from typing import Any

from netsec_runtime_v3_contracts import (
    LiveContextPolicy,
    LiveMutationMode,
    LivePolicyStatus,
    LiveRawExecutionMode,
)

from .runtime_v3_project_scope import expand_project_scope_roots


_ALL_METHODS = (
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
)
_POSTURE = {
    "safe_mode": (
        LiveMutationMode.READ_ONLY,
        ("GET", "HEAD", "OPTIONS"),
        1,
        False,
    ),
    "manual_review": (
        LiveMutationMode.APPROVAL_REQUIRED,
        _ALL_METHODS,
        4,
        True,
    ),
    "open_mode": (
        LiveMutationMode.AUTHORIZED,
        _ALL_METHODS,
        4,
        True,
    ),
}


def _risk_mode(scope_snapshot: Any) -> str:
    raw = getattr(scope_snapshot, "risk_mode", "manual_review")
    return str(getattr(raw, "value", raw) or "manual_review").strip().casefold()


def live_context_policy_from_project(project: Any) -> LiveContextPolicy:
    """Derive live policy from the project's own immutable authorization scope."""

    scope_snapshot = project.scope_snapshot
    risk_mode = _risk_mode(scope_snapshot)
    posture = _POSTURE.get(risk_mode)
    if posture is None:
        raise ValueError(f"unsupported project risk mode: {risk_mode}")
    mutation_mode, default_methods, default_score, default_auth = posture
    project_id = str(getattr(scope_snapshot, "project_id", "") or "")
    snapshot_id = str(getattr(scope_snapshot, "snapshot_id", "") or "scope")
    return LiveContextPolicy(
        policy_id=f"scope-{snapshot_id}",
        project_id=project_id,
        status=LivePolicyStatus.ACTIVE,
        scope_targets=expand_project_scope_roots(scope_snapshot.allowed_roots),
        denied_patterns=tuple(
            str(item) for item in scope_snapshot.denied_patterns if str(item)
        ),
        allowed_http_methods=default_methods,
        mutation_mode=mutation_mode,
        # Raw execution is opt-in and is never inferred from project risk mode.
        raw_execution_mode=LiveRawExecutionMode.BLOCKED,
        destructive_max_score=default_score,
        allow_authenticated=default_auth,
        time_window_start=None,
        time_window_end=None,
        notes=str(getattr(scope_snapshot, "roe_notes", "") or "")[:1000],
    )
