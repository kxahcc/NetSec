"""Project/RoE to Runtime V3 live-policy adapter."""

from __future__ import annotations

from typing import Any

from netsec_runtime_v3_contracts import (
    LiveContextPolicy,
    LiveMutationMode,
    LivePolicyStatus,
    LiveRawExecutionMode,
)

from .runtime_v3_engagement_scope import expand_engagement_scope_roots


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
        LiveRawExecutionMode.BLOCKED,
        ("GET", "HEAD", "OPTIONS"),
        1,
        False,
    ),
    "manual_review": (
        LiveMutationMode.APPROVAL_REQUIRED,
        LiveRawExecutionMode.APPROVAL_REQUIRED,
        _ALL_METHODS,
        4,
        True,
    ),
    "open_mode": (
        LiveMutationMode.AUTHORIZED,
        LiveRawExecutionMode.AUTHORIZED,
        _ALL_METHODS,
        4,
        True,
    ),
}


def _risk_mode(scope_snapshot: Any) -> str:
    raw = getattr(scope_snapshot, "risk_mode", "manual_review")
    return str(getattr(raw, "value", raw) or "manual_review").strip().casefold()


def live_context_policy_from_roe(
    engagement: Any,
    *,
    active_roe: Any | None = None,
) -> LiveContextPolicy:
    scope_snapshot = engagement.scope_snapshot
    risk_mode = _risk_mode(scope_snapshot)
    posture = _POSTURE.get(risk_mode)
    if posture is None:
        raise ValueError(f"unsupported engagement risk mode: {risk_mode}")
    mutation_mode, raw_mode, default_methods, default_score, default_auth = posture
    engagement_id = str(getattr(engagement, "engagement_id", "") or "")

    if active_roe is not None:
        return LiveContextPolicy(
            policy_id=str(active_roe.roe_id),
            engagement_id=engagement_id,
            status=LivePolicyStatus(
                str(getattr(active_roe, "status", LivePolicyStatus.ACTIVE.value))
            ),
            scope_targets=expand_engagement_scope_roots(active_roe.scope_roots),
            denied_patterns=tuple(
                str(item) for item in active_roe.denied_patterns if str(item)
            ),
            allowed_http_methods=tuple(active_roe.allowed_methods),
            mutation_mode=mutation_mode,
            raw_execution_mode=raw_mode,
            destructive_max_score=int(active_roe.destructive_max_score),
            allow_authenticated=bool(active_roe.allow_authenticated),
            time_window_start=active_roe.time_window_start,
            time_window_end=active_roe.time_window_end,
            notes=str(active_roe.notes or "")[:1000],
        )

    snapshot_id = str(getattr(scope_snapshot, "snapshot_id", "") or "scope")
    time_window = getattr(scope_snapshot, "time_window", None)
    return LiveContextPolicy(
        policy_id=f"risk-{snapshot_id}",
        engagement_id=engagement_id,
        status=LivePolicyStatus.ACTIVE,
        scope_targets=expand_engagement_scope_roots(scope_snapshot.allowed_roots),
        denied_patterns=tuple(
            str(item) for item in scope_snapshot.denied_patterns if str(item)
        ),
        allowed_http_methods=default_methods,
        mutation_mode=mutation_mode,
        raw_execution_mode=LiveRawExecutionMode.BLOCKED,
        destructive_max_score=default_score,
        allow_authenticated=default_auth,
        time_window_start=(
            getattr(time_window, "start_at", None) if time_window is not None else None
        ),
        time_window_end=(
            getattr(time_window, "end_at", None) if time_window is not None else None
        ),
        notes=str(getattr(scope_snapshot, "roe_notes", "") or "")[:1000],
    )


def live_context_policy_for_engagement(
    engagement_id: str,
    *,
    active_store: Any,
    roe_store: Any | None = None,
) -> LiveContextPolicy:
    engagement = active_store.get_engagement(engagement_id)
    active_roe = (
        roe_store.get_active(engagement_id)
        if roe_store is not None and hasattr(roe_store, "get_active")
        else None
    )
    return live_context_policy_from_roe(engagement, active_roe=active_roe)
