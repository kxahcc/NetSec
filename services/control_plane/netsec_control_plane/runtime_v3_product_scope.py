"""Authorized target resolution for project-scoped Runtime V3 runs."""

from __future__ import annotations

from agent.runtime.scope import ScopeEnvelope

from .control_plane_errors import ControlPlaneContractError
from .runtime_v3_product_models import ProjectScopeSnapshot
from .runtime_v3_project_scope import expand_project_scope_roots


def authorize_product_scope(
    *,
    scope_snapshot: ProjectScopeSnapshot,
    requested_targets: tuple[str, ...],
) -> tuple[str, tuple[str, ...]]:
    roots = expand_project_scope_roots(
        tuple(str(item) for item in scope_snapshot.allowed_roots if str(item))
    )
    if not roots:
        raise ControlPlaneContractError("project scope has no authorized roots")
    envelope = ScopeEnvelope(roots)
    requested = tuple(
        dict.fromkeys(item for item in requested_targets if item)
    )
    normalized_targets: list[str] = []
    for requested_target in requested:
        decision = envelope.authorize(requested_target)
        if not decision.allowed:
            raise ControlPlaneContractError(
                f"requested target is outside project scope: {requested_target}"
            )
        normalized_targets.append(decision.normalized_target)
    return (normalized_targets[0] if normalized_targets else roots[0]), roots
