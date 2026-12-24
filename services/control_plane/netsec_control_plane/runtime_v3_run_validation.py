"""Frozen-request identity and project-policy metadata validation."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from agent.runtime import RunIdentityConflict
from agent.kernel.live_context import live_policy_matches_stored
from netsec_runtime_v3_contracts import TargetLifecycleMode, TaskSpec

from .runtime_v3_api_models import RuntimeV3RunRequest


PROJECT_POLICY_METADATA_KEYS = frozenset(
    {
        "capability_packs_explicit",
        "project_resource_policy",
        "project_allowed_pack_ids",
        "project_allowed_skill_ids",
        "project_allowed_mcp_connector_ids",
        "project_allowed_knowledge_collection_ids",
    }
)


def request_project_policy(metadata: Mapping[str, Any]) -> dict[str, Any]:
    """Return only platform-frozen project policy fields from a request."""

    return {
        key: metadata[key]
        for key in PROJECT_POLICY_METADATA_KEYS
        if key in metadata
    }


def policy_resolution_metadata(
    request_metadata: Mapping[str, Any],
    task_metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Merge metadata for policy resolution without trusting adapter overrides."""

    merged = {
        key: value
        for key, value in task_metadata.items()
        if key not in PROJECT_POLICY_METADATA_KEYS
    }
    merged.update(request_project_policy(request_metadata))
    return merged


def merged_task_metadata(
    request_metadata: Mapping[str, Any],
    task_metadata: Mapping[str, Any],
) -> dict[str, Any]:
    """Preserve metadata precedence while keeping project policy immutable."""

    merged = {**request_metadata, **task_metadata}
    for key in PROJECT_POLICY_METADATA_KEYS:
        merged.pop(key, None)
    merged.update(request_project_policy(request_metadata))
    return merged


def validate_stored_run_request(
    task: TaskSpec,
    request: RuntimeV3RunRequest,
) -> None:
    mismatches: list[str] = []
    if request.objective != task.objective:
        mismatches.append("objective")
    if request.response_language != task.response_language:
        mismatches.append("response_language")
    if request.task_type != task.task_type:
        mismatches.append("task_type")
    stored_scope_targets = tuple(
        str(item) for item in (task.metadata.get("scope_targets") or ()) if str(item)
    )
    if tuple(request.scope_targets) != stored_scope_targets and not (
        task.target_lifecycle is TargetLifecycleMode.EPHEMERAL
        and not request.scope_targets
    ):
        mismatches.append("scope_targets")
    if request.target and request.target.rstrip("/") != task.target.rstrip("/"):
        mismatches.append("target")
    if (
        request.resource_scope_targets
        and request.resource_scope_targets != task.resource_scope_targets
    ):
        mismatches.append("resource_scope_targets")
    if request.capability_packs and request.capability_packs != task.capability_packs:
        mismatches.append("capability_packs")
    for key in sorted(PROJECT_POLICY_METADATA_KEYS):
        if key in request.metadata and request.metadata.get(key) != task.metadata.get(key):
            mismatches.append(key)
    if not live_policy_matches_stored(task, request.live_context_policy):
        mismatches.append("live_context_policy")
    if request.adapter_id != task.adapter_id:
        mismatches.append("adapter_id")
    profile = task.agent_profile
    if profile is not None:
        if request.agent_role and request.agent_role != profile.role:
            mismatches.append("agent_role")
        if request.agent_profile_id and request.agent_profile_id != profile.profile_id:
            mismatches.append("agent_profile_id")
        stored_preset = profile.preset_id or "general"
        if request.preset_id and request.preset_id != stored_preset:
            mismatches.append("preset_id")
        stored_context = (
            profile.target_context.value if profile.target_context is not None else "lab"
        )
        if request.target_context != stored_context:
            mismatches.append("target_context")
        stored_continuity = (
            profile.continuity_mode.value
            if profile.continuity_mode is not None
            else "single_run"
        )
        if request.continuity_mode != stored_continuity:
            mismatches.append("continuity_mode")
    if mismatches:
        raise RunIdentityConflict(
            "existing run request does not match frozen TaskSpec: "
            + ",".join(mismatches)
        )
