"""Bounded, model-independent samples for Runtime V3 harness metrics."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from netsec_runtime_v3_contracts import (
    HarnessContextSample,
    ModelVisibleContext,
    TaskSpec,
    is_resident_base_capability,
)

from agent.harness.memory_policy import memory_cross_run_allowed, memory_scope_context


def _surface_sha256(context: ModelVisibleContext) -> str:
    payload = {
        "capabilities": sorted(context.active_capabilities),
        "actions": sorted(action.value for action in context.allowed_actions),
    }
    canonical = json.dumps(
        payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _as_mapping(raw: Any) -> Mapping[str, Any]:
    if isinstance(raw, Mapping):
        return raw
    dump = getattr(raw, "model_dump", None)
    if callable(dump):
        value = dump(mode="json")
        if isinstance(value, Mapping):
            return value
    return {}


def build_context_metric_sample(
    *,
    run_id: str,
    task: TaskSpec,
    context: ModelVisibleContext,
    raw_memory_records: Sequence[Any] = (),
    context_generation: int = 0,
) -> HarnessContextSample:
    """Capture counts/hashes only; never persist memory text or model content."""

    scope = memory_scope_context(task, run_id)
    cross_run = memory_cross_run_allowed(task)
    layer_counts = {
        "agent_instance": 0,
        "work_session": 0,
        "project": 0,
        "global_knowledge": 0,
    }
    violations = 0
    for raw in raw_memory_records:
        record = _as_mapping(raw)
        layer = str(record.get("layer") or record.get("scope") or "").strip().casefold()
        scope_key = str(record.get("scope_key") or "").strip()
        if layer == "agent_instance":
            layer_counts[layer] += 1
            if scope_key and scope_key != scope.instance_key:
                violations += 1
        elif layer == "work_session":
            layer_counts[layer] += 1
            if (
                not cross_run
                or not scope.session_key
                or (scope_key and scope_key != scope.session_key)
            ):
                violations += 1
        elif layer == "project":
            layer_counts[layer] += 1
            if (
                not cross_run
                or not scope.project_key
                or (scope_key and scope_key != scope.project_key)
            ):
                violations += 1
        elif layer == "global_knowledge":
            layer_counts[layer] += 1
            violations += 1
        else:
            violations += 1
    active_ids = tuple(context.active_capabilities)
    return HarnessContextSample(
        agent_instance_id=scope.agent_instance_id,
        context_generation=max(0, int(context_generation)),
        stable_prefix_sha256=context.stable_prefix_sha256,
        history_entry_count=len(context.history),
        recent_observation_count=len(context.latest_observations),
        evidence_pointer_count=len(context.evidence_pointers),
        active_tool_count=len(active_ids),
        resident_tool_count=sum(
            1 for capability_id in active_ids if is_resident_base_capability(capability_id)
        ),
        active_tool_surface_sha256=_surface_sha256(context),
        allowed_action_count=len(context.allowed_actions),
        memory_recall_count=len(raw_memory_records),
        memory_agent_instance_count=layer_counts["agent_instance"],
        memory_work_session_count=layer_counts["work_session"],
        memory_project_count=layer_counts["project"],
        memory_global_knowledge_count=layer_counts["global_knowledge"],
        memory_scope_violation_count=violations,
        context_selection_mode=context.workboard.proof_selection_mode,
        proof_node_count=context.workboard.proof_node_count,
        proof_edge_count=context.workboard.proof_edge_count,
        proof_requirement_open_count=context.workboard.proof_requirement_open_count,
        proof_requirement_satisfied_count=(
            context.workboard.proof_requirement_satisfied_count
        ),
        proof_branch_count=context.workboard.proof_branch_count,
        proof_branch_satisfied_count=(
            context.workboard.proof_branch_satisfied_count
        ),
        proof_frontier_count=len(context.workboard.proof_frontier),
    )
