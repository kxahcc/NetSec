"""Agent-runtime task lifecycle and worker projection helpers."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any


from netsec_v2_contracts import AgentEvent

from .agent_task_contract import (
    TARGET_PHASE_MODEL_CALLS_KEY,
    TARGET_PHASE_UNCACHED_TOKENS_KEY,
)
from .agent_runtime_models import (
    AgentRuntimeRole as AgentRuntimeRole,
    AgentRuntimeSessionStatus as AgentRuntimeSessionStatus,
    AgentRuntimeTaskStatus as AgentRuntimeTaskStatus,
    AgentRuntimeWorkerKind as AgentRuntimeWorkerKind,
    _RETIRED_HOST_STAGE_METADATA_KEYS as _RETIRED_HOST_STAGE_METADATA_KEYS,
    _RETIRED_HOST_STAGE_SOURCES as _RETIRED_HOST_STAGE_SOURCES,
    AgentRuntimeContext as AgentRuntimeContext,
    AgentRuntimeContextSection as AgentRuntimeContextSection,
    AgentRuntimeContextWindow as AgentRuntimeContextWindow,
    AgentRuntimeLeaseSweepRequest as AgentRuntimeLeaseSweepRequest,
    AgentRuntimeLeaseSweepResponse as AgentRuntimeLeaseSweepResponse,
    AgentRuntimeMutationResponse as AgentRuntimeMutationResponse,
    AgentRuntimePlanRequest as AgentRuntimePlanRequest,
    AgentRuntimePlanResponse as AgentRuntimePlanResponse,
    AgentRuntimeSchedulerAssignment as AgentRuntimeSchedulerAssignment,
    AgentRuntimeSchedulerTickRequest as AgentRuntimeSchedulerTickRequest,
    AgentRuntimeSchedulerTickResponse as AgentRuntimeSchedulerTickResponse,
    AgentRuntimeSession as AgentRuntimeSession,
    AgentRuntimeSnapshot as AgentRuntimeSnapshot,
    AgentRuntimeTask as AgentRuntimeTask,
    AgentRuntimeTaskCancelRequest as AgentRuntimeTaskCancelRequest,
    AgentRuntimeTaskClaimRequest as AgentRuntimeTaskClaimRequest,
    AgentRuntimeTaskClaimResponse as AgentRuntimeTaskClaimResponse,
    AgentRuntimeTaskCreateRequest as AgentRuntimeTaskCreateRequest,
    AgentRuntimeTaskHeartbeatRequest as AgentRuntimeTaskHeartbeatRequest,
    AgentRuntimeTaskLease as AgentRuntimeTaskLease,
    AgentRuntimeTaskLeaseRequest as AgentRuntimeTaskLeaseRequest,
    AgentRuntimeTaskReleaseRequest as AgentRuntimeTaskReleaseRequest,
    AgentRuntimeTaskRetryRequest as AgentRuntimeTaskRetryRequest,
    AgentRuntimeTaskUpdateRequest as AgentRuntimeTaskUpdateRequest,
    AgentRuntimeWorkerDescriptor as AgentRuntimeWorkerDescriptor,
    AgentRuntimeWorkerReportRequest as AgentRuntimeWorkerReportRequest,
    AgentRuntimeWorkerReportResponse as AgentRuntimeWorkerReportResponse,
    _reject_retired_host_stage_metadata as _reject_retired_host_stage_metadata,
)

_PRODUCT_AGENT_ROLES = frozenset(
    {"supervisor", "web_asset_intelligence", "host_pentest"}
)
_PRODUCT_WORKER_KINDS = frozenset(
    {
        "supervisor",
        "passive_recon",
        "dns_ownership",
        "web_surface",
        "technology_waf",
        "attack_correlator",
        "safe_validation",
        "host_handoff",
        "host_pentest",
    }
)
from .agent_runtime_context import (
    MappingLike as MappingLike,
    _asset_ids as _asset_ids,
    _clip as _clip,
    _dedupe as _dedupe,
    _dict as _dict,
    _dump as _dump,
    _estimate_tokens as _estimate_tokens,
    _event_summary as _event_summary,
    _field as _field,
    _framework_context_assembly_payload as _framework_context_assembly_payload,
    _framework_context_assembly_refs as _framework_context_assembly_refs,
    _host_run_summary as _host_run_summary,
    _int as _int,
    _knowledge_source_ids as _knowledge_source_ids,
    _list as _list,
    _raw_item_count as _raw_item_count,
    _safe_json as _safe_json,
    _section as _section,
    _skill_names as _skill_names,
    _strings as _strings,
    _tool_result_envelope_summaries as _tool_result_envelope_summaries,
    _tool_result_envelope_summary as _tool_result_envelope_summary,
    _tool_result_resource_refs as _tool_result_resource_refs,
    _web_assessment_payload as _web_assessment_payload,
    _web_assessment_refs as _web_assessment_refs,
    build_agent_runtime_context_window as build_agent_runtime_context_window,
    context_overflow_state as context_overflow_state,
)
from .agent_runtime_sessions import (
    _CONTEXT_FINGERPRINT_SECTION_FIELDS as _CONTEXT_FINGERPRINT_SECTION_FIELDS,
    _PROCESS_STARTED_AT as _PROCESS_STARTED_AT,
    _PROCESS_STARTED_MONOTONIC as _PROCESS_STARTED_MONOTONIC,
    _budget as _budget,
    _checkpoint_refs_from_events as _checkpoint_refs_from_events,
    _context_hash as _context_hash,
    _current_utc_time as _current_utc_time,
    _engagement_worker_pool_paused as _engagement_worker_pool_paused,
    _evidence_refs_from_events as _evidence_refs_from_events,
    _is_conversation_event as _is_conversation_event,
    _model_route as _model_route,
    _role_profile as _role_profile,
    _session_began_at as _session_began_at,
    _session_id as _session_id,
    _session_is_explicitly_paused as _session_is_explicitly_paused,
    _session_kind_for_task as _session_kind_for_task,
    _sessions_from_tasks as _sessions_from_tasks,
    role_scoped_context_window as role_scoped_context_window,
)


_MISSING = object()
_RUN_AGENT_USAGE_METADATA_KEYS = (
    "run_cumulative_llm_tokens",
    "run_cumulative_tool_calls",
    TARGET_PHASE_MODEL_CALLS_KEY,
    TARGET_PHASE_UNCACHED_TOKENS_KEY,
    "last_model_call_at",
    "tool_schema_hash",
)

#: A Host node should not need a long chain of fresh leases to finish.  This cap
#: is deliberately generous for legitimate retries, but stops a broken contract
#: from rebuilding a 20k-token context dozens of times on the same node.
MAX_TARGET_PHASE_LEASES = 12


#: The step a derived task reports when the flow has no recommendation of its own.  It is a code
#: the console phrases, not a platform-written sentence (ledger C.150 domain D1); the model gets
#: a stable identifier, and the operator gets words in the language they picked.
DEFAULT_TASK_NEXT_ACTION = "continue_current_phase"

#: The next step of a task branched off another one, by branch mode -- again a code, because the
#: console says "分叉出来" in the operator's language and never prints the source task id.
_BRANCH_NEXT_ACTIONS = {
    "retry": "retried_from_source_task",
    "resume": "resumed_from_source_task",
    "fork": "forked_from_source_task",
}

#: When this control-plane process started.  A runtime lease last heartbeated
#: before this instant cannot belong to an Agent Worker that is still alive here:
#: the embedded workers are re-created with the process.
_DEFER_RAW_CONTEXT_NEXT_ACTION = "defer_raw_context_to_resource_read"
_REVIEW_HOST_HANDOFF_NEXT_ACTION = "review_host_handoff_before_start"
_CREATE_RETRY_BRANCH_NEXT_ACTION = "create_retry_branch_for_expired_work"


def _lease_from_payload(value: Any) -> AgentRuntimeTaskLease | None:
    try:
        return AgentRuntimeTaskLease.model_validate(value)
    except Exception:
        return None


def _task_from_event_payload(
    engagement_id: str,
    value: Any,
    current_phase: str,
    context_window: AgentRuntimeContextWindow,
) -> AgentRuntimeTask | None:
    try:
        task = AgentRuntimeTask.model_validate(value)
    except Exception:
        return None
    if task.engagement_id != engagement_id:
        return None
    if not task.context_fingerprint:
        task = task.model_copy(
            update={"context_fingerprint": _context_hash(context_window)}
        )
    if not task.phase:
        task = task.model_copy(update={"phase": current_phase})
    return task


def _archived_session_ids(events: tuple[AgentEvent, ...]) -> tuple[str, ...]:
    archived: dict[str, bool] = {}
    for event in events:
        if event.event_type in {
            "agent_runtime.session_archived",
            "conversation.archived",
        }:
            session_id = (
                str(event.payload.get("session_id") or "").strip()
                or str(event.conversation_id or "").strip()
            )
            if session_id:
                archived[session_id] = True
        elif event.event_type in {
            "agent_runtime.session_restored",
            "conversation.restored",
        }:
            session_id = (
                str(event.payload.get("session_id") or "").strip()
                or str(event.conversation_id or "").strip()
            )
            if session_id:
                archived[session_id] = False
    return tuple(sorted(session_id for session_id, value in archived.items() if value))


def _link_child_tasks(
    tasks: tuple[AgentRuntimeTask, ...],
) -> tuple[AgentRuntimeTask, ...]:
    """Fill each task's ``child_task_ids`` from its ``parent_task_id``."""

    child_ids: dict[str, list[str]] = {}
    for task in tasks:
        if task.parent_task_id:
            child_ids.setdefault(task.parent_task_id, []).append(task.task_id)
    if not child_ids:
        return tuple(
            sorted(
                tasks, key=lambda item: (-item.priority, item.created_at, item.task_id)
            )
        )
    return tuple(
        (
            task
            if task.task_id not in child_ids
            else task.model_copy(
                update={"child_task_ids": tuple(sorted(child_ids[task.task_id]))}
            )
        )
        for task in sorted(
            tasks, key=lambda item: (-item.priority, item.created_at, item.task_id)
        )
    )


def _annotate_operator_attention(
    tasks: tuple[AgentRuntimeTask, ...],
) -> tuple[AgentRuntimeTask, ...]:
    """Mark the tasks the platform is genuinely waiting on a human for.

    Only two shapes qualify:

    * ``waiting_user`` -- the platform parked the work for a decision;
    * a task whose blockers or metadata name a human gate it cannot open itself.

    A ``blocked`` task the platform can retry (a failed probe, a missing
    capability) is *not* operator work: the daemon retries it, and showing a card
    for it is how the console ended up with stacked approval cards on runs that
    had no human gate at all.
    """

    updated: list[AgentRuntimeTask] = []
    for task in tasks:
        metadata = task.metadata if isinstance(task.metadata, dict) else {}
        gate_owned = bool(metadata.get("langgraph_gate_required")) or bool(
            metadata.get("requires_human_gate")
        )
        blocked_on_gate = task.status == "blocked" and (
            gate_owned
            or any(
                "gate" in str(item).lower() or "approval" in str(item).lower()
                for item in task.blockers
            )
        )
        waiting = task.status == "waiting_user"
        needs_operator = bool(waiting or blocked_on_gate)
        action = ""
        if needs_operator:
            action = (
                str(task.next_action or "").strip()
                or (str(task.blockers[0]) if task.blockers else "")
                or "Review this gate in the console and approve or reject it."
            )
        if task.needs_operator == needs_operator and task.operator_action == action:
            updated.append(task)
            continue
        updated.append(
            task.model_copy(
                update={"needs_operator": needs_operator, "operator_action": action}
            )
        )
    return tuple(updated)


def _context_worker_plan(
    *,
    engagement_id: str,
    agent_role: AgentRuntimeRole,
    current_phase: str,
    target_asset_ids: tuple[str, ...],
    host_run_id: str | None,
) -> tuple[AgentRuntimeWorkerDescriptor, ...]:
    if agent_role == "web_asset_intelligence":
        return (
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id("context_worker", "web", "surface", engagement_id),
                worker_kind="web_surface",
                agent_role="web_asset_intelligence",
                status="ready",
                owns_tools=True,
                owns_attack_tools=False,
                target_asset_ids=target_asset_ids,
                input_contract="approved assets + context pack + safe probe profile",
                output_contract="WebSurface + CandidateFinding + EvidenceReference",
                next_action="probe_web_surface_safely",
            ),
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id(
                    "context_worker", "web", "validation", engagement_id
                ),
                worker_kind="safe_validation",
                agent_role="web_asset_intelligence",
                status="planned",
                owns_tools=True,
                owns_attack_tools=False,
                target_asset_ids=target_asset_ids,
                input_contract="WebSurface + technology/WAF hints + safe templates",
                output_contract="candidate Web findings only",
                next_action="use_safe_templates_and_hand_off",
            ),
        )
    if agent_role == "host_pentest":
        return (
            AgentRuntimeWorkerDescriptor(
                worker_id=_task_id(
                    "context_worker", "host", host_run_id or "pending", engagement_id
                ),
                worker_kind="host_pentest",
                agent_role="host_pentest",
                status="ready",
                owns_tools=True,
                owns_attack_tools=True,
                target_asset_ids=target_asset_ids,
                host_run_id=host_run_id,
                input_contract="PentestHandoff + V2 context + native Tool Runtime catalog",
                output_contract="Unified Host checkpoint/evidence sync + proof-layer transitions",
                next_action="continue_evidence_driven_proof_loop",
            ),
        )
    return (
        AgentRuntimeWorkerDescriptor(
            worker_id=_task_id(
                "context_worker", "supervisor", current_phase, engagement_id
            ),
            worker_kind="supervisor",
            agent_role="supervisor",
            status="running",
            owns_tools=False,
            owns_attack_tools=False,
            target_asset_ids=target_asset_ids,
            input_contract="operator goal + flow state + runtime board",
            output_contract="task routing + user confirmations + handoff decisions",
            next_action="route_next_phase_ask_at_gates",
        ),
    )


def _runtime_warnings(
    *,
    tasks: tuple[AgentRuntimeTask, ...],
    workers: tuple[AgentRuntimeWorkerDescriptor, ...],
    context_window: AgentRuntimeContextWindow,
    flow: dict[str, Any],
) -> tuple[str, ...]:
    warnings: list[str] = []
    if context_window.overflow_state in {"compress", "blocked"}:
        warnings.append(
            f"context window is {context_window.overflow_state}; defer raw artifacts and load details on demand"
        )
    if any(task.status == "blocked" for task in tasks):
        warnings.append("one or more Agent runtime tasks are blocked")
    if any(task.lease is not None and task.lease.status == "expired" for task in tasks):
        warnings.append(
            "one or more Agent runtime leases expired; review retry/resume before assuming a worker is still progressing"
        )
    if any(
        worker.owns_attack_tools and worker.status == "running" for worker in workers
    ):
        warnings.append(
            "an attack-tool owning worker is running; keep high-risk target-facing actions serial"
        )
    warnings.extend(str(item) for item in flow.get("blockers") or ())
    return tuple(_dedupe(warnings))


def _runtime_lifecycle_violations(
    *,
    tasks: tuple[AgentRuntimeTask, ...],
    sessions: tuple[AgentRuntimeSession, ...],
    current_task_id: str,
) -> tuple[str, ...]:
    """Expose cross-projection contradictions before they become UI bugs."""

    violations: list[str] = []
    by_id = {task.task_id: task for task in tasks}
    current = by_id.get(current_task_id)
    if current is not None and not current.operator_visible:
        violations.append("current_task_is_not_operator_visible")
    if any(
        session.session_kind == "maintenance" and session.operator_visible
        for session in sessions
    ):
        violations.append("maintenance_session_is_operator_visible")
    if any(
        task.execution_class == "maintenance" and task.operator_visible
        for task in tasks
    ):
        violations.append("maintenance_task_is_operator_visible")
    has_target = any(
        task.host_run_id and task.agent_role == "host_pentest" for task in tasks
    )
    stale_recon_active = any(
        task.agent_role == "web_asset_intelligence"
        and task.status in {"running", "ready", "waiting_user", "waiting_agent"}
        for task in tasks
    )
    if has_target and stale_recon_active:
        violations.append("recon_task_active_after_target_handoff")
    active_by_lane: dict[str, list[str]] = {}
    for task in tasks:
        if (
            not task.operator_visible
            or task.execution_class != "product"
            or task.status not in {"running", "ready", "waiting_user", "waiting_agent"}
        ):
            continue
        lane = task.host_run_id or task.session_id or task.task_id
        active_by_lane.setdefault(lane, []).append(task.task_id)
    if any(len(ids) > 1 for ids in active_by_lane.values()):
        violations.append("multiple_active_product_tasks_in_one_lane")
    return tuple(violations)


def _runtime_recommended_actions(
    *,
    tasks: tuple[AgentRuntimeTask, ...],
    workers: tuple[AgentRuntimeWorkerDescriptor, ...],
    context_window: AgentRuntimeContextWindow,
    flow: dict[str, Any],
) -> tuple[str, ...]:
    actions = [
        *(str(item) for item in flow.get("recommended_actions") or ()),
        *(
            task.next_action
            for task in tasks
            if task.status in {"ready", "waiting_user", "blocked"} and task.next_action
        ),
    ]
    if context_window.overflow_state in {"watch", "compress", "blocked"}:
        actions.append(_DEFER_RAW_CONTEXT_NEXT_ACTION)
    if any(
        worker.worker_kind == "host_pentest" and worker.status == "ready"
        for worker in workers
    ):
        actions.append(_REVIEW_HOST_HANDOFF_NEXT_ACTION)
    if any(task.lease is not None and task.lease.status == "expired" for task in tasks):
        actions.append(_CREATE_RETRY_BRANCH_NEXT_ACTION)
    return tuple(_dedupe(actions)[:12])


def _current_task_id(tasks: tuple[AgentRuntimeTask, ...], current_phase: str) -> str:
    public_tasks = tuple(task for task in tasks if task.operator_visible) or tasks
    # Once a target session exists, Stage 1 is historical.  A stale ready Recon
    # projection must never become the current task after handoff, even when the
    # target session is terminal or budget-exhausted.
    target_tasks = tuple(
        task
        for task in public_tasks
        if task.host_run_id and task.agent_role == "host_pentest"
    )
    if target_tasks:
        active_targets = [
            task
            for task in target_tasks
            if task.status in {"running", "ready", "waiting_user", "waiting_agent"}
        ]
        if active_targets:
            return sorted(
                active_targets,
                key=lambda task: (-task.priority, task.created_at, task.task_id),
            )[0].task_id
        return sorted(
            target_tasks,
            key=lambda task: (task.updated_at, task.created_at, task.task_id),
            reverse=True,
        )[0].task_id
    active = [
        task
        for task in public_tasks
        if task.status in {"running", "ready", "waiting_user", "waiting_agent"}
    ]
    if active:
        return sorted(
            active, key=lambda task: (-task.priority, task.created_at, task.task_id)
        )[0].task_id
    product = (
        tuple(
            task
            for task in public_tasks
            if str((task.metadata or {}).get("source") or "") != "derived_projection"
        )
        or public_tasks
    )
    return (
        product[0].task_id
        if product
        else _task_id("derived", "supervisor", current_phase, "none")
    )


def _annotate_task_lifecycle(task: AgentRuntimeTask) -> AgentRuntimeTask:
    metadata = task.metadata if isinstance(task.metadata, Mapping) else {}
    if str(metadata.get("source") or "") == "derived_projection" or str(
        task.task_id or ""
    ).startswith(("derived.", "projection.")):
        execution_class = "derived"
    elif str(task.worker_kind or "") == "report_writer" or bool(
        metadata.get("report_writer")
    ):
        execution_class = "maintenance"
    elif (
        str(task.agent_role or "") in _PRODUCT_AGENT_ROLES
        or str(task.worker_kind or "") in _PRODUCT_WORKER_KINDS
    ):
        execution_class = "product"
    else:
        execution_class = "support"
    visible = execution_class in {"product", "support"} and str(
        task.agent_role or ""
    ) not in {"report_writer", "subagent"}
    return task.model_copy(
        update={
            "execution_class": execution_class,
            "operator_visible": visible,
        }
    )


def _asset_status_pairs(assets: tuple[Any, ...]) -> tuple[tuple[str, str], ...]:
    rows: list[tuple[str, str]] = []
    for asset in assets:
        asset_id = str(_field(asset, "asset_id") or "")
        status = _field(asset, "status")
        status_value = str(getattr(status, "value", status) or "")
        if asset_id:
            rows.append((asset_id, status_value))
    return tuple(rows)


def _asset_status(asset: Any) -> str:
    status = _field(asset, "status")
    return str(getattr(status, "value", status) or "")


def _asset_type(asset: Any) -> str:
    asset_type = _field(asset, "asset_type")
    return str(getattr(asset_type, "value", asset_type) or "")


def _handoff_asset_ids(run: Any) -> tuple[str, ...]:
    handoff = _field(run, "handoff", {})
    target = _field(handoff, "target", {})
    asset_id = str(_field(target, "asset_id") or "")
    return (asset_id,) if asset_id else ()


def _host_worker_status(
    run: Any,
    *,
    superseded: bool = False,
) -> AgentRuntimeTaskStatus:
    if superseded:
        return "cancelled"
    status = str(
        getattr(_field(run, "status"), "value", _field(run, "status", "")) or ""
    )
    if status == "prepared":
        return "ready"
    if status == "running":
        return "running"
    if status == "succeeded":
        return "completed"
    if status in {"failed", "cancelled"}:
        return "deferred"
    return "planned"


def _host_worker_next_action(run: Any) -> str:
    """The next step for a Host-run-backed task, as a code the console phrases.

    The run id travels after a colon -- the same shape the flow's blockers already use
    (`snapshot_check_failed:reason`) -- so the console can name the run itself instead of the
    platform narrating it in English (ledger C.150 domain D1).
    """

    status = str(
        getattr(_field(run, "status"), "value", _field(run, "status", "")) or ""
    )
    run_id = str(_field(run, "run_id") or "")
    if status == "prepared":
        return f"keep_scheduled_host_mission:{run_id}"
    if status == "running":
        return f"monitor_host_run:{run_id}"
    if status == "succeeded":
        return f"sync_host_run_evidence:{run_id}"
    if status in {"failed", "cancelled"}:
        return f"inspect_host_run_recovery:{run_id}"
    return f"prepare_host_run:{run_id}"


def _agent_role(value: str) -> AgentRuntimeRole:
    if value == "subagent":
        return "subagent"
    if value in {
        "web_asset_intelligence",
        "host_pentest",
        "knowledge",
        "skill_distiller",
        "skill_reviewer",
        "evidence_judge",
    }:
        return value  # type: ignore[return-value]
    return "supervisor"


def _worker_kind_for_role(
    role: AgentRuntimeRole, *, current_phase: str
) -> AgentRuntimeWorkerKind:
    if role == "web_asset_intelligence":
        if current_phase in {"asset_discovery", "scope_confirmation", "asset_review"}:
            return "passive_recon"
        return "web_surface"
    role_kinds: dict[str, AgentRuntimeWorkerKind] = {
        "subagent": "subagent",
        "host_pentest": "host_pentest",
        "knowledge": "knowledge_retriever",
        "skill_distiller": "skill_distiller",
        "skill_reviewer": "skill_reviewer",
        "evidence_judge": "evidence_judge",
    }
    return role_kinds.get(role, "supervisor")


def _worker_priority(
    worker_kind: AgentRuntimeWorkerKind, *, status: AgentRuntimeTaskStatus
) -> int:
    base = {
        "supervisor": 100,
        "dns_ownership": 92,
        "web_surface": 88,
        "safe_validation": 82,
        "host_pentest": 86,
        "passive_recon": 78,
        "evidence_judge": 76,
        "knowledge_retriever": 72,
        "skill_loader": 70,
        "skill_distiller": 68,
        "skill_reviewer": 67,
        "technology_waf": 66,
    }.get(worker_kind, 50)
    if status in {"ready", "running", "waiting_user", "waiting_agent"}:
        return base
    if status in {"completed", "cancelled"}:
        return max(10, base - 45)
    return max(20, base - 25)


def _task_id(*parts: Any) -> str:
    raw = ".".join(_safe_part(str(part)) for part in parts if str(part or "").strip())
    if len(raw) <= 150:
        return raw
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]
    return f"{raw[:139]}.{digest}"


def _stable_identity_digest(*parts: Any) -> str:
    """Short digest over a task's *identity*, stable across materializations."""

    payload = "\u0000".join(str(part or "") for part in parts)
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()[:8]


def _fork_session_id(
    source_session_id: str,
    *,
    engagement_id: str,
    role: str,
    host_run_id: str | None,
    branch_id: str,
) -> str:
    """Fork identity without compounding the parent's complete history."""

    suffix = f":fork:{str(branch_id or '')[-16:]}"
    source = str(source_session_id or "").strip()
    if source and len(source) + len(suffix) <= 180:
        return source + suffix
    # The complete parent session remains in metadata. Repeating it in every
    # descendant ID made the second fork exceed the 180-character contract.
    core = (
        f"session.{_safe_part(str(engagement_id or ''))[:60]}."
        f"{_safe_part(str(role or 'agent'))[:20]}."
        f"{_safe_part(str(host_run_id or 'branch'))[:64]}"
    )
    allowed = 180 - len(suffix)
    if len(core) > allowed:
        digest = hashlib.sha1(core.encode("utf-8")).hexdigest()[:10]
        core = f"{core[: allowed - len(digest) - 1]}.{digest}"
    return core + suffix


def _safe_part(value: str) -> str:
    cleaned = "".join(
        char if char.isalnum() or char in {"-", "_", "."} else "_"
        for char in value.strip()
    )
    return cleaned[:80] or "x"


def _title(value: str) -> str:
    return " ".join(
        part.capitalize() for part in str(value).replace("-", "_").split("_") if part
    )
