from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from netsec_v2_contracts import (
    AgentActionCandidate,
    AgentActionCandidateStatus,
    AgentActionRisk,
    AgentEvent,
    HostRunRecord,
    HostRunStatus,
)

from .recovery import HostRunRecoveryResponse
from .store import ControlPlaneStore
from .agent_runtime import AgentRuntimeTask
from .mission_identity import graph_run_id_for, host_mission_id

AGENT_ACTION_CANDIDATES_CREATED_EVENT = "agent_action.candidates_created"
AGENT_ACTION_DECISION_EVENTS = {
    "agent_action.approved",
    "agent_action.rejected",
    "agent_action.completed",
}
_RUNTIME_ACTIONABLE_REPORT_STATUSES = {"waiting_user", "blocked", "deferred", "failed"}
_WEB_SAFE_RUNTIME_WORKERS = {"passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation"}

# Host model-contract failures (missing structured refs, evidence gaps,
# malformed output) are self-healable with bounded retries: the daemon
# already terminates retry chains after the attempt cap. Only genuinely
# safety-relevant host categories (scope, operator gate, environment,
# provider, quota) wait for a human; otherwise every benchmark run would
# stall on an awaiting_user action.
_SELF_HEALABLE_HOST_CATEGORIES = frozenset(
    {
        "knowledge_skill",
        "evidence_gap",
        "output_contract",
        "runtime_retry",
    }
)
_HOST_RUNTIME_WORKERS = {"host_pentest"}
# Stage-1 workers can self-heal these categories: the platform requeues the
# same task with bounded attempts and only then exposes a retry candidate.
# Categories that need real operator authority (scope, provider, quota,
# environment/sudo, gates) keep the human boundary.
_SELF_HEALABLE_WEB_CATEGORIES = frozenset(
    {"output_contract", "knowledge_skill", "evidence_gap", "runtime_retry"}
)
MAX_RUNTIME_AUTO_RETRIES = 2
_KNOWN_TOOL_NAMES = (
    "amass",
    "subfinder",
    "dnsx",
    "httpx",
    "tlsx",
    "wafw00f",
    "cdncheck",
    "katana",
    "nuclei",
    "naabu",
    "nmap",
    "metasploit",
    "msfconsole",
    "msfrpcd",
    "smbclient",
    "crackmapexec",
    "netexec",
)


def collect_agent_action_candidates(events: tuple[AgentEvent, ...]) -> tuple[AgentActionCandidate, ...]:
    candidates: dict[str, AgentActionCandidate] = {}
    for event in events:
        if event.event_type == AGENT_ACTION_CANDIDATES_CREATED_EVENT:
            for raw_candidate in _list_of_dicts(event.payload.get("candidates")):
                try:
                    candidate = AgentActionCandidate.model_validate(raw_candidate)
                except ValueError:
                    continue
                candidates[candidate.action_id] = candidate
            continue
        if event.event_type in AGENT_ACTION_DECISION_EVENTS:
            raw_candidate = event.payload.get("candidate")
            if not isinstance(raw_candidate, dict):
                continue
            try:
                candidate = AgentActionCandidate.model_validate(raw_candidate)
            except ValueError:
                continue
            candidates[candidate.action_id] = candidate
    return tuple(sorted(candidates.values(), key=lambda item: (item.created_at, item.action_id), reverse=True))


def append_host_run_action_candidates(
    store: ControlPlaneStore,
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    actor: str,
    recovery: HostRunRecoveryResponse | None = None,
    evidence_sync_event: AgentEvent | None = None,
) -> AgentEvent | None:
    """Append Host Pentest recovery/sync actions as first-class Agent Action candidates.

    Host actions are intentionally not marked as platform auto-retryable. They may lead
    back into the unified V2 Host proof-loop where PoC/RCE gates can appear, so the
    platform exposes operator-ready next steps while preserving the Human Gate boundary.
    """

    existing = {candidate.action_id for candidate in collect_agent_action_candidates(store.list_events(engagement_id))}
    candidates = [
        candidate
        for candidate in _build_host_run_action_candidates(
            engagement_id,
            host_run,
            recovery=recovery,
            evidence_sync_event=evidence_sync_event,
        )
        if candidate.action_id not in existing
    ]
    if not candidates:
        return None
    return store.append_event(
        engagement_id,
        event_type=AGENT_ACTION_CANDIDATES_CREATED_EVENT,
        actor=actor,
        run_id=host_run.run_id,
        mission_id=host_run.mission_id,
        conversation_id=host_run.conversation_id,
        graph_run_id=host_run.graph_run_id,
        payload={
            "schema_version": "netsec.agent_action_candidates/1",
            "source": "host_run_recovery",
            "source_run_id": host_run.run_id,
            "host_run_status": host_run.status.value,
            "evidence_sync_event_type": evidence_sync_event.event_type if evidence_sync_event else None,
            "candidate_ids": [candidate.action_id for candidate in candidates],
            "candidates": [candidate.model_dump(mode="json") for candidate in candidates],
        },
    )


def append_runtime_worker_report_action_candidates(
    store: ControlPlaneStore,
    engagement_id: str,
    task: AgentRuntimeTask,
    report_event: AgentEvent,
    *,
    actor: str,
) -> AgentEvent | None:
    """Turn actionable worker reports into operator-visible Agent Actions.

    Runtime tasks are the platform-level orchestration boundary. A worker report
    records what happened; an AgentActionCandidate records how the operator or
    supervisor can safely unblock the next attempt. The two stay separate so
    replay, audit, checkpoint recovery and UI decisions can evolve independently.
    """

    candidate = _runtime_worker_report_action_candidate(store, engagement_id, task, report_event)
    if candidate is None:
        return None
    existing = {item.action_id for item in collect_agent_action_candidates(store.list_events(engagement_id))}
    if candidate.action_id in existing:
        return None
    # Platform self-heal: for auto-retry-eligible categories with remaining
    # retry budget, requeue the same task and do NOT create a human repair
    # card.  Output-contract retries are already requeued by the worker-report
    # endpoint (status ready + correction message), so only avoid the card.
    if candidate.auto_retry_eligible and candidate.retry_after_action:
        category = str(
            candidate.suggested_profile_updates.get("runtime.blocker_category") or ""
        )
        if category == "output_contract":
            # The worker-report endpoint owns output-contract retries and its
            # bounded budget; it requeues while budget remains and leaves the
            # task deferred when exhausted.  Never override that boundary here.
            return None
        else:
            used_retries = int(task.metadata.get("auto_retry_count") or 0)
            if used_retries < MAX_RUNTIME_AUTO_RETRIES:
                return store.append_event(
                    engagement_id,
                    event_type="agent_runtime.task_updated",
                    actor=actor,
                    run_id=task.host_run_id,
                    mission_id=task.mission_id or None,
                    conversation_id=task.conversation_id or task.session_id or None,
                    graph_run_id=task.graph_run_id or None,
                    payload={
                        "task_id": task.task_id,
                        "update": {
                            "status": "ready",
                            "next_action": (
                                f"Platform auto-retry {used_retries + 1}/"
                                f"{MAX_RUNTIME_AUTO_RETRIES} after {category}; "
                                "correct the approach from the recorded failure "
                                "attribution and continue the same task."
                            ),
                            "blockers": [],
                            "evidence_refs": list(task.evidence_refs),
                            "summary": (
                                f"Auto-retry {used_retries + 1}/{MAX_RUNTIME_AUTO_RETRIES} "
                                f"after {category}: {candidate.operator_action}"
                            ),
                            "metadata": {
                                "auto_retry_count": used_retries + 1,
                                "auto_continue_reason": "platform_auto_retry",
                                "auto_retry_category": category,
                                "auto_retry_last_report_id": str(
                                    report_event.payload.get("report_id") or ""
                                ),
                                "auto_retry_last_summary": str(
                                    report_event.payload.get("summary") or ""
                                )[:800],
                                "agent_wait_state": "active",
                                "agent_pending_messages": 0,
                                "agent_inbox_messages": [],
                            },
                        },
                    },
                )
    report_id = str(report_event.payload.get("report_id") or "")
    return store.append_event(
        engagement_id,
        event_type=AGENT_ACTION_CANDIDATES_CREATED_EVENT,
        actor=actor,
        run_id=task.host_run_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or task.session_id or None,
        graph_run_id=task.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_action_candidates/1",
            "source": "runtime_worker_report",
            "source_report_id": report_id,
            "source_task_id": task.task_id,
            "source_run_id": task.host_run_id,
            "agent_role": task.agent_role,
            "worker_kind": task.worker_kind,
            "worker_report_status": str(report_event.payload.get("status") or task.status),
            "candidate_ids": [candidate.action_id],
            "candidates": [candidate.model_dump(mode="json")],
        },
    )


def _build_host_run_action_candidates(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None,
    evidence_sync_event: AgentEvent | None,
) -> tuple[AgentActionCandidate, ...]:
    candidates: list[AgentActionCandidate] = []
    if evidence_sync_event is not None and evidence_sync_event.event_type in {
        "host_run.evidence_sync_failed",
        "host_run.evidence_sync_skipped",
    }:
        candidates.append(
            _host_evidence_sync_candidate(
                engagement_id,
                host_run,
                evidence_sync_event=evidence_sync_event,
            )
        )

    if host_run.status in {HostRunStatus.FAILED, HostRunStatus.CANCELLED}:
        if _recovery_has_resume_checkpoint(recovery):
            candidates.append(_host_resume_candidate(engagement_id, host_run, recovery=recovery))
        else:
            candidates.append(_host_recovery_inspection_candidate(engagement_id, host_run, recovery=recovery))
    return tuple(candidates)


def _runtime_worker_report_action_candidate(
    store: ControlPlaneStore,
    engagement_id: str,
    task: AgentRuntimeTask,
    report_event: AgentEvent,
) -> AgentActionCandidate | None:
    status = str(report_event.payload.get("status") or task.status)
    blockers = _string_tuple(report_event.payload.get("blockers")) or task.blockers
    metadata = _dict_value(report_event.payload.get("metadata"))
    failure_attribution = _dict_value(metadata.get("failure_attribution"))
    failure_category = str(
        metadata.get("failure_category")
        or metadata.get("blocker_category")
        or failure_attribution.get("category")
        or ""
    ).strip().lower()
    # Operator pause and worker stop are deliberate, non-failure boundaries.
    # They must never turn into a "needs your confirmation" repair gate; the
    # conversation Continue action resumes the session directly.
    if failure_category in {"operator_pause", "worker_stop"}:
        return None
    # The explicit Host startup gate is represented by an ActionRequest.  A
    # worker heartbeat that records "waiting_user" while that gate is pending
    # must not create a second, failure-style repair candidate; doing so makes
    # an expected approval look like a broken Host runtime in the right rail.
    if status == "waiting_user" and (
        _truthy(metadata.get("requires_explicit_host_runtime_start"))
        or "host_runtime_start_required" in blockers
    ):
        return None
    if status == "completed" and not blockers and not _truthy(metadata.get("create_agent_action")):
        return None
    if status not in _RUNTIME_ACTIONABLE_REPORT_STATUSES and not blockers and not _truthy(
        metadata.get("create_agent_action")
    ):
        return None

    category = _runtime_blocker_category(task, report_event, blockers, metadata)
    action_type = _runtime_action_type(task, category)
    retry_after_action = _runtime_retry_after_action(task, category, metadata)
    requires_user_confirmation = _runtime_requires_user_confirmation(task, category, status, metadata)
    auto_retry_eligible = _runtime_auto_retry_eligible(task, category, metadata, requires_user_confirmation, retry_after_action)
    candidate_status = _runtime_candidate_status(
        task,
        status=status,
        requires_user_confirmation=requires_user_confirmation,
        auto_retry_eligible=auto_retry_eligible,
        retry_after_action=retry_after_action,
    )
    if candidate_status is not AgentActionCandidateStatus.READY_FOR_RETRY:
        auto_retry_eligible = False

    signature = _runtime_report_signature(task, category, status, blockers, metadata)
    report_id = str(report_event.payload.get("report_id") or "")
    action_id = _agent_action_candidate_id(engagement_id, task.task_id, f"runtime_worker_report:{category}", signature)
    tool_names = _runtime_tool_names(task, report_event, blockers, metadata)
    targets = _runtime_target_labels(store, engagement_id, task)
    suggested_profile_updates = {
        "runtime.task_id": task.task_id,
        "runtime.worker_kind": task.worker_kind,
        "runtime.agent_role": task.agent_role,
        "runtime.status": status,
        "runtime.report_id": report_id,
        "runtime.blocker_category": category,
        "runtime.retry_mode": "retry" if retry_after_action else "operator_review",
    }
    suggested_profile_updates.update(_dict_value(metadata.get("suggested_profile_updates")))
    summary = str(report_event.payload.get("summary") or "")
    next_action = str(report_event.payload.get("next_action") or task.next_action or "")
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or task.session_id or None,
        graph_run_id=task.graph_run_id or None,
        agent_role=task.agent_role,
        source_run_id=task.host_run_id or None,
        source_plan_id=f"runtime-task:{task.task_id}",
        source_action_id=signature,
        action_type=action_type,
        title=_runtime_action_title(task, category),
        status=candidate_status,
        risk=_runtime_action_risk(task, category),
        requires_user_confirmation=requires_user_confirmation,
        auto_retry_eligible=auto_retry_eligible,
        retry_after_action=retry_after_action,
        affected_asset_ids=task.target_asset_ids,
        affected_targets=targets,
        tool_names=tool_names,
        operator_action=_runtime_operator_action(task, category, blockers, next_action),
        agent_instruction=_runtime_agent_instruction(task, category, retry_after_action),
        suggested_profile_updates=suggested_profile_updates,
        suggested_readiness_checks=_runtime_readiness_checks(task, category, tool_names),
        safety_notes=_runtime_safety_notes(status, summary, blockers, next_action, report_id),
    )


def _runtime_blocker_category(
    task: AgentRuntimeTask,
    report_event: AgentEvent,
    blockers: tuple[str, ...],
    metadata: dict[str, Any],
) -> str:
    failure_attribution = _dict_value(metadata.get("failure_attribution"))
    explicit = str(
        metadata.get("blocker_category")
        or metadata.get("failure_category")
        or failure_attribution.get("category")
        or ""
    ).strip().lower()
    if explicit:
        normalized = _normalize_runtime_category(explicit)
        if normalized != "runtime_error":
            return normalized
        error_type = str(failure_attribution.get("error_type") or "").strip().lower()
        error_text = str(failure_attribution.get("error") or "").strip().lower()
        if error_type in {"filenotfounderror", "modulenotfounderror", "importerror"} or any(
            term in error_text for term in ("no such file", "not found", "cannot import", "missing")
        ):
            return "local_environment"
        return "runtime_retry"
    if task.agent_role == "host_pentest" or task.worker_kind in _HOST_RUNTIME_WORKERS:
        return "host_runtime"
    text = " ".join(
        (
            task.title,
            task.objective,
            str(report_event.payload.get("status") or ""),
            str(report_event.payload.get("summary") or ""),
            str(report_event.payload.get("next_action") or ""),
            " ".join(blockers),
        )
    ).lower()
    # Classify concrete runtime failures before looking at task objectives. A
    # Web task normally mentions scope/WAF/CDN even when the actual blocker is
    # a missing config file, dependency or executable.
    if any(term in text for term in ("not found", "missing", "no such file", "exit 127", "dependency", "install", "binary", "path", "metasploit", "msfrpc", "kali", "docker")):
        return "local_environment"
    if any(term in text for term in ("approval", "human", "operator", "user confirmation", "gate", "waiting user")):
        return "operator_gate"
    if any(
        term in text
        for term in (
            "contract rejected",
            "output contract",
            "structured output",
            "web_output_contract_rejected",
            "required_top_level_keys",
            "response contract",
        )
    ):
        return "output_contract"
    if any(term in text for term in ("api key", "apikey", "credential", "provider", "deepseek", "openai", "ollama", "model", "token budget", "rate limit", "llm")):
        return "model_provider"
    if any(term in text for term in ("quota", "capacity", "budget", "limit exceeded", "rate cap", "too many")):
        return "quota_capacity"
    if any(term in text for term in ("knowledge", "rag", "embedding", "pgvector", "skill", "playbook", "retrieval")):
        return "knowledge_skill"
    if any(term in text for term in ("evidence", "citation", "proof", "callback", "readback", "session", "command primitive", "attempted", "candidate", "success level")):
        return "evidence_gap"
    if any(term in text for term in ("out of scope", "scope drift", "scope policy", "denylist", "ownership", "shared ip", "third-party", "third party", "saas boundary")):
        return "scope_policy"
    return "runtime_retry"


def _normalize_runtime_category(value: str) -> str:
    if value in {
        "web_output_contract_rejected",
        "output_contract_rejected",
        "structured_output_invalid",
        "contract_rejected",
        "output_contract",
        "structured_output",
    }:
        return "output_contract"
    if value in {"missing_tool", "local", "local_env", "dependency", "tooling", "environment"}:
        return "local_environment"
    if value in {"quota", "budget", "capacity", "rate_limit"}:
        return "quota_capacity"
    if value in {"scope", "policy", "ownership", "boundary"}:
        return "scope_policy"
    if value in {"human_gate", "approval", "operator", "user"}:
        return "operator_gate"
    if value in {"provider", "llm", "model", "credential", "api_key"}:
        return "model_provider"
    if value in {"rag", "knowledge", "skill", "playbook"}:
        return "knowledge_skill"
    if value in {"evidence", "proof", "citation", "evidence_gap", "evidence_judge"}:
        return "evidence_gap"
    if value in {"host", "host_runtime", "v1"}:
        return "host_runtime"
    if value in {"agent_worker_runtime_error", "runtime_error", "worker_runtime_error"}:
        return "runtime_error"
    return value.replace("-", "_")


def _runtime_action_type(task: AgentRuntimeTask, category: str) -> str:
    if task.agent_role == "host_pentest" or category == "host_runtime":
        return "inspect_host_runtime"
    return {
        "local_environment": "repair_runtime_environment",
        "model_provider": "repair_model_provider",
        "quota_capacity": "adjust_runtime_quota",
        "scope_policy": "review_scope_or_policy",
        "operator_gate": "review_operator_gate",
        "knowledge_skill": "repair_knowledge_or_skill_context",
        "evidence_gap": "collect_or_review_evidence",
        "output_contract": "retry_runtime_task",
    }.get(category, "retry_runtime_task")


def _runtime_retry_after_action(task: AgentRuntimeTask, category: str, metadata: dict[str, Any]) -> bool:
    explicit = metadata.get("retry_after_action")
    if explicit is not None:
        return _truthy(explicit)
    if task.agent_role == "host_pentest" or task.worker_kind in _HOST_RUNTIME_WORKERS or category == "host_runtime":
        return category in _SELF_HEALABLE_HOST_CATEGORIES
    return category not in {"scope_policy", "operator_gate"}


def _runtime_requires_user_confirmation(
    task: AgentRuntimeTask,
    category: str,
    status: str,
    metadata: dict[str, Any],
) -> bool:
    explicit = metadata.get("requires_user_confirmation")
    if explicit is not None:
        return _truthy(explicit)
    if task.agent_role == "host_pentest" or task.worker_kind in _HOST_RUNTIME_WORKERS or category == "host_runtime":
        if status == "waiting_user":
            return True
        return category not in _SELF_HEALABLE_HOST_CATEGORIES
    if task.agent_role == "web_asset_intelligence" and task.worker_kind in _WEB_SAFE_RUNTIME_WORKERS:
        # LLM/output/evidence problems on Stage-1 workers are self-healable:
        # the platform requeues with bounded attempts and only surfaces a
        # retry candidate after the budget is exhausted.
        if status == "waiting_user":
            return True
        return category in {
            "local_environment",
            "model_provider",
            "quota_capacity",
            "scope_policy",
            "operator_gate",
        }
    return status == "waiting_user" or category in {
        "local_environment",
        "model_provider",
        "quota_capacity",
        "scope_policy",
        "operator_gate",
        "knowledge_skill",
        "evidence_gap",
    }


def _runtime_auto_retry_eligible(
    task: AgentRuntimeTask,
    category: str,
    metadata: dict[str, Any],
    requires_user_confirmation: bool,
    retry_after_action: bool,
) -> bool:
    explicit = metadata.get("auto_retry_eligible")
    if explicit is not None:
        return _truthy(explicit) and not requires_user_confirmation and retry_after_action
    if not requires_user_confirmation and retry_after_action:
        if (task.agent_role == "host_pentest" or task.worker_kind in _HOST_RUNTIME_WORKERS) and category in _SELF_HEALABLE_HOST_CATEGORIES:
            return True
        if task.agent_role == "web_asset_intelligence" and task.worker_kind in _WEB_SAFE_RUNTIME_WORKERS and category in _SELF_HEALABLE_WEB_CATEGORIES:
            return True
    return False


def _runtime_candidate_status(
    task: AgentRuntimeTask,
    *,
    status: str,
    requires_user_confirmation: bool,
    auto_retry_eligible: bool,
    retry_after_action: bool,
) -> AgentActionCandidateStatus:
    if requires_user_confirmation:
        return AgentActionCandidateStatus.AWAITING_USER
    if auto_retry_eligible and retry_after_action:
        return AgentActionCandidateStatus.READY_FOR_RETRY
    if (
        task.agent_role == "web_asset_intelligence"
        and task.worker_kind in _WEB_SAFE_RUNTIME_WORKERS
        and status in {"failed", "blocked", "deferred"}
        and retry_after_action
    ):
        return AgentActionCandidateStatus.READY_FOR_RETRY
    return AgentActionCandidateStatus.PROPOSED


def _runtime_action_risk(task: AgentRuntimeTask, category: str) -> AgentActionRisk:
    if task.agent_role == "host_pentest" or task.worker_kind in _HOST_RUNTIME_WORKERS or category == "host_runtime":
        return AgentActionRisk.HIGH_RISK_GATE
    if category in {"scope_policy", "operator_gate", "quota_capacity"}:
        return AgentActionRisk.POLICY_REVIEW
    if category == "evidence_gap":
        return AgentActionRisk.STAGE1_SAFE_PROFILE if task.agent_role == "web_asset_intelligence" else AgentActionRisk.HIGH_RISK_GATE
    if category in {"runtime_retry", "output_contract", "knowledge_skill"} and task.agent_role == "web_asset_intelligence":
        return AgentActionRisk.STAGE1_SAFE_PROFILE
    return AgentActionRisk.LOCAL_ENVIRONMENT


def _runtime_action_title(task: AgentRuntimeTask, category: str) -> str:
    worker = task.worker_kind.replace("_", " ")
    return {
        "host_runtime": f"Inspect Host Pentest runtime blocker for {worker}",
        "local_environment": f"Repair runtime environment for {worker}",
        "model_provider": f"Repair model/provider route for {worker}",
        "quota_capacity": f"Review runtime quota or capacity for {worker}",
        "scope_policy": f"Review scope or policy gate for {worker}",
        "operator_gate": f"Resolve operator gate for {worker}",
        "knowledge_skill": f"Repair Knowledge/Skill context for {worker}",
        "evidence_gap": f"Collect or review evidence for {worker}",
        "output_contract": f"Retry corrected output contract for {worker}",
        "runtime_retry": f"Retry or fork runtime task for {worker}",
    }.get(category, f"Review runtime blocker for {worker}")


def _runtime_operator_action(
    task: AgentRuntimeTask,
    category: str,
    blockers: tuple[str, ...],
    next_action: str,
) -> str:
    blocker_text = "; ".join(blockers[:3]) if blockers else "no explicit blocker text was provided"
    prefix = {
        "host_runtime": "Open Host run/recovery details and decide whether to prepare resume, inspect tools, or create a new approved Host run.",
        "local_environment": "Repair or configure the local Kali/tool/runtime dependency, then approve this action before retrying the runtime task.",
        "model_provider": "Repair model provider, API key, route or token budget settings in Web configuration, then approve retry.",
        "quota_capacity": "Review active quotas, scheduler capacity, time window and rate limits before allowing another attempt.",
        "scope_policy": "Review asset ownership, scope snapshot, CDN/WAF/shared-IP handling and policy outcome before continuing.",
        "operator_gate": "Make the requested operator decision and record it before the agent proceeds.",
        "knowledge_skill": "Update or reload Knowledge/Skill sources, rebuild retrieval if needed, then approve retry.",
        "evidence_gap": "Open Evidence Explorer and the worker report, collect missing target-bound proof or downgrade the claim before retrying.",
        "output_contract": "The platform already auto-corrected the worker output contract with bounded retries; review the last rejection reason and retry the same task.",
        "runtime_retry": "Retry the same runtime task or fork a new task from the Runtime Board after reviewing the report.",
    }.get(category, "Review the runtime report and choose retry, fork, or manual completion.")
    suffix = f" Worker reported: {blocker_text}."
    if next_action:
        suffix += f" Suggested next action: {next_action}"
    return prefix + suffix


def _runtime_agent_instruction(task: AgentRuntimeTask, category: str, retry_after_action: bool) -> str:
    base = (
        f"Task {task.task_id} ({task.worker_kind}) is blocked by {category}. "
        "Re-read the worker report, current Agent Context Pack, approved scope snapshot and evidence refs before proposing a next tool call. "
        "Keep any retry bound to the same task/asset/host-run unless the operator explicitly forks or approves scope changes."
    )
    if retry_after_action:
        return base + " After the operator completes the repair/approval, use the runtime retry/fork path rather than inventing a parallel state transition."
    return base + " Treat this as an operator decision point, not an automatic retry trigger."


def _runtime_readiness_checks(
    task: AgentRuntimeTask,
    category: str,
    tool_names: tuple[str, ...],
) -> tuple[str, ...]:
    checks = {
        "host_runtime": ("host_recovery", "scope_guard", "policy_engine", "metasploit_rpc", "kali_tools"),
        "local_environment": ("kali_tools", "runtime_paths", "docker_sandbox"),
        "model_provider": ("model_provider", "api_key", "token_budget", "fallback_route"),
        "quota_capacity": ("active_quotas", "scheduler_capacity", "time_window", "rate_limits"),
        "scope_policy": ("scope_snapshot", "asset_ownership", "cdn_waf_shared_ip", "denylist"),
        "operator_gate": ("human_gate", "audit_decision", "checkpoint_or_branch"),
        "knowledge_skill": ("knowledge_catalog", "embedding_index", "skill_registry", "retrieval_citations"),
        "evidence_gap": ("evidence_refs", "target_binding", "proof_level", "evidence_judge"),
        "runtime_retry": ("agent_runtime_task", "lease_state", "context_fingerprint"),
    }.get(category, ("agent_runtime_task",))
    tool_checks = tuple(f"tool:{name}" for name in tool_names)
    return tuple(_dedupe_preserve_order((*checks, *tool_checks, f"worker:{task.worker_kind}")))


def _runtime_safety_notes(
    status: str,
    summary: str,
    blockers: tuple[str, ...],
    next_action: str,
    report_id: str,
) -> tuple[str, ...]:
    notes = [
        "Generated from a structured runtime worker report; the report remains the source fact and this action is the reviewable next-step projection.",
        f"Worker report status: {status}.",
    ]
    if report_id:
        notes.append(f"Source worker report: {report_id}.")
    if summary:
        notes.append(f"Summary: {summary}")
    if blockers:
        notes.append("Blockers: " + "; ".join(blockers[:5]))
    if next_action:
        notes.append(f"Worker next_action: {next_action}")
    return tuple(notes)


def _runtime_tool_names(
    task: AgentRuntimeTask,
    report_event: AgentEvent,
    blockers: tuple[str, ...],
    metadata: dict[str, Any],
) -> tuple[str, ...]:
    names = list(_string_tuple(metadata.get("tool_names")))
    if not names:
        text = " ".join(
            (
                task.title,
                task.objective,
                str(report_event.payload.get("summary") or ""),
                str(report_event.payload.get("next_action") or ""),
                " ".join(blockers),
            )
        ).lower()
        names.extend(tool for tool in _KNOWN_TOOL_NAMES if tool in text)
    if not names and task.worker_kind in {"web_surface", "technology_waf", "safe_validation"}:
        names.append(task.worker_kind)
    return tuple(_dedupe_preserve_order(names))


def _runtime_target_labels(store: ControlPlaneStore, engagement_id: str, task: AgentRuntimeTask) -> tuple[str, ...]:
    labels: list[str] = []
    for asset_id in task.target_asset_ids:
        try:
            asset = store.get_asset(engagement_id, asset_id)
        except Exception:
            labels.append(asset_id)
            continue
        labels.append(asset.value)
    if task.host_run_id:
        labels.append(task.host_run_id)
    if not labels:
        labels.append(task.task_id)
    return tuple(_dedupe_preserve_order(labels))


def _runtime_report_signature(
    task: AgentRuntimeTask,
    category: str,
    status: str,
    blockers: tuple[str, ...],
    metadata: dict[str, Any],
) -> str:
    explicit_key = str(metadata.get("dedupe_key") or "").strip()
    if explicit_key:
        return explicit_key
    source = {
        "task_id": task.task_id,
        "category": category,
        "status": status,
        "blockers": sorted(blockers),
        "action_type": _runtime_action_type(task, category),
    }
    return _short_hash(str(source))


def _host_evidence_sync_candidate(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    evidence_sync_event: AgentEvent,
) -> AgentActionCandidate:
    reason = str(evidence_sync_event.payload.get("reason") or "host evidence sync requires operator inspection")
    action_id = _agent_action_candidate_id(
        engagement_id,
        host_run.run_id,
        "host_evidence_sync",
        _short_hash(reason),
    )
    target = _host_target_label(host_run)
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        mission_id=host_run.mission_id or host_mission_id(engagement_id, host_run.run_id),
        conversation_id=host_run.conversation_id,
        graph_run_id=host_run.graph_run_id or (graph_run_id_for(host_run.conversation_id) if host_run.conversation_id else None),
        agent_role="host_pentest",
        source_run_id=host_run.run_id,
        source_plan_id=f"host-recovery:{host_run.status.value}",
        source_action_id=evidence_sync_event.event_id,
        action_type="sync_host_evidence",
        title="Sync or repair Host Agent evidence",
        status=AgentActionCandidateStatus.PROPOSED,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=False,
        auto_retry_eligible=False,
        retry_after_action=False,
        affected_asset_ids=_host_asset_ids(host_run),
        affected_targets=(target,),
        tool_names=("session_store", "evidence_store"),
        operator_action=(
            "Inspect the Host run directory, confirm the session/evidence artifacts are present, "
            "then use Sync Host evidence from the recovery panel."
        ),
        agent_instruction=(
            "Do not infer Host success from missing evidence. Treat the run as unsynced until the platform "
            "records host_run.evidence_synced with evidence references."
        ),
        suggested_readiness_checks=("host_run_directory", "session_store", "evidence_store"),
        safety_notes=(
            "This action is local evidence bookkeeping and must not execute target-facing tools.",
            reason,
        ),
    )


def _host_resume_candidate(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None,
) -> AgentActionCandidate:
    checkpoint = _latest_checkpoint_label(recovery)
    action_id = _agent_action_candidate_id(engagement_id, host_run.run_id, "host_resume", checkpoint)
    target = _host_target_label(host_run)
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        mission_id=host_run.mission_id or host_mission_id(engagement_id, host_run.run_id),
        conversation_id=host_run.conversation_id,
        graph_run_id=host_run.graph_run_id or (graph_run_id_for(host_run.conversation_id) if host_run.conversation_id else None),
        agent_role="host_pentest",
        source_run_id=host_run.run_id,
        source_plan_id=f"host-recovery:{host_run.status.value}",
        source_action_id=checkpoint,
        action_type="prepare_host_resume",
        title="Prepare Host Agent resume from checkpoint",
        status=AgentActionCandidateStatus.AWAITING_USER,
        risk=AgentActionRisk.HIGH_RISK_GATE,
        requires_user_confirmation=True,
        auto_retry_eligible=False,
        retry_after_action=False,
        affected_asset_ids=_host_asset_ids(host_run),
        affected_targets=(target,),
        tool_names=("host_agent", "session_store", "scope_guard", "policy_engine"),
        operator_action=(
            f"Review recovery state for {target}, then prepare a Host resume from checkpoint {checkpoint}. "
            "Starting the resumed run remains a separate user-controlled action."
        ),
        agent_instruction=(
            "Load the V2 handoff, approved scope snapshot, prior evidence references, selected skills, "
            "and checkpoint recap before proposing any resumed Host action."
        ),
        suggested_profile_updates={
            "host_resume.checkpoint": checkpoint,
            "host_resume.mode": "operator_prepared",
        },
        suggested_readiness_checks=("host_recovery", "scope_guard", "policy_engine", "model_provider", "kali_tools"),
        safety_notes=(
            "Preparing a resume is local state management; executing the resumed Host Agent may reach high-risk gates.",
            "The platform must keep RCE/L4/L5 actions behind the original Human Gate.",
        ),
    )


def _host_recovery_inspection_candidate(
    engagement_id: str,
    host_run: HostRunRecord,
    *,
    recovery: HostRunRecoveryResponse | None,
) -> AgentActionCandidate:
    reason = _recovery_missing_reason(recovery)
    action_id = _agent_action_candidate_id(
        engagement_id,
        host_run.run_id,
        "host_recovery_inspection",
        _short_hash(reason),
    )
    target = _host_target_label(host_run)
    return AgentActionCandidate(
        action_id=action_id,
        engagement_id=engagement_id,
        mission_id=host_run.mission_id or host_mission_id(engagement_id, host_run.run_id),
        conversation_id=host_run.conversation_id,
        graph_run_id=host_run.graph_run_id or (graph_run_id_for(host_run.conversation_id) if host_run.conversation_id else None),
        agent_role="host_pentest",
        source_run_id=host_run.run_id,
        source_plan_id=f"host-recovery:{host_run.status.value}",
        source_action_id="host_runtime_inspection",
        action_type="inspect_host_recovery",
        title="Inspect Host Agent runtime recovery state",
        status=AgentActionCandidateStatus.AWAITING_USER,
        risk=AgentActionRisk.LOCAL_ENVIRONMENT,
        requires_user_confirmation=True,
        auto_retry_eligible=False,
        retry_after_action=False,
        affected_asset_ids=_host_asset_ids(host_run),
        affected_targets=(target,),
        tool_names=("host_agent", "session_store", "kali_tools", "model_provider"),
        operator_action=(
            "Open Host recovery, inspect logs/session availability, repair provider/tool/runtime configuration, "
            "and create a fresh prepared Host run if no checkpoint is recoverable."
        ),
        agent_instruction=(
            "Classify the Host run as failed without recoverable checkpoint. Do not continue attack-chain reasoning "
            "until runtime cause and scope-safe next step are established."
        ),
        suggested_readiness_checks=("host_runtime_logs", "model_provider", "metasploit_rpc", "kali_tools", "session_store"),
        safety_notes=(
            "Runtime inspection is local. Any target-facing rerun must be created through a new approved Host run.",
            reason,
        ),
    )


def _recovery_has_resume_checkpoint(recovery: HostRunRecoveryResponse | None) -> bool:
    if recovery is None or not recovery.session_available:
        return False
    return bool(
        recovery.latest_checkpoint
        or recovery.flow.latest_checkpoint
        or recovery.flow.resume_ready
        or recovery.flow.checkpoint_count > 0
        or recovery.session_index.latest_checkpoint
        or recovery.session_index.resume_ready
    )


def _latest_checkpoint_label(recovery: HostRunRecoveryResponse | None) -> str:
    if recovery is None:
        return "latest"
    if recovery.latest_checkpoint and recovery.latest_checkpoint.checkpoint_id:
        return recovery.latest_checkpoint.checkpoint_id
    return (
        recovery.flow.latest_checkpoint
        or recovery.session_index.latest_checkpoint
        or recovery.session_index.source_checkpoint_id
        or "latest"
    )


def _recovery_missing_reason(recovery: HostRunRecoveryResponse | None) -> str:
    if recovery is None:
        return "recovery state could not be loaded"
    if not recovery.run_dir:
        return "host run has no runtime directory"
    if not recovery.session_available:
        return "host run has no available session index/checkpoint data"
    if recovery.snapshot_check is not None and not recovery.snapshot_check.ok:
        return recovery.snapshot_check.reason or "host run snapshot verification failed"
    return "host run has no resumable checkpoint"


def _host_asset_ids(host_run: HostRunRecord) -> tuple[str, ...]:
    asset_id = host_run.handoff.target.asset_id
    return (asset_id,) if asset_id else ()


def _host_target_label(host_run: HostRunRecord) -> str:
    target = host_run.handoff.target
    return target.url or target.host or target.ip or target.asset_id or host_run.run_id


def _agent_action_candidate_id(engagement_id: str, run_id: str, plan_id: str, source_action_id: str) -> str:
    seed = "|".join((engagement_id, run_id, plan_id, source_action_id))
    return f"agent_action_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:20]}"


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _string_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(item).strip() for item in value if str(item).strip())
    if isinstance(value, str) and value.strip():
        return (value.strip(),)
    return ()


def _dict_value(value: object) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on", "ready"}
    return bool(value)


def _dedupe_preserve_order(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


def _list_of_dicts(value: object) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, dict))
