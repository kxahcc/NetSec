"""Bounded delegation dispatch kept outside the AgentKernel aggregate."""

from __future__ import annotations

from typing import Any

from netsec_runtime_v3_contracts import (
    ActionKind,
    AgentAction,
    ArtifactRef,
    DelegationRequest,
    DelegationResult,
    EvaluatorFeedback,
    EvidenceRef,
    Observation,
    TaskSpec,
)

from agent.kernel.delegation_launch import build_delegation_launch_from_request
from agent.kernel.execution_budget import execution_budget_remaining


def _requests_from_action(action: AgentAction) -> list[DelegationRequest]:
    requests = list(action.delegations)
    if requests:
        return requests
    return [
        DelegationRequest(
            role=action.role,
            objective=action.objective,
            context=action.context,
            preset_id=action.preset_id,
            reasoning_effort=action.reasoning_effort,
            model_route_id=action.model_route_id,
            max_steps=action.max_steps if action.max_steps > 0 else None,
            max_tokens=action.max_tokens,
            max_cost_usd=action.max_cost_usd,
        )
    ]


def _failed_result(
    request: DelegationRequest,
    exc: Exception,
    *,
    profile: Any,
) -> DelegationResult:
    return DelegationResult(
        status="failed",
        summary=f"{type(exc).__name__}: {exc}"[:8000],
        blocking_reason=str(exc)[:4000],
        role=request.role,
        preset_id=request.preset_id,
        target_context=profile.target_context,
        continuity_mode=profile.continuity_mode,
        effective_profile_hash=profile.profile_hash,
    )


def _delegation_observation(
    owner: Any,
    *,
    run_id: str,
    step: int,
    index: int,
    batch_size: int,
    request: DelegationRequest,
    result: DelegationResult,
    depth: int,
    origin: str,
) -> Observation:
    summary = result.summary
    if result.key_findings:
        summary += "\nKey findings:\n" + "\n".join(
            f"- {item}" for item in result.key_findings
        )
    if result.blocking_reason:
        summary += "\nBlocked: " + result.blocking_reason
    if result.unresolved_gaps:
        summary += "\nUnresolved gaps:\n" + "\n".join(
            f"- {item}" for item in result.unresolved_gaps
        )
    shared_evidence_refs: list[EvidenceRef] = []
    shared_artifact_refs: list[ArtifactRef] = []
    if owner.evidence_ledger is not None:
        for evidence_id in result.evidence_refs:
            try:
                record = owner.evidence_ledger.evidence(evidence_id)
            except KeyError:
                continue
            shared_evidence_refs.append(
                EvidenceRef(
                    evidence_id=record.evidence_id,
                    observation_id=record.observation_id,
                    artifact=record.artifact,
                    target=record.target,
                    kind=record.kind,
                    summary=record.summary,
                    observed_at=record.observed_at,
                )
            )
            if record.artifact is not None:
                shared_artifact_refs.append(record.artifact)
    suffix = (
        "delegation-result"
        if batch_size == 1
        else f"delegation-result-{index + 1}"
    )
    return Observation(
        observation_id=f"obs-{run_id}-{step}-{suffix}",
        run_id=run_id,
        step=step,
        kind="delegation_result",
        status=(
            "ok"
            if result.status in {"completed", "partial"}
            else "blocked"
            if result.status in {"blocked", "unavailable", "cancelled"}
            else "error"
        ),
        source_capability="delegation",
        trust_level="platform",
        summary=summary[:4000],
        evidence_refs=tuple(shared_evidence_refs),
        artifact_refs=tuple(
            {item.artifact_id: item for item in shared_artifact_refs}.values()
        ),
        payload={
            "delegation_attempt": True,
            "delegation_status": result.status,
            "delegation_role": result.role or request.role,
            "delegation_depth": depth,
            "delegation_origin": origin,
            "delegation_batch_size": batch_size,
            "delegation_index": index + 1,
            "agent_instance_id": result.agent_instance_id,
            "parent_agent_instance_id": result.parent_agent_instance_id,
            "preset_id": result.preset_id or request.preset_id,
            "effective_profile_hash": result.effective_profile_hash,
            "evidence_refs": list(result.evidence_refs[:32]),
            "artifact_refs": list(result.artifact_refs[:32]),
            "unresolved_gaps": list(result.unresolved_gaps[:16]),
            "blocking_reason": result.blocking_reason,
            "parent_budget_remaining_steps": result.parent_budget_remaining_steps,
            "steps_used": result.steps_used,
            "prompt_tokens": result.prompt_tokens,
            "completion_tokens": result.completion_tokens,
            "model_identity": result.model_identity,
        },
    )


def handle_delegation_action(
    owner: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    action: AgentAction,
    observations: list[Observation],
    latest_evaluator: EvaluatorFeedback | None,
    origin: str = "model",
) -> None:
    profile = task.agent_profile
    if profile is None or not profile.delegation_policy.enabled:
        owner._record_delegation_block(
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            summary="delegation is not enabled by the agent profile",
        )
        return
    policy = profile.delegation_policy
    requests = _requests_from_action(action)
    if len(requests) > 8:
        owner._record_delegation_block(
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            summary="delegation batch may contain at most 8 requests",
        )
        return
    for request in requests:
        if request.role not in policy.allowed_roles:
            owner._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    f"delegation role {request.role!r} is not allowed by the "
                    "agent profile"
                ),
            )
            return
        if request.preset_id and request.preset_id not in policy.allowed_presets:
            owner._record_delegation_block(
                run_id=run_id,
                step=step,
                observations=observations,
                latest_evaluator=latest_evaluator,
                summary=(
                    f"delegation preset {request.preset_id!r} is not allowed by "
                    "the agent profile"
                ),
            )
            return
    depth = int(task.delegation_depth)
    if depth >= policy.max_depth:
        owner._record_delegation_block(
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            summary=(
                f"delegation depth {depth} reached profile max_depth "
                f"{policy.max_depth}"
            ),
        )
        return
    attempts = sum(
        1 for item in observations if item.payload.get("delegation_attempt") is True
    )
    if attempts + len(requests) > policy.max_delegations:
        owner._record_delegation_block(
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            summary=(
                f"delegation budget exhausted: {attempts} of "
                f"{policy.max_delegations} attempts used; requested {len(requests)}"
            ),
        )
        return
    if owner.delegation_port is None:
        owner._record_delegation_block(
            run_id=run_id,
            step=step,
            observations=observations,
            latest_evaluator=latest_evaluator,
            summary=(
                "no delegation provider is available in this execution "
                "environment; continue with the currently available tools"
            ),
            kind="delegation_unavailable",
        )
        return

    launches = [
        build_delegation_launch_from_request(
            request=request,
            task=task,
            run_id=run_id,
            step=step,
            max_steps=owner.max_steps,
            policy=policy,
            execution_budget=owner.execution_budget,
            sibling_count=len(requests),
        )
        for request in requests
    ]
    requests = [item[0] for item in launches]
    budgets = [item[1] for item in launches]
    results: list[DelegationResult] = []
    many = getattr(owner.delegation_port, "delegate_many", None)
    if len(requests) > 1 and callable(many):
        try:
            raw_results = many(
                requests=requests,
                task=task,
                run_id=run_id,
                step=step,
                depth=depth + 1,
                budget=budgets[0],
                budgets=budgets,
                observations=tuple(observations),
                event_store=owner.event_store,
                lease=owner.lease,
                control_check=owner.control_check,
                max_workers=min(4, len(requests)),
            )
            results = [
                item
                if isinstance(item, DelegationResult)
                else DelegationResult.model_validate(item)
                for item in raw_results
            ]
        except Exception as exc:  # noqa: BLE001 - preserve truthful batch failure
            results = [
                _failed_result(request, exc, profile=profile)
                for request in requests
            ]
    else:
        for request, budget in zip(requests, budgets):
            try:
                raw = owner.delegation_port.delegate(
                    request=request,
                    task=task,
                    run_id=run_id,
                    step=step,
                    depth=depth + 1,
                    budget=budget,
                    observations=tuple(observations),
                    event_store=owner.event_store,
                    lease=owner.lease,
                    control_check=owner.control_check,
                )
                results.append(
                    raw
                    if isinstance(raw, DelegationResult)
                    else DelegationResult.model_validate(raw)
                )
            except Exception as exc:  # noqa: BLE001 - one child failure is recoverable
                results.append(_failed_result(request, exc, profile=profile))
    while len(results) < len(requests):
        index = len(results)
        results.append(
            DelegationResult(
                status="failed",
                summary="delegation provider returned fewer results than requests",
                role=requests[index].role,
                preset_id=requests[index].preset_id,
                target_context=profile.target_context,
                continuity_mode=profile.continuity_mode,
                effective_profile_hash=profile.profile_hash,
            )
        )
    for index, (request, result) in enumerate(zip(requests, results)):
        observation = _delegation_observation(
            owner,
            run_id=run_id,
            step=step,
            index=index,
            batch_size=len(requests),
            request=request,
            result=result,
            depth=depth + 1,
            origin=origin,
        )
        observations.append(observation)
        owner._record_observation(
            run_id,
            step,
            observation,
            next_step=step + 1,
            observations=observations,
            latest_evaluator=latest_evaluator,
        )


def maybe_auto_delegate_on_budget_resume(
    owner: Any,
    *,
    task: TaskSpec,
    run_id: str,
    step: int,
    observations: list[Observation],
    latest_evaluator: EvaluatorFeedback | None,
) -> bool:
    if int(task.delegation_depth) != 0:
        return False
    if not owner._consume_budget_extension_resume(run_id):
        return False
    profile = task.agent_profile
    if profile is None or not profile.delegation_policy.enabled:
        return False
    role = str(task.metadata.get("auto_delegate_role") or "").strip()
    if not role or role not in profile.delegation_policy.allowed_roles:
        return False
    if any(item.payload.get("delegation_attempt") is True for item in observations):
        return False
    remaining_steps = max(0, owner.max_steps - step)
    if remaining_steps < 1:
        return False
    remaining = execution_budget_remaining(
        owner.execution_budget,
        task=task,
        run_id=run_id,
    )
    raw_tokens = remaining.get("total_tokens")
    token_share = (
        max(1, int(float(raw_tokens) * 0.35))
        if isinstance(raw_tokens, (int, float)) and raw_tokens > 0
        else None
    )
    raw_cost = remaining.get("cost_usd")
    cost_share = (
        round(float(raw_cost) * 0.35, 9)
        if isinstance(raw_cost, (int, float)) and raw_cost > 0
        else None
    )
    objective = (
        "Independently attempt or falsify the current main approach. Return "
        "evidence-backed candidate mechanisms, answer candidates, and unresolved "
        "gaps. Do not submit the final official solution; the root Agent owns "
        "submission and final outcome. Main objective: " + task.objective
    )[:3800]
    action = AgentAction(
        kind=ActionKind.DELEGATE,
        role=role,
        objective=objective,
        context=(
            "This root Run resumed after a platform budget extension and no prior "
            "delegation was recorded. Perform one bounded independent specialist "
            "check from the shared durable evidence."
        ),
        max_steps=min(
            int(profile.delegation_policy.max_steps_per_delegation),
            remaining_steps,
        ),
        max_tokens=token_share,
        max_cost_usd=cost_share,
    )
    handle_delegation_action(
        owner,
        task=task,
        run_id=run_id,
        step=step,
        action=action,
        observations=observations,
        latest_evaluator=latest_evaluator,
        origin="budget_resume_policy",
    )
    return True


__all__ = [
    "handle_delegation_action",
    "maybe_auto_delegate_on_budget_resume",
]
