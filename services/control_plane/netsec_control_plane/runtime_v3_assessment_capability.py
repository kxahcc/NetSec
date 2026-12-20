"""Adapter from the model-facing assessment planning capability to business service."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from agent.tools.assessment_planning_pack import build_assessment_planning_pack
from netsec_runtime_v3_contracts import CapabilityProviderKind, Observation, TaskSpec

from .runtime_v3_assessment_errors import AssessmentOperationError
from .runtime_v3_assessment_models import (
    PlanProposalCreateRequest,
    PlanProposalIntent,
)
from .runtime_v3_assessment_service import RuntimeV3AssessmentService


def build_assessment_planning_handler(
    service: RuntimeV3AssessmentService,
) -> Callable[
    [Mapping[str, Any], TaskSpec, CapabilityProviderKind],
    Observation | Mapping[str, Any],
]:
    def propose(
        arguments: Mapping[str, Any],
        task: TaskSpec,
        provider: CapabilityProviderKind,
    ) -> Mapping[str, Any]:
        del provider
        project_id = str(task.metadata.get("project_id") or "")
        if not project_id:
            return {
                "kind": "assessment_plan_proposal",
                "status": "error",
                "summary": "a project context is required before proposing a plan",
                "payload": {"error_code": "project_required"},
            }
        try:
            request_payload: dict[str, Any] = {
                "project_id": project_id,
                "work_session_id": str(
                    task.metadata.get("work_session_id") or ""
                ),
                "run_id": str(task.metadata.get("session_scope_id") or ""),
                "intent": PlanProposalIntent(
                    str(arguments.get("intent") or "save_work_item")
                ),
                "target_plan_id": str(arguments.get("target_plan_id") or ""),
                "title": str(arguments.get("title") or ""),
                "objective": str(arguments.get("objective") or ""),
                "assessment_focus": tuple(
                    arguments.get("assessment_focus") or ()
                ),
                "template_id": str(arguments.get("template_id") or ""),
                "coverage_blueprint_refs": tuple(
                    arguments.get("coverage_blueprint_refs") or ()
                ),
                "agent_profile_id": str(
                    arguments.get("agent_profile_id") or ""
                ),
                "resource_scope_targets": tuple(
                    arguments.get("resource_scope_targets") or ()
                ),
            }
            if arguments.get("expires_in_seconds") is not None:
                request_payload["expires_in_seconds"] = int(
                    arguments["expires_in_seconds"]
                )
            proposal = service.create_plan_proposal(
                PlanProposalCreateRequest(**request_payload)
            )
        except (
            AssessmentOperationError,
            KeyError,
            ValueError,
            TypeError,
        ) as exc:
            return {
                "kind": "assessment_plan_proposal",
                "status": "error",
                "summary": str(exc),
                "payload": {
                    "error_code": getattr(exc, "code", "invalid_proposal")
                },
            }
        return {
            "kind": "assessment_plan_proposal",
            "status": "ok",
            "summary": (
                "Created a pending assessment proposal. No plan, WorkItem or Run "
                "has been created; the operator must confirm it."
            ),
            "payload": {
                "proposal_id": proposal.proposal.proposal_id,
                "intent": proposal.proposal.intent.value,
                "availability": proposal.current_availability,
                "requirements": list(proposal.requirements),
                "blocked_reason_key": proposal.blocked_reason_key,
            },
        }

    return propose


def build_assessment_extra_pack_factory(
    service: RuntimeV3AssessmentService,
) -> Callable[[TaskSpec | None], tuple[Any, ...]]:
    pack = build_assessment_planning_pack(build_assessment_planning_handler(service))

    def factory(_task: TaskSpec | None) -> tuple[Any, ...]:
        return (pack,)

    return factory


__all__ = [
    "build_assessment_extra_pack_factory",
    "build_assessment_planning_handler",
]
