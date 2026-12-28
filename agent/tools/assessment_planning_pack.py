"""Internal project-planning capability contract for agent-initiated suggestions."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
    Observation,
    TaskSpec,
)

from agent.tools.capability_packs import CapabilityPack


ASSESSMENT_PLANNING_PACK_ID = "assessment-planning"
ASSESSMENT_PLAN_PROPOSE_CAPABILITY_ID = "assessment.plan.propose"


def assessment_planning_pack_definition() -> CapabilityPackDefinition:
    return CapabilityPackDefinition(
        pack_id=ASSESSMENT_PLANNING_PACK_ID,
        version="1",
        owner="netsec",
        source="builtin",
        domains=("project", "assessment", "planning"),
        description=(
            "Project-scoped assessment planning capability. It produces a pending, "
            "structured proposal for operator confirmation and never starts work."
        ),
        metadata={"activation_requirement": "project_context"},
        capabilities=(
            CapabilityDescriptor(
                capability_id=ASSESSMENT_PLAN_PROPOSE_CAPABILITY_ID,
                domains=("project", "assessment", "planning"),
                description=(
                    "Propose a project assessment plan or WorkItem that matches the "
                    "operator's stated goal. Use project-relative target strings and, "
                    "when suitable, an installed assessment template. This only creates "
                    "a pending proposal card; it does not create or launch a plan, "
                    "WorkItem, WorkSession or Run. The operator must confirm it."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "intent": {
                            "type": "string",
                            "enum": ["save_work_item", "create_plan"],
                        },
                        "target_plan_id": {"type": "string", "maxLength": 200},
                        "title": {"type": "string", "minLength": 1, "maxLength": 240},
                        "objective": {"type": "string", "maxLength": 32000},
                        "assessment_focus": {
                            "type": "array",
                            "maxItems": 8,
                            "items": {"type": "string", "maxLength": 120},
                        },
                        "template_id": {"type": "string", "maxLength": 160},
                        "coverage_blueprint_refs": {
                            "type": "array",
                            "maxItems": 16,
                            "items": {"type": "string", "maxLength": 160},
                        },
                        "agent_profile_id": {"type": "string", "maxLength": 160},
                        "resource_scope_targets": {
                            "type": "array",
                            "maxItems": 128,
                            "items": {"type": "string", "maxLength": 2000},
                        },
                        "expires_in_seconds": {
                            "type": "integer",
                            "minimum": 60,
                            "maximum": 604800,
                        },
                    },
                    "required": ["intent", "title"],
                    "additionalProperties": False,
                },
                output_kinds=("assessment_plan_proposal",),
                effect_class=EffectClass.READ_ONLY,
                requires_scope=False,
                scope_type="none",
                supports_cleanup=False,
                provider_chain=(CapabilityProviderKind.INTERNAL_SERVICE,),
                risk="low",
                timeout_seconds=30,
                cost_class="free",
                metadata={"proposal_only": True},
            ),
        ),
    )


def build_assessment_planning_pack(
    handler: Callable[
        [Mapping[str, object], TaskSpec, CapabilityProviderKind],
        Observation | Mapping[str, object],
    ]
) -> CapabilityPack:
    definition = assessment_planning_pack_definition()
    return CapabilityPack(
        definition=definition,
        handlers={CapabilityProviderKind.INTERNAL_SERVICE: handler},
        capability_handlers={
            ASSESSMENT_PLAN_PROPOSE_CAPABILITY_ID: {
                CapabilityProviderKind.INTERNAL_SERVICE: handler,
            }
        },
    )


__all__ = [
    "ASSESSMENT_PLANNING_PACK_ID",
    "ASSESSMENT_PLAN_PROPOSE_CAPABILITY_ID",
    "assessment_planning_pack_definition",
    "build_assessment_planning_pack",
]
