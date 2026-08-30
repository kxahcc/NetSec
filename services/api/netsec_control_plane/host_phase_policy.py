"""Code-owned Host phase skeleton and routing policy (V2-C-2b).

Graph nodes and edges remain in the legacy LangGraph ``StateGraph``.  This
module only declares the outer phase skeleton, legal phase transitions and the
old-node -> phase mapping so ``workspace_state_engine`` can expose a constrained
decision space without encoding graph state in a YAML file.
"""

from __future__ import annotations

PHASE_SKELETON: tuple[str, ...] = (
    "recon",
    "hypothesis",
    "validation",
    "reporting",
    "finalize",
)

LEGAL_PHASE_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "recon": ("hypothesis", "validation", "reporting"),
    "hypothesis": ("validation", "reporting"),
    "validation": ("reporting",),
    "reporting": ("finalize",),
    "finalize": (),
}

NODE_TO_PHASE: dict[str, str] = {
    "host_context_bootstrap": "recon",
    "l1_service_recheck": "recon",
    "web_attack_channel_review": "recon",
    "web_existence_validation": "recon",
    "web_access_validation": "recon",
    "l2_hypothesis_generation": "hypothesis",
    "l3_safe_validation": "hypothesis",
    "poc_strategy_selection": "validation",
    "host_high_risk_gate": "validation",
    "command_primitive_verification": "validation",
    "l4_control_validation": "validation",
    "l5_impact_validation": "validation",
    "host_evidence_judge": "reporting",
    "host_repair_reflection": "reporting",
    "host_checkpoint_resume": "reporting",
    "host_report_recovery": "reporting",
}


def phase_for_node(node_id: str) -> str:
    return NODE_TO_PHASE.get(str(node_id or "").strip(), "")


def legal_phase_transitions_for(phase: str) -> tuple[str, ...]:
    return LEGAL_PHASE_TRANSITIONS.get(str(phase or "").strip(), ())
