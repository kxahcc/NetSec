from __future__ import annotations

from typing import Any

from .models import AgentGraphNode
from .state import AgentFrameworkHumanInterrupt, NetSecAgentGlobalState, default_human_interrupts


def build_node_patch(node: AgentGraphNode, state: NetSecAgentGlobalState) -> dict[str, Any]:
    """Return the canonical safe transition patch for one framework node.

    Production handlers can replace the dry-run service action behind a node,
    but they should preserve these state lanes and routing semantics. Keeping
    this logic shared prevents the deterministic spec runner and the LangGraph
    backend from drifting apart while V2 migrates more Host/Web behavior into
    framework-native nodes.
    """

    if node.node_id == "operator_intake":
        return {
            "current_node": node.node_id,
            "current_phase": "intake",
            "next_action": "Confirm scope, risk mode and initial asset candidates.",
        }
    if node.node_id == "scope_confirmation":
        return {
            "current_node": node.node_id,
            "current_phase": "scope_confirmed",
            "next_action": "Run Web Asset Intelligence discovery workers.",
        }
    if node.node_id == "web_asset_discovery":
        return {
            "current_node": node.node_id,
            "current_phase": "asset_discovery",
            "active_worker_ids": append_unique(state.active_worker_ids, "web_asset_discovery"),
            "next_action": "Normalize discovered assets and prepare Web surface assessment.",
        }
    if node.node_id == "web_surface_assessment":
        blockers = state.blockers
        next_action = "Run approved Web/API surface assessment and safe validation."
        if not state.web_assessment_id:
            blockers = append_unique(blockers, "web_assessment_required_before_stage2")
            next_action = "Create Web assessment before target handoff."
        return {
            "current_node": node.node_id,
            "current_phase": "web_surface_assessment",
            "active_worker_ids": append_unique(state.active_worker_ids, "web_surface_assessment"),
            "blockers": blockers,
            "next_action": next_action,
        }
    if node.node_id == "target_selection":
        return {
            "current_node": node.node_id,
            "current_phase": "target_selection",
            "next_action": "Prepare isolated Host Pentest runs for selected targets.",
        }
    if node.node_id == "host_pentest":
        return {
            "current_node": node.node_id,
            "current_phase": "host_pentest",
            "active_worker_ids": append_unique(state.active_worker_ids, "host_pentest"),
            "next_action": "Execute Host Pentest stage through Tool Runtime with evidence-backed progression.",
        }
    if node.node_id == "evidence_judge":
        next_action = "Judge evidence levels and decide whether repair, retry, Skill distillation or reporting is next."
        return {"current_node": node.node_id, "current_phase": "evidence_judge", "next_action": next_action}
    if node.node_id == "skill_distiller":
        return {
            "current_node": node.node_id,
            "current_phase": "skill_distillation",
            "next_action": "Draft or update reusable Skill from accepted evidence-backed path.",
        }
    return {
        "current_node": node.node_id,
        "current_phase": "reporting",
        "next_action": "Review report, recovery, conformance gaps and remaining blockers.",
    }


def next_node(node_id: str, state: NetSecAgentGlobalState) -> str:
    if node_id == "operator_intake":
        return "scope_confirmation"
    if node_id == "scope_confirmation":
        return "web_asset_discovery" if state.scope_snapshot_id else "report_recovery"
    if node_id == "web_asset_discovery":
        return "web_surface_assessment"
    if node_id == "web_surface_assessment":
        return "target_selection" if state.web_assessment_id and not state.blockers else "report_recovery"
    if node_id == "target_selection":
        return "host_pentest" if state.host_run_ids else "report_recovery"
    if node_id == "host_pentest":
        return "evidence_judge"
    if node_id == "evidence_judge":
        if any("repair_host" in item for item in state.blockers):
            return "host_pentest"
        if state.evidence_refs:
            return "skill_distiller"
        return "report_recovery"
    if node_id == "skill_distiller":
        return "report_recovery"
    return "report_recovery"


def interrupts_for_node(node_id: str, state: NetSecAgentGlobalState) -> tuple[AgentFrameworkHumanInterrupt, ...]:
    interrupts = {item.interrupt_id: item for item in default_human_interrupts()}
    needed: list[str] = []
    if node_id == "scope_confirmation":
        if not state.scope_snapshot_id:
            needed.append("confirm_scope")
        if state.candidate_asset_ids and not state.approved_asset_ids:
            needed.append("approve_assets")
    elif node_id == "target_selection" and state.web_assessment_id and not state.selected_target_ids:
        needed.append("select_stage2_targets")
    elif node_id == "host_pentest" and bool(state.metadata.get("requires_high_risk_gate")):
        needed.append("approve_high_risk_host_action")
    elif node_id == "skill_distiller" and any(ref.startswith("draft:") for ref in state.skill_refs):
        needed.append("publish_skill")
    return tuple(interrupts[item] for item in needed if item in interrupts)


def append_unique(values: tuple[str, ...], item: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys([*values, item]))
