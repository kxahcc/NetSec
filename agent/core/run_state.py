from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


PRESENTATION_PROFILE_DEMO_DUAL_VULN = "present_demo_dual_vuln_v1"
PRESENTATION_DEMO_PORTS = (8080, 61616)


def is_presentation_demo_profile(profile: str | None) -> bool:
    return str(profile or "").strip() == PRESENTATION_PROFILE_DEMO_DUAL_VULN


@dataclass
class RunIntent:
    mode: str
    target_input_type: str
    target: str | None = None
    authorized_scope: str | None = None
    manifest: str | None = None
    selected_target: str | None = None
    model: str | None = None
    planner: str = "deepseek"
    presentation_profile: str | None = None


@dataclass
class TargetCandidate:
    host: str
    hostname: str | None = None
    open_ports: list[int] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    score: int = 0
    reasons: list[str] = field(default_factory=list)
    confirmed: bool = False


@dataclass
class ServiceFinding:
    host: str
    port: int
    protocol: str = "tcp"
    state: str = "unknown"
    service: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    source: str = ""
    confidence: float = 0.5


@dataclass
class VulnerabilityHypothesis:
    id: str
    target: str
    service: str
    title: str
    cve: str | None = None
    severity: str = "unknown"
    rationale: str = ""
    evidence: list[str] = field(default_factory=list)
    status: str = "hypothesis"


@dataclass
class ServiceJudgement:
    id: str
    target: str
    port: int | None = None
    protocol: str = "tcp"
    service: str = ""
    status: str = "pending"
    rationale: str = ""
    evidence: list[str] = field(default_factory=list)
    recommended_next_goal: str = ""
    source: str = ""


@dataclass
class ModelEvidenceJudgement:
    id: str
    level: str
    status: str = "achieved"
    target: str = ""
    service: str = ""
    cve: str = ""
    summary: str = ""
    evidence: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    evidence_source: str = ""
    target_side_evidence: bool = False
    confidence: str = "medium"
    source: str = ""
    accepted: bool = True
    rejection_reason: str = ""
    created_step: int = 0


@dataclass
class FlowJudgement:
    id: str
    decision_kind: str = ""
    decision: str = ""
    status: str = ""
    phase: str = ""
    next_phase: str = ""
    target: str = ""
    service: str = ""
    cve: str = ""
    focus_alignment: str = ""
    reason: str = ""
    required_next_step: str = ""
    level: str = ""
    evidence: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    confidence: str = "medium"
    source: str = ""
    created_step: int = 0


@dataclass
class ToolObservation:
    tool_id: str
    status: str
    command: list[str] = field(default_factory=list)
    returncode: int | None = None
    summary: str = ""
    parsed_findings: list[dict[str, Any]] = field(default_factory=list)
    observation_packet: dict[str, Any] = field(default_factory=dict)
    tool_result_envelope: dict[str, Any] = field(default_factory=dict)
    failure_category: str | None = None
    artifact_paths: list[str] = field(default_factory=list)
    request_arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class HumanGateRecord:
    action: str = "request_human_gate"
    tool_id: str = ""
    phase: str = ""
    mode: str = ""
    target: str = ""
    risk_level: str = ""
    reason: str = ""
    confirmed: bool = False
    timestamp: str = ""


@dataclass
class AttackPathRecord:
    id: str
    family: str
    target: str = ""
    service: str = ""
    hypothesis_id: str = ""
    status: str = "active"
    attempts: int = 0
    successful_attempts: int = 0
    no_progress_attempts: int = 0
    last_tool_id: str = ""
    last_status: str = ""
    last_failure_category: str = ""
    last_reason: str = ""
    tried_tools: list[str] = field(default_factory=list)
    tried_signatures: list[str] = field(default_factory=list)
    tried_argument_fingerprints: list[str] = field(default_factory=list)
    repeated_tool_count: int = 0
    retry_budget: int = 3
    remaining_retry_budget: int = 3
    blocked_tool_ids: list[str] = field(default_factory=list)
    candidate_next_paths: list[str] = field(default_factory=list)
    missing_external_facts: list[str] = field(default_factory=list)
    failure_reasons: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    next_guidance: list[str] = field(default_factory=list)
    last_updated_step: int = 0


@dataclass
class ControlProofAttempt:
    id: str
    target: str = ""
    service: str = ""
    module: str = ""
    cve: str = ""
    status: str = "active"
    source_tool_id: str = ""
    payload: str = ""
    delivery_url: str = ""
    command: str = ""
    evidence: list[str] = field(default_factory=list)
    required_next_steps: list[str] = field(default_factory=list)
    blocked_low_priority_tools: list[str] = field(default_factory=list)
    created_step: int = 0
    updated_step: int = 0
    failure_reason: str = ""


@dataclass
class AttackWorkOrder:
    id: str
    kind: str
    target: str = ""
    port: int | None = None
    protocol: str = "tcp"
    service: str = ""
    stage: str = ""
    status: str = "pending"
    priority: int = 50
    reason: str = ""
    suggested_tools: list[str] = field(default_factory=list)
    suggested_arguments: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    created_step: int = 0
    updated_step: int = 0


@dataclass
class RunSummary:
    l1_discovery: bool = False
    l2_hypothesis: bool = False
    l3_validation: bool = False
    command_primitive: bool = False
    l4_control: bool = False
    l5_impact: bool = False
    impact_without_session: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class RunState:
    run_id: str
    intent: RunIntent
    phase: str = "initialized"
    step_index: int = 0
    llm_turn_count: int = 0
    tool_exec_count: int = 0
    step_budget: int | None = None
    selected_target: str | None = None
    target_selection_confirmed: bool = False
    attack_surface_focus: dict[str, Any] | None = None
    attack_surface_selection_confirmed: bool = False
    operator_control_strategy: dict[str, Any] | None = None
    operator_control_strategy_confirmed: bool = False
    operator_l4_command: dict[str, Any] | None = None
    operator_l4_command_confirmed: bool = False
    operator_impact_goal: dict[str, Any] | None = None
    operator_impact_goal_confirmed: bool = False
    candidates: list[TargetCandidate] = field(default_factory=list)
    services: list[ServiceFinding] = field(default_factory=list)
    hypotheses: list[VulnerabilityHypothesis] = field(default_factory=list)
    service_judgements: list[ServiceJudgement] = field(default_factory=list)
    model_evidence_judgements: list[ModelEvidenceJudgement] = field(default_factory=list)
    flow_judgements: list[FlowJudgement] = field(default_factory=list)
    observations: list[ToolObservation] = field(default_factory=list)
    gates: list[HumanGateRecord] = field(default_factory=list)
    attack_paths: list[AttackPathRecord] = field(default_factory=list)
    control_proof_attempts: list[ControlProofAttempt] = field(default_factory=list)
    work_orders: list[AttackWorkOrder] = field(default_factory=list)
    service_lifecycle: list[dict[str, Any]] = field(default_factory=list)
    loaded_skills: list[dict[str, Any]] = field(default_factory=list)
    recommended_skills: list[dict[str, Any]] = field(default_factory=list)
    loaded_knowledge: list[dict[str, Any]] = field(default_factory=list)
    recommended_knowledge: list[dict[str, Any]] = field(default_factory=list)
    phase_memory: dict[str, str] = field(default_factory=dict)
    completed_phases: list[str] = field(default_factory=list)
    next_actions: list[str] = field(default_factory=list)
    last_control_action: str = ""
    last_control_reason: str = ""
    summary: RunSummary = field(default_factory=RunSummary)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RunState":
        intent = RunIntent(**data["intent"])
        state = cls(run_id=data["run_id"], intent=intent)
        state.phase = data.get("phase", "initialized")
        state.step_index = int(data.get("step_index", 0))
        state.llm_turn_count = int(data.get("llm_turn_count", 0))
        state.tool_exec_count = int(data.get("tool_exec_count", 0))
        state.step_budget = data.get("step_budget")
        state.selected_target = data.get("selected_target")
        state.target_selection_confirmed = bool(data.get("target_selection_confirmed", False))
        raw_focus = data.get("attack_surface_focus")
        state.attack_surface_focus = dict(raw_focus) if isinstance(raw_focus, dict) else None
        state.attack_surface_selection_confirmed = bool(data.get("attack_surface_selection_confirmed", False))
        raw_control_strategy = data.get("operator_control_strategy")
        state.operator_control_strategy = dict(raw_control_strategy) if isinstance(raw_control_strategy, dict) else None
        state.operator_control_strategy_confirmed = bool(data.get("operator_control_strategy_confirmed", False))
        raw_l4_command = data.get("operator_l4_command")
        state.operator_l4_command = dict(raw_l4_command) if isinstance(raw_l4_command, dict) else None
        state.operator_l4_command_confirmed = bool(data.get("operator_l4_command_confirmed", False))
        raw_impact_goal = data.get("operator_impact_goal")
        state.operator_impact_goal = dict(raw_impact_goal) if isinstance(raw_impact_goal, dict) else None
        state.operator_impact_goal_confirmed = bool(data.get("operator_impact_goal_confirmed", False))
        state.candidates = [TargetCandidate(**item) for item in data.get("candidates", [])]
        state.services = [ServiceFinding(**item) for item in data.get("services", [])]
        state.hypotheses = [VulnerabilityHypothesis(**item) for item in data.get("hypotheses", [])]
        state.service_judgements = [ServiceJudgement(**item) for item in data.get("service_judgements", [])]
        state.model_evidence_judgements = [
            ModelEvidenceJudgement(**item) for item in data.get("model_evidence_judgements", [])
        ]
        state.flow_judgements = [FlowJudgement(**item) for item in data.get("flow_judgements", [])]
        state.observations = [ToolObservation(**item) for item in data.get("observations", [])]
        state.gates = [HumanGateRecord(**item) for item in data.get("gates", [])]
        state.attack_paths = [AttackPathRecord(**item) for item in data.get("attack_paths", [])]
        state.control_proof_attempts = [ControlProofAttempt(**item) for item in data.get("control_proof_attempts", [])]
        state.work_orders = [AttackWorkOrder(**item) for item in data.get("work_orders", [])]
        state.service_lifecycle = [dict(item) for item in data.get("service_lifecycle", [])]
        state.loaded_skills = [dict(item) for item in data.get("loaded_skills", [])]
        state.recommended_skills = [dict(item) for item in data.get("recommended_skills", [])]
        state.loaded_knowledge = [dict(item) for item in data.get("loaded_knowledge", [])]
        state.recommended_knowledge = [dict(item) for item in data.get("recommended_knowledge", [])]
        state.phase_memory = dict(data.get("phase_memory", {}))
        state.completed_phases = list(data.get("completed_phases", []))
        state.next_actions = list(data.get("next_actions", []))
        state.last_control_action = str(data.get("last_control_action", ""))
        state.last_control_reason = str(data.get("last_control_reason", ""))
        state.summary = RunSummary(**data.get("summary", {}))
        return state


def load_run_state(path: str | Path) -> RunState:
    import json

    return RunState.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
