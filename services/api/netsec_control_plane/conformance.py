from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from netsec_v2_contracts import AgentEvent, Asset, AssetStatus, HostRunRecord

from .flow_eval import FlowEvalResponse
from .readiness import ReadinessResponse
from .stage2_readiness import stage2_ready_assets
from .store import EngagementRecord, WebAssessmentRecord


CONFORMANCE_SCHEMA_VERSION = "netsec.conformance/1"
ConformanceStatus = Literal["met", "partial", "missing", "needs_runtime_validation"]
ConformanceOverallStatus = Literal["aligned", "partially_aligned", "at_risk"]

_STATUS_SCORE: dict[ConformanceStatus, float] = {
    "met": 1.0,
    "partial": 0.58,
    "needs_runtime_validation": 0.48,
    "missing": 0.0,
}


class ConformanceCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    expected: str = Field(min_length=1)
    implemented_as: str = ""
    status: ConformanceStatus
    evidence: tuple[str, ...] = Field(default_factory=tuple)
    gaps: tuple[str, ...] = Field(default_factory=tuple)
    next_actions: tuple[str, ...] = Field(default_factory=tuple)
    source_refs: tuple[str, ...] = Field(default_factory=tuple)
    critical: bool = False


class ConformanceReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.conformance/1"] = CONFORMANCE_SCHEMA_VERSION
    engagement_id: str = Field(min_length=1)
    generated_at: datetime
    overall_status: ConformanceOverallStatus
    alignment_score: int = Field(ge=0, le=100)
    summary: str = Field(min_length=1)
    capabilities: tuple[ConformanceCapability, ...] = Field(default_factory=tuple)
    top_gaps: tuple[str, ...] = Field(default_factory=tuple)
    maintenance_notes: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


def build_conformance_report(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    flow_state: Any,
    readiness: ReadinessResponse,
    offline_eval: FlowEvalResponse | None = None,
) -> ConformanceReportResponse:
    """Build a user-maintenance oriented expected-vs-implemented report.

    Readiness answers "can this environment/run proceed?".  Conformance answers
    "is the current product shape still aligned with the V2 design intent?".
    The report is intentionally generated from control-plane state and eval
    outputs, not by scraping mutable design prose.
    """

    flow = _model_dump(flow_state)
    approved_assets = tuple(asset for asset in assets if asset.status is AssetStatus.APPROVED)
    candidate_assets = tuple(asset for asset in assets if asset.status is AssetStatus.CANDIDATE)
    assessed_ids = set(assessment.asset_ids) if assessment else set()
    approved_assessed = stage2_ready_assets(approved_assets, assessment)
    host_run_count = len(host_runs)
    prepared_host_runs = tuple(run for run in host_runs if run.status.value == "prepared")
    terminal_host_runs = tuple(
        run
        for run in host_runs
        if run.status.value in {"succeeded", "budget_exhausted", "failed", "cancelled"}
    )
    event_types = tuple(event.event_type for event in events)
    sync_event_count = sum(1 for event in events if event.event_type.startswith("host_run.evidence_sync"))

    capabilities = (
        _llm_first_decision_capability(event_types=event_types, events=events),
        _two_stage_capability(
            flow=flow,
            approved_assets=approved_assets,
            approved_assessed=approved_assessed,
            assessment=assessment,
            host_run_count=host_run_count,
        ),
        _scope_gate_capability(
            candidate_assets=candidate_assets,
            approved_assets=approved_assets,
            offline_eval=offline_eval,
            event_types=event_types,
        ),
        _web_asset_capability(
            assessment=assessment,
            approved_assets=approved_assets,
            offline_eval=offline_eval,
        ),
        _host_agent_capability(
            host_runs=host_runs,
            prepared_host_runs=prepared_host_runs,
            terminal_host_runs=terminal_host_runs,
            readiness=readiness,
        ),
        _host_proof_loop_migration_capability(
            host_runs=host_runs,
            event_types=event_types,
        ),
        _long_task_runtime_capability(event_types=event_types),
        _knowledge_skill_capability(readiness),
        _evidence_recovery_capability(
            assessment=assessment,
            host_runs=host_runs,
            sync_event_count=sync_event_count,
            readiness=readiness,
        ),
        _offline_eval_capability(offline_eval),
        _product_hardening_capability(readiness),
    )

    alignment_score = _alignment_score(capabilities)
    overall_status = _overall_status(alignment_score, capabilities)
    top_gaps = _top_gaps(capabilities)
    summary = _summary(overall_status=overall_status, alignment_score=alignment_score, capabilities=capabilities)
    return ConformanceReportResponse(
        engagement_id=engagement.engagement_id,
        generated_at=datetime.now(timezone.utc),
        overall_status=overall_status,
        alignment_score=alignment_score,
        summary=summary,
        capabilities=capabilities,
        top_gaps=top_gaps,
        maintenance_notes=(
            "Treat met as implemented in code/eval, not as production-certified unless the capability evidence includes Kali or real LLM validation.",
            "Treat needs_runtime_validation as expected for alpha code that requires Kali tools, real model calls, Host run evidence sync, or beta lab execution.",
            "If a user requirement changes, update SDD/plan/acceptance first, then adjust this conformance map and implementation evidence together.",
        ),
        metrics={
            "capability_count": len(capabilities),
            "met_count": sum(1 for item in capabilities if item.status == "met"),
            "partial_count": sum(1 for item in capabilities if item.status == "partial"),
            "missing_count": sum(1 for item in capabilities if item.status == "missing"),
            "needs_runtime_validation_count": sum(1 for item in capabilities if item.status == "needs_runtime_validation"),
            "asset_count": len(assets),
            "approved_asset_count": len(approved_assets),
            "assessed_asset_count": len(assessed_ids),
            "host_run_count": host_run_count,
            "offline_eval_status": offline_eval.status if offline_eval else "not_run",
            "flow_phase": str(flow.get("current_phase") or ""),
        },
    )


def _llm_first_decision_capability(
    *,
    event_types: tuple[str, ...],
    events: tuple[AgentEvent, ...],
) -> ConformanceCapability:
    committed = tuple(event for event in events if event.event_type == "operator_intake.committed")
    latest_plan = _latest_intake_plan_payload(committed)
    route = latest_plan.get("intake_route") if isinstance(latest_plan.get("intake_route"), dict) else {}
    envelope = route.get("decision_envelope") if isinstance(route.get("decision_envelope"), dict) else {}
    decision_owner = str(envelope.get("decision_owner") or route.get("router_backend") or "none")
    router_backend = str(route.get("router_backend") or "none")
    if decision_owner == "llm_supervisor":
        status: ConformanceStatus = "met"
    elif committed:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    if not committed:
        gaps.append("No natural-language Operator Cockpit intake has been committed in this engagement.")
    elif decision_owner != "llm_supervisor":
        gaps.append("Latest intake did not use a live structured LLM supervisor route; deterministic/operator fallback is visible by design.")
    return ConformanceCapability(
        capability_id="cap.llm_first_decision_envelope",
        title="LLM-first decision envelope",
        expected="Entry-point and strategy decisions should expose an LLM/Supervisor decision envelope; deterministic logic should remain a visible fallback/normalizer, not a hidden product decision engine.",
        implemented_as="AgentIntakeRoute.decision_envelope, structured LLM router, operator override and deterministic fallback trace shown in Operator Console.",
        status=status,
        evidence=(
            f"operator_intake_events={event_types.count('operator_intake.committed')}",
            f"latest_decision_owner={decision_owner}",
            f"latest_router_backend={router_backend}",
        ),
        gaps=tuple(gaps),
        next_actions=("Configure a Supervisor model route, run Operator Cockpit plan/commit, and confirm decision_owner=llm_supervisor before real Kali validation.",),
        source_refs=("R-V2-009", "R-V2-017", "R-V2-021", "AC-021"),
        critical=False,
    )


def _two_stage_capability(
    *,
    flow: dict[str, Any],
    approved_assets: tuple[Asset, ...],
    approved_assessed: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_run_count: int,
) -> ConformanceCapability:
    if approved_assessed and host_run_count:
        status: ConformanceStatus = "met"
    elif approved_assessed:
        status = "partial"
    elif assessment or approved_assets:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    next_actions: list[str] = []
    if not approved_assets:
        gaps.append("No approved assets exist yet, so Stage 2 target selection cannot be validated in this engagement.")
        next_actions.append("Run passive discovery or ingest candidate assets, then approve in-scope assets.")
    elif not approved_assessed:
        gaps.append("Approved assets are not Stage2-ready yet: Web/domain targets need Web assessment, direct IP/service targets need approval.")
        next_actions.append("Run approved-only Web surface assessment for Web/domain targets, or select approved direct IP/service targets.")
    elif not host_run_count:
        gaps.append("No isolated Host run has been prepared from Stage2-ready assets yet.")
        next_actions.append("Preview handoff and prepare Host run(s) from handoff-ready assets.")
    return ConformanceCapability(
        capability_id="cap.two_stage_flow",
        title="Two-stage ASM/Web -> Host Pentest flow",
        expected="V2 should not regress to an IP-only harness for broad external-entry work; Web/domain targets use Web Asset Intelligence before Host handoff, while explicit approved IP/service targets may enter direct Host review.",
        implemented_as="Flow State, Stage2-ready gate, Handoff preview/prepare APIs, HostRunRecord isolation.",
        status=status,
        evidence=(
            f"flow_phase={flow.get('current_phase', 'unknown')}",
            f"approved_stage2_ready={len(approved_assessed)}",
            f"host_runs={host_run_count}",
        ),
        gaps=tuple(gaps),
        next_actions=tuple(next_actions),
        source_refs=("R-V2-013", "R-V2-018", "WP-P8-01", "AC-005", "AC-022"),
        critical=True,
    )


def _scope_gate_capability(
    *,
    candidate_assets: tuple[Asset, ...],
    approved_assets: tuple[Asset, ...],
    offline_eval: FlowEvalResponse | None,
    event_types: tuple[str, ...],
) -> ConformanceCapability:
    eval_gate_passed = _offline_eval_assertion_passed(offline_eval, "candidate_target_selection_blocked")
    approval_events = sum(1 for event_type in event_types if event_type == "assets.approved")
    status: ConformanceStatus
    if eval_gate_passed or (approved_assets and approval_events):
        status = "met"
    elif candidate_assets or approved_assets:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    if not eval_gate_passed:
        gaps.append("Offline eval has not yet proven candidate assets are blocked from Host target selection before approval.")
    if not approval_events and approved_assets:
        gaps.append("Approved asset state exists without a visible assets.approved event in the inspected event stream.")
    return ConformanceCapability(
        capability_id="cap.scope_approval_gate",
        title="Scope, approval and quota gate",
        expected="Candidate assets must remain non-executable until user approval binds them to the immutable ScopePolicySnapshot.",
        implemented_as="ControlPlaneStore approval decisions, target selection checks, offline flow assertion for pre-approval blocking.",
        status=status,
        evidence=(
            f"candidate_assets={len(candidate_assets)}",
            f"approved_assets={len(approved_assets)}",
            f"assets.approved_events={approval_events}",
            f"offline_gate_assertion={eval_gate_passed}",
        ),
        gaps=tuple(gaps),
        next_actions=("Keep adding CDN/shared-IP/cross-domain ownership gate scenarios to offline eval.",),
        source_refs=("R-V2-003", "WP-P5-04", "AC-002", "AC-003", "AC-004"),
        critical=True,
    )


def _web_asset_capability(
    *,
    assessment: WebAssessmentRecord | None,
    approved_assets: tuple[Asset, ...],
    offline_eval: FlowEvalResponse | None,
) -> ConformanceCapability:
    planned = int((offline_eval.metrics.get("planned_command_count") if offline_eval else 0) or 0)
    surface = assessment.web_surface if assessment else None
    has_runtime_surface = bool(
        assessment
        and (
            surface.urls
            or surface.services
            or surface.service_observations
            or surface.observed_paths
            or surface.api_endpoints
        )
    )
    if has_runtime_surface:
        status: ConformanceStatus = "met"
    elif planned:
        status = "partial"
    elif approved_assets:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    if not has_runtime_surface:
        gaps.append("Current engagement does not yet contain runtime Web surface observations or candidate findings.")
    if planned and not assessment:
        gaps.append("Offline eval can plan safe Web probes, but the current engagement still needs its own Web assessment.")
    return ConformanceCapability(
        capability_id="cap.web_asset_intelligence",
        title="Web Asset Intelligence Agent",
        expected="Stage 1 should discover/normalize assets and build a non-destructive Web/API/admin/login/exposure surface before deep Host testing.",
        implemented_as="WebSurfaceProbeWorker, dry-run/safe runner, parser fields, Web assessment store, Asset Graph and Web Security Candidates UI.",
        status=status,
        evidence=(
            f"assessment_present={bool(assessment)}",
            f"web_urls={len(surface.urls) if surface else 0}",
            f"service_observations={len(surface.service_observations) if surface else 0}",
            f"candidate_findings={len(assessment.candidate_findings) if assessment else 0}",
            f"offline_planned_commands={planned}",
        ),
        gaps=tuple(gaps),
        next_actions=("Add screenshot/cloud exposure/API schema scenarios and verify real Kali httpx/katana/nuclei-safe execution.",),
        source_refs=("R-V2-002", "R-V2-017", "WP-P5-05", "WP-P5-07", "AC-001"),
        critical=True,
    )


def _host_agent_capability(
    *,
    host_runs: tuple[HostRunRecord, ...],
    prepared_host_runs: tuple[HostRunRecord, ...],
    terminal_host_runs: tuple[HostRunRecord, ...],
    readiness: ReadinessResponse,
) -> ConformanceCapability:
    unified_runtime = all(run.execution_backend == "langgraph_agent_worker" for run in host_runs)
    graph_entrypoints = all(bool(run.graph_entrypoint) for run in host_runs)
    if terminal_host_runs:
        status: ConformanceStatus = "needs_runtime_validation"
    elif host_runs and unified_runtime and graph_entrypoints:
        status = "partial"
    elif readiness.ready_for_stage2:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    if not host_runs:
        gaps.append("No HostRunRecord exists yet for this engagement.")
    if host_runs and not unified_runtime:
        gaps.append("One or more Host Missions are not owned by the unified LangGraph Agent runtime.")
    if terminal_host_runs and not readiness.metrics.get("host_evidence_sync_count"):
        gaps.append("Host runs reached terminal state but no Host evidence sync package is visible yet.")
    gaps.append("Kali real Host run to Command Primitive remains a beta acceptance item.")
    return ConformanceCapability(
        capability_id="cap.host_pentest_agent_runtime",
        title="Host Pentest Agent unified runtime",
        expected="Approved Stage 2 targets should create isolated Host Missions driven by LangGraph, Agent Worker, Tool Runtime and durable Human Gates.",
        implemented_as="PentestHandoff, HostExecutionPlan, HostRunRecord, LangGraph Host subgraph, Agent Worker and context envelope.",
        status=status,
        evidence=(
            f"host_runs={len(host_runs)}",
            f"prepared_host_runs={len(prepared_host_runs)}",
            f"terminal_host_runs={len(terminal_host_runs)}",
            f"unified_runtime={unified_runtime}",
            f"graph_entrypoints={graph_entrypoints}",
        ),
        gaps=tuple(_dedupe(gaps)),
        next_actions=("Run a Kali VM Host handoff against an authorized lab and sync evidence after completion.",),
        source_refs=("R-V2-004", "R-V2-012", "WP-P4-02", "WP-P8-07", "AC-006", "AC-008"),
        critical=True,
    )


def _host_proof_loop_migration_capability(
    *,
    host_runs: tuple[HostRunRecord, ...],
    event_types: tuple[str, ...],
) -> ConformanceCapability:
    host_stage_progress = event_types.count("agent_runtime.host_stage_tool_loop_progress")
    tool_loop_turns = event_types.count("agent_runtime.tool_loop_turn_recorded")
    production_handler_events = event_types.count("agent_runtime.production_service_handler_completed")
    if host_stage_progress:
        status: ConformanceStatus = "needs_runtime_validation"
    elif host_runs:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = [
        "Real Kali Host proof-loop, Metasploit session restore, target-side Command Primitive evidence and L4/L5 feedback remain runtime validation items."
    ]
    if not host_stage_progress:
        gaps.append("Current engagement has not yet produced Host stage LangGraph/tool-loop progress events.")
    return ConformanceCapability(
        capability_id="cap.host_proof_loop_migration",
        title="Host proof-loop migration to Agent Runtime",
        expected="Host L1/L2/L3/PoC/Command Primitive/L4/L5 should keep migrating from remaining hand-written proof-loop components into LangGraph nodes, Tool Runtime envelopes, Evidence Judge feedback, repair reflection and checkpoint resume.",
        implemented_as="Host stage LangGraph state, AgentNodeExecutionEnvelope, recorded replay matrix, production runtime handler, failure attribution refs, repair refs and checkpoint-resume refs.",
        status=status,
        evidence=(
            f"host_runs={len(host_runs)}",
            f"host_stage_progress_events={host_stage_progress}",
            f"tool_loop_turn_events={tool_loop_turns}",
            f"production_handler_completed_events={production_handler_events}",
        ),
        gaps=tuple(_dedupe(gaps)),
        next_actions=("On Kali, run recorded replay first, then real LLM without tools, then real Tool Runtime, and verify proof-loop events before judging exploitation effectiveness.",),
        source_refs=("R-V2-004", "R-V2-009", "R-V2-012", "WP-P2-08", "WP-P8-08", "AC-031"),
        critical=True,
    )


def _long_task_runtime_capability(*, event_types: tuple[str, ...]) -> ConformanceCapability:
    task_events = sum(1 for event_type in event_types if event_type.startswith("agent_runtime.task_"))
    session_events = sum(1 for event_type in event_types if event_type.startswith("agent_runtime.session_"))
    heartbeat_events = sum(1 for event_type in event_types if event_type.endswith("_heartbeat"))
    worker_reports = event_types.count("agent_runtime.worker_reported")
    if heartbeat_events and worker_reports:
        status: ConformanceStatus = "needs_runtime_validation"
    elif task_events or session_events:
        status = "partial"
    else:
        status = "partial"
    gaps = [
        "WebSocket endpoint is available, but real Kali daemon uptime, reconnect behavior and long-run resume stability still require VM validation."
    ]
    if not heartbeat_events:
        gaps.append("No external runner heartbeat is visible in the current engagement yet.")
    return ConformanceCapability(
        capability_id="cap.long_task_session_runtime",
        title="Long-task Agent session runtime",
        expected="Web UI should manage durable Agent sessions with pause/continue/fork, live events, worker heartbeat, background runners and resumable task state.",
        implemented_as="Agent Runtime task/session APIs, Session Cockpit, Worker Pool runner, Agent worker user service, SSE stream, WebSocket stream and poll fallback.",
        status=status,
        evidence=(
            f"task_events={task_events}",
            f"session_events={session_events}",
            f"runner_heartbeat_events={heartbeat_events}",
            f"worker_reports={worker_reports}",
            "websocket_endpoint=/engagements/{engagement_id}/events:ws",
            "sse_endpoint=/engagements/{engagement_id}/events:stream",
        ),
        gaps=tuple(gaps),
        next_actions=("Install the Kali user services, keep initial workers in dry-run/replay, then enable real LLM/tool execution after heartbeat and resume checks pass.",),
        source_refs=("R-V2-009", "R-V2-011", "R-V2-021", "R-V2-023", "AC-026", "AC-029"),
        critical=False,
    )


def _knowledge_skill_capability(readiness: ReadinessResponse) -> ConformanceCapability:
    knowledge_count = int(readiness.metrics.get("knowledge_source_count") or 0)
    approved_skill_count = int(readiness.metrics.get("approved_skill_count") or 0)
    skill_draft_count = int(readiness.metrics.get("skill_draft_count") or 0)
    if knowledge_count and approved_skill_count:
        status: ConformanceStatus = "met"
    elif knowledge_count or approved_skill_count or skill_draft_count:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    if not knowledge_count:
        gaps.append("No active/managed Knowledge source is visible to the runtime gateway.")
    if not approved_skill_count:
        gaps.append("No approved Skill is available for fresh-run experience reuse.")
    if not skill_draft_count:
        gaps.append("Skill Distiller has no draft available for operator review in this workspace.")
    return ConformanceCapability(
        capability_id="cap.knowledge_skill_substrate",
        title="Knowledge/RAG and Skill lifecycle",
        expected="The Agent should load maintainable Knowledge and approved Skills with citations, while successful paths become reviewable Skill drafts.",
        implemented_as="Knowledge Gateway/Catalog, SQL mirror/index runs, Skill Registry, Skill Distiller, runtime context snapshots.",
        status=status,
        evidence=(
            f"knowledge_sources={knowledge_count}",
            f"approved_skills={approved_skill_count}",
            f"skill_drafts={skill_draft_count}",
        ),
        gaps=tuple(gaps),
        next_actions=("Continue pgvector ANN, direct-HTTP network context, Skill offline evaluation and richer publish/reject/deprecate lifecycle.",),
        source_refs=("R-V2-006", "R-V2-008", "WP-P6-02", "WP-P7-02", "AC-011", "AC-012"),
        critical=False,
    )


def _evidence_recovery_capability(
    *,
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    sync_event_count: int,
    readiness: ReadinessResponse,
) -> ConformanceCapability:
    stage1_evidence = len(assessment.evidence_refs) if assessment else 0
    host_sync_count = int(readiness.metrics.get("host_evidence_sync_count") or 0)
    if stage1_evidence and host_sync_count:
        status: ConformanceStatus = "met"
    elif stage1_evidence or host_runs:
        status = "partial"
    else:
        status = "missing"
    gaps: list[str] = []
    if not stage1_evidence:
        gaps.append("No target-bound Stage 1 evidence refs are visible yet; dry-run assessments do not create raw artifacts.")
    if host_runs and not host_sync_count:
        gaps.append("Host runs exist but no synced Host evidence package is visible.")
    return ConformanceCapability(
        capability_id="cap.evidence_recovery_audit",
        title="Evidence, recovery and auditability",
        expected="Evidence, decisions, checkpoints, recovery and branch points should be inspectable and not silently lost.",
        implemented_as="Evidence Explorer, Host evidence sync, Run Recovery, Agent Action recovery candidates, unified report sections.",
        status=status,
        evidence=(
            f"stage1_evidence_refs={stage1_evidence}",
            f"host_evidence_sync_count={host_sync_count}",
            f"host_evidence_sync_events={sync_event_count}",
            f"host_runs={len(host_runs)}",
        ),
        gaps=tuple(gaps),
        next_actions=("After a real Host run, sync evidence and verify Recovery/Report sections before branching or resuming.",),
        source_refs=("R-V2-013", "WP-P8-02", "WP-P8-03", "WP-P8-07", "AC-014"),
        critical=False,
    )


def _offline_eval_capability(offline_eval: FlowEvalResponse | None) -> ConformanceCapability:
    if offline_eval is None:
        return ConformanceCapability(
            capability_id="cap.offline_eval_replay",
            title="Offline eval and replay harness",
            expected="Windows/Kali development should validate Agent flow logic even before real LLM and tool execution are available.",
            implemented_as="Offline Flow Eval API/CLI/UI and in-memory scenario runner.",
            status="needs_runtime_validation",
            gaps=("Offline eval was skipped for this report, or the current scope is not domain-shaped.",),
            next_actions=("Run /flow-evals:run or enable include_offline_eval on this conformance report.",),
            source_refs=("R-V2-009", "R-V2-021", "WP-P8-08", "AC-021"),
        )
    status: ConformanceStatus = "met" if offline_eval.status == "passed" else "partial"
    return ConformanceCapability(
        capability_id="cap.offline_eval_replay",
        title="Offline eval and replay harness",
        expected="Windows/Kali development should validate Agent flow logic even before real LLM and tool execution are available.",
        implemented_as="Offline Flow Eval API/CLI/UI and in-memory scenario runner.",
        status=status,
        evidence=(
            f"eval_status={offline_eval.status}",
            f"scenario={offline_eval.scenario}",
            f"steps={offline_eval.metrics.get('step_count', 0)}",
            f"assertions={offline_eval.metrics.get('assertion_count', 0)}",
        ),
        gaps=tuple(
            step.summary
            for step in offline_eval.steps
            if step.status != "passed"
        ),
        next_actions=("Extend eval with Host proof-loop, MCP/tool result replay and real LLM transcript replay scenarios.",),
        source_refs=("R-V2-009", "R-V2-021", "WP-P8-08", "AC-021"),
    )


def _product_hardening_capability(readiness: ReadinessResponse) -> ConformanceCapability:
    if readiness.overall_status == "ok":
        status: ConformanceStatus = "met"
    elif readiness.overall_status == "warn":
        status = "partial"
    else:
        status = "missing"
    gaps = tuple([*readiness.blockers[:3], *readiness.warnings[:3]])
    return ConformanceCapability(
        capability_id="cap.product_hardening_readiness",
        title="Product hardening and Kali deployment readiness",
        expected="The product should expose local-safe defaults, model/tool configuration, Kali readiness, and explicit blockers before real execution.",
        implemented_as="Readiness API/UI/report, loopback bind guard, model provider config, Kali tool checks and install hints.",
        status=status,
        evidence=(
            f"readiness={readiness.overall_status}",
            f"ready_for_kali={readiness.ready_for_kali_execution}",
            f"ready_for_stage2={readiness.ready_for_stage2}",
            f"missing_tools={readiness.metrics.get('missing_tool_count', 0)}",
        ),
        gaps=gaps,
        next_actions=tuple(readiness.recommended_actions[:4]),
        source_refs=("R-V2-010", "R-V2-011", "WP-P8-04", "AC-016", "AC-020"),
        critical=False,
    )


def _offline_eval_assertion_passed(offline_eval: FlowEvalResponse | None, assertion_id: str) -> bool:
    if offline_eval is None:
        return False
    for step in offline_eval.steps:
        for assertion in step.assertions:
            if assertion.assertion_id == assertion_id:
                return assertion.status == "passed"
    return False


def _alignment_score(capabilities: Sequence[ConformanceCapability]) -> int:
    if not capabilities:
        return 0
    score = sum(_STATUS_SCORE[item.status] for item in capabilities) / len(capabilities)
    return max(0, min(100, round(score * 100)))


def _overall_status(
    alignment_score: int,
    capabilities: Sequence[ConformanceCapability],
) -> ConformanceOverallStatus:
    critical_missing = any(item.critical and item.status == "missing" for item in capabilities)
    if critical_missing or alignment_score < 45:
        return "at_risk"
    if alignment_score < 82 or any(item.status in {"partial", "needs_runtime_validation"} for item in capabilities):
        return "partially_aligned"
    return "aligned"


def _top_gaps(capabilities: Sequence[ConformanceCapability], *, limit: int = 8) -> tuple[str, ...]:
    rows: list[str] = []
    for capability in capabilities:
        if capability.status == "met":
            continue
        for gap in capability.gaps:
            rows.append(f"{capability.capability_id}: {gap}")
            if len(rows) >= limit:
                return tuple(rows)
    return tuple(rows)


def _summary(
    *,
    overall_status: ConformanceOverallStatus,
    alignment_score: int,
    capabilities: Sequence[ConformanceCapability],
) -> str:
    met = sum(1 for item in capabilities if item.status == "met")
    needs = sum(1 for item in capabilities if item.status == "needs_runtime_validation")
    missing = sum(1 for item in capabilities if item.status == "missing")
    return (
        f"Conformance is {overall_status} at {alignment_score}%. "
        f"{met}/{len(capabilities)} capability area(s) are met, {needs} need runtime validation, {missing} are missing."
    )


def _model_dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return dict(value)
    return {}


def _dedupe(values: Sequence[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    rows: list[str] = []
    for value in values:
        text = str(value).strip()
        if not text or text in seen:
            continue
        seen.add(text)
        rows.append(text)
    return tuple(rows)


def _latest_intake_plan_payload(events: tuple[AgentEvent, ...]) -> dict[str, Any]:
    if not events:
        return {}
    payload = events[-1].payload
    if not isinstance(payload, dict):
        return {}
    plan = payload.get("plan")
    return plan if isinstance(plan, dict) else {}
