from __future__ import annotations

import traceback
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from netsec_host_agent_adapter import build_v1_run_invocation
from netsec_v2_contracts import (
    Asset,
    AssetStatus,
    AssetType,
    ContractViolation,
    HostRunRecord,
    RiskMode,
)
from netsec_web_intel_agent import (
    DiscoveredAsset,
    WebSurfaceProbeProfile,
    WebSurfaceProbeWorker,
    build_asset_assessment_package,
    normalize_asset_value,
)

from .engagements import EngagementCreateRequest
from .handoff import build_pentest_handoff
from .store import InMemoryControlPlaneStore


FlowEvalScenarioName = Literal["domain_to_host_handoff_dry_run"]
FlowEvalStatus = Literal["passed", "warning", "failed"]


class FlowEvalAssertion(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    assertion_id: str = Field(min_length=1)
    status: FlowEvalStatus
    expected: str = ""
    observed: str = ""
    message: str = Field(min_length=1)
    severity: Literal["info", "warning", "error"] = "error"


class FlowEvalStepResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    step_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    status: FlowEvalStatus
    summary: str = Field(min_length=1)
    assertions: tuple[FlowEvalAssertion, ...] = Field(default_factory=tuple)
    artifacts: dict[str, Any] = Field(default_factory=dict)


class FlowEvalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: FlowEvalScenarioName = "domain_to_host_handoff_dry_run"
    engagement_id: str = Field(default_factory=lambda: f"flow_eval_{uuid4().hex[:10]}", min_length=1)
    root_domain: str = Field(default="example.test", min_length=1)
    discovered_subdomains: tuple[str, ...] = Field(default_factory=tuple)
    actor_id: str = Field(default="flow_eval", min_length=1)
    risk_mode: RiskMode = RiskMode.STANDARD_VERIFY
    max_steps: int = Field(default=8, ge=1, le=256)
    include_katana: bool = True
    include_nuclei_safe: bool = True
    include_naabu: bool = False
    include_nmap: bool = False

    @model_validator(mode="after")
    def default_discovery_scope(self) -> FlowEvalRequest:
        if self.discovered_subdomains:
            self.discovered_subdomains = tuple(
                normalize_asset_value(AssetType.SUBDOMAIN, item)
                for item in self.discovered_subdomains
                if str(item).strip()
            )
        else:
            root = normalize_asset_value(AssetType.ROOT_DOMAIN, self.root_domain)
            self.root_domain = root
            self.discovered_subdomains = (f"www.{root}",)
        return self


class FlowEvalResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    eval_id: str = Field(min_length=1)
    scenario: FlowEvalScenarioName
    mutation_mode: Literal["isolated_in_memory"]
    status: FlowEvalStatus
    summary: str = Field(min_length=1)
    steps: tuple[FlowEvalStepResult, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)
    event_types: tuple[str, ...] = Field(default_factory=tuple)


def run_flow_eval_scenario(request: FlowEvalRequest | None = None) -> FlowEvalResponse:
    active_request = request or FlowEvalRequest()
    try:
        if active_request.scenario == "domain_to_host_handoff_dry_run":
            return _run_domain_to_host_handoff_dry_run(active_request)
    except Exception as exc:  # noqa: BLE001 - eval should return a diagnostic report instead of crashing API callers.
        return FlowEvalResponse(
            eval_id=f"eval_{uuid4().hex}",
            scenario=active_request.scenario,
            mutation_mode="isolated_in_memory",
            status="failed",
            summary=f"Flow evaluation crashed: {type(exc).__name__}: {str(exc)[:240]}",
            steps=(
                _step(
                    "unhandled_exception",
                    "Unhandled evaluation exception",
                    [
                        _assertion(
                            "flow_eval_exception_captured",
                            False,
                            expected="scenario completes with structured assertions",
                            observed=f"{type(exc).__name__}: {exc}",
                            message="The offline flow evaluator caught an unexpected implementation error.",
                        )
                    ],
                    artifacts={"traceback": traceback.format_exc(limit=8)},
                ),
            ),
        )
    raise ValueError(f"unsupported flow evaluation scenario {active_request.scenario}")


def _run_domain_to_host_handoff_dry_run(request: FlowEvalRequest) -> FlowEvalResponse:
    eval_id = f"eval_{uuid4().hex}"
    store = InMemoryControlPlaneStore()
    steps: list[FlowEvalStepResult] = []

    engagement = store.create_engagement(
        EngagementCreateRequest(
            engagement_id=request.engagement_id,
            root_domains=(request.root_domain,),
            risk_mode=request.risk_mode,
        )
    )
    normalized_root = normalize_asset_value(AssetType.ROOT_DOMAIN, request.root_domain)
    steps.append(
        _step(
            "scope_snapshot",
            "Create isolated Engagement and immutable ScopePolicySnapshot",
            [
                _assertion(
                    "root_domain_normalized",
                    normalized_root in engagement.scope_snapshot.allowed_roots,
                    expected=normalized_root,
                    observed=",".join(engagement.scope_snapshot.allowed_roots),
                    message="The eval engagement is bound to the normalized authorized root domain.",
                ),
                _assertion(
                    "risk_mode_preserved",
                    engagement.scope_snapshot.risk_mode == request.risk_mode,
                    expected=request.risk_mode.value,
                    observed=engagement.scope_snapshot.risk_mode.value,
                    message="Risk mode survives scope snapshot creation.",
                ),
            ],
            artifacts={
                "engagement_id": engagement.engagement_id,
                "scope_snapshot_id": engagement.scope_snapshot.snapshot_id,
            },
        )
    )

    discoveries = tuple(
        DiscoveredAsset(
            asset_type=AssetType.SUBDOMAIN,
            value=value,
            source_id=f"flow-eval-{index}",
            source_type="offline_fixture",
        )
        for index, value in enumerate(request.discovered_subdomains, start=1)
    )
    ingestion = store.ingest_discovered_assets(request.engagement_id, discoveries, actor=request.actor_id)
    candidate_assets = ingestion.assets
    steps.append(
        _step(
            "candidate_ingestion",
            "Ingest discovered Web assets as candidates",
            [
                _assertion(
                    "assets_are_candidates",
                    all(asset.status is AssetStatus.CANDIDATE for asset in candidate_assets),
                    expected="all candidate",
                    observed=",".join(asset.status.value for asset in candidate_assets),
                    message="Discovered assets remain candidate until the operator approves scope.",
                ),
                _assertion(
                    "candidate_source_preserved",
                    all(asset.sources for asset in candidate_assets),
                    expected="source refs present",
                    observed=str(sum(1 for asset in candidate_assets if asset.sources)),
                    message="Candidate assets keep source references for later audit and ownership review.",
                ),
            ],
            artifacts={"asset_ids": [asset.asset_id for asset in candidate_assets]},
        )
    )

    preapproval_blocked, preapproval_error = _select_targets_blocked_before_approval(
        store,
        request.engagement_id,
        tuple(asset.asset_id for asset in candidate_assets),
        actor_id=request.actor_id,
    )
    steps.append(
        _step(
            "preapproval_gate",
            "Verify Stage 2 target selection is blocked before asset approval",
            [
                _assertion(
                    "candidate_target_selection_blocked",
                    preapproval_blocked,
                    expected="ContractViolation",
                    observed=preapproval_error or "selection succeeded",
                    message="Candidate assets cannot be promoted into Host Pentest targets without user approval.",
                )
            ],
        )
    )

    approval = store.approve_assets(
        request.engagement_id,
        tuple(asset.asset_id for asset in candidate_assets),
        actor_id=request.actor_id,
        reason="offline flow evaluation approves owned fixture assets",
    )
    selection = store.select_targets(
        request.engagement_id,
        tuple(asset.asset_id for asset in approval.assets),
        actor_id=request.actor_id,
        reason="offline flow evaluation target selection",
    )
    approved_assets = selection.selected_assets
    steps.append(
        _step(
            "approval_and_target_selection",
            "Approve candidate assets and select Host handoff targets",
            [
                _assertion(
                    "approved_assets_bind_scope",
                    all(asset.status is AssetStatus.APPROVED and asset.scope_snapshot_id for asset in approved_assets),
                    expected="approved assets with scope snapshot binding",
                    observed=",".join(asset.scope_snapshot_id or "" for asset in approved_assets),
                    message="Approved assets carry the immutable scope snapshot before any active Web/Host work.",
                ),
                _assertion(
                    "deep_test_quota_respected",
                    len(approved_assets) <= engagement.scope_snapshot.quotas.deep_test_targets,
                    expected=str(engagement.scope_snapshot.quotas.deep_test_targets),
                    observed=str(len(approved_assets)),
                    message="Target selection stays inside the deep-test target quota.",
                ),
            ],
            artifacts={"approved_asset_ids": [asset.asset_id for asset in approved_assets]},
        )
    )

    before_assessment_gate = store.get_web_assessment(request.engagement_id) is None
    probe_profile = WebSurfaceProbeProfile(
        dry_run=True,
        include_tlsx=False,
        include_wafw00f=False,
        include_cdncheck=False,
        include_katana=request.include_katana,
        include_nuclei_safe=request.include_nuclei_safe,
        include_naabu=request.include_naabu,
        include_nmap=request.include_nmap,
    )
    probe_run = WebSurfaceProbeWorker().run(
        approved_assets,
        profile=probe_profile,
        agent_context=_web_agent_context_fixture(request, approved_assets),
    )
    assessment = store.record_web_assessment(
        request.engagement_id,
        web_surface=probe_run.web_surface,
        asset_ids=tuple(result.asset_id for result in probe_run.asset_results),
        relations=probe_run.relations,
        candidate_findings=probe_run.candidate_findings,
        evidence_refs=probe_run.evidence_refs,
        actor=request.actor_id,
        payload={
            "dry_run": True,
            "run_id": probe_run.run_id,
            "planned_command_count": len(probe_run.planned_commands),
        },
    )
    steps.append(
        _step(
            "web_surface_dry_run",
            "Run approved-only Web surface dry-run planning",
            [
                _assertion(
                    "stage2_gate_was_closed_before_assessment",
                    before_assessment_gate,
                    expected="no Web assessment before Stage 1 probe",
                    observed="missing" if before_assessment_gate else "present",
                    message="The eval confirms this Web/domain handoff should not proceed before Web assessment coverage exists.",
                ),
                _assertion(
                    "web_probe_has_planned_commands",
                    len(probe_run.planned_commands) >= len(approved_assets),
                    expected=f">= {len(approved_assets)}",
                    observed=str(len(probe_run.planned_commands)),
                    message="Web Asset Agent can plan safe probe commands without invoking real Kali tools.",
                ),
                _assertion(
                    "web_probe_commands_are_safe",
                    all(command.safe_only for command in probe_run.planned_commands),
                    expected="safe_only true for every command",
                    observed=str(all(command.safe_only for command in probe_run.planned_commands)),
                    message="Stage 1 planned commands remain non-destructive in offline evaluation.",
                ),
                _assertion(
                    "assessment_covers_selected_assets",
                    set(assessment.asset_ids) == {asset.asset_id for asset in approved_assets},
                    expected="all approved selected assets",
                    observed=",".join(assessment.asset_ids),
                    message="The recorded Web assessment covers exactly the assets selected for handoff.",
                ),
            ],
            artifacts={
                "web_surface_run_id": probe_run.run_id,
                "planned_tools": sorted({command.tool_name for command in probe_run.planned_commands}),
                "web_urls": list(probe_run.web_surface.urls),
                "relation_count": len(probe_run.relations),
            },
        )
    )

    package = build_asset_assessment_package(
        package_id=f"pkg_{uuid4().hex}",
        engagement_id=request.engagement_id,
        scope_snapshot=engagement.scope_snapshot,
        approved_assets=approved_assets,
        relations=assessment.relations,
        web_surface=assessment.web_surface,
        candidate_findings=assessment.candidate_findings,
        evidence_refs=assessment.evidence_refs,
    )
    target_asset = approved_assets[0]
    handoff = build_pentest_handoff(
        package=package,
        scope_snapshot=engagement.scope_snapshot,
        target_asset_id=target_asset.asset_id,
        risk_mode=request.risk_mode,
    )
    invocation = build_v1_run_invocation(
        handoff,
        max_steps=request.max_steps,
        agent_context_file=f"runtime/host-runs/{handoff.run_isolation.run_namespace}/v2-agent-context.json",
    )
    host_run = store.create_host_run(
        HostRunRecord(
            run_id=handoff.run_isolation.run_namespace,
            engagement_id=request.engagement_id,
            handoff=handoff,
            invocation_command=invocation.command,
            execution_requested=False,
        ),
        actor=request.actor_id,
    )
    steps.append(
        _step(
            "stage2_handoff_prepare",
            "Build isolated Host Pentest handoff and prepared run",
            [
                _assertion(
                    "handoff_target_is_approved",
                    handoff.target.asset_id in handoff.approved_asset_ids,
                    expected=handoff.target.asset_id,
                    observed=",".join(handoff.approved_asset_ids),
                    message="Host handoff target is one of the approved assets from the assessment package.",
                ),
                _assertion(
                    "host_command_uses_run_not_present",
                    "run" in invocation.command and "present" not in invocation.command,
                    expected="python -m agent ... run ...",
                    observed=" ".join(invocation.command),
                    message="V2 Host handoff uses the run path and does not invoke legacy present.",
                ),
                _assertion(
                    "host_run_is_prepared_only",
                    not host_run.execution_requested,
                    expected="execution_requested=false",
                    observed=str(host_run.execution_requested).lower(),
                    message="Offline evaluation prepares the Host run without starting real tools.",
                ),
                _assertion(
                    "high_risk_serial_default",
                    handoff.run_isolation.high_risk_serial and handoff.run_isolation.max_parallel_high_risk_actions == 1,
                    expected="serial high-risk actions",
                    observed=handoff.run_isolation.model_dump_json(),
                    message="Prepared Host runs preserve serial high-risk execution defaults.",
                ),
            ],
            artifacts={
                "handoff_id": handoff.handoff_id,
                "run_id": host_run.run_id,
                "target": invocation.target,
                "command": list(invocation.command),
                "service_finding_count": len(handoff.service_findings),
            },
        )
    )

    event_types = tuple(event.event_type for event in store.list_events(request.engagement_id))
    status = _aggregate_status(steps)
    summary = (
        "Offline domain-to-Host handoff flow passed with isolated in-memory state."
        if status == "passed"
        else "Offline domain-to-Host handoff flow produced warnings or failures; inspect step assertions."
    )
    return FlowEvalResponse(
        eval_id=eval_id,
        scenario=request.scenario,
        mutation_mode="isolated_in_memory",
        status=status,
        summary=summary,
        steps=tuple(steps),
        event_types=event_types,
        metrics={
            "step_count": len(steps),
            "assertion_count": sum(len(step.assertions) for step in steps),
            "asset_count": len(candidate_assets),
            "planned_command_count": len(probe_run.planned_commands),
            "host_run_count": len(store.list_host_runs(request.engagement_id)),
            "event_count": len(event_types),
            "dry_run": True,
        },
    )


def _select_targets_blocked_before_approval(
    store: InMemoryControlPlaneStore,
    engagement_id: str,
    asset_ids: tuple[str, ...],
    *,
    actor_id: str,
) -> tuple[bool, str]:
    try:
        store.select_targets(engagement_id, asset_ids, actor_id=actor_id)
    except ContractViolation as exc:
        return True, str(exc)
    return False, ""


def _web_agent_context_fixture(request: FlowEvalRequest, assets: tuple[Asset, ...]) -> dict[str, Any]:
    return {
        "schema_version": "netsec.agent_context/1",
        "context_fingerprint": f"flow-eval:{request.engagement_id}:{len(assets)}",
        "engagement_id": request.engagement_id,
        "agent_role": "web_asset_intelligence",
        "current_phase": "web_surface_assessment",
        "target_assets": [asset.model_dump(mode="json") for asset in assets],
        "safety_policy": {
            "allowed_tool_groups": ["web_surface_safe_probe", "knowledge_lookup", "skill_lookup"],
            "blocked_tool_groups": ["rce", "host_control", "impact"],
            "human_gate_points": ["scope_asset_quota_confirmation", "stage2_host_handoff"],
        },
        "guidance_policy": {
            "autonomy_mode": "bounded_exploration",
            "hard_boundaries": [
                "Only approved assets are eligible for active probing.",
                "Stage 1 never performs RCE, destructive tests, host control, credential exfiltration, or impact.",
            ],
            "soft_constraints": [
                "Prefer safe tool planning and evidence-bound candidate generation over raw output dumping.",
            ],
            "drift_signals": ["target_asset_ids not covered by current Agent Context"],
            "stall_recovery_actions": ["surface missing tool availability and retry plan"],
        },
        "prompt_brief": {
            "task_prompt": (
                "Plan non-destructive Web surface assessment and prepare a Stage 2 handoff only after user approval."
            )
        },
    }


def _assertion(
    assertion_id: str,
    passed: bool,
    *,
    expected: str,
    observed: str,
    message: str,
    severity: Literal["info", "warning", "error"] = "error",
) -> FlowEvalAssertion:
    if passed:
        return FlowEvalAssertion(
            assertion_id=assertion_id,
            status="passed",
            expected=expected,
            observed=observed,
            message=message,
            severity=severity,
        )
    return FlowEvalAssertion(
        assertion_id=assertion_id,
        status="warning" if severity == "warning" else "failed",
        expected=expected,
        observed=observed,
        message=message,
        severity=severity,
    )


def _step(
    step_id: str,
    title: str,
    assertions: list[FlowEvalAssertion],
    *,
    artifacts: dict[str, Any] | None = None,
) -> FlowEvalStepResult:
    status = _aggregate_assertion_status(assertions)
    failed_count = sum(1 for item in assertions if item.status == "failed")
    warning_count = sum(1 for item in assertions if item.status == "warning")
    passed_count = sum(1 for item in assertions if item.status == "passed")
    if failed_count:
        summary = f"{failed_count} failed, {warning_count} warning, {passed_count} passed assertions."
    elif warning_count:
        summary = f"{warning_count} warning, {passed_count} passed assertions."
    else:
        summary = f"All {passed_count} assertions passed."
    return FlowEvalStepResult(
        step_id=step_id,
        title=title,
        status=status,
        summary=summary,
        assertions=tuple(assertions),
        artifacts=artifacts or {},
    )


def _aggregate_assertion_status(assertions: list[FlowEvalAssertion]) -> FlowEvalStatus:
    if any(item.status == "failed" for item in assertions):
        return "failed"
    if any(item.status == "warning" for item in assertions):
        return "warning"
    return "passed"


def _aggregate_status(steps: list[FlowEvalStepResult]) -> FlowEvalStatus:
    if any(step.status == "failed" for step in steps):
        return "failed"
    if any(step.status == "warning" for step in steps):
        return "warning"
    return "passed"
