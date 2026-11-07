from __future__ import annotations

import hashlib
import threading
import ipaddress
import json
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable, Literal, Mapping, Sequence
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from .external_policy import load_model_hints

from netsec_agent_framework import (
    AgentGraphCheckpointRecord,
    AgentGraphNodeRunRecord,
    AgentGraphRunRequest,
    AgentGraphRunResponse,
    AgentGraphRuntimeConfig,
    AgentGraphServiceCall,
    AgentGraphServiceResult,
    NetSecGraphExecutionRuntime,
    NetSecAgentGlobalState,
    canonical_graph_spec,
    build_service_node_handlers,
)
from netsec_v2_contracts import (
    ActionRequest,
    ActionRequestStatus,
    AgentEvent,
    ApprovalDecision,
    ApprovalDecisionType,
    Asset,
    AssetRelation,
    AssetType,
    AssetStatus,
    EvidenceReference,
    HostRunRecord,
    HostRunStatus,
    RelationType,
    ScopePolicySnapshot,
    WebSurface,
)

from netsec_web_intel_agent.domains import is_subdomain, registrable_domain


from .conversation_memory import ConversationMemoryQuery, build_conversation_memory_snapshot
from .coverage_guidance import coverage_gap_guidance
from .event_emitter import emit_control_plane_event
from .status_digest import build_status_digest
from .host_evidence import collect_evidence_refs
from .evidence_diff import evidence_judgement_ref
from .mission_identity import (
    graph_run_id_for,
    graph_thread_id_for,
    runtime_conversation_id,
    stable_product_id,
    stage1_mission_id,
)
from .agent_runtime import (
    AgentRuntimeTask,
    AgentRuntimeTaskCreateRequest,
    task_from_create_request,
)
from .stage2_readiness import stage2_ready_assets, stage2_web_coverage_missing_assets
from .gate_policy import may_auto_approve_candidates
from .store import ControlPlaneStore, EngagementRecord, WebAssessmentRecord

#: Worker kinds that decide *which class applies to which input unit*.  They get
#: the coverage-gap guidance on their task metadata so the applicability
# judgement is asked for where the decision is actually taken (review 03
# §4.10).  The Host run agent receives the same guidance through its own
#: host-stage guidance block.
_COVERAGE_DECIDING_WORKER_KINDS = frozenset({"web_surface", "safe_validation", "attack_correlator"})


# G64: node-level model hints so planning/judging use the strong route and
# fast discovery/probing uses the fast route. The hint rides in task metadata
# and is resolved by the worker against the role profile's primary/fallback
# routes (or an explicit provider/model override).
_NODE_MODEL_HINTS = dict(load_model_hints()["node_model_hints"])


class EngagementAgentFrameworkStateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_framework_state/1"] = "netsec.engagement_agent_framework_state/1"
    engagement_id: str
    global_state: NetSecAgentGlobalState
    source_event_ids: tuple[str, ...] = Field(default_factory=tuple)
    source_sha256: str
    metrics: dict[str, int | float | str | bool] = Field(default_factory=dict)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    derived_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EngagementAgentGraphRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    explicit_goal: str = Field(default="", max_length=1200)
    max_nodes: int = Field(default=12, ge=1, le=100)
    require_langgraph: bool = False
    approved_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    mission_id: str = Field(default="", max_length=180)
    conversation_id: str = Field(default="", max_length=180)
    graph_run_id: str = Field(default="", max_length=180)
    graph_thread_id: str = Field(default="", max_length=180)
    parent_mission_id: str = Field(default="", max_length=180)
    resume_from_checkpoint_id: str = Field(default="", max_length=180)
    fork_from_checkpoint_id: str = Field(default="", max_length=180)
    source_thread_id: str = Field(default="", max_length=180)
    source_checkpoint_namespace: str = Field(default="", max_length=240)
    resume_payload: dict[str, Any] = Field(default_factory=dict)
    materialize_fork_only: bool = False
    branch_id: str = Field(default="", max_length=180)
    reason: str = Field(default="operator requested engagement-backed Agent graph dry-run", max_length=800)
    handler_mode: Literal["binding", "production_plan"] = "production_plan"


class EngagementAgentGraphRunResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_graph_run/1"] = "netsec.engagement_agent_graph_run/1"
    engagement_id: str
    state: EngagementAgentFrameworkStateResponse
    graph_run: AgentGraphRunResponse
    event: AgentEvent
    host_stage_materializations: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


class EngagementAgentGraphRunHistoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    event_id: str
    backend: str
    status: str
    dry_run: bool = True
    graph_runtime_mode: str = ""
    graph_runtime_trace: dict[str, Any] = Field(default_factory=dict)
    source_sha256: str = ""
    initial_state_sha256: str = ""
    final_state_sha256: str = ""
    current_node: str = ""
    current_phase: str = ""
    next_action: str = ""
    checkpoint_ids: tuple[str, ...] = Field(default_factory=tuple)
    pending_interrupt_ids: tuple[str, ...] = Field(default_factory=tuple)
    node_run_count: int = 0
    checkpoint_count: int = 0
    created_at: datetime
    actor: str
    reason: str = ""
    state_summary: dict[str, Any] = Field(default_factory=dict)
    final_state: NetSecAgentGlobalState | None = None


class EngagementAgentGraphRunHistoryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["netsec.engagement_agent_graph_run_history/1"] = "netsec.engagement_agent_graph_run_history/1"
    engagement_id: str
    runs: tuple[EngagementAgentGraphRunHistoryRecord, ...] = Field(default_factory=tuple)
    latest_run: EngagementAgentGraphRunHistoryRecord | None = None
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


def build_engagement_agent_framework_state(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    explicit_goal: str = "",
    branch_id: str = "",
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "",
    graph_thread_id: str = "",
    parent_mission_id: str = "",
    embedding_provider: Any | None = None,
    model_routing_enabled: bool = False,
) -> EngagementAgentFrameworkStateResponse:
    candidate_asset_ids = tuple(asset.asset_id for asset in assets if asset.status is AssetStatus.CANDIDATE)
    approved_asset_ids = tuple(asset.asset_id for asset in assets if asset.status is AssetStatus.APPROVED)
    approved_assets = tuple(asset for asset in assets if asset.status is AssetStatus.APPROVED)
    stage2_ready = stage2_ready_assets(approved_assets, assessment)
    web_coverage_missing = stage2_web_coverage_missing_assets(approved_assets, assessment)
    selected_target_ids = _latest_selected_target_ids(approvals, events)
    evidence_refs = _all_evidence_refs(assessment, events)
    skill_refs = _extract_skill_refs(events, host_runs)
    knowledge_refs = _extract_knowledge_refs(events, assessment)
    latest_intake_plan = _latest_operator_intake_plan_payload(events)
    latest_intake_route = _operator_intake_route_payload(latest_intake_plan)
    resolved_mission_id = mission_id or stage1_mission_id(engagement.engagement_id)
    resolved_conversation_id = conversation_id or runtime_conversation_id(
        engagement.engagement_id,
        "supervisor",
    )
    resolved_graph_run_id = graph_run_id or graph_run_id_for(resolved_conversation_id, branch_id)
    resolved_graph_thread_id = graph_thread_id or graph_thread_id_for(resolved_conversation_id)
    memory = build_conversation_memory_snapshot(
        engagement_id=engagement.engagement_id,
        events=events,
        query=ConversationMemoryQuery(
            agent_role="supervisor",
            mission_id=resolved_mission_id,
            conversation_id=resolved_conversation_id,
            graph_run_id=resolved_graph_run_id,
            max_items=48,
            max_memory_tokens=6000,
            include_deferred=False,
        ),
        embedding_provider=embedding_provider,
    )
    current_node, current_phase = _derive_current_node_and_phase(
        candidate_asset_ids=candidate_asset_ids,
        approved_asset_ids=approved_asset_ids,
        approved_unmeasured_ids=tuple(
            asset.asset_id
            for asset in approved_assets
            if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
            and asset.asset_id not in set(assessment.asset_ids if assessment else ())
        ),
        stage2_ready_asset_ids=tuple(asset.asset_id for asset in stage2_ready),
        selected_target_ids=selected_target_ids,
        assessment=assessment,
        host_runs=host_runs,
        evidence_refs=evidence_refs,
        events=events,
    )
    blockers = _derive_blockers(
        assets=assets,
        approved_asset_ids=approved_asset_ids,
        assessment=assessment,
        selected_target_ids=selected_target_ids,
        host_runs=host_runs,
    )
    metrics = _metrics(
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        events=events,
        approvals=approvals,
        evidence_refs=evidence_refs,
        skill_refs=skill_refs,
        knowledge_refs=knowledge_refs,
        memory_item_count=len(memory.items),
        retained_memory_item_count=len(memory.retained_items),
    )
    warnings = _warnings(
        engagement=engagement,
        assessment=assessment,
        host_runs=host_runs,
        skill_refs=skill_refs,
        knowledge_refs=knowledge_refs,
        memory_cache_key=memory.cache.cache_key,
    )
    state = NetSecAgentGlobalState(
        engagement_id=engagement.engagement_id,
        mission_id=resolved_mission_id,
        conversation_id=resolved_conversation_id,
        graph_run_id=resolved_graph_run_id,
        parent_mission_id=parent_mission_id,
        graph_thread_id=resolved_graph_thread_id,
        branch_id=branch_id,
        current_node=current_node,
        current_phase=current_phase,
        autonomy_mode=_autonomy_mode_for_risk(str(engagement.scope_snapshot.risk_mode.value)),
        operator_intent=_operator_intent(explicit_goal, events, engagement),
        scope_snapshot_id=engagement.scope_snapshot.snapshot_id,
        candidate_asset_ids=candidate_asset_ids,
        approved_asset_ids=approved_asset_ids,
        web_assessment_id=web_assessment_id(assessment),
        selected_target_ids=selected_target_ids,
        host_run_ids=tuple(run.run_id for run in host_runs),
        evidence_refs=tuple(ref.evidence_id for ref in evidence_refs),
        knowledge_refs=knowledge_refs,
        skill_refs=skill_refs,
        loaded_skill_names=tuple(_skill_name_from_ref(ref) for ref in skill_refs),
        tool_manifest_hashes=_tool_manifest_hashes(events, host_runs),
        conversation_memory_refs=tuple(item.memory_id for item in memory.retained_items),
        context_cache_key=memory.cache.cache_key,
        blockers=blockers,
        next_action=_next_action_code(current_node, blockers, assessment, host_runs),
        metrics=metrics,
        metadata={
            "source": "control_plane_event_sourced_bridge",
            "obligation_summary": _obligation_summary(events),
            "obligation_summary_source": {
                "publisher": "framework_state_builder",
                "events": len(events),
            },
            "model_routing_enabled": bool(model_routing_enabled),
            "model_next_proposal": "",
            "mission_id": resolved_mission_id,
            "conversation_id": resolved_conversation_id,
            "graph_run_id": resolved_graph_run_id,
            "graph_thread_id": resolved_graph_thread_id,
            "scope_allowed_roots": list(engagement.scope_snapshot.allowed_roots),
            "risk_mode": engagement.scope_snapshot.risk_mode.value,
            "active_quotas": engagement.scope_snapshot.quotas.model_dump(mode="json"),
            "web_surface": _web_surface_summary(assessment.web_surface if assessment else None),
            "host_run_status_counts": dict(Counter(run.status.value for run in host_runs)),
            "candidate_finding_ids": [
                finding.finding_id
                for finding in (assessment.candidate_findings if assessment else ())
            ],
            "stage2_ready_asset_ids": [asset.asset_id for asset in stage2_ready],
            "web_coverage_missing_asset_ids": [asset.asset_id for asset in web_coverage_missing],
            "operator_intake_start_phase": str(latest_intake_plan.get("start_phase") or "") if latest_intake_plan else "",
            "operator_intake_router_backend": str(latest_intake_route.get("router_backend") or "") if latest_intake_route else "",
            "operator_intake_route": latest_intake_route,
            "conversation_memory_cache": memory.cache.model_dump(mode="json"),
            "state_source_sha256": _source_hash(
                engagement=engagement,
                assets=assets,
                assessment=assessment,
                host_runs=host_runs,
                events=events,
                approvals=approvals,
                explicit_goal=explicit_goal,
                branch_id=branch_id,
            ),
        },
    )
    source_sha256 = str(state.metadata["state_source_sha256"])
    return EngagementAgentFrameworkStateResponse(
        engagement_id=engagement.engagement_id,
        global_state=state,
        source_event_ids=tuple(event.event_id for event in events),
        source_sha256=source_sha256,
        metrics=metrics,
        warnings=warnings,
    )


def build_engagement_agent_framework_state_from_store(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    explicit_goal: str = "",
    branch_id: str = "",
    mission_id: str = "",
    conversation_id: str = "",
    graph_run_id: str = "",
    graph_thread_id: str = "",
    parent_mission_id: str = "",
    embedding_provider: Any | None = None,
    model_routing_enabled: bool = False,
) -> EngagementAgentFrameworkStateResponse:
    return build_engagement_agent_framework_state(
        engagement=store.get_engagement(engagement_id),
        assets=store.list_assets(engagement_id),
        assessment=store.get_web_assessment(engagement_id),
        host_runs=store.list_host_runs(engagement_id),
        events=store.list_events(engagement_id),
        approvals=store.list_approvals(engagement_id),
        explicit_goal=explicit_goal,
        branch_id=branch_id,
        mission_id=mission_id,
        conversation_id=conversation_id,
        graph_run_id=graph_run_id,
        graph_thread_id=graph_thread_id,
        parent_mission_id=parent_mission_id,
        embedding_provider=embedding_provider,
        model_routing_enabled=model_routing_enabled,
    )


def run_engagement_agent_graph_dry_run(
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    *,
    checkpoint_uri: str = "",
    model_routing_enabled: bool = False,
) -> EngagementAgentGraphRunResponse:
    state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        explicit_goal=request.explicit_goal,
        branch_id=request.branch_id,
        mission_id=request.mission_id,
        conversation_id=request.conversation_id,
        graph_run_id=request.graph_run_id,
        graph_thread_id=request.graph_thread_id,
        parent_mission_id=request.parent_mission_id,
        model_routing_enabled=model_routing_enabled,
    )
    graph_runtime = NetSecGraphExecutionRuntime(
        config=AgentGraphRuntimeConfig(
            runtime_id=f"engagement:{engagement_id}:global",
            mode="dry_run",
            require_langgraph=request.require_langgraph,
            thread_id=(
                request.source_thread_id
                if request.resume_from_checkpoint_id and request.source_thread_id
                else request.graph_thread_id or state.global_state.graph_thread_id
            ),
            branch_id=request.branch_id or state.global_state.branch_id,
            checkpoint_uri=checkpoint_uri,
            event_sink="control_plane.agent_framework.graph_run",
            metadata={
                "engagement_id": engagement_id,
                "actor": request.actor_id,
                "handler_mode": request.handler_mode,
            },
        ),
        node_handlers=build_service_node_handlers(_engagement_graph_service_caller(state)),
    )
    graph_run = graph_runtime.run(
        AgentGraphRunRequest(
            initial_state=state.global_state,
            max_nodes=request.max_nodes,
            require_langgraph=request.require_langgraph,
            approved_interrupt_ids=request.approved_interrupt_ids,
            resume_from_checkpoint_id=request.resume_from_checkpoint_id,
            fork_from_checkpoint_id=request.fork_from_checkpoint_id,
            source_thread_id=request.source_thread_id,
            source_checkpoint_namespace=request.source_checkpoint_namespace,
            resume_payload=request.resume_payload,
            materialize_fork_only=request.materialize_fork_only,
            dry_run=True,
            reason=request.reason,
        ),
    )
    event = append_engagement_agent_graph_run_event(
        store,
        engagement_id,
        graph_run=graph_run,
        state=state,
        actor=request.actor_id,
        reason=request.reason,
    )
    append_graph_interrupt_action_requests(
        store,
        engagement_id,
        graph_run=graph_run,
        actor="agent_runtime",
    )
    return EngagementAgentGraphRunResponse(
        engagement_id=engagement_id,
        state=state,
        graph_run=graph_run,
        event=event,
    )


def _relation_rows_from_store_events(events: tuple[AgentEvent, ...]) -> tuple[AssetRelation, ...]:
    relations: list[AssetRelation] = []
    for event in events:
        if event.event_type != "passive_discovery.completed":
            continue
        raw_relations = event.payload.get("relations") if isinstance(event.payload, dict) else None
        if not isinstance(raw_relations, (list, tuple)):
            continue
        for item in raw_relations:
            if not isinstance(item, dict):
                continue
            try:
                relations.append(AssetRelation.model_validate(item))
            except ValueError:
                continue
    return tuple(relations)


def _scope_domain_roots(snapshot: ScopePolicySnapshot) -> tuple[str, ...]:
    roots: list[str] = []
    for root in snapshot.allowed_roots:
        candidate = root.strip().rstrip(".").lower()
        if not candidate or "/" in candidate or candidate.isdigit() or candidate.upper().startswith("AS"):
            continue
        roots.append(registrable_domain(candidate))
        roots.append(candidate)
    return tuple(sorted(set(roots)))


def _host_in_scope(host: str, domain_roots: tuple[str, ...]) -> bool:
    normalized = host.strip().rstrip(".").lower()
    if not normalized:
        return False
    if is_subdomain(normalized):
        return registrable_domain(normalized) in domain_roots
    return normalized in domain_roots


def _service_host(value: str) -> str:
    stripped = value.strip()
    if stripped.startswith("["):
        return stripped[1:].split("]", 1)[0]
    if stripped.count(":") == 1:
        return stripped.split(":", 1)[0]
    return stripped


def _auto_resolve_candidate_assets(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    actor: str,
) -> None:
    """Auto-approve in-scope candidates and auto-reject out-of-scope ones.

    The operator already confirmed the scope snapshot at intake; candidates
    whose registrable domain (or resolved IP/service) is inside that scope are
    safe to approve for non-destructive Stage 1 work.  Out-of-scope rows are
    rejected so the asset review gate does not block the pipeline on noise.
    Private/reserved addresses resolved from in-scope hosts (split-horizon DNS
    leaks) are never auto-approved for an external engagement unless the
    operator explicitly authorized the exact CIDR; they are rejected and
    surfaced as an informational event.
    Boundary flags (WAF/CDN/third-party SaaS) stay visible as informational
    metadata but do not require a per-asset click in auto mode.
    """

    record = store.get_engagement(engagement_id)
    snapshot = record.scope_snapshot
    if not may_auto_approve_candidates(snapshot):
        return
    assets = tuple(store.list_assets(engagement_id))
    candidates = tuple(asset for asset in assets if asset.status is AssetStatus.CANDIDATE)
    if not candidates:
        return
    domain_roots = _scope_domain_roots(snapshot)
    relations = _relation_rows_from_store_events(store.list_events(engagement_id))
    in_scope_ids: set[str] = set()
    # Already-approved assets can also anchor IPs resolved from in-scope hosts.
    in_scope_ids.update(
        asset.asset_id for asset in assets if asset.status is AssetStatus.APPROVED
    )
    private_leak_ids: set[str] = set()

    def _domain_like(asset: Asset) -> bool:
        if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN}:
            return _host_in_scope(asset.value, domain_roots)
        if asset.asset_type is AssetType.URL:
            host = urlsplit(asset.value if "://" in asset.value else f"https://{asset.value}").hostname
            return _host_in_scope(host or "", domain_roots)
        if asset.asset_type is AssetType.SERVICE:
            return _host_in_scope(_service_host(asset.value), domain_roots)
        if asset.asset_type is AssetType.CIDR:
            return asset.value in snapshot.allowed_roots
        if asset.asset_type is AssetType.ASN:
            return asset.value.upper() in {root.upper() for root in snapshot.allowed_roots}
        return False

    def _ip_in_scope(asset: Asset) -> bool:
        try:
            address = ipaddress.ip_address(asset.value)
        except ValueError:
            return False
        # Explicit CIDR roots always count: the operator can authorize a
        # private range by putting the exact CIDR in the scope snapshot.
        for root in snapshot.allowed_roots:
            if "/" not in root:
                continue
            try:
                if address in ipaddress.ip_network(root, strict=False):
                    return True
            except ValueError:
                continue
        resolved_from_in_scope = any(
            relation.relation_type in {RelationType.RESOLVES_TO, RelationType.CNAME_TO}
            and relation.to_asset_id == asset.asset_id
            and relation.from_asset_id in in_scope_ids
            for relation in relations
        )
        if not resolved_from_in_scope:
            return False
        if not address.is_global:
            # RFC1918/loopback/link-local/reserved address reached through an
            # in-scope hostname: keep the evidence visible but never approve
            # it for external probing without an explicit CIDR authorization.
            private_leak_ids.add(asset.asset_id)
            return False
        return True

    for asset in candidates:
        if asset.asset_type is AssetType.IP:
            continue
        if _domain_like(asset):
            in_scope_ids.add(asset.asset_id)
    for asset in candidates:
        if asset.asset_type is AssetType.IP and _ip_in_scope(asset):
            in_scope_ids.add(asset.asset_id)

    in_scope_ids &= {asset.asset_id for asset in candidates}
    out_of_scope_ids = tuple(
        asset.asset_id for asset in candidates if asset.asset_id not in in_scope_ids
    )
    private_leak_ids &= {asset.asset_id for asset in candidates}
    if in_scope_ids:
        store.approve_assets(
            engagement_id,
            tuple(sorted(in_scope_ids)),
            actor_id=actor,
            reason="auto in-scope approval after operator scope confirmation",
            basis="platform_auto",
        )
    if out_of_scope_ids:
        private_leak_ids &= set(out_of_scope_ids)
        if private_leak_ids:
            leak_assets = {
                asset.asset_id: asset.value for asset in assets if asset.asset_id in private_leak_ids
            }
            try:
                emit_control_plane_event(store,
                    engagement_id,
                    event_type="asset_review.private_ip_leak",
                    actor=actor,
                    payload={
                        "asset_ids": sorted(private_leak_ids),
                        "values": sorted(
                            value for value in leak_assets.values() if isinstance(value, str)
                        )[:100],
                        "note": (
                            "Private/reserved addresses resolved from in-scope hosts "
                            "were rejected for the external engagement; add the exact "
                            "CIDR to the authorized scope to probe them explicitly."
                        ),
                    },
                )
            except Exception:  # noqa: BLE001 - evidence events are best-effort.
                pass
        generic_out_of_scope_ids = tuple(
            asset_id for asset_id in out_of_scope_ids if asset_id not in private_leak_ids
        )
        if generic_out_of_scope_ids:
            store.reject_assets(
                engagement_id,
                generic_out_of_scope_ids,
                actor_id=actor,
                reason="auto out-of-scope rejection (registrable domain / IP outside confirmed scope)",
            )
        store.reject_assets(
            engagement_id,
            tuple(sorted(private_leak_ids)),
            actor_id=actor,
            reason=(
                "auto out-of-scope rejection (private/reserved address outside "
                "external authorized scope; split-horizon DNS leak)"
            ),
        )


def _record_host_lane_gap(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    actor: str,
    token: str,
    selected: tuple[str, ...] = (),
    existing: tuple[str, ...] = (),
    reason: str = "",
) -> None:
    """Write one durable "the disposal lane could not start, and why" record.

    One place, because the token is produced by more than one path: the lane entry's own
    failing returns, and the open-mode auto-approval when it declines to approve a gate it
    cannot fill.  A returned token reaches a caller that may drop it; a recorded one
    survives the caller and is what a reader finds afterwards.
    """

    try:
        emit_control_plane_event(store,
            engagement_id,
            event_type=HOST_LANE_ENTRY_GAP_EVENT,
            actor=actor,
            payload={
                "schema_version": "netsec.host_lane_entry_gap/1",
                "token": token,
                "selected_asset_ids": list(selected),
                "existing_host_run_ids": list(existing),
                "reason": reason,
            },
        )
    except Exception:  # noqa: BLE001 - the gap must not mask the failure it names
        pass


def _within_deep_test_quota(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    selected: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...], int]:
    """The targets a platform-chosen batch may dispatch, and the ones the cap defers.

    ``deep_test_targets`` is the operator's capacity for deep testing, not a conclusion
    about a target, so a batch the *platform* chose takes what fits and names the rest --
    one selection over the cap used to be refused outright, which failed the whole lane
    entry and left a run with eligible targets and no Host run.  An operator's own
    selection never passes through here: a request over the cap is refused where the
    operator made it, with a number they can act on.

    The third value is the cap that was read, or ``-1`` when it could not be read at all;
    an unreadable cap must not invent one.
    """

    wanted = tuple(str(item) for item in selected if str(item).strip())
    if not wanted:
        return (), (), 0
    # Resolved outside the try: a missing reader is a programming error, and the fallback
    # below exists for "this engagement's cap could not be read", not for swallowing a
    # NameError and trimming nothing (which is how the first version of this rule silently
    # did nothing at all).
    from .app_helpers import _active_quotas_for_engagement  # noqa: PLC0415

    try:
        quotas = _active_quotas_for_engagement(store, engagement_id)
        cap = int(getattr(quotas, "deep_test_targets", -1))
    except Exception:  # noqa: BLE001 - a cap nobody can read is not a cap of zero
        return wanted, (), -1
    if cap < 0:
        return wanted, (), -1
    return wanted[:cap], wanted[cap:], cap


def _ensure_host_lane_run(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
    actor: str,
    reason: str,
    handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None,
) -> tuple[tuple[str, ...], str]:
    """Make sure the lane that proves web/host obligations is running, once.

    Both lanes prove through the same machinery today (the Host run's channel
    validation), so "enter the lane" means "the run for this target exists".  It is
    created at most once per engagement: a second tick must reuse it, otherwise every
    pass would hand off another run for the same targets -- two decisions for one fact.

    Returns ``(host_run_ids, failure)``; the failure is a token a caller can put in a
    blocker, never a silent empty tuple.
    """

    # The durable selection is resolved before the "a run already exists" branch,
    # because the handoff is a fact about the *targets*, not about who created the
    # run.  Measured on eng_accept_20260917_dvwa_full_r22 and
    # eng_probe_20260918_s18: both have host runs and **zero**
    # ``mission.handoff_recorded`` events, because a run that already existed
    # returned here before the handoff was written -- and the mapping ledger reads
    # that event to close the units it enumerated but never fetched.
    selected = _durable_selected_target_ids(state, store)
    deferred_targets: tuple[str, ...] = ()
    existing = tuple(run.run_id for run in store.list_host_runs(engagement_id))
    if existing:
        if selected:
            _close_handed_off_obligations(
                store=store,
                engagement_id=engagement_id,
                mission_id=_state_mission_id(state),
                selected_asset_ids=selected,
                host_run_ids=existing,
                actor=actor,
            )
        return existing, ""

    def _gap(token: str) -> tuple[tuple[str, ...], str]:
        """Report a lane entry that could not start, durably, once.

        The token used to be returned to a caller that could drop it: the legacy
        ``target_selection`` branch is unreachable under the obligation graph, and a
        handler that returns early records no event either.  Measured on the fifth
        acceptance run: the gate selected its targets at 11:55:30, the first Host run
        appeared at 13:04:54, and nothing in between said why -- no failure event, no
        token, no gap.  One place records it now, for every failing path.
        """

        _record_host_lane_gap(
            store=store,
            engagement_id=engagement_id,
            actor=actor,
            token=token,
            selected=selected,
            existing=existing,
            reason=reason,
        )
        return (), token

    if handoff_fn is None:
        return _gap("host_lane_handoff_unavailable")
    if not selected:
        selected = _stage2_eligible_asset_ids(store, engagement_id, state)
        # The cap is the operator's capacity for deep testing, not a conclusion about a
        # target: the platform's own selection takes what fits and *names* the rest.  A
        # batch over the cap used to be refused outright, which failed the whole lane
        # entry -- a run could hold eligible targets and still never open a Host run.
        selected, deferred_targets, cap = _within_deep_test_quota(
            store=store, engagement_id=engagement_id, selected=selected
        )
        if deferred_targets:
            _record_host_lane_gap(
                store=store,
                engagement_id=engagement_id,
                actor=actor,
                token="stage2_target_quota_limited",
                selected=selected,
                existing=existing,
                reason=(
                    f"the deep-test target cap is {cap}; {len(deferred_targets)} eligible "
                    "target(s) were left for a later batch: "
                    + ", ".join(deferred_targets[:20])
                ),
            )
        if selected:
            try:
                store.select_targets(
                    engagement_id,
                    selected,
                    actor_id=actor,
                    reason=reason or "obligation lane entry selected the eligible targets",
                )
            except Exception:  # noqa: BLE001 - reported through the caller's blocker
                return _gap("host_lane_target_selection_failed")
    if not selected:
        if deferred_targets:
            return _gap("host_lane_target_quota_exhausted")
        return _gap("host_lane_no_eligible_target")
    try:
        run_ids = tuple(handoff_fn(selected, actor, reason))
    except Exception as exc:  # noqa: BLE001 - the lane says why it could not start
        return _gap(f"host_lane_handoff_failed:{type(exc).__name__}")
    if not run_ids:
        return _gap("host_lane_handoff_returned_no_runs")
    _close_handed_off_obligations(
        store=store,
        engagement_id=engagement_id,
        mission_id=_state_mission_id(state),
        selected_asset_ids=selected,
        host_run_ids=run_ids,
        actor=actor,
    )
    return run_ids, ""


def _handed_off_hosts(store: ControlPlaneStore, engagement_id: str, selected_asset_ids: Sequence[str]) -> tuple[str, ...]:
    """The host strings the handed-off assets stand for (url host, domain or ip)."""

    wanted = {str(item).strip() for item in selected_asset_ids if str(item).strip()}
    if not wanted:
        return ()
    hosts: list[str] = []
    try:
        assets = tuple(store.list_assets(engagement_id))
    except Exception:  # noqa: BLE001 - no asset list means no hosts, and nothing is closed
        return ()
    for asset in assets:
        if str(getattr(asset, "asset_id", "") or "") not in wanted:
            continue
        value = str(getattr(asset, "value", "") or "").strip()
        if not value:
            continue
        if "://" in value:
            value = urlsplit(value).hostname or value
        value = value.split("/")[0].strip().lower()
        if value:
            hosts.append(value)
    return tuple(dict.fromkeys(hosts))


def _close_handed_off_obligations(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    mission_id: str,
    selected_asset_ids: Sequence[str],
    host_run_ids: Sequence[str],
    actor: str,
) -> int:
    """Record that this mission handed its targets to phase 2.

    Phase 1 enumerates more than it can settle: a URL a page referenced but nothing fetched is
    an open obligation, and the lane that fetches it is phase 2.  Leaving it open costs three
    verdict attempts and then a platform-authored ``inconclusive`` -- a worse answer than what
    actually happened ("handed to the host lane, host run <id>").

    The handoff is recorded as one event, and the mapping ledger *reads* it: a unit whose
    target was handed off becomes terminal ``not_attempted`` with ``no_capability`` and the
    host run in its reason.  Recording it as a judgement would not work -- a coverage unit's
    identity belongs to the mapping domain, and a judgement row cannot carry it -- and
    inventing a second ledger to hold it is exactly the copying this platform removes.
    """

    hosts = _handed_off_hosts(store, engagement_id, selected_asset_ids)
    if not hosts:
        return 0
    events = tuple(store.list_events(engagement_id))
    reference = ", ".join(str(item) for item in host_run_ids if str(item))
    already = any(
        str(getattr(event, "event_type", "") or "") == MISSION_HANDOFF_EVENT
        and str(getattr(event, "mission_id", "") or "") == str(mission_id or "")
        and tuple((getattr(event, "payload", None) or {}).get("host_run_ids") or ()) == tuple(host_run_ids)
        for event in events
    )
    if already:
        return 0
    emit_control_plane_event(store,
        engagement_id,
        event_type=MISSION_HANDOFF_EVENT,
        actor=actor,
        mission_id=mission_id or None,
        payload={
            "schema_version": "netsec.mission_handoff/1",
            "mission_id": mission_id,
            "selected_asset_ids": [str(item) for item in selected_asset_ids],
            "host_run_ids": [str(item) for item in host_run_ids],
            "hosts": list(hosts),
            "reason": (
                "this mission handed its targets to the host lane for phase-2 validation "
                f"(host run {reference or 'unnamed'})"
            ),
        },
    )
    return 1


def _stage2_eligible_asset_ids(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    """Resolve the asset set an open_mode Stage 2 target-selection gate must
    select.

    One rule, one place -- see ``_stage2_eligible_selection``.  An empty tuple means no
    eligible target exists and the gate must stay parked instead of selecting nothing.
    """

    return _stage2_eligible_selection(store, engagement_id, state)[0]


def _stage2_eligible_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
) -> tuple[tuple[str, ...], str]:
    """The eligible ids *and* which reading produced them.

    One rule, three readings, in that order:

    1. **the run's recorded obligation batch** -- the order the model chose.  Its units name
       the targets the run is working on, so in open mode the *auto-approved* set is the
       targets that batch covers.  This is what makes "the platform auto-approved these
       targets" and "the model chose to work on them" the same statement.
    2. the exact ``eligible_asset_ids`` persisted with the gate's action request (the set
       the operator was shown), otherwise
    3. the run's own ``stage2_ready_asset_ids``.

    The reading travels with the ids and lands in ``targets.selected.routes`` as the reason
    each target is in the batch.  A recorded batch that names no eligible target falls
    through to the readiness reading rather than handing off nothing.

    There used to be a third source -- "otherwise every approved asset" -- and it was the
    one that let the platform hand the whole approved set to the disposal lanes with no
    reading saying those targets were ready.  It is not needed for the direct-entry case:
    ``stage2_ready_asset_ids`` comes from ``stage2_ready_assets(approved, assessment)``,
    which already includes an approved IP/service asset that may enter Host testing without
    Web coverage.  Dropping it is what makes both callers answer from one rule.
    """

    declared, declared_source = _stage2_declared_selection(store, engagement_id, state)
    prioritised, prioritisation_source = _stage1_prioritized_selection(
        store,
        engagement_id,
        declared,
    )
    if prioritised:
        return prioritised, prioritisation_source
    if prioritisation_source:
        # A model prioritisation is the model's target decision.  If every
        # prioritised unit is outside the Stage-2-ready set, that is a named
        # mismatch, not permission for the platform to choose every asset.
        return (), prioritisation_source
    from_batch, batch_source = _stage2_batch_selection(
        store, engagement_id, state, declared
    )
    if from_batch:
        return from_batch, batch_source
    if batch_source:
        # A recorded model batch is authoritative about what it chose. If it
        # names no eligible target, handing over every ready asset converts a
        # model gap into a platform decision and hides that failure on
        # single-target labs such as DVWA.
        return (), batch_source
    return declared, declared_source


def _stage1_prioritized_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    declared: tuple[str, ...],
) -> tuple[tuple[str, ...], str]:
    """Map the mapping agent's own priority decisions onto Stage-2 targets.

    Stage 1 does not exist to fill a vulnerability-obligation matrix.  It may
    finish with a complete asset surface and zero obligations while still having
    a model-authored priority over the assets it observed.  Reading only the
    obligation batch made that valid state look like "nobody chose a target", so
    open mode parked even though the mapping agent had made the decision.

    ``stage1_prioritisation`` accepts an asset id, finding id, finding URL, or
    unit URL as the model's unit.  A finding/URL is resolved to the eligible
    asset whose host it names.  Priority order is high, medium, low; matching
    identifiers within one priority keep the model's event order.
    """

    if not declared:
        return (), ""
    try:
        from .stage1_prioritisation import latest_prioritisation  # noqa: PLC0415

        decided = latest_prioritisation(store.list_events(engagement_id))
    except Exception:  # noqa: BLE001 - an unreadable decision is no decision
        return (), ""
    if not decided:
        return (), ""

    assets_by_id: dict[str, Any] = {}
    for asset_id in declared:
        try:
            assets_by_id[asset_id] = store.get_asset(engagement_id, asset_id)
        except Exception:  # noqa: BLE001 - an unreadable asset cannot be selected
            continue
    if not assets_by_id:
        return (), "model_prioritisation_no_eligible_target"

    finding_hosts: dict[str, str] = {}
    get_assessment = getattr(store, "get_web_assessment", None)
    if callable(get_assessment):
        try:
            assessment = get_assessment(engagement_id)
        except Exception:  # noqa: BLE001 - the asset rows still carry enough identity
            assessment = None
        for finding in getattr(assessment, "candidate_findings", ()) or ():
            finding_id = str(getattr(finding, "finding_id", "") or "").strip()
            finding_url = str(getattr(finding, "url", "") or "").strip()
            host = _host_of(finding_url)
            if finding_id and host:
                finding_hosts[finding_id] = host

    rank = {"high": 0, "medium": 1, "low": 2}
    ordered = sorted(
        decided.items(),
        key=lambda item: (rank.get(item[1].priority, 3), item[0]),
    )
    selected: list[str] = []
    for unit, decision in ordered:
        unit_text = str(unit or "").strip()
        if not unit_text:
            continue
        unit_host = _host_of(unit_text) or finding_hosts.get(unit_text, "")
        for asset_id, asset in assets_by_id.items():
            asset_value = str(getattr(asset, "value", "") or "").strip()
            asset_host = _host_of(asset_value)
            if (
                unit_text == asset_id
                or unit_text == asset_value
                or bool(unit_host and asset_host and unit_host == asset_host)
            ) and asset_id not in selected:
                selected.append(asset_id)
    if selected:
        return tuple(selected), "model_prioritisation"
    return (), "model_prioritisation_no_eligible_target"


def _stage2_declared_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
) -> tuple[tuple[str, ...], str]:
    """The gate's persisted set, otherwise the run's own readiness reading."""

    for event in reversed(store.list_events(engagement_id)):
        if event.event_type != "action_request.created":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        action = payload.get("action_request")
        if not isinstance(action, dict):
            continue
        resume_payload = action.get("resume_payload")
        if not isinstance(resume_payload, dict):
            continue
        if resume_payload.get("interrupt_id") != "select_stage2_targets":
            continue
        ids = tuple(_strings(resume_payload.get("eligible_asset_ids")))
        if ids:
            return ids, "gate_eligible"
    metadata = state.metadata if isinstance(state.metadata, dict) else {}
    ids = tuple(_strings(metadata.get("stage2_ready_asset_ids")))
    if ids:
        return ids, "stage2_ready"
    return (), "no_ready_target"


def _stage2_batch_selection(
    store: ControlPlaneStore,
    engagement_id: str,
    state: NetSecAgentGlobalState,
    declared: tuple[str, ...],
) -> tuple[tuple[str, ...], str]:
    """The declared targets the run's recorded obligation batch is actually about.

    The batch is the model's own order over the ledger, and its units name the targets the
    run is working on.  In open mode the auto-approved set is therefore the targets that
    batch covers -- the operator's design in one sentence: "the batch decide selected *is*
    the auto-approved project".  When nobody chose (the platform's fallback order), the
    reading says ``batch_fallback`` rather than borrowing the model's authority.

    A batch whose units name no declared target changes nothing: the caller keeps the
    readiness reading, so a stale or off-target batch cannot hand off zero targets.
    """

    if not declared:
        return (), ""
    batch = (getattr(state, "metadata", None) or {}).get("obligation_batch")
    if not isinstance(batch, Mapping):
        return (), ""
    selected = tuple(_strings(batch.get("selected")))
    if not selected:
        return (), "empty_model_batch"
    hosts = _obligation_hosts(store, engagement_id, selected)
    if not hosts:
        return (), "model_batch_no_eligible_target"
    covered = tuple(
        asset_id
        for asset_id in declared
        if _asset_host(store, engagement_id, asset_id) in hosts
    )
    if not covered:
        return (), "model_batch_no_eligible_target"
    decided_by = str(batch.get("decided_by") or "")
    source = "model_batch" if decided_by == "model" else "batch_fallback"
    return covered, source


def _obligation_hosts(
    store: ControlPlaneStore,
    engagement_id: str,
    obligation_ids: Sequence[str],
) -> frozenset[str]:
    """The hosts the named obligations' units belong to."""

    from .obligation_runtime import obligation_ledger_from_events  # noqa: PLC0415

    wanted = {str(item) for item in obligation_ids if str(item)}
    if not wanted:
        return frozenset()
    try:
        ledger = obligation_ledger_from_events(tuple(store.list_events(engagement_id)))
    except Exception:  # noqa: BLE001 - an unreadable ledger narrows nothing
        return frozenset()
    hosts = {
        _host_of(record.key.unit_id)
        for obligation_id, record in ledger.records.items()
        if obligation_id in wanted
    }
    return frozenset(host for host in hosts if host)


def _asset_host(store: ControlPlaneStore, engagement_id: str, asset_id: str) -> str:
    try:
        asset = store.get_asset(engagement_id, asset_id)
    except Exception:  # noqa: BLE001 - an unreadable asset cannot be matched to a unit
        return ""
    return _host_of(str(getattr(asset, "value", "") or ""))


def _host_of(value: str) -> str:
    """The host a unit or asset value stands for, spelled the way matching needs it."""

    text = str(value or "").strip().lower()
    if not text:
        return ""
    if "://" in text:
        text = urlsplit(text).hostname or text
    return text.split("/")[0].split(":")[0].strip()


def _stage2_selection_routes(
    store: ControlPlaneStore,
    engagement_id: str,
    asset_ids: tuple[str, ...],
    *,
    source: str,
) -> tuple[dict[str, str], ...]:
    """The shared builder; ``stage2_selection`` owns the lane table and the row shape."""

    from .stage2_selection import selection_routes  # noqa: PLC0415 - one shared builder

    return selection_routes(store, engagement_id, asset_ids, source=source)


def _approve_stage2_target_selection(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    state: Any,
    actor: str,
    reason: str,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None,
) -> dict[str, Any]:
    """Approve one target selection: choose the targets *and* open the Host lane.

    The gate's own options are ``prepare_host_runs`` / ``return_to_web_assessment``
    (``state.py``), so choosing the targets and preparing the lane are one action.  They
    were implemented as two halves in two places: the interrupt-level auto-approval only
    called ``select_targets``, while the "prepare" half lived in the ActionRequest
    approval handler -- and open mode never builds that ActionRequest, because it
    approves the interrupt directly.  Measured on the fifth acceptance run: the targets
    were chosen at 11:55:30, the first Host run appeared at 13:04:54, and nothing in
    between named a reason.

    Both halves live here, and both callers (the interrupt-level auto-approval and the
    operator-approved path) go through it, so the two halves cannot drift again.
    """

    selected, source = _stage2_eligible_selection(store, engagement_id, state)
    if not selected:
        return {
            "selected_asset_ids": [],
            "host_run_ids": [],
            "selection_source": source,
            "gap": "stage2_no_eligible_targets",
        }
    already_selected = bool(_latest_selected_target_ids((), store.list_events(engagement_id)))
    if not already_selected:
        try:
            store.select_targets(
                engagement_id,
                selected,
                actor_id=actor,
                reason=reason,
                routes=_stage2_selection_routes(
                    store, engagement_id, selected, source=source
                ),
            )
        except Exception as error:  # noqa: BLE001 - the gap is what the caller records
            return {
                "selected_asset_ids": list(selected),
                "host_run_ids": [],
                "selection_source": source,
                "gap": f"stage2_target_selection_failed:{type(error).__name__}",
            }
    run_ids, failure = _ensure_host_lane_run(
        store=store,
        engagement_id=engagement_id,
        state=state,
        actor=actor,
        reason=reason,
        handoff_fn=host_handoff_fn,
    )
    return {
        "selected_asset_ids": list(selected),
        "host_run_ids": list(run_ids),
        "selection_source": source,
        "gap": failure,
    }


def _auto_resume_open_mode_gates(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    graph_runtime: Any,
    graph_run: AgentGraphRunResponse,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None = None,
) -> tuple[AgentGraphRunResponse, tuple[dict[str, Any], ...]]:
    """Autonomously approve Human Gates for open_mode engagements.

    Mature product semantics: ``manual_review`` (and safer modes) park the
    graph at every interrupt so the operator decides; ``open_mode`` is the
    explicit "fully open" mode and lets the graph continue through decision
    gates with an audited ``approve`` decision, resuming the durable LangGraph
    checkpoint instead of re-running from the start.

    Only the first (non-resume) production run is eligible; an explicit
    operator resume is never overridden.
    """

    if (
        request.handler_mode != "production_plan"
        or request.resume_from_checkpoint_id
        or graph_run.status != "interrupted"
        or not graph_run.pending_interrupts
    ):
        return graph_run, ()
    try:
        engagement = store.get_engagement(engagement_id)
        risk_mode = str(engagement.scope_snapshot.risk_mode.value)
    except Exception:
        return graph_run, ()
    if risk_mode != "open_mode":
        return graph_run, ()

    merged_node_runs: list[AgentGraphNodeRunRecord] = list(graph_run.node_runs)
    merged_checkpoints: list[AgentGraphCheckpointRecord] = list(graph_run.checkpoints)
    merged_notes: list[str] = list(graph_run.notes)
    approvals: list[dict[str, Any]] = []
    current = graph_run
    # A resume may hit a second gate in the same run; approve a bounded chain.
    for _round in range(3):
        if current.status != "interrupted" or not current.pending_interrupts:
            break
        checkpoint = current.checkpoints[-1] if current.checkpoints else None
        if checkpoint is None or not checkpoint.checkpoint_id:
            break
        interrupt_ids = tuple(item.interrupt_id for item in current.pending_interrupts)
        if "select_stage2_targets" in interrupt_ids:
            # The gate declares three decisions -- prepare the Host lane, go back to the
            # Web assessment, or pause -- and open mode may only take the first one.  It
            # used to take it unconditionally, so a gate with nothing ready was approved
            # into an empty selection and the record then read as "the operator chose
            # these targets".  Approving is now conditional on there being something to
            # prepare: with no ready target the gate stays parked and the reason is
            # recorded, which is the honest form of the option this path cannot take.
            ready, selection_source = _stage2_eligible_selection(
                store, engagement_id, current.final_state
            )
            if not ready:
                _record_host_lane_gap(
                    store=store,
                    engagement_id=engagement_id,
                    actor="runtime_dispatcher",
                    token="stage2_no_eligible_targets",
                    reason=(
                        "the target-selection gate was not auto-approved: the only reading "
                        f"that decides eligibility ({selection_source}) names no target"
                    ),
                )
                break
        resume_request = request.model_copy(
            update={
                "resume_from_checkpoint_id": checkpoint.checkpoint_id,
                "source_thread_id": checkpoint.graph_thread_id,
                "approved_interrupt_ids": tuple(dict.fromkeys((*request.approved_interrupt_ids, *interrupt_ids))),
                "resume_payload": {
                    "decision": "approve",
                    "approved_interrupt_ids": list(interrupt_ids),
                },
                "reason": f"{request.reason or 'open_mode graph run'}; autonomous gate approval",
            }
        )
        try:
            resumed = graph_runtime.run(
                AgentGraphRunRequest(
                    initial_state=current.final_state,
                    max_nodes=request.max_nodes,
                    require_langgraph=True,
                    approved_interrupt_ids=resume_request.approved_interrupt_ids,
                    resume_from_checkpoint_id=resume_request.resume_from_checkpoint_id,
                    fork_from_checkpoint_id=request.fork_from_checkpoint_id,
                    source_thread_id=resume_request.source_thread_id,
                    source_checkpoint_namespace=resume_request.source_checkpoint_namespace,
                    resume_payload=resume_request.resume_payload,
                    materialize_fork_only=request.materialize_fork_only,
                    dry_run=False,
                    reason=resume_request.reason,
                )
            )
        except Exception:
            break
        approval_entry = {
            "interrupt_ids": interrupt_ids,
            "node_id": checkpoint.node_id,
            "checkpoint_id": checkpoint.checkpoint_id,
        }
        if "select_stage2_targets" in interrupt_ids:
            # The gate's own action is "choose the targets *and* open the Host lane"
            # (``prepare_host_runs`` / ``return_to_web_assessment`` in ``state.py``).
            # Both halves now run in one place, and the record says what happened:
            # see ``_approve_stage2_target_selection`` for what splitting them cost.
            approval_entry["stage2_target_selection"] = _approve_stage2_target_selection(
                store=store,
                engagement_id=engagement_id,
                state=resumed.final_state,
                actor="runtime_dispatcher",
                reason="open_mode autonomous Stage 2 target selection",
                host_handoff_fn=host_handoff_fn,
            )
        approvals.append(approval_entry)
        merged_node_runs.extend(resumed.node_runs)
        merged_checkpoints.extend(resumed.checkpoints)
        merged_notes.append(
            f"open_mode auto-approved {len(interrupt_ids)} gate(s) at {checkpoint.node_id} "
            f"(checkpoint {checkpoint.checkpoint_id})."
        )
        current = resumed
    if not approvals:
        return graph_run, ()
    return (
        current.model_copy(
            update={
                "node_runs": tuple(merged_node_runs),
                "checkpoints": tuple(merged_checkpoints),
                "notes": tuple(dict.fromkeys(merged_notes)),
            }
        ),
        tuple(approvals),
    )


def _engagement_parked_on_operator_gate(
    store: ControlPlaneStore,
    engagement_id: str,
    request: "EngagementAgentGraphRunRequest",
) -> str:
    """Reason string when a non-resuming ``graph:run`` must execute zero nodes.

    A run that ended ``interrupted`` with pending interrupts is waiting for the
    operator.  Re-entering the graph from that checkpoint replays the
    pre-interrupt node (measured on a real run: ``stage1_summary`` ->
    ``target_selection`` repeated 23 times in 22 minutes).  The Host stage
    already applies the same rule via ``_host_stage_run_entrypoint``; this is
    the product-graph equivalent, and it is gate-agnostic rather than special
    cased per node.

    Explicit resume/fork/approval calls are exempt: that is the operator
    answering the gate.
    """

    if (
        request.resume_from_checkpoint_id
        or request.fork_from_checkpoint_id
        or request.approved_interrupt_ids
        or request.resume_payload
        or request.materialize_fork_only
    ):
        return ""
    try:
        history = build_engagement_agent_graph_run_history(
            engagement_id=engagement_id,
            events=tuple(store.list_recent_events(engagement_id, limit=200)),
            limit=5,
        )
    except Exception:  # noqa: BLE001 - the guard must never block the caller
        return ""
    latest = history.latest_run
    if latest is None or str(latest.status) != "interrupted" or not latest.pending_interrupt_ids:
        return ""
    pending = ",".join(str(item) for item in list(latest.pending_interrupt_ids)[:3])
    return f"pending_interrupts:{pending}"


def run_engagement_agent_graph(
    store: ControlPlaneStore,
    engagement_id: str,
    request: EngagementAgentGraphRunRequest,
    *,
    checkpoint_uri: str = "",
    passive_discovery_bootstrap: Callable[[], None] | None = None,
    web_surface_bootstrap: Callable[[], None] | None = None,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None = None,
    model_routing_enabled: bool = False,
    obligation_selector_fn: Callable[[Sequence[Any]], Any] | None = None,
    hypothesis_proposer_fn: Callable[[Mapping[str, Any]], Any] | None = None,
    obligation_experiment_fn: Callable[[Mapping[str, Any]], Any] | None = None,
    obligation_verdict_fn: (
        Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None
    ) = None,
    browser_session_store: Any = None,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
) -> EngagementAgentGraphRunResponse:
    """Run one graph generation for an engagement."""
    if request.handler_mode == "production_plan":
        _auto_resolve_candidate_assets(store, engagement_id, actor=request.actor_id)
    state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        explicit_goal=request.explicit_goal,
        branch_id=request.branch_id,
        mission_id=request.mission_id,
        conversation_id=request.conversation_id,
        graph_run_id=request.graph_run_id,
        graph_thread_id=request.graph_thread_id,
        parent_mission_id=request.parent_mission_id,
        model_routing_enabled=model_routing_enabled,
    )
    if request.handler_mode == "production_plan":
        caller = _engagement_graph_production_service_caller(
            store=store,
            engagement_id=engagement_id,
            state=state,
            actor=request.actor_id,
            reason=request.reason,
            passive_discovery_bootstrap=passive_discovery_bootstrap,
            web_surface_bootstrap=web_surface_bootstrap,
            host_handoff_fn=host_handoff_fn,
        )
        caller = _with_obligation_close_gate(
            caller,
            store=store,
            engagement_id=engagement_id,
        )
        caller = _with_obligation_roles(
            caller,
            store=store,
            engagement_id=engagement_id,
            model_hook=obligation_selector_fn,
            hypothesis_hook=hypothesis_proposer_fn,
            experiment_hook=obligation_experiment_fn,
            verdict_hook=obligation_verdict_fn,
            session_store=browser_session_store,
            skill_registry=skill_registry,
            knowledge_registry=knowledge_registry,
            handoff_fn=host_handoff_fn,
            actor=request.actor_id,
            reason=request.reason,
        )
        handler_dry_run = False
    else:
        caller = _engagement_graph_service_caller(state)
        handler_dry_run = True
    graph_runtime = NetSecGraphExecutionRuntime(
        config=AgentGraphRuntimeConfig(
            runtime_id=f"engagement:{engagement_id}:global",
            mode=(
                "production_runtime" if request.handler_mode == "production_plan" else "dry_run"
            ),
            require_langgraph=True,
            thread_id=(
                request.source_thread_id
                if request.resume_from_checkpoint_id and request.source_thread_id
                else request.graph_thread_id or state.global_state.graph_thread_id
            ),
            branch_id=request.branch_id or state.global_state.branch_id,
            checkpoint_uri=checkpoint_uri,
            require_durable_checkpoint=True,
            event_sink="control_plane.agent_framework.graph_run",
            metadata={
                "engagement_id": engagement_id,
                "actor": request.actor_id,
                "handler_mode": request.handler_mode,
                "execution_owner": "agent_worker" if request.handler_mode == "production_plan" else "dry_run",
            },
        ),
        node_handlers=build_service_node_handlers(
            caller,
            dry_run=handler_dry_run,
            progress_refresher=_obligation_progress_refresher(
                store=store,
                engagement_id=engagement_id,
            ),
        ),
    )
    graph_run_request = AgentGraphRunRequest(
            initial_state=state.global_state,
            max_nodes=request.max_nodes,
            require_langgraph=True,
            approved_interrupt_ids=request.approved_interrupt_ids,
            resume_from_checkpoint_id=request.resume_from_checkpoint_id,
            fork_from_checkpoint_id=request.fork_from_checkpoint_id,
            source_thread_id=request.source_thread_id,
            source_checkpoint_namespace=request.source_checkpoint_namespace,
            resume_payload=request.resume_payload,
            materialize_fork_only=request.materialize_fork_only,
            dry_run=False,
            reason=request.reason or "operator requested engagement-backed Agent graph production run",
    )
    parked_reason = (
        _engagement_parked_on_operator_gate(store, engagement_id, request)
        if request.handler_mode == "production_plan"
        else ""
    )
    worker_wait_reason = ""
    if request.handler_mode == "production_plan" and not parked_reason:
        worker_wait_reason = _graph_worker_generation_wait_reason(store, engagement_id)
    if parked_reason:
        # Do not re-enter a graph that is waiting for the operator: it would
        # replay the pre-interrupt node on every poll.
        graph_run = graph_runtime.parked_run(graph_run_request, reason=parked_reason)
    elif worker_wait_reason:
        # A graph service node materializes Runtime work; the worker, not a
        # second graph advance, owns the facts for that node until it reports.
        # Bootstrap events may request another advance while the worker is
        # still running; execute zero nodes rather than selecting Stage 2 from
        # a half-complete Stage 1 snapshot.
        graph_run = graph_runtime.parked_run(
            graph_run_request,
            reason=worker_wait_reason,
            status="waiting_worker",
        )
    else:
        graph_run = graph_runtime.run(graph_run_request)
    graph_run, auto_approvals = _auto_resume_open_mode_gates(
        store=store,
        engagement_id=engagement_id,
        request=request,
        graph_runtime=graph_runtime,
        graph_run=graph_run,
        host_handoff_fn=host_handoff_fn,
    )
    for approval in auto_approvals:
        target_selection = approval.get("stage2_target_selection")
        target_selection_gap = (
            str(target_selection.get("gap") or "")
            if isinstance(target_selection, Mapping)
            else ""
        )
        emit_control_plane_event(store,
            engagement_id,
            event_type="agent_framework.gate_auto_approved",
            actor="runtime_dispatcher",
            mission_id=state.global_state.mission_id or stage1_mission_id(engagement_id),
            conversation_id=state.global_state.conversation_id
            or runtime_conversation_id(engagement_id, "supervisor"),
            graph_run_id=state.global_state.graph_run_id
            or graph_run_id_for(runtime_conversation_id(engagement_id, "supervisor")),
            payload={
                "schema_version": "netsec.agent_framework_gate_approval/1",
                "decision": "approve" if not target_selection_gap else "approve_with_gap",
                "reason": (
                    "open_mode autonomous gate approval"
                    if not target_selection_gap
                    else f"gate approved but target selection did not start: {target_selection_gap}"
                ),
                "interrupt_ids": list(approval["interrupt_ids"]),
                "node_id": approval["node_id"],
                "checkpoint_id": approval["checkpoint_id"],
                "actor_id": "runtime_dispatcher",
                **(
                    {"stage2_target_selection": dict(target_selection)}
                    if isinstance(target_selection, Mapping)
                    else {}
                ),
            },
        )
    event = append_engagement_agent_graph_run_event(
        store,
        engagement_id,
        graph_run=graph_run,
        state=state,
        actor=request.actor_id,
        reason=request.reason,
        event_type="agent_framework.graph_run",
        handler_mode=request.handler_mode,
    )
    append_graph_interrupt_action_requests(
        store,
        engagement_id,
        graph_run=graph_run,
        actor="agent_runtime",
    )
    return EngagementAgentGraphRunResponse(
        engagement_id=engagement_id,
        state=state,
        graph_run=graph_run,
        event=event,
    )


def _obligation_progress_refresher(*, store: ControlPlaneStore, engagement_id: str) -> Any:
    """Republish the run's obligation progress after every graph node.

    The obligation graph decides what to work on from this reading, so it has to be
    recomputed from what the run has recorded so far -- not carried forward from the
    state the run started with.  The derivation lives with the obligation ledger
    (one source); this only publishes its summary under the metadata key the graph
    reads.
    """

    def refresh(_state: Any) -> dict[str, Any]:
        from .obligation_runtime import obligation_summary_from_events

        events = store.list_events(engagement_id)
        summary = obligation_summary_from_events(events)
        return {
            "metadata": {
                "obligation_summary": summary,
                # Provenance: a reader has to be able to tell "nothing was enumerated"
                # from "this reading was derived from nothing".
                "obligation_summary_source": {
                    "publisher": "obligation_progress_refresher",
                    "events": len(events),
                },
            }
        }

    return refresh


def _obligation_summary(events: Sequence[Any]) -> dict[str, Any]:
    """The obligation reading a graph run starts from.

    Derived from the same events everything else reads.  An empty mapping means "no
    reading", which the obligation graph reports out loud instead of treating as
    "nothing to do" -- a run that closes on a missing reading looks finished while
    nothing was worked.
    """

    try:
        from .obligation_runtime import obligation_summary_from_events

        return obligation_summary_from_events(events)
    except Exception:  # noqa: BLE001 - the graph names the missing reading itself
        return {}


def _state_mission_id(state: Any) -> str:
    """The mission a node handler is running for, from either state shape."""

    value = getattr(state, "mission_id", None)
    if value is None and isinstance(state, Mapping):
        value = state.get("mission_id")
    return str(value or "").strip()


def _obligation_close_gate(
    *, store: ControlPlaneStore, engagement_id: str, mission_id: str = ""
) -> dict[str, Any]:
    """Whether the run's obligation ledger lets the graph close, and what is missing.

    Read only, from the run's own events.  The obligation graph's terminal role is
    the report/recovery node, so under that graph this is the completion gate: a run
    may not report completion while an obligation is open, nor while nothing has
    been enumerated at all.

    **The ledger is read for the mission that is asking** (2026-09-18).  One engagement
    holds both lanes of the two-stage flow, so an engagement-wide ledger made one
    mission's completion depend on work another lane had not started yet -- and let a
    finished mission's reading move when its sibling recorded something new.  Events
    with no owner are the engagement's own facts and stay in the reading.
    """

    from .obligation_runtime import (
        close_state,
        events_of_mission,
        obligation_ledger_from_events,
    )
    from .objective_scope import ObjectiveScope, scope_obligation_ledger

    events = events_of_mission(store.list_events(engagement_id), mission_id)
    scope_objectives = ""
    try:
        engagement = store.get_engagement(engagement_id)
        scope_objectives = str(
            getattr(getattr(engagement, "scope_snapshot", None), "objectives", "") or ""
        )
    except Exception:  # noqa: BLE001 - old stores/tests without the reader stay general
        pass
    scope = ObjectiveScope.parse(scope_objectives)
    return close_state(
        scope_obligation_ledger(
            obligation_ledger_from_events(events),
            scope,
        )
    )


def _with_obligation_close_gate(
    caller: Callable[[Any, NetSecAgentGlobalState], Any],
    *,
    store: ControlPlaneStore,
    engagement_id: str,
) -> Callable[[Any, NetSecAgentGlobalState], Any]:
    """Refuse a completion that the obligation ledger does not support.

    Only the obligation graph is guarded: the methodology graph's completion is
    decided by its own gate, and changing that here would be a second rule for the
    same fact.
    """

    def guarded(call: Any, global_state: NetSecAgentGlobalState) -> Any:
        result = caller(call, global_state)
        # The closing role is the node that ends a run, so the close gate rides it.  It
        # used to be keyed on the legacy node name the role was dispatched under, which is
        # how the gate could be skipped -- and the run could report "completed" with the
        # ledger still open.
        if str(getattr(call, "node_id", "")) != "close":
            return result
        if canonical_graph_spec().graph_id != "netsec-v2-obligation-graph":
            return result
        mission_id = _state_mission_id(global_state)
        gate = _obligation_close_gate(
            store=store, engagement_id=engagement_id, mission_id=mission_id
        )
        if gate.get("ready"):
            return result
        # C65: an empty ledger *after* enumeration is a terminal fact with a name, not a
        # run that keeps looking until its node budget runs out.  The name says which of
        # the two empty-ledger cases this is, so the operator can act on it.
        marker = (getattr(global_state, "metadata", None) or {}).get("obligation_enumeration")
        empty_after_enumeration = bool(
            gate.get("obligations_empty")
            and isinstance(marker, Mapping)
            and marker.get("recorded")
        )
        state_patch = dict(getattr(result, "state_patch", None) or {})
        state_patch["metadata"] = {
            **(state_patch.get("metadata") or {}),
            "obligation_close_gate": {
                "mission_id": mission_id,
                "gap_count": gate.get("gap_count", 0),
                "gaps": list(gate.get("gaps") or ())[:20],
                "summary": gate.get("summary") or {},
                "obligations_empty": bool(gate.get("obligations_empty")),
                "empty_after_enumeration": empty_after_enumeration,
            },
        }
        if empty_after_enumeration:
            # The graph spec treats this as a terminal fact.  Keep the gap in
            # metadata, but do not turn a named empty result into a blocked run.
            return result.model_copy(
                update={
                    "status": "completed",
                    "blockers": (),
                    "state_patch": state_patch,
                }
            )
        blockers = tuple(result.blockers or ()) + ("obligation_ledger_not_closed",)
        return result.model_copy(
            update={
                "status": "deferred",
                "blockers": blockers,
                "state_patch": state_patch,
            }
        )

    return guarded


def _prove_obligation_by_experiment(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    obligation: Mapping[str, Any],
    model_hook: Callable[[Mapping[str, Any]], Any] | None,
    session_store: Any = None,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
    actor: str,
) -> dict[str, Any]:
    """Work one obligation as a bounded loop of model-chosen actions.

    The reading always says what happened: which actions the model took, what came back,
    and the evidence reference the judge can cite.  A request that cannot run leaves its
    reason in the transcript and the model gets the next move; a request that runs is the
    evidence.  The login action goes through the platform's one bounded form-login
    capability, so a session it establishes is the *recorded* session the rest of the run
    reuses, and the attempt count has one answer.

    The request runs with the platform's recorded session for the unit's origin when
    there is one, and the reading says which session produced the answer either way.
    """

    from .obligation_consult import consult, consultation_reading
    from .obligation_prove import record_experiment, run_prove_loop
    from .web_login_service import run_form_login

    # What the judge said about the last evidence this obligation produced.  Without it the
    # proof loop was asked blind the second time: it saw its own transcript, but not the
    # verdict that came back, so nothing told it that repeating the same request would get
    # the same answer.  Measured on r25 (2026-09-20): one obligation collected 15
    # experiments and three identical verdicts, and 10 of the run's 13 graph advances ended
    # at ``decide`` with nothing decided.  The judge's own named gap is the most specific
    # instruction the model can be given, so it travels with the obligation.
    previous_verdict = _previous_verdict_for_obligation(
        tuple(store.list_events(engagement_id)), str(obligation.get("obligation_id") or "")
    )
    if previous_verdict:
        obligation = {**dict(obligation), "judge_verdict": previous_verdict}

    session = _session_for_obligation_unit(
        store=store,
        engagement_id=engagement_id,
        obligation=obligation,
        session_store=session_store,
    )

    def _login_runner(action: Mapping[str, Any]) -> Mapping[str, Any]:
        """The model's credentials, spent against the platform's bounded capability."""

        return run_form_login(
            store=store,
            engagement_id=engagement_id,
            target=str(action.get("url") or ""),
            credentials=[
                {
                    "username": str(entry.get("username") or ""),
                    "password": str(entry.get("password") or ""),
                    "why": str(entry.get("why") or ""),
                }
                for entry in (action.get("credentials") or ())
                if isinstance(entry, Mapping)
            ],
            actor_id=actor,
            reason=str(action.get("rationale") or ""),
            session_store=session_store,
            username_field=str(action.get("username_field") or "username"),
            password_field=str(action.get("password_field") or "password"),
            extra_fields=action.get("extra_fields") or {},
        )

    def _session_refresh() -> Mapping[str, Any]:
        return _session_for_obligation_unit(
            store=store,
            engagement_id=engagement_id,
            obligation=obligation,
            session_store=session_store,
        )

    def _consult_runner(action: Mapping[str, Any]) -> Mapping[str, Any]:
        """Read the run's own corpora for this obligation, and record that it did.

        The reading is attributed to the obligation, so "what did this proof look up"
        is one fact in the run's history rather than a background read nobody can
        trace -- and a miss is recorded as loudly as a hit.
        """

        reading = consult(
            kind=str(action.get("kind") or ""),
            query=str(action.get("query") or ""),
            skill_registry=skill_registry,
            knowledge_registry=knowledge_registry,
        )
        emit_control_plane_event(store,
            engagement_id,
            event_type="agent_runtime.obligation_consultation",
            actor=actor,
            payload=consultation_reading(
                reading,
                obligation_id=str(obligation.get("obligation_id") or obligation.get("id") or ""),
            ),
        )
        return reading

    def _load_runner(action: Mapping[str, Any]) -> Mapping[str, Any]:
        """Hand the proof the body of a skill it found, and record that it read it.

        A search says a skill exists; the body is the method.  Measured on
        eng_8de26749375f4715b088: six skill searches and zero ``skill_load`` calls, so no
        methodology reached any proof -- the corpus was fine, the loop had no way to ask
        for the text.  The reading stays attributed to the obligation, and the event keeps
        the name, size and hash rather than a second copy of the corpus.
        """

        from .obligation_consult import load_body, loaded_reading

        reading = load_body(
            kind=str(action.get("kind") or "skill"),
            name=str(action.get("name") or ""),
            skill_registry=skill_registry,
        )
        emit_control_plane_event(store,
            engagement_id,
            event_type="agent_runtime.obligation_skill_loaded",
            actor=actor,
            payload=loaded_reading(
                reading,
                obligation_id=str(obligation.get("obligation_id") or obligation.get("id") or ""),
            ),
        )
        return reading

    def _login_recorder(action: Mapping[str, Any], sweep: Mapping[str, Any]) -> Mapping[str, Any]:
        """Record the login attempt as this obligation's own observation.

        The class standard for ``default_credentials`` and ``brute_force`` is
        ``credential_accepted``: the proof is that the target accepted the credential.  The
        platform's bounded form-login already produces exactly that reading (outcome,
        landing URL, session cookies, which usernames were tried and why) -- but it only
        reached the *transcript*, which the next proof turn reads and the judge does not.
        So the obligation's evidence said "a GET read back the login form" while the run had
        an accepted credential, and the verdict honestly answered "no credential pair was
        ever submitted" (r25, 2026-09-20).

        The password is never recorded: the reading names the credential by username and by
        the caller's own reason for believing in it, which is also what the standard
        requires.
        """

        attempted = [
            {
                "username": str(item.get("username") or ""),
                "why": str(item.get("why") or ""),
                "outcome": str(item.get("outcome") or ""),
                "reason": str(item.get("reason") or ""),
            }
            for item in (sweep.get("attempted") or ())
            if isinstance(item, Mapping)
        ]
        outcome = str(sweep.get("outcome") or "")
        established = outcome == "established"
        facts = {
            "outcome": outcome,
            "reason": str(sweep.get("reason") or ""),
            "attempts_used": sweep.get("attempts_used"),
            "attempts_allowed": sweep.get("attempts_allowed"),
            "attempted": attempted,
            "post_login_url": str(sweep.get("post_login_url") or ""),
            "cookie_names": [str(item) for item in (sweep.get("cookie_names") or ())],
        }
        recorded = record_experiment(
            store=store,
            engagement_id=engagement_id,
            obligation=obligation,
            plan={
                "method": "POST",
                "url": str(action.get("url") or ""),
                # The keys say a credential was submitted; the values are never kept.
                "data": {"username": "", "password": ""},
                "expectation": (
                    "the target accepts this credential and answers with its authenticated "
                    "view instead of the login form"
                ),
                "rationale": str(action.get("rationale") or ""),
                "evidence_shape": "credential_accepted",
                "planned_by": "model",
            },
            observation={
                "ok": established,
                "reason": "" if established else str(sweep.get("reason") or outcome),
                "status": None,
                "observation": json.dumps(facts, ensure_ascii=False, sort_keys=True)[:1500],
                "session_state": "session_present" if established else "no_session",
                "session_id": str(sweep.get("session_id") or ""),
                "login": facts,
            },
            actor=actor,
        )
        return recorded

    loop = run_prove_loop(
        model_hook=model_hook,
        obligation=obligation,
        session=session,
        session_refresh=_session_refresh,
        login_runner=_login_runner,
        consult_runner=_consult_runner,
        load_runner=_load_runner,
        login_recorder=_login_recorder,
    )
    plan = loop.get("plan") or {}
    observation = loop.get("observation") or {}
    reading: dict[str, Any] = {
        "obligation_id": str(obligation.get("obligation_id") or ""),
        "planned": bool(plan),
        "plan_reason": str(loop.get("reason") or ""),
        "method": str(plan.get("method") or ""),
        "url": str(plan.get("url") or ""),
        "rationale": str(plan.get("rationale") or ""),
        "expectation": str(plan.get("expectation") or ""),
        "turns": loop.get("turns"),
        "transcript": list(loop.get("transcript") or ()),
        "missing": list(loop.get("missing") or ()),
        "session_state": str(session.get("session_state") or ""),
        "session_reason": str(session.get("reason") or ""),
    }
    if not loop.get("ok"):
        return reading
    reading.update(
        {
            "executed": bool(observation.get("ok")),
            "status": observation.get("status"),
            "reason": str(observation.get("reason") or ""),
            "body_chars": observation.get("body_chars"),
            "session_state": str(observation.get("session_state") or ""),
            "session_reason": str(observation.get("session_reason") or ""),
        }
    )
    recorded = record_experiment(
        store=store,
        engagement_id=engagement_id,
        obligation=obligation,
        plan=plan,
        observation=observation,
        actor=actor,
    )
    reading["evidence_ref"] = recorded.get("evidence_ref", "")
    return reading


#: The four terminal states a verdict may take -- the obligation ledger's own names.
_VERDICT_STATUSES = ("accepted", "refuted", "inconclusive", "not_attempted")

#: One mission handed its targets to the next lane.  The mapping ledger reads this to close
#: the units it enumerated but never fetched -- see ``_close_handed_off_obligations``.
MISSION_HANDOFF_EVENT = "mission.handoff_recorded"

#: A lane entry that could not start, with the token that says why.  Written by
#: ``_ensure_host_lane_run`` on every failing path, because the token it returns is not
#: enough: a caller that returns early records no event, and a reader then sees targets
#: chosen with no run and no reason.
HOST_LANE_ENTRY_GAP_EVENT = "agent_framework.host_lane_entry_gap"


def _session_for_obligation_unit(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    obligation: Mapping[str, Any],
    session_store: Any,
) -> dict[str, Any]:
    """The recorded session for the obligation's unit origin, or the reason there is none.

    Same resolver the deterministic Web probe uses, so the two cannot disagree about
    whether an origin is authenticated.  An experiment run without a session is not a
    failure: it is an unauthenticated observation, and the reading says so.
    """

    from netsec_v2_contracts.endpoints import endpoint_origin  # noqa: PLC0415

    from .obligation_prove import obligation_unit  # noqa: PLC0415

    unit = obligation_unit(obligation)
    origin = endpoint_origin(unit) if unit else ""
    if not origin:
        return {
            "cookies": (),
            "headers": (),
            "session_id": "",
            "origin": "",
            "reason": "the unit is not a URL, so no browser session applies",
            "session_state": "not_applicable",
        }
    from .app_helpers import session_binding_for_origin  # noqa: PLC0415

    binding = session_binding_for_origin(
        engagement_id, origin, browser_session_store=session_store
    )
    # ``authenticated`` used to be written here whenever a session id existed, which is a
    # conclusion the platform is not entitled to: a recorded cookie jar says the request
    # will carry a session, not that the origin accepted anyone.  Measured on r25
    # (2026-09-20): the experiment that read the target's own login form back reported
    # ``session_state: authenticated``, the verdict model repeated that as fact ("the page
    # is the target's answer and not a login page"), and the observations no longer showed
    # whether the unit had been reached at all.  The reading now states what the platform
    # holds -- a session for this origin, and how it came to exist -- and leaves "was this
    # the target answering" to the reader.
    binding["session_state"] = "session_present" if binding.get("session_id") else "no_session"
    return binding

#: How many verdict attempts one obligation may collect before the platform records the
#: gap as its terminal state.  This is a *backstop*, not a fixed number of retries: the
#: model decides whether another attempt is worth it (the ``missing`` list travels back
#: to it), and this only stops a loop that cannot leave -- an obligation that keeps
#: coming back unaccepted must still end as a named, honest state.
_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION = 3

#: A verify pass that reached the answer the obligation already had.  It is recorded as
#: its own event rather than a second verdict row: the reader must not see one decision
#: written twice (an r23 run collected 47 verdicts on one obligation that way), but the
#: attempt was still spent and the budget has to see it.
OBLIGATION_VERDICT_REPEATED_EVENT = "agent_runtime.obligation_verdict_repeated"


def _obligation_event_type(event: Any) -> str:
    value = getattr(event, "event_type", None)
    if value is None and isinstance(event, Mapping):
        value = event.get("event_type")
    return str(value or "")


def _obligation_event_payload(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if payload is None and isinstance(event, Mapping):
        payload = event.get("payload")
    return payload if isinstance(payload, Mapping) else {}


def _obligation_event_created_at(event: Any) -> str:
    value = getattr(event, "created_at", None)
    if value is None and isinstance(event, Mapping):
        value = event.get("created_at")
    return str(value or "")


def _experiments_for_obligation(
    events: Sequence[Any], obligation_id: str
) -> list[dict[str, Any]]:
    """The observations already recorded for one obligation, oldest first.

    The judge decides from what the run actually saw, so the readings travel to the
    model the way they were recorded -- plan, answer, evidence reference -- instead of
    being summarised into a claim the model never made.
    """

    found: list[dict[str, Any]] = []
    if not obligation_id:
        return found
    for event in events:
        if _obligation_event_type(event) != "agent_runtime.obligation_experiment":
            continue
        payload = _obligation_event_payload(event)
        if str(payload.get("obligation_id") or "") != obligation_id:
            continue
        refs = [
            str(entry)
            for entry in (payload.get("evidence_refs") or ())
            if str(entry).strip()
        ]
        plan = payload.get("plan")
        observation = payload.get("observation")
        found.append(
            {
                "evidence_ref": refs[0] if refs else "",
                "recorded_at": _obligation_event_created_at(event),
                "plan": dict(plan) if isinstance(plan, Mapping) else {},
                "observation": dict(observation) if isinstance(observation, Mapping) else {},
            }
        )
    return found


def _obligation_id_from_claim_id(claim_id: str) -> str:
    """The obligation a verdict's claim id names, however many times it is prefixed.

    The claim id is the obligation id (already ``obligation:...``); an earlier version
    prefixed it again, and a counter that only stripped one prefix would stop matching
    the very obligations it is meant to bound -- the retry bound would silently become
    unbounded for every verdict written before the fix.
    """

    text = str(claim_id or "")
    while text.startswith("obligation:"):
        text = text[len("obligation:") :]
    return f"obligation:{text}" if text else ""


def _verdict_attempts_by_obligation(events: Sequence[Any]) -> dict[str, int]:
    """How many verdict attempts each obligation has spent, by obligation id.

    A pass that reached the answer the obligation already had counts.  It is the same
    question answered again, and *that* is what the attempt budget measures -- leaving it
    uncounted made the budget unreachable for an obligation whose observations stopped
    changing, so the graph cycled ``decide -> prove -> verify`` against the same answer
    until the node budget cut it off: measured on r25 (2026-09-20), 10 of the run's 13
    graph advances ended at ``decide`` with ``node_runs=8`` and nothing decided, seven of
    them re-running from a checkpoint an earlier advance had already reached.
    """

    counts: dict[str, int] = {}
    for event in events:
        event_type = _obligation_event_type(event)
        if event_type == OBLIGATION_VERDICT_REPEATED_EVENT:
            payload = _obligation_event_payload(event)
            obligation_id = _obligation_id_from_claim_id(
                str(payload.get("obligation_id") or payload.get("claim_id") or "")
            )
            if obligation_id:
                counts[obligation_id] = counts.get(obligation_id, 0) + 1
            continue
        if event_type != "agent_runtime.evidence_judgement_recorded":
            continue
        payload = _obligation_event_payload(event)
        rows = payload.get("evidence_judgements")
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            obligation_id = _obligation_id_from_claim_id(str(row.get("claim_id") or ""))
            if obligation_id:
                counts[obligation_id] = counts.get(obligation_id, 0) + 1
    return counts


def _verdict_answer(verdict: Mapping[str, Any]) -> tuple[str, tuple[str, ...]]:
    """What a verdict decided, for "did this pass decide anything new".

    Status plus the named gaps.  The references are deliberately *not* part of it: the
    platform fills one in from the obligation's latest experiment when the model cites
    none, so comparing them would make every pass look like a new answer.
    """

    return (
        str(verdict.get("status") or "").strip().lower(),
        tuple(sorted(str(item) for item in (verdict.get("missing") or ()) if str(item).strip())),
    )


def _previous_verdict_for_obligation(
    events: Sequence[Any], obligation_id: str
) -> dict[str, Any]:
    """The last verdict this obligation already received ({} when there is none).

    A retry that asks the same question gets the same answer.  Measured on the s17
    controlled run: 20 of 51 verdicts were the platform closing an obligation that had
    spent all three attempts, because each attempt was asked blind -- the model was never
    shown its own previous verdict or why it had not settled anything.  This is what the
    next attempt is handed instead.
    """

    latest: dict[str, Any] = {}
    for event in events:
        if _obligation_event_type(event) != "agent_runtime.evidence_judgement_recorded":
            continue
        rows = _obligation_event_payload(event).get("evidence_judgements")
        if not isinstance(rows, (list, tuple)):
            continue
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            if _obligation_id_from_claim_id(str(row.get("claim_id") or "")) != obligation_id:
                continue
            latest = {
                "status": str(row.get("status") or ""),
                "reason": str(row.get("reason") or ""),
                "missing": _string_list(row.get("missing")),
                "evidence_refs": _string_list(row.get("evidence_refs")),
            }
    return latest


def _string_list(value: Any) -> list[str]:
    """A list of non-empty strings from a list/tuple, a single value, or nothing."""

    if isinstance(value, (list, tuple)):
        return [str(entry).strip() for entry in value if str(entry).strip()]
    if value is None:
        return []
    text = str(value).strip()
    return [text] if text else []


def _verdict_from_model(
    hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None,
    record: Any,
    experiments: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """One model answer, normalised; an absent or unusable answer is a *named* gap.

    The platform never fills the status in for the model.  When the answer is missing
    or its status is not one of the four, the reading says so and the caller records
    the gap as the reason -- a run that could not decide is still a run that closes,
    with "nobody decided this" written down instead of silence.
    """

    if hook is None:
        return {
            "decided_by": "platform",
            "status": "",
            "reason": "no_verdict_model_configured",
        }
    # An obligation record or its payload -- the caller may have added the previous
    # verdict to the mapping, so both shapes are accepted rather than one being normalised
    # away at the call site.
    payload = record.to_payload() if hasattr(record, "to_payload") else dict(record)
    try:
        answer = hook(payload, experiments)
    except Exception as exc:  # noqa: BLE001 - a failed call is a named reason, not a verdict
        return {
            "decided_by": "platform",
            "status": "",
            "reason": f"verdict_call_failed:{type(exc).__name__}",
        }
    if not isinstance(answer, Mapping):
        return {
            "decided_by": "platform",
            "status": "",
            "reason": "verdict_answer_not_an_object",
        }
    status = str(answer.get("status") or "").strip().lower()
    if status not in _VERDICT_STATUSES:
        return {
            "decided_by": "platform",
            "status": "",
            "reason": f"verdict_status_unusable:{status or 'missing'}",
            "answer": dict(answer),
        }
    refs = _string_list(answer.get("evidence_refs"))
    for entry in _string_list(answer.get("evidence_ref")):
        refs.insert(0, entry)
    return {
        "decided_by": "model",
        "status": status,
        "reason": str(answer.get("reason") or "").strip(),
        "evidence_shape": str(answer.get("evidence_shape") or "").strip(),
        "missing": _string_list(answer.get("missing")),
        "evidence_refs": list(dict.fromkeys(refs)),
        "counterexample": answer.get("counterexample"),
        "answer": dict(answer),
    }


def _record_obligation_verdict(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    record: Any,
    experiments: Sequence[Mapping[str, Any]],
    verdict: Mapping[str, Any],
    actor: str,
) -> dict[str, Any]:
    """Write one obligation's verdict through the judgement ledger's own door.

    The obligation ledger *adopts* verdicts; it never keeps a second copy.  So the
    verdict is appended as the same ``evidence_judgement_recorded`` event the judge
    writes, keyed by the obligation's identity (unit + class), and it carries the
    reference the model cited.  An acceptance without a target-bound reference is
    downgraded by the ledger itself, not by this function.
    """

    from .obligation_prove import obligation_class, obligation_unit

    payload_of_record = record.to_payload()
    unit = obligation_unit(payload_of_record)
    claim_class = obligation_class(payload_of_record)
    obligation_id = str(getattr(record, "obligation_id", "") or "")
    status = str(verdict.get("status") or "").strip().lower()
    reason = str(verdict.get("reason") or "").strip()
    refs = [str(entry) for entry in (verdict.get("evidence_refs") or ()) if str(entry).strip()]
    missing = [str(entry) for entry in (verdict.get("missing") or ()) if str(entry).strip()]
    # ``obligation_id`` already carries the ``obligation:`` scheme, so the claim id is
    # that id prefixed once -- "obligation:obligation:..." is one identity spelled two
    # ways, and the counter that bounds the retries reads the same prefix.
    claim_id = obligation_id if obligation_id.startswith("obligation:") else f"obligation:{obligation_id}"
    if not status:
        # No usable model answer: the platform records the *gap*, not a verdict.
        status = "inconclusive" if experiments else "not_attempted"
        reason = reason or (
            "the run recorded observations for this obligation but no verdict was returned"
            if experiments
            else "no observation speaks to this obligation and no verdict was returned"
        )
        if "verdict_absent" not in missing:
            missing.append("verdict_absent")
    if not refs:
        latest = experiments[-1] if experiments else {}
        fallback = str(latest.get("evidence_ref") or "")
        if fallback:
            refs.append(fallback)
    emit_control_plane_event(store,
        engagement_id,
        event_type="agent_runtime.evidence_judgement_recorded",
        actor=actor,
        payload={
            "schema_version": "netsec.agent_tool_loop_turn/1",
            "task_id": f"obligation_verdict.{obligation_id}",
            "evidence_judgements": [
                {
                    "claim_id": claim_id,
                    "claim_kind": "finding",
                    "target": unit,
                    "class": claim_class,
                    "status": status,
                    "evidence_refs": refs,
                    "missing": missing,
                    "reason": reason,
                    "evidence_shape": str(verdict.get("evidence_shape") or ""),
                    # A refutation is only a refutation with its counterexample: the
                    # disposition ledger downgrades one that arrives without it.
                    "counterexample": verdict.get("counterexample"),
                    "decided_by": str(verdict.get("decided_by") or "model"),
                }
            ],
        },
    )
    return {
        "obligation_id": obligation_id,
        "status": status,
        "reason": reason,
        "evidence_refs": refs,
        "observations": len(experiments),
        "decided_by": str(verdict.get("decided_by") or "model"),
        # The caller tells "a verdict was written" from "there was nothing to judge yet"
        # by this flag: the guard above returns the same shape with 0.
        "recorded": 1,
    }


def _verify_batch_obligations(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    ledger: Any,
    global_state: NetSecAgentGlobalState,
    verdict_hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None,
    actor: str,
) -> dict[str, Any]:
    """Verify every obligation of the batch ``decide`` selected.

    ``verify`` used to conclude exactly one obligation per graph pass, whatever the batch
    size, so the number of passes was the number of obligations: measured on the fifth
    acceptance run, ``enumerate`` executed 89 times and the run took 74 graph passes
    (70 of them ending blocked at ``decide``) for a single-target engagement.  The batch
    is decide's unit, so verify concludes the batch; the per-obligation guards are
    unchanged and each obligation still reports its own outcome.
    """

    metadata = getattr(global_state, "metadata", None) or {}
    current_id = str(metadata.get("current_obligation_id") or "")
    batch = metadata.get("obligation_batch")
    batch = batch if isinstance(batch, Mapping) else {}
    selected = [str(entry) for entry in (batch.get("selected") or ()) if str(entry)]
    candidates: list[str] = []
    for obligation_id in (current_id, *selected):
        if obligation_id and obligation_id not in candidates:
            candidates.append(obligation_id)
    if not candidates:
        # No batch was recorded; the single-obligation form picks for itself, and that
        # keeps the role working for a state that arrived without one.
        return _verify_one_obligation(
            store=store,
            engagement_id=engagement_id,
            ledger=ledger,
            global_state=global_state,
            verdict_hook=verdict_hook,
            actor=actor,
        )

    recorded = 0
    readings: list[dict[str, Any]] = []
    for obligation_id in candidates:
        record = ledger.records.get(obligation_id)
        if record is None:
            continue
        if record.terminal:
            # Already settled in this pass (or earlier): verify it once, not twice.
            continue
        reading = _verify_one_obligation(
            store=store,
            engagement_id=engagement_id,
            ledger=ledger,
            global_state=global_state,
            verdict_hook=verdict_hook,
            actor=actor,
            obligation_id=obligation_id,
        )
        readings.append(reading)
        if int(reading.get("recorded") or 0):
            recorded += int(reading["recorded"])
    reason = "batch_verified" if recorded else (
        str(readings[0].get("reason") or "") if readings else "batch_already_terminal"
    )
    return {
        "obligation_id": str(readings[0].get("obligation_id") or "") if readings else "",
        "recorded": recorded,
        "reason": reason,
        "batch": readings,
        "note": (
            f"Verified {recorded} obligation(s) of the batch decide selected; each one's "
            "own reading is under `batch`."
        ),
    }
def _verify_one_obligation(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    ledger: Any,
    global_state: NetSecAgentGlobalState,
    verdict_hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None,
    actor: str,
    obligation_id: str = "",
) -> dict[str, Any]:
    """Turn one obligation's recorded observations into its terminal state.

    ``prove`` records what the run saw; this role decides what it means.  Without it
    the obligation stayed open and the graph re-proved it: measured on the 2026-09-18
    controlled run, one obligation collected 40 experiments while the run's 35
    hypotheses all stayed ``never_tested`` and the judge was never asked about a class.
    """

    from .obligations import MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED

    metadata = getattr(global_state, "metadata", None) or {}
    current_id = str(metadata.get("current_obligation_id") or "")
    if not current_id:
        batch = metadata.get("obligation_batch")
        batch = batch if isinstance(batch, Mapping) else {}
        selected = [str(entry) for entry in (batch.get("selected") or ()) if str(entry)]
        current_id = selected[0] if selected else ""
    events = store.list_events(engagement_id)
    attempts = _verdict_attempts_by_obligation(events)
    record = None
    exhausted = False
    requested = str(obligation_id or "").strip()
    if requested and requested in ledger.records:
        # An explicit request is how the batch form asks about one named obligation.  The
        # single-obligation form below still picks for itself when nobody named one.
        record = ledger.records[requested]
        exhausted = attempts.get(requested, 0) >= _MAX_VERDICT_ATTEMPTS_PER_OBLIGATION
    else:
        order: list[str] = []
        for candidate in (current_id, *(str(item.obligation_id) for item in ledger.open_records())):
            if candidate and candidate not in order and candidate in ledger.records:
                order.append(candidate)
        if not order:
            return {
                "obligation_id": "",
                "recorded": 0,
                "reason": "every_obligation_is_terminal",
                "note": "Every obligation already has a terminal state; nothing to verify.",
            }
        for candidate in order:
            if attempts.get(candidate, 0) < _MAX_VERDICT_ATTEMPTS_PER_OBLIGATION:
                record = ledger.records[candidate]
                break
        if record is None:
            # Every open obligation has spent its attempts.  The gap is now the terminal
            # state: the run stops asking the same question and writes down that it could
            # not settle this unit x class, instead of spinning on it.
            record = ledger.records[order[0]]
            exhausted = True
    # C66: the disposal lane *is* the proof for an obligation it was entered for.  The
    # graph's prove -> verify edge is unconditional, so without this a verdict would be
    # recorded for an obligation whose lane is still running -- and with no experiment
    # recorded yet the honest-looking answer is "not_attempted", which closes work that is
    # in flight.  (The old compiler had the same protection as a node that did not advance
    # while its service handler was pending; the obligation graph says it itself.)
    lane = (getattr(global_state, "metadata", None) or {}).get("obligation_lane")
    if (
        not exhausted
        and isinstance(lane, Mapping)
        and str(lane.get("obligation_id") or "") == str(record.obligation_id)
        and tuple(lane.get("host_run_ids") or ())
    ):
        return {
            "obligation_id": str(record.obligation_id),
            "recorded": 0,
            "reason": "proof_in_flight",
            "note": (
                "This obligation is being proved in the disposal lane "
                f"({', '.join(str(item) for item in lane.get('host_run_ids') or ())}); "
                "no verdict is recorded until the lane reports."
            ),
        }
    experiments = _experiments_for_obligation(
        events, str(record.obligation_id)
    )
    # Nothing observed, nothing to judge.  ``prove -> verify`` is unconditional, so a
    # verify pass can arrive before any experiment for this obligation has run -- and the
    # platform used to write the named gap as a *terminal* ``not_attempted`` in that case.
    # That both ended the obligation and spent one of its three attempts, because the
    # attempt counter counts recorded verdicts: measured on
    # eng_accept_20260919_dvwa_full_r23, three such writes eleven seconds apart closed a
    # SQL-injection obligation for good, and the probe that returned the decisive MariaDB
    # error arrived six minutes later.  An unobserved obligation goes back to ``prove``;
    # only a conclusion -- or a budget spent on attempts that ran something -- ends it.
    if not exhausted and not experiments:
        return {
            "obligation_id": str(record.obligation_id),
            "recorded": 0,
            "reason": "no_observation_yet",
            "note": (
                "No experiment has run for this obligation yet, so there is nothing to "
                "judge; the loop goes back to prove it."
            ),
        }
    # A retry that asks the same question gets the same answer: the model is handed its
    # own previous verdict and why the obligation is still open, so attempt 2 and 3 are a
    # second look instead of a resubmission (s17: 20 of 51 verdicts were the platform
    # closing obligations that had spent all three attempts).
    previous = _previous_verdict_for_obligation(events, str(record.obligation_id))
    ask = record.to_payload()
    if previous:
        ask = {
            **ask,
            "previous_answer": previous,
            "validation_error": (
                f"the previous verdict was {previous.get('status') or 'blank'} and the "
                f"obligation is still open"
                + (
                    f" because {', '.join(previous.get('missing') or ())}"
                    if previous.get("missing")
                    else ""
                )
            ),
        }
    if exhausted:
        # The last attempt is asked as a close-out: the model is told there is no
        # further attempt, so "here is what the run could not settle, and this is what
        # it is missing" is a legal answer instead of a way to keep the question open.
        ask = {
            **ask,
            "close_out": True,
            "close_out_reason": (
                f"this obligation has used its {_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION} "
                "verdict attempts without settling; there will be no further attempt"
            ),
        }
    verdict = _verdict_from_model(verdict_hook, ask, experiments)
    if exhausted and not verdict.get("status"):
        # A usable close-out answer *is* the verdict.  Only an unusable one (no answer,
        # or a status outside the four) falls back to the platform's named gap.  Measured
        # while auditing the role (2026-09-18): the close-out answer was computed and then
        # overwritten unconditionally, so obligations read "the platform decided" for work
        # the model had just decided -- and the model call was paid for and dropped.
        verdict = {
            "decided_by": "platform",
            "status": "inconclusive",
            "reason": (
                f"this obligation used its {_MAX_VERDICT_ATTEMPTS_PER_OBLIGATION} verdict "
                "attempts without settling, and the close-out answer carried no usable "
                f"status ({verdict.get('reason') or 'no answer'})"
            ),
            "missing": ["verdict_retry_budget_exhausted"],
            "evidence_refs": list(verdict.get("evidence_refs") or ()),
            "evidence_shape": "",
        }
    if exhausted:
        # Spending the budget is the fact that makes an unsettled answer final: the
        # obligation ledger keeps an unsettled verdict open so the next attempt is a
        # second look, so the write that spends the budget has to say so.  Without
        # this the usable-but-unsettled close-out answer left the obligation open and
        # the loop asked the same question forever.
        _final_status = str(verdict.get("status") or "").strip().lower()
        if _final_status not in {"accepted", "refuted"}:
            _missing = [str(item) for item in (verdict.get("missing") or ()) if str(item).strip()]
            if MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED not in _missing:
                verdict = {
                    **verdict,
                    "missing": [*_missing, MISSING_VERDICT_RETRY_BUDGET_EXHAUSTED],
                }
    # An answer that is the same answer is not a second look.  With a verdict that settles
    # the obligation this never fires (the ledger closes it and the loop stops selecting
    # it); it fires while the obligation is still open and the loop keeps coming back with
    # the same conclusion -- measured on eng_accept_20260919_dvwa_full_r23: one obligation
    # collected **47** verdicts in eleven minutes, accepted and inconclusive alternating.
    # Writing the same verdict again changes nothing a reader can see.
    #
    # It is still an attempt.  Not spending one made the budget unreachable exactly where
    # it is the only way out -- an obligation whose observations stopped changing -- and
    # the graph then cycled ``decide -> prove -> verify`` on the same answer until its node
    # budget cut it off (r25: nine advances, each ending at ``decide`` with nothing
    # decided).  The repeat is recorded as its own event so the reader still sees one
    # verdict row per decision, and the third attempt is followed by the close-out pass
    # that writes the terminal state with its named gap.
    if previous and _verdict_answer(previous) == _verdict_answer(verdict):
        emit_control_plane_event(store,
            engagement_id,
            event_type=OBLIGATION_VERDICT_REPEATED_EVENT,
            actor=actor,
            payload={
                "schema_version": "netsec.obligation_verdict_repeat/1",
                "obligation_id": str(record.obligation_id),
                "status": str(verdict.get("status") or ""),
                "missing": list(_verdict_answer(verdict)[1]),
                "attempt": attempts.get(str(record.obligation_id), 0) + 1,
                "reason": "verdict_unchanged",
            },
        )
        return {
            "obligation_id": str(record.obligation_id),
            "recorded": 0,
            "reason": "verdict_unchanged",
            "note": (
                "This verify pass reached the same answer as the previous one; nothing new "
                "was decided, so no verdict is written -- but the attempt is spent, which "
                "is what lets the loop reach its close-out and end with a named gap."
            ),
        }
    written = _record_obligation_verdict(
        store=store,
        engagement_id=engagement_id,
        record=record,
        experiments=experiments,
        verdict=verdict,
        actor=actor,
    )
    if not written.get("recorded"):
        # The guard above declined to judge (nothing observed yet).  Say so instead of
        # claiming a verdict was recorded: the caller routes back to ``prove``.
        return written
    written["note"] = (
        f"Recorded {written['status']} for {written['obligation_id']} "
        f"(decided_by={written['decided_by']}, {written['observations']} observation(s))."
    )
    return written


def _propose_hypotheses_once(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    model_hook: Callable[[Mapping[str, Any]], Any] | None,
    actor: str,
) -> dict[str, Any]:
    """Raise the model's leads over the observed surface -- once per engagement.

    Bounded on purpose: the proposals are recorded as ``agent_hypotheses`` and the
    hypothesis ledger keys them by target+class, so asking again would either repeat
    the same facts or invent new ones on every tick.  A reading is returned in all
    cases, including the ticks that did nothing and why.
    """

    from .hypothesis_ledger import ledger_from_events as hypothesis_ledger_from_events
    from .obligation_hypotheses import propose_hypotheses

    events = tuple(store.list_events(engagement_id))
    if hypothesis_ledger_from_events(events).records:
        return {"recorded": 0, "reason": "hypotheses_already_proposed"}
    return propose_hypotheses(
        store=store,
        engagement_id=engagement_id,
        model_hook=model_hook,
        actor=actor,
        events=events,
    )


def _with_obligation_roles(
    caller: Callable[[Any, NetSecAgentGlobalState], Any],
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    model_hook: Callable[[Sequence[Any]], Any] | None = None,
    hypothesis_hook: Callable[[Mapping[str, Any]], Any] | None = None,
    experiment_hook: Callable[[Mapping[str, Any]], Any] | None = None,
    verdict_hook: Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Any] | None = None,
    session_store: Any = None,
    skill_registry: Any = None,
    knowledge_registry: Any = None,
    handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None = None,
    actor: str = "agent_worker",
    reason: str = "",
) -> Callable[[Any, NetSecAgentGlobalState], Any]:
    """Serve the obligation graph's supervisor and proof roles from the ledger.

    Under the obligation graph the supervisor's job is to read the ledger and record
    which obligations to work next -- it is not the legacy Stage-2 handoff, and
    serving it from there is what made every web obligation fail with a handoff
    contract violation on every tick.  The proof role is dispatched to the lane that
    owns the obligation's domain; a domain without a lane becomes a named gap rather
    than another lane's work.
    """

    from .obligation_runtime import (  # noqa: PLC0415
        decide_patch,
        obligation_ledger_from_events,
        prove_lane_for,
    )

    def guarded(call: Any, global_state: NetSecAgentGlobalState) -> Any:
        if canonical_graph_spec().graph_id != "netsec-v2-obligation-graph":
            return caller(call, global_state)
        role = str(getattr(call, "graph_node_id", "") or "")
        if role not in {"enumerate", "decide", "prove", "verify"}:
            return caller(call, global_state)

        ledger = obligation_ledger_from_events(store.list_events(engagement_id))
        if role == "enumerate":
            # Observations first (the surface lane), then the model's leads over what it
            # just saw: a ledger of mapping facts alone closes without examining a single
            # vulnerability class.
            result = caller(call, global_state)
            if result.status != "completed":
                state_patch = dict(getattr(result, "state_patch", None) or {})
                state_patch["metadata"] = {
                    **(state_patch.get("metadata") or {}),
                    "obligation_hypotheses": {
                        "recorded": 0,
                        "reason": "enumeration_not_completed",
                    },
                }
                return result.model_copy(update={"state_patch": state_patch})
            risk_mode = str(
                (global_state.metadata or {}).get("risk_mode") or ""
            ).strip().lower()
            if risk_mode == "open_mode":
                try:
                    before_assets = tuple(store.list_assets(engagement_id))
                    before_candidate_ids = {
                        asset.asset_id
                        for asset in before_assets
                        if asset.status is AssetStatus.CANDIDATE
                    }
                    _auto_resolve_candidate_assets(
                        store,
                        engagement_id,
                        actor=actor,
                    )
                    fresh_assets = tuple(store.list_assets(engagement_id))
                    approved_ids = tuple(
                        asset.asset_id
                        for asset in fresh_assets
                        if asset.status is AssetStatus.APPROVED
                    )
                    candidate_ids = tuple(
                        asset.asset_id
                        for asset in fresh_assets
                        if asset.status is AssetStatus.CANDIDATE
                    )
                    assessment = store.get_web_assessment(engagement_id)
                    assessed_ids = set(
                        assessment.asset_ids if assessment is not None else ()
                    )
                    unmeasured_web_ids = tuple(
                        asset.asset_id
                        for asset in fresh_assets
                        if asset.asset_id in approved_ids
                        and asset.asset_type
                        in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
                        and asset.asset_id not in assessed_ids
                    )
                    auto_resolved_ids = tuple(
                        sorted(before_candidate_ids - set(candidate_ids))
                    )
                    state_patch = dict(result.state_patch or {})
                    state_patch["approved_asset_ids"] = list(approved_ids)
                    state_patch["candidate_asset_ids"] = list(candidate_ids)
                    state_patch["metadata"] = {
                        **(state_patch.get("metadata") or {}),
                        "candidate_auto_resolution": {
                            "resolved_ids": list(auto_resolved_ids),
                            "unmeasured_web_ids": list(unmeasured_web_ids),
                        },
                        **(
                            {
                                "web_coverage_missing_asset_ids": list(
                                    unmeasured_web_ids
                                )
                            }
                            if unmeasured_web_ids
                            else {}
                        ),
                    }
                    state_patch["metrics"] = {
                        **dict(result.metrics or {}),
                        "auto_resolved_candidate_asset_count": len(
                            auto_resolved_ids
                        ),
                        "post_auto_approval_unmeasured_web_asset_count": len(
                            unmeasured_web_ids
                        ),
                    }
                    result = result.model_copy(
                        update={
                            "state_patch": state_patch,
                            "status": "deferred" if unmeasured_web_ids else result.status,
                        }
                    )
                    if unmeasured_web_ids:
                        return result
                except Exception as exc:  # noqa: BLE001 - discovery may continue visibly
                    state_patch = dict(result.state_patch or {})
                    state_patch["metadata"] = {
                        **(state_patch.get("metadata") or {}),
                        "candidate_auto_resolution": {
                            "error": type(exc).__name__,
                        },
                    }
                    result = result.model_copy(update={"state_patch": state_patch})
            reading = _propose_hypotheses_once(
                store=store,
                engagement_id=engagement_id,
                model_hook=hypothesis_hook,
                actor=actor,
            )
            state_patch = dict(getattr(result, "state_patch", None) or {})
            state_patch["metadata"] = {
                **(state_patch.get("metadata") or {}),
                "obligation_hypotheses": reading,
            }
            return result.model_copy(update={"state_patch": state_patch})
        if role == "decide":
            risk_mode = str((global_state.metadata or {}).get("risk_mode") or "").strip().lower()
            list_host_runs = getattr(store, "list_host_runs", None)
            host_runs = (
                tuple(list_host_runs(engagement_id))
                if callable(list_host_runs)
                else ()
            )
            eligible_ids, selection_source = _stage2_eligible_selection(
                store,
                engagement_id,
                global_state,
            )
            stage1_status, stage1_detail = _stage1_completion(global_state)
            stage1_next_action = _stage1_next_action_code(stage1_status)
            # ``decide`` is the one-way boundary between the two product
            # sessions.  Every call to this node is a Stage-1 session exit:
            # continue to a handoff when open mode has an eligible model choice,
            # otherwise park for the operator or report the named blocker.  It
            # must never fall through to the global graph's ``prove`` node.
            at_stage1_boundary = True
            if at_stage1_boundary:
                # The global graph is the Stage-1 session. Its decide role selects
                # and hands off targets; it does not prove vulnerability
                # obligations. Host owns all proof/verify work in a separate
                # persistent session. This also keeps manual_review from silently
                # falling through to prove while the operator has not selected a
                # target.
                _append_stage1_summary_event(
                    store,
                    engagement_id,
                    global_state=global_state,
                    status=stage1_status,
                    next_action=stage1_next_action,
                    actor=actor,
                )
                boundary_metadata = {
                    "stage1_handoff": {
                        "status": stage1_status,
                        "next_action": stage1_next_action,
                        "requires_user_selection": (
                            stage1_status == "handoff_ready"
                            and risk_mode != "open_mode"
                        ),
                        "eligible_asset_ids": list(eligible_ids),
                        "selection_source": selection_source,
                    },
                    # A blocked or operator-parked Stage-1 session has reached
                    # its graph boundary even though reconnaissance may not be
                    # complete.  The graph uses this marker to END instead of
                    # routing into Host proof work.
                    "stage1_session_boundary_reached": True,
                    "stage1_recon_complete": stage1_status
                    in {"handoff_ready", "completed_without_handoff"},
                }
                boundary_metrics = {
                    "stage1_completion_status": stage1_status,
                    "stage1_handoff_ready": stage1_status == "handoff_ready",
                    "stage1_eligible_target_count": len(eligible_ids),
                }
                if host_runs:
                    # A replayed Stage-1 projection must not reopen target
                    # selection or fall through to the global proof node after
                    # the isolated Host session already exists.
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or "decide"),
                        status="completed",
                        state_patch={
                            "metadata": boundary_metadata,
                            "metrics": boundary_metrics,
                            "next_action": stage1_next_action,
                        },
                        notes=("Stage 1 remains closed; Host owns the existing run.",),
                    )
                explicit_target_selection = bool(global_state.selected_target_ids)
                if stage1_status == "handoff_ready" and (
                    explicit_target_selection
                    or (risk_mode == "open_mode" and bool(eligible_ids))
                ):
                    # In open mode the model's obligation batch is the target
                    # preference. Ask once at the boundary, then hand off; never
                    # prove Stage-1 obligations in the global graph.  An
                    # operator-recorded selection is already the decision; the
                    # graph only materializes its Host lane and does not ask a
                    # second selector to override it.
                    if explicit_target_selection:
                        existing_batch = (global_state.metadata or {}).get(
                            "obligation_batch"
                        )
                        batch_metadata: dict[str, Any] = (
                            {"obligation_batch": existing_batch}
                            if isinstance(existing_batch, Mapping)
                            else {}
                        )
                        handoff_state = global_state
                    else:
                        previous_batch = (global_state.metadata or {}).get("obligation_batch")
                        patch = decide_patch(
                            ledger,
                            model_hook=model_hook,
                            previous_batch=(
                                previous_batch
                                if isinstance(previous_batch, Mapping)
                                else None
                            ),
                        )
                        batch_metadata = (
                            patch.get("metadata")
                            if isinstance(patch.get("metadata"), dict)
                            else {}
                        )
                        handoff_state = global_state.model_copy(
                            update={
                                "metadata": {
                                    **(global_state.metadata or {}),
                                    **batch_metadata,
                                }
                            }
                        )
                    handoff_result = caller(call, handoff_state)
                    handoff_patch = dict(
                        getattr(handoff_result, "state_patch", None) or {}
                    )
                    handoff_patch["metadata"] = {
                        **(handoff_patch.get("metadata") or {}),
                        **batch_metadata,
                        **boundary_metadata,
                    }
                    if handoff_patch.get("host_run_ids"):
                        handoff_patch["metadata"]["stage2_handoff"] = {
                            "started": True,
                            "selected_target_ids": list(
                                handoff_patch.get("selected_target_ids") or ()
                            ),
                            "host_run_ids": list(
                                handoff_patch.get("host_run_ids") or ()
                            ),
                        }
                    else:
                        handoff_patch["metadata"]["stage1_recon_complete"] = False
                        handoff_patch["metadata"]["stage1_handoff"] = {
                            **dict(
                                handoff_patch["metadata"].get("stage1_handoff")
                                or {}
                            ),
                            "status": "model_target_selection_unresolved",
                            "requires_user_selection": True,
                        }
                        handoff_patch["metrics"] = {
                            **dict(getattr(handoff_result, "metrics", None) or {}),
                            **boundary_metrics,
                            "stage1_model_target_selection_unresolved": True,
                        }
                        return AgentGraphServiceResult(
                            node_id=str(getattr(call, "node_id", "") or "decide"),
                            status="deferred",
                            blockers=("stage1_model_target_selection_unresolved",),
                            state_patch=handoff_patch,
                            repair_actions=("review_stage1_coverage",),
                            notes=(
                                "The model batch named no eligible Stage-2 target; "
                                "the operator may select from the eligible asset set.",
                            ),
                        )
                    handoff_patch["metrics"] = {
                        **dict(getattr(handoff_result, "metrics", None) or {}),
                        **boundary_metrics,
                    }
                    return handoff_result.model_copy(update={"state_patch": handoff_patch})
                if stage1_status == "completed_without_handoff":
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or "decide"),
                        status="completed",
                        state_patch={
                            "metadata": boundary_metadata,
                            "metrics": boundary_metrics,
                            "next_action": stage1_next_action,
                        },
                        notes=("Stage 1 completed without a Stage-2 handoff target.",),
                    )
                if stage1_status == "handoff_ready":
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or "decide"),
                        status="deferred",
                        blockers=("stage1_target_selection_required",),
                        state_patch={
                            "metadata": boundary_metadata,
                            "metrics": boundary_metrics,
                            "next_action": stage1_next_action,
                        },
                        repair_actions=("review_stage1_coverage",),
                        notes=(
                            "Stage 1 is ready for handoff; manual_review mode waits for "
                            "an explicit operator target selection.",
                        ),
                    )
                return AgentGraphServiceResult(
                    node_id=str(getattr(call, "node_id", "") or "decide"),
                    status="deferred" if stage1_status == "waiting_user" else "blocked",
                    blockers=(f"stage1_{stage1_status}",),
                    state_patch={
                        "metadata": boundary_metadata,
                        "metrics": boundary_metrics,
                        "next_action": stage1_next_action,
                    },
                    notes=(stage1_detail,),
                )
            # The batch this run already recorded, so an unchanged open set does not buy
            # another model call: the model owns the order, and the same question asked
            # again is not a second opinion.  Measured on the sixth acceptance run: after
            # the handoff the lane asked the selector 95 more times while the same nine
            # obligations sat open in the running disposal lane.
            previous_batch = (global_state.metadata or {}).get("obligation_batch")
            patch = decide_patch(
                ledger,
                model_hook=model_hook,
                previous_batch=previous_batch if isinstance(previous_batch, Mapping) else None,
            )
            batch_metadata = patch.get("metadata") if isinstance(patch.get("metadata"), dict) else {}
            handoff_state = global_state.model_copy(
                update={
                    "metadata": {
                        **(global_state.metadata or {}),
                        **batch_metadata,
                    }
                }
            )
            if (
                risk_mode == "open_mode"
                and not host_runs
                and _stage2_eligible_selection(store, engagement_id, handoff_state)[0]
            ):
                # Stage 1's decide is the two-stage boundary.  Letting the
                # obligation selector consume this node first sent referenced
                # mapping facts through prove/verify, so a complete Stage 1
                # surface never reached target selection or Host handoff.  The
                # batch still owns the selection: the production caller reads it
                # when mapping obligations to eligible assets.
                handoff_result = caller(call, handoff_state)
                handoff_patch = dict(getattr(handoff_result, "state_patch", None) or {})
                if handoff_patch.get("host_run_ids"):
                    handoff_patch["metadata"] = {
                        **(handoff_patch.get("metadata") or {}),
                        **batch_metadata,
                        "stage2_handoff": {
                            "started": True,
                            "selected_target_ids": list(
                                handoff_patch.get("selected_target_ids") or ()
                            ),
                            "host_run_ids": list(handoff_patch.get("host_run_ids") or ()),
                        },
                    }
                    return handoff_result.model_copy(update={"state_patch": handoff_patch})
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or "target_selection"),
                status="completed",
                state_patch=patch,
                notes=(
                    "The supervisor recorded its batch from the obligation ledger "
                    f"(decided_by={patch['metadata']['obligation_batch']['decided_by']}).",
                ),
            )
        if role == "verify":
            # The proof recorded what the run saw; this role decides what it means and
            # writes the obligation's terminal state.  Serving it from the legacy
            # evidence-level judge kept judging *evidence rows*, so no obligation ever
            # closed and the graph re-proved the same one on every cycle.
            reading = _verify_batch_obligations(
                store=store,
                engagement_id=engagement_id,
                ledger=ledger,
                global_state=global_state,
                verdict_hook=verdict_hook,
                actor=actor,
            )
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or ""),
                status="completed",
                notes=(str(reading.get("note") or ""),),
                state_patch={"metadata": {"obligation_verdict": reading}},
            )

        metadata = getattr(global_state, "metadata", None) or {}
        current_id = str(metadata.get("current_obligation_id") or "")
        if not current_id:
            batch = metadata.get("obligation_batch") or {}
            selected = list(batch.get("selected") or ())
            current_id = str(selected[0]) if selected else ""
        record = ledger.records.get(current_id)
        if record is None:
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or "host_pentest"),
                status="deferred",
                blockers=("obligation_missing_for_prove",),
                notes=(
                    "No obligation is selected to prove; the supervisor has to record a "
                    "batch from the ledger first.",
                ),
                state_patch={
                    "metadata": {
                        "obligation_lane": {
                            "obligation_id": current_id,
                            "lane": "",
                            "gap": "obligation_missing_for_prove",
                        }
                    }
                },
            )
        plan = prove_lane_for(record.key.domain)
        lane_patch = {
            "metadata": {
                "obligation_lane": {
                    "obligation_id": current_id,
                    "domain": record.key.domain,
                    "lane": plan["lane"],
                    "gap": plan["gap"],
                    "node_id": plan["node_id"],
                }
            }
        }
        if not plan["node_id"]:
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or ""),
                status="deferred",
                blockers=(plan["gap"],),
                notes=(plan["reason"],),
                state_patch=lane_patch,
            )
        if plan["node_id"] == "prove":
            # A *class* obligation belongs to the lane that owns its evidence, and for web
            # classes that lane is the Host run -- stage 2.  The recon-context experiment is
            # the cheap first look for a *surface fact* ("does this endpoint answer"), not the
            # instrument for a class: it used to return as soon as its one bounded request
            # ran, so ``_ensure_host_lane_run`` was never reached and no Host run ever
            # started.  Measured 2026-09-21: ``host_run_count=0`` while class obligations were
            # being "decided" by single requests from the recon context, and the recon close
            # gate (every obligation terminal) therefore waited on the whole validation --
            # hours of recon that should have handed off in minutes.
            from .obligations import is_surface_fact_class  # noqa: PLC0415

            class_obligation = not is_surface_fact_class(record.key.claim_class)
            # A disposal lane that is already running is the proof for this class
            # obligation.  Re-running the experiment or the lane-entry logic on every
            # graph pass is the "phase 1 keeps being driven after the handoff" gap:
            # the model gets asked the same question it already handed to the lane.
            # This is the prove-side twin of verify's ``proof_in_flight`` guard.
            if class_obligation:
                active_runs = tuple(
                    str(run.run_id)
                    for run in store.list_host_runs(engagement_id)
                    if str(
                        getattr(getattr(run, "status", None), "value", None)
                        or getattr(run, "status", "")
                        or ""
                    )
                    not in {"succeeded", "budget_exhausted", "failed", "cancelled"}
                )
                if active_runs:
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or ""),
                        status="deferred",
                        blockers=(),
                        notes=(
                            f"The disposal lane is already running for this target "
                            f"({', '.join(active_runs[:3])}); the obligation "
                            f"{record.obligation_id} closes when the judge records a verdict.",
                        ),
                        state_patch={
                            "metadata": {
                                "obligation_lane": {
                                    "obligation_id": current_id,
                                    "domain": record.key.domain,
                                    "lane": plan["lane"],
                                    "gap": "",
                                    "node_id": "prove",
                                    "host_run_ids": list(active_runs[:5]),
                                    "in_flight": True,
                                }
                            }
                        },
                    )
            if not class_obligation:
                # The model's own experiment comes first for a surface fact: it is the cheap,
                # direct path to evidence ("try this request on this unit"), and the lane
                # stays the backstop when the plan cannot be run.
                experiment = _prove_obligation_by_experiment(
                    store=store,
                    engagement_id=engagement_id,
                    obligation=record.to_payload(),
                    model_hook=experiment_hook,
                    session_store=session_store,
                    skill_registry=skill_registry,
                    knowledge_registry=knowledge_registry,
                    actor=actor,
                )
                lane_patch["metadata"]["obligation_experiment"] = experiment
                if experiment.get("executed"):
                    return AgentGraphServiceResult(
                        node_id=str(getattr(call, "node_id", "") or ""),
                        status="deferred",
                        blockers=(),
                        notes=(
                            f"Ran the model's experiment for {record.obligation_id} "
                            f"({experiment.get('method')} {experiment.get('url')} -> "
                            f"{experiment.get('status')}); the evidence is recorded and the "
                            "judge decides the verdict.",
                        ),
                        state_patch=lane_patch,
                    )
            # Entering a disposal lane means "the run for this target exists, once".
            # The proof itself is the run's channel validation; the obligation closes
            # when the judge records a verdict that names the same unit and class.
            run_ids, lane_failure = _ensure_host_lane_run(
                store=store,
                engagement_id=engagement_id,
                state=global_state,
                actor=actor,
                reason=reason or f"obligation lane entry for {current_id}",
                handoff_fn=handoff_fn,
            )
            lane_patch["metadata"]["obligation_lane"]["host_run_ids"] = list(run_ids)
            if lane_failure or not run_ids:
                return AgentGraphServiceResult(
                    node_id=str(getattr(call, "node_id", "") or ""),
                    status="deferred",
                    blockers=(lane_failure or "host_lane_run_not_prepared",),
                    notes=(
                        "The lane could not be entered; the obligation stays open with the "
                        "reason named instead of being retried unchanged.",
                    ),
                    state_patch=lane_patch,
                )
            return AgentGraphServiceResult(
                node_id=str(getattr(call, "node_id", "") or ""),
                status="deferred",
                blockers=(),
                notes=(
                    f"The {plan['lane']} lane is running in host run(s) {', '.join(run_ids)}; "
                    "the obligation closes when the judge records a verdict for it.",
                ),
                state_patch=lane_patch,
            )
        lane_call = call.model_copy(update={"node_id": plan["node_id"]})
        result = caller(lane_call, global_state)
        return result.model_copy(
            update={
                "state_patch": {
                    **(getattr(result, "state_patch", None) or {}),
                    **lane_patch,
                }
            }
        )

    return guarded


def _engagement_graph_service_caller(
    state: EngagementAgentFrameworkStateResponse,
):
    """Return a compact Control Plane-backed service caller for graph nodes.

    This caller binds compiled LangGraph execution to real Engagement facts
    without giving the framework package direct access to the Control Plane
    store. It is still dry-run: it summarizes current assets, assessments,
    handoffs, evidence, Knowledge and Skills, and prepares the same state
    lanes that production service handlers will update after real worker runs.
    """

    source_metrics = dict(state.metrics)
    source_warnings = tuple(state.warnings)

    def caller(call: AgentGraphServiceCall, global_state: NetSecAgentGlobalState) -> AgentGraphServiceResult:
        metrics: dict[str, int | float | str | bool] = {
            "service_handler_source_asset_count": source_metrics.get("asset_count", 0),
            "service_handler_source_event_count": source_metrics.get("event_count", 0),
            "service_handler_warning_count": len(source_warnings),
        }
        audit_payload: dict[str, Any] = {
            "source_sha256": state.source_sha256,
            "netsec_service": call.netsec_service,
            "warnings": list(source_warnings[:6]),
        }
        if call.node_id == "operator_intake":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                metrics={**metrics, "operator_intake_bound": True},
                notes=("Operator intent and scope snapshot were derived from Control Plane event stream.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "scope_confirmation":
            status = "completed" if global_state.scope_snapshot_id else "blocked"
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status=status,
                blockers=() if status == "completed" else ("scope_snapshot_missing",),
                metrics={
                    **metrics,
                    "candidate_asset_count": len(global_state.candidate_asset_ids),
                    "approved_asset_count": len(global_state.approved_asset_ids),
                },
                notes=("ScopePolicySnapshot and asset approval facts are bound to this graph run.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "web_asset_discovery":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.approved_asset_ids else "deferred",
                active_worker_ids=("passive_recon", "asset_normalization", "ownership_boundary"),
                knowledge_refs=global_state.knowledge_refs,
                metrics={
                    **metrics,
                    "approved_asset_count": len(global_state.approved_asset_ids),
                    "candidate_asset_count": len(global_state.candidate_asset_ids),
                },
                notes=("Web Asset worker service boundary is bound; real discovery remains explicit worker execution.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "enumerate":
            assessment_ready = bool(global_state.web_assessment_id)
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if assessment_ready else "deferred",
                active_worker_ids=("web_surface_assessment", "technology_waf", "safe_validation"),
                evidence_refs=global_state.evidence_refs,
                knowledge_refs=global_state.knowledge_refs,
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "web_assessment_bound": assessment_ready,
                    "candidate_finding_count": int(source_metrics.get("candidate_finding_count") or 0),
                    "web_service_observation_count": int(source_metrics.get("web_service_observation_count") or 0),
                },
                notes=("Web assessment package, safe-validation candidates and evidence refs are bound when present.",),
                audit_payload={
                    **audit_payload,
                    "web_surface": global_state.metadata.get("web_surface", {}),
                    "candidate_finding_ids": global_state.metadata.get("candidate_finding_ids", []),
                },
            )
        if call.node_id == "decide":
            needs_handoff = bool(global_state.selected_target_ids and not global_state.host_run_ids)
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="deferred" if needs_handoff else "completed",
                blockers=("host_runs_not_prepared_for_selected_targets",) if needs_handoff else (),
                metrics={
                    **metrics,
                    "selected_target_count": len(global_state.selected_target_ids),
                    "host_run_count": len(global_state.host_run_ids),
                },
                notes=("Stage 2 handoff gate is bound to selected targets and isolated Host runs.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "prove":
            host_run_count = len(global_state.host_run_ids)
            running_host_run_count = int(source_metrics.get("running_host_run_count") or 0)
            terminal_host_run_count = int(source_metrics.get("terminal_host_run_count") or 0)
            host_runs_terminal = bool(
                host_run_count > 0
                and running_host_run_count == 0
                and terminal_host_run_count >= host_run_count
            )
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if host_runs_terminal else "deferred",
                blockers=() if host_runs_terminal else ("host_runs_still_running_or_incomplete",),
                active_worker_ids=("host_pentest",),
                evidence_refs=global_state.evidence_refs,
                knowledge_refs=global_state.knowledge_refs,
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "host_run_count": len(global_state.host_run_ids),
                    "running_host_run_count": running_host_run_count,
                    "terminal_host_run_count": terminal_host_run_count,
                },
                notes=("Host Pentest stage is bound as V2 Stage 2; real actions remain Host runtime responsibility.",),
                audit_payload={
                    **audit_payload,
                    "tool_manifest_hashes": list(global_state.tool_manifest_hashes),
                },
            )
        if call.node_id == "verify":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.evidence_refs else "deferred",
                evidence_refs=global_state.evidence_refs,
                metrics={**metrics, "evidence_ref_count": len(global_state.evidence_refs)},
                notes=("Evidence Judge service boundary is bound to strict evidence refs, not raw banner claims.",),
                audit_payload=audit_payload,
            )
        if call.node_id == "skill_distiller":
            return AgentGraphServiceResult(
                node_id=call.node_id,
                status="completed" if global_state.evidence_refs else "deferred",
                skill_refs=global_state.skill_refs,
                metrics={
                    **metrics,
                    "skill_ref_count": len(global_state.skill_refs),
                    "skill_distillation_candidate_count": 1 if global_state.evidence_refs else 0,
                },
                notes=("Skill Distiller boundary is bound; draft publication remains separate Human Gate workflow.",),
                audit_payload=audit_payload,
            )
        return AgentGraphServiceResult(
            node_id=call.node_id,
            metrics={
                **metrics,
                "final_blocker_count": len(global_state.blockers),
                "final_evidence_ref_count": len(global_state.evidence_refs),
            },
            notes=("Report and recovery service boundary summarized graph facts for UI and audit.",),
            audit_payload=audit_payload,
        )

    return caller


@dataclass(frozen=True)
class _RuntimeTaskSpec:
    agent_role: str
    worker_kind: str
    title: str
    objective: str
    target_asset_ids: tuple[str, ...] = ()
    host_run_id: str | None = None
    status: str = "ready"
    priority: int = 50
    next_action: str = ""
    blockers: tuple[str, ...] = ()
    metadata: dict[str, Any] | None = None


def _engagement_graph_production_service_caller(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    state: EngagementAgentFrameworkStateResponse,
    actor: str,
    reason: str,
    passive_discovery_bootstrap: Callable[[], None] | None = None,
    web_surface_bootstrap: Callable[[], None] | None = None,
    host_handoff_fn: Callable[[tuple[str, ...], str, str], tuple[str, ...]] | None = None,
):
    """Return a LangGraph production-plan caller that materializes Runtime tasks.

    The caller is deliberately service-boundary oriented: LangGraph coordinates
    node intent and durable state, while Web/Knowledge/Skill/Evidence/Host
    workers perform concrete execution after leasing tasks from Agent Runtime.
    This avoids both toy dry-runs and unsafe graph-side scanner execution.
    """

    source_metrics = dict(state.metrics)
    source_warnings = tuple(state.warnings)
    discovery_bootstrap_started: list[bool] = [False]
    web_surface_bootstrap_started: list[bool] = [False]

    def caller(call: AgentGraphServiceCall, global_state: NetSecAgentGlobalState) -> AgentGraphServiceResult:
        effective_global_state = global_state
        handoff_host_run_ids: tuple[str, ...] = ()
        handoff_failure: str = ""
        specs = _task_specs_for_graph_node(call, global_state, store=store, source_metrics=source_metrics)
        created_task_ids: list[str] = []
        reused_task_ids: list[str] = []
        task_records: list[dict[str, Any]] = []
        task_events: list[AgentEvent] = []
        for spec in specs:
            task, task_event, created = _ensure_graph_runtime_task(
                store,
                engagement_id,
                call=call,
                global_state=global_state,
                spec=spec,
                actor=actor,
                reason=reason,
            )
            if created:
                created_task_ids.append(task.task_id)
                if task_event is not None:
                    task_events.append(task_event)
            else:
                reused_task_ids.append(task.task_id)
            task_records.append(
                {
                    "task_id": task.task_id,
                    "agent_role": task.agent_role,
                    "worker_kind": task.worker_kind,
                    "status": task.status,
                    "target_asset_ids": list(task.target_asset_ids),
                    "host_run_id": task.host_run_id,
                    "dedupe_key": task.metadata.get("graph_service_dedupe_key", ""),
                }
            )

        if call.node_id == "web_asset_discovery" and passive_discovery_bootstrap is not None:
            if not discovery_bootstrap_started[0] and global_state.scope_snapshot_id:
                discovery_bootstrap_started[0] = True
                try:
                    passive_discovery_bootstrap()
                except Exception:  # noqa: BLE001 - bootstrap is a best-effort safety net.
                    pass
        if call.node_id == "enumerate" and web_surface_bootstrap is not None:
            if not web_surface_bootstrap_started[0]:
                web_surface_bootstrap_started[0] = True
                try:
                    web_surface_bootstrap()
                except Exception:  # noqa: BLE001 - bootstrap is a best-effort safety net.
                    pass

        if call.node_id == "decide" and host_handoff_fn is not None:
            effective_selected = _durable_selected_target_ids(global_state, store)
            if not effective_selected:
                # open_mode autonomous fallback: when no operator/gate decision
                # selected Stage 2 targets yet, select the stage2-eligible assets
                # (preferring stage2_ready metadata, then approved assets) so the
                # deterministic Host handoff is not skipped and Stage 2 does not
                # collapse straight into report_recovery.
                effective_selected, selection_source = _stage2_eligible_selection(
                    store,
                    engagement_id,
                    effective_global_state,
                )
                if effective_selected:
                    try:
                        store.select_targets(
                            engagement_id,
                            effective_selected,
                            actor_id=actor,
                            reason=(
                                "open_mode Stage 2 target selection "
                                f"({selection_source or 'unknown'})"
                            ),
                            routes=_stage2_selection_routes(
                                store,
                                engagement_id,
                                effective_selected,
                                source=selection_source or "unknown_selection_source",
                            ),
                        )
                    except Exception:  # noqa: BLE001 - surface via handoff_failure below
                        effective_selected = ()
            existing_host_runs = tuple(store.list_host_runs(engagement_id))
            if effective_selected and not existing_host_runs:
                # One lane-entry helper for both the methodology graph and the
                # obligation graph: "the run for this target exists, and only once".
                handoff_host_run_ids, lane_failure = _ensure_host_lane_run(
                    store=store,
                    engagement_id=engagement_id,
                    state=global_state,
                    actor=actor,
                    reason=reason,
                    handoff_fn=host_handoff_fn,
                )
                if lane_failure:
                    handoff_failure = lane_failure
                if handoff_host_run_ids:
                    effective_global_state = global_state.model_copy(
                        update={
                            "selected_target_ids": tuple(effective_selected),
                            "host_run_ids": tuple(handoff_host_run_ids),
                        }
                    )

        if call.node_id == "asset_review":
            # Candidate rows discovered during this same graph run are not
            # visible to the pre-run auto-approval; resolve them now so the
            # open_mode/auto-approve path does not leave a transient review gate
            # that the UI surfaces as "candidate pending".
            _auto_resolve_candidate_assets(store, engagement_id, actor=actor)
        fresh_assets = tuple(store.list_assets(engagement_id))
        fresh_host_runs = tuple(store.list_host_runs(engagement_id))
        if handoff_failure:
            service_status = "failed"
            blockers = (f"stage2_handoff_failed:{handoff_failure[:240]}",)
        else:
            service_status, blockers = _production_service_status(
                call,
                effective_global_state,
                approved_assets=tuple(
                    asset for asset in fresh_assets if asset.status is AssetStatus.APPROVED
                ),
                candidate_asset_ids=tuple(
                    asset.asset_id for asset in fresh_assets if asset.status is AssetStatus.CANDIDATE
                ),
                web_assessment=store.get_web_assessment(engagement_id),
                host_runs=fresh_host_runs,
                specs=tuple(specs),
                task_records=tuple(task_records),
            )
        stage1_completion_status = ""
        stage1_next_action = ""
        if call.node_id == "stage1_summary" and service_status == "completed":
            stage1_completion_status, stage1_detail = _stage1_completion(global_state)
            stage1_next_action = _stage1_next_action_code(stage1_completion_status)
            _append_stage1_summary_event(
                store,
                engagement_id,
                global_state=global_state,
                status=stage1_completion_status,
                next_action=stage1_next_action,
                actor=actor,
            )
        service_event = emit_control_plane_event(store,
            engagement_id,
            event_type="agent_framework.service_handler_executed",
            actor=actor,
            run_id=_single_host_run_id(global_state.host_run_ids),
            mission_id=global_state.mission_id or None,
            conversation_id=global_state.conversation_id or None,
            graph_run_id=global_state.graph_run_id or None,
            payload={
                "schema_version": "netsec.agent_framework_service_handler/1",
                "handler_mode": "production_plan",
                "reason": reason,
                "node_id": call.node_id,
                "title": call.title,
                "agent_role": call.agent_role,
                "netsec_service": call.netsec_service,
                "status": service_status,
                "created_task_ids": created_task_ids,
                "reused_task_ids": reused_task_ids,
                "task_records": task_records,
                "task_event_ids": [event.event_id for event in task_events],
                "evidence_refs": list(global_state.evidence_refs),
                "knowledge_refs": list(global_state.knowledge_refs),
                "skill_refs": list(global_state.skill_refs),
                "host_run_ids": list(effective_global_state.host_run_ids),
                "blockers": list(blockers),
                "source_sha256": state.source_sha256,
                "context_cache_key": global_state.context_cache_key,
                "state_summary": call.state_summary,
            },
        )
        metrics: dict[str, int | float | str | bool] = {
            "service_handler_source_asset_count": source_metrics.get("asset_count", 0),
            "service_handler_source_event_count": source_metrics.get("event_count", 0),
            "service_handler_warning_count": len(source_warnings),
            "service_handler_created_task_count": len(created_task_ids),
            "service_handler_reused_task_count": len(reused_task_ids),
            "service_handler_materialized_task_count": len(task_records),
        }
        if stage1_completion_status:
            metrics["stage1_completion_status"] = stage1_completion_status
        state_patch: dict[str, Any] = {"next_action": stage1_next_action} if stage1_next_action else {}
        # The router reads `state["metrics"]["stage1_completion_status"]`
        # (`langgraph_backend._route_after_stage1_summary`), and the handler
        # result's `metrics` field is not merged into the graph state by the
        # runner -- measured live: the field stayed `None` on every poll while
        # this handler kept computing it, so the Stage 1 -> Stage 2 handoff never
        # fired.  Put it in the patch, which the framework does apply (the same
        # patch already carries `next_action` / `host_run_ids`).
        state_patch["metrics"] = {**dict(global_state.metrics or {}), **metrics}
        if handoff_host_run_ids:
            state_patch["selected_target_ids"] = list(effective_global_state.selected_target_ids)
            state_patch["host_run_ids"] = list(handoff_host_run_ids)
        return AgentGraphServiceResult(
            node_id=call.node_id,
            status=service_status,
            evidence_refs=global_state.evidence_refs,
            knowledge_refs=global_state.knowledge_refs,
            skill_refs=global_state.skill_refs,
            active_worker_ids=tuple(record["task_id"] for record in task_records),
            blockers=blockers,
            state_patch=state_patch,
            metrics=metrics,
            notes=_production_service_notes(call, created_task_ids=tuple(created_task_ids), reused_task_ids=tuple(reused_task_ids)),
            audit_payload={
                "handler_mode": "production_plan",
                "service_event_id": service_event.event_id,
                "created_task_ids": created_task_ids,
                "reused_task_ids": reused_task_ids,
                "worker_kinds": [record["worker_kind"] for record in task_records],
                 "task_statuses": {record["task_id"]: record["status"] for record in task_records},
            },
        )

    return caller


def _task_specs_for_graph_node(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    store: ControlPlaneStore,
    source_metrics: dict[str, int | float | str | bool],
) -> tuple[_RuntimeTaskSpec, ...]:
    if call.node_id == "web_asset_discovery":
        # V2-D ASM: asset discovery is deterministic; web_surface_assessment
        # materializes exactly one adaptive LLM Stage1 agent.
        #
        # `stage1_summary` used to be listed here too, which made the branch
        # further down that materializes the Attack Correlator -- and with it the
        # whole Stage 1 -> Stage 2 handoff -- unreachable dead code.  Measured
        # live (`eng_v2d_accept_20260914_dvwa_full_r3`): a URL-target run parked
        # at `stage1_summary` forever with `stage1_completion_status=None`,
        # `selected_target_ids=[]`, `host_run_ids=[]`, no gate and no action
        # request, while `web_assessment_id` and `stage2_ready_asset_ids` were
        # already present.  The direct-host intake path never hits this node
        # (it calls prepare_host_runs itself), which is why only URL targets
        # dead-ended.
        return ()
    eval_retry = _eval_retry_spec_for_node(call, global_state, store=store)
    if eval_retry is not None:
        return (eval_retry,)
    approved_asset_ids = tuple(global_state.approved_asset_ids)
    candidate_or_approved_ids = _dedupe_tuple((*global_state.candidate_asset_ids, *global_state.approved_asset_ids))
    web_target_ids = _web_surface_target_asset_ids(global_state)
    selected_target_ids = tuple(global_state.selected_target_ids) or _latest_selected_target_ids(
        (),
        store.list_events(global_state.engagement_id),
    )
    specs: list[_RuntimeTaskSpec] = []
    if call.node_id == "web_asset_discovery":
        if global_state.scope_snapshot_id:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="passive_recon",
                    title="Web Asset passive discovery",
                    objective=(
                        "Use the approved engagement scope and current operator intent to discover external "
                        "domain/CIDR/ASN assets, then return normalized candidate assets with source citations."
                    ),
                    status="ready",
                    priority=82,
                    next_action="run_passive_discovery_or_ingest_candidates",
                    metadata={"scope_snapshot_id": global_state.scope_snapshot_id},
                )
            )
        if candidate_or_approved_ids:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="dns_ownership",
                    title="DNS and ownership boundary analysis",
                    objective=(
                        "Resolve candidate/approved assets, correlate CNAME/CDN/WAF/cloud/SaaS ownership signals, "
                        "and return boundary confidence without promoting unapproved assets to active targets."
                    ),
                    target_asset_ids=candidate_or_approved_ids,
                    status="ready",
                    priority=78,
                    next_action="review_ownership_before_active_probes",
                    metadata={"candidate_asset_count": len(global_state.candidate_asset_ids)},
                )
            )
    elif call.node_id == "enumerate":
        if web_target_ids:
            # The deterministic probe covers every approved asset; the LLM
            # workers get a prioritized subset so large scopes stay cheap and
            # focused on the highest-attention targets.  What the subset left
            # out is named to the model below: a batch that does not say it is a
            # subset is read as "these are the approved Web targets".
            llm_web_target_ids, omitted_web_target_ids = _web_target_batch(
                web_target_ids,
                store,
                global_state.engagement_id,
            )
            omitted_note = _stage1_target_batch_note(
                offered=llm_web_target_ids,
                omitted=omitted_web_target_ids,
                approved=web_target_ids,
            )
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="web_surface",
                    title="Stage1 adaptive Web surface agent",
                    objective=(
                        "Read the deterministic Web surface seed, then adaptively probe/verify approved Web assets: "
                        "diagnose tool failures, choose safe per-target parameters, discover candidate endpoints/channels, "
                        "and emit asset confidence plus template-out findings grounded in evidence refs. "
                        "Then record your own priority for what you found with stage1_prioritisation: for each unit "
                        "worth testing, say high/medium/low, why, which evidence ids support that, and how you would "
                        "validate it. The console publishes your priority as the model decision; if you do not record "
                        "one, it can only publish the platform's rule ordering and will label it as such. "
                        "Use exactly this top-level shape: "
                        '{"reason":"why this prioritisation turn is useful","items":['
                        '{"unit":"asset id, finding id or URL","priority":"high|medium|low",'
                        '"reason":"operator-readable reason","evidence_refs":["evidence_id"],'
                        '"validation":{"tools":["tool_id"],"gate":"safe_validation","rationale":"how to validate"}}'
                        "]}. Do not use units/why/evidence_ids/how_to_validate as field names."
                        f"{omitted_note}"
                    ),
                    target_asset_ids=llm_web_target_ids,
                    status="ready",
                    priority=86,
                    next_action="probe_unmeasured_assets",
                )
            )

    elif call.node_id == "decide":
        # Host handoff is deterministic coordination materialized by the
        # production caller via host_handoff_fn, not a leased LLM worker.
        pass
    elif call.node_id == "stage1_summary":
        if global_state.web_assessment_id and global_state.approved_asset_ids:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="web_asset_intelligence",
                    worker_kind="attack_correlator",
                    title="Attack path correlation and validation planning",
                    objective=(
                        "Synthesize the approved assets, Web/API surface, technologies, WAF/CDN, candidate "
                        "findings and deterministic clusters into concrete attack-chain hypotheses. Each path "
                        "must include the chain, rationale, priority, confidence and an exact validation "
                        "sequence (tool + gate + command). Emit the complete attack_paths output contract."
                    ),
                    target_asset_ids=global_state.approved_asset_ids,
                    status="ready",
                    priority=90,
                    next_action="correlate_attack_paths",
                    metadata={"web_assessment_id": global_state.web_assessment_id},
                )
            )
    elif call.node_id == "prove":
        for host_run_id in global_state.host_run_ids:
            requires_start = _host_run_requires_explicit_runtime_start(
                store=store,
                engagement_id=global_state.engagement_id,
                host_run_id=host_run_id,
            )
            if not requires_start:
                specs.extend(
                    (
                        _RuntimeTaskSpec(
                            agent_role="knowledge",
                            worker_kind="knowledge_retriever",
                            title="Retrieve Host Pentest Knowledge context",
                            objective=(
                                "Retrieve cited Knowledge for the Host run handoff, services, hypotheses, tool envelopes, "
                                "failure repair patterns and evidence-level requirements."
                            ),
                            target_asset_ids=selected_target_ids,
                            host_run_id=host_run_id,
                            status="ready",
                            priority=76,
                            next_action="retrieve_cited_knowledge",
                        ),
                        _RuntimeTaskSpec(
                            agent_role="host_pentest",
                            worker_kind="skill_loader",
                            title="Load Host Pentest Skills",
                            objective=(
                                "Recommend approved Skills matching the Host handoff, service fingerprints, candidate CVEs/TTPs, "
                                "PoC repair patterns and desired proof level."
                            ),
                            target_asset_ids=selected_target_ids,
                            host_run_id=host_run_id,
                            status="ready",
                            priority=74,
                            next_action="load_host_skills",
                        ),
                    )
                )
            specs.append(
                _RuntimeTaskSpec(
                        agent_role="host_pentest",
                        worker_kind="host_pentest",
                        title="Coordinate Host Pentest proof-loop",
                        objective=(
                            "Drive Stage 2 Host Pentest through the unified Agent runtime: context bootstrap, tool envelope, "
                            "vulnerability hypotheses, PoC/proof-loop repair, Command Primitive and evidence-backed progression."
                        ),
                        target_asset_ids=selected_target_ids,
                        host_run_id=host_run_id,
                        status="waiting_user" if requires_start else "ready",
                        priority=92,
                        next_action=(
                            "await_host_runtime_start"
                            if requires_start
                            else "continue_evidence_driven_proof_loop"
                        ),
                        blockers=("host_runtime_start_required",) if requires_start else (),
                        metadata={
                            # 1.3A: this coordinator task IS the persistent run
                            # agent.  The control plane refreshes its status and
                            # current node on every graph advance; host-stage
                            # node tasks are UI projections only.
                            "coordination_only": True,
                            "host_stage_run_agent": True,
                            "execution_owner": "agent_worker",
                            "requires_explicit_host_runtime_start": requires_start,
                            "tool_manifest_hashes": list(global_state.tool_manifest_hashes),
                        },
                )
            )
    elif call.node_id == "verify":
        eligible_evidence_refs = _evidence_judge_input_refs(store=store, global_state=global_state)
        if eligible_evidence_refs:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="evidence_judge",
                    worker_kind="evidence_judge",
                    title="Judge unified evidence levels",
                    objective=(
                        "Evaluate Stage 1 and Stage 2 evidence with strict target binding and level separation: "
                        "banner/attempted/callback/readback/session/success must not be conflated."
                    ),
                    target_asset_ids=selected_target_ids or approved_asset_ids,
                    host_run_id=_single_host_run_id(global_state.host_run_ids),
                    status="ready",
                    priority=82,
                    next_action="judge_evidence_levels",
                    metadata={
                        "evidence_ref_count": len(eligible_evidence_refs),
                        "input_evidence_refs": list(eligible_evidence_refs),
                        "information_source": "observation",
                    },
                )
            )
    elif call.node_id == "skill_distiller":
        accepted_evidence_refs = _skill_distillation_input_refs(store=store, global_state=global_state)
        if accepted_evidence_refs:
            specs.append(
                _RuntimeTaskSpec(
                    agent_role="skill_distiller",
                    worker_kind="skill_distiller",
                    title="Distill evidence-backed Skill draft",
                    objective=(
                        "Generate a reusable Skill draft only from evidence-accepted paths, including reasoning pattern, "
                        "tool sequence, failure repairs, evidence standard, scope constraints and secret scrubbing notes."
                    ),
                    target_asset_ids=selected_target_ids or approved_asset_ids,
                    host_run_id=_single_host_run_id(global_state.host_run_ids),
                    status="ready",
                    priority=70,
                    next_action="draft_skill_for_review",
                    metadata={
                        "input_evidence_refs": list(accepted_evidence_refs[:24]),
                        "information_source": "observation",
                        "requires_human_publication_review": True,
                    },
                )
            )
    node_hint = _NODE_MODEL_HINTS.get(str(call.node_id or ""), "")
    if node_hint:
        specs = [
            replace(
                spec,
                metadata={
                    **dict(spec.metadata or {}),
                    "model_hint": node_hint,
                },
            )
            for spec in specs
        ]
    # Benchmark mode deliberately does NOT change which workers materialize.
    #
    # It used to drop the ``knowledge_retriever``/``skill_loader`` Host
    # enrichment specs to "concentrate tokens in the main agent".  Those two
    # workers are the mechanism that refreshes cited Knowledge for the handoff
    # and attaches approved Skills before the proof loop advances - exactly the
    # capability whose absence showed up as "Host probed without using Skills or
    # the knowledge base".  Dropping them made a benchmark run a *different*
    # system from the product, so its numbers could not describe product
    # behaviour, and the saving is small next to the proof-loop cost.  Cost is
    # bounded where it belongs: the per-run budgets (including the per-subagent
    # token/TTL budget) and the deterministic batching contract.  A benchmark
    # engagement therefore differs from a normal engagement only by the closure
    # protocol it declares (proof-channel submission plus machine verdict),
    # which is what an oracle benchmark actually needs.
    return tuple(specs)


# G61/G62: a conclusion node whose latest EvalReport is not accepted is
# re-materialized (same worker) instead of advancing, bounded by this budget.
_EVAL_MAX_ROUNDS = 2
_EVAL_ROUTING_NODES = frozenset(
    {
        "enumerate",
        "stage1_summary",
        "verify",
        "skill_distiller",
    }
)


def _latest_eval_report(store: ControlPlaneStore, engagement_id: str, node_id: str) -> dict[str, Any] | None:
    try:
        events = store.list_recent_events(engagement_id, limit=5000)
    except Exception:  # noqa: BLE001 - eval routing is best-effort.
        return None
    for event in reversed(events):
        if event.event_type != "agent_runtime.eval_report_recorded":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("node_id") or "") == node_id:
            return payload
    return None


def _eval_retry_spec_for_node(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    store: ControlPlaneStore,
) -> _RuntimeTaskSpec | None:
    """Return a retry spec when the node's latest EvalReport needs another round."""

    if call.node_id not in _EVAL_ROUTING_NODES:
        return None
    latest = _latest_eval_report(store, global_state.engagement_id, call.node_id)
    if latest is None:
        return None
    if str(latest.get("verdict") or "").strip().lower() == "accepted":
        return None
    rounds_used = max(0, int(latest.get("round") or 0))
    if rounds_used >= _EVAL_MAX_ROUNDS:
        return None
    worker_kind = {
        "enumerate": "safe_validation",
        "stage1_summary": "attack_correlator",
        "verify": "evidence_judge",
        "skill_distiller": "skill_distiller",
    }[call.node_id]
    target_asset_ids = tuple(global_state.approved_asset_ids) or tuple(global_state.candidate_asset_ids)
    objective = {
        "enumerate": (
            "Re-run non-destructive safe validation after the previous eval_report was not accepted."
        ),
        "stage1_summary": (
            "Re-correlate attack paths after the previous eval_report was not accepted."
        ),
        "verify": (
            "Re-judge the evidence set after the previous eval_report was not accepted."
        ),
        "skill_distiller": (
            "Re-draft the skill proposal after the previous eval_report was not accepted."
        ),
    }[call.node_id]
    return _RuntimeTaskSpec(
        agent_role={
            "enumerate": "web_asset_intelligence",
            "stage1_summary": "web_asset_intelligence",
            "verify": "evidence_judge",
            "skill_distiller": "skill_distiller",
        }[call.node_id],
        worker_kind=worker_kind,
        title=f"Eval retry: {worker_kind}",
        objective=objective,
        target_asset_ids=target_asset_ids,
        host_run_id=_single_host_run_id(global_state.host_run_ids),
        status="ready",
        priority=86,
        next_action=(
            "eval_report_not_accepted"
        ),
        metadata={
            "eval_retry": True,
            "eval_rounds_used": rounds_used + 1,
            "eval_max_rounds": _EVAL_MAX_ROUNDS,
            "previous_eval_report_id": str(latest.get("turn_id") or ""),
            **(
                {"model_hint": _NODE_MODEL_HINTS.get(str(call.node_id or ""), "")}
                if _NODE_MODEL_HINTS.get(str(call.node_id or ""), "")
                else {}
            ),
        },
    )


def _evidence_judge_input_refs(
    *,
    store: ControlPlaneStore,
    global_state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    """Return evidence that is actually eligible for the current Judge lane.

    Stage 1 may be judged from its target-bound assessment evidence. Once a
    Host run exists, however, Stage 1 citations and the mere existence of the
    prepared run must never release the Stage 2 Judge. The Host lane is
    released only by observation evidence emitted by that Host run's tool
    loop.
    """

    if not global_state.host_run_ids:
        return tuple(global_state.evidence_refs)
    observation_refs, _, _ = _host_run_evidence_lifecycle(
        store=store,
        engagement_id=global_state.engagement_id,
        host_run_ids=global_state.host_run_ids,
    )
    return observation_refs


def _skill_distillation_input_refs(
    *,
    store: ControlPlaneStore,
    global_state: NetSecAgentGlobalState,
) -> tuple[str, ...]:
    """Return accepted Host observations from a completed report/recovery path."""

    if not global_state.host_run_ids:
        return ()
    observation_refs, accepted_refs, report_ready_run_ids = _host_run_evidence_lifecycle(
        store=store,
        engagement_id=global_state.engagement_id,
        host_run_ids=global_state.host_run_ids,
    )
    if not report_ready_run_ids:
        return ()
    # Evidence Judge "accepted" judgements no longer carry per-judgement
    # evidence_id/information_source (contract drift); fall back to the
    # target-bound observation evidence already recorded on the turn envelope.
    return accepted_refs or observation_refs


def _host_run_evidence_lifecycle(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    host_run_ids: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    run_ids = frozenset(host_run_ids)
    observation_refs: list[str] = []
    accepted_refs_by_run: dict[str, list[str]] = {run_id: [] for run_id in run_ids}
    report_ready_run_ids: list[str] = []
    for event in store.list_events(engagement_id):
        run_id = str(event.run_id or event.payload.get("host_run_id") or "").strip()
        if run_id not in run_ids:
            continue
        payload = _dict(event.payload)
        metadata = _dict(payload.get("metadata"))
        if event.event_type == "agent_runtime.tool_loop_turn_recorded":
            observation_refs.extend(_strings(payload.get("observation_evidence_ref_ids")))
            observation_refs.extend(_strings(metadata.get("observation_evidence_ref_ids")))
            for judgement in (*_dicts(payload.get("evidence_judgements")), *_dicts(metadata.get("evidence_judgements"))):
                if str(judgement.get("status") or "").strip().lower() != "accepted":
                    continue
                if str(judgement.get("information_source") or "observation").strip().lower() != "observation":
                    continue
                evidence_id = evidence_judgement_ref(judgement)
                if evidence_id:
                    accepted_refs_by_run[run_id].append(evidence_id)
        if event.event_type == "host_run.completed":
            status = str(payload.get("status") or "").strip().lower()
            if status in {"succeeded", "completed"}:
                report_ready_run_ids.append(run_id)
        elif event.event_type in {"agent_runtime.host_stage_node_executed", "agent_framework.service_handler_executed"}:
            node_id = str(payload.get("node_id") or payload.get("host_stage_node") or "").strip()
            status = str(payload.get("status") or "completed").strip().lower()
            if node_id == "host_report_recovery" and status == "completed":
                report_ready_run_ids.append(run_id)
    accepted_refs = [
        evidence_id
        for run_id in _dedupe_tuple(report_ready_run_ids)
        for evidence_id in accepted_refs_by_run.get(run_id, ())
    ]
    return (
        _dedupe_tuple(observation_refs),
        _dedupe_tuple(accepted_refs),
        _dedupe_tuple(report_ready_run_ids),
    )


def _host_run_requires_explicit_runtime_start(
    *,
    store: ControlPlaneStore,
    engagement_id: str,
    host_run_id: str,
) -> bool:
    if not host_run_id:
        return False
    try:
        record = store.get_host_run(engagement_id, host_run_id)
    except Exception:
        return False
    return record.status.value == "prepared" and not record.execution_requested


def _ensure_graph_runtime_task(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
    actor: str,
    reason: str,
) -> tuple[AgentRuntimeTask, AgentEvent | None, bool]:
    # Graph advances can run concurrently (embedded daemon idle-advance and
    # worker-completion driven resumes).  Check-then-create without a lock
    # materialized duplicate web_surface/technology_waf tasks with the same
    # dedupe key, doubling or tripling Stage 1 token burn.  All graph handlers
    # execute inside the control-plane process, so a process lock is enough.
    with _GRAPH_TASK_CREATION_LOCK:
        return _ensure_graph_runtime_task_locked(
            store, engagement_id, call=call, global_state=global_state, spec=spec, actor=actor, reason=reason
        )


def _ensure_graph_runtime_task_locked(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
    actor: str,
    reason: str,
) -> tuple[AgentRuntimeTask, AgentEvent | None, bool]:
    dedupe_key = _graph_runtime_task_dedupe_key(call, global_state, spec)
    events = store.list_events(engagement_id)
    existing = _existing_graph_runtime_task(events, dedupe_key)
    if existing is not None:
        return existing, None, False
    metadata = {
        **(spec.metadata or {}),
        "source": "agent_framework_service_handler",
        "handler_mode": "production_plan",
        "execution_owner": "agent_worker",
        "graph_node_id": call.node_id,
        "graph_node_title": call.title,
        "netsec_service": call.netsec_service,
        "graph_service_dedupe_key": dedupe_key,
        "graph_service_fact_fingerprint": _graph_service_fact_fingerprint(global_state),
        "context_cache_key": global_state.context_cache_key,
        "operator_intent_hash": hashlib.sha256(global_state.operator_intent.encode("utf-8")).hexdigest(),
        "reason": reason,
    }
    if str(spec.worker_kind or "") in _COVERAGE_DECIDING_WORKER_KINDS:
        # Stage 1 owns the input units (its probes record them) and is where
        # "this input can carry this class" is decided.  Without the ask, the
        # model is never told that whole classes still have no claim, so
        # applicability judging only ever happened in the Host stage -- and a
        # Stage-1-only run reported "nobody judged any unit" forever
        # (2026-09-16 r12s: model-authored units=0/46, unreviewed=46).
        gaps = coverage_gap_guidance(events)
        if gaps:
            # the same six-item digest the Host run agent gets, from the same
            # source (the recorded events), so a Stage-1 turn sees its own situation
            # instead of assembling it from five places.
            metadata["stage_guidance"] = {
                "feedback": "",
                "workbench": {"coverage_gaps": gaps},
                "status_digest": build_status_digest(events),
            }
    task = task_from_create_request(
        engagement_id=engagement_id,
        current_phase=global_state.current_phase or call.node_id,
        request=AgentRuntimeTaskCreateRequest(
            agent_role=spec.agent_role,  # type: ignore[arg-type]
            title=spec.title,
            objective=spec.objective,
            phase=global_state.current_phase or call.node_id,
            worker_kind=spec.worker_kind,  # type: ignore[arg-type]
            target_asset_ids=spec.target_asset_ids,
            host_run_id=spec.host_run_id,
            context_fingerprint=global_state.context_cache_key,
            priority=spec.priority,
            actor_id=actor,
            metadata=metadata,
        ),
    )
    timestamp = datetime.now(timezone.utc)
    task = task.model_copy(
        update={
            "status": spec.status,
            "next_action": spec.next_action
            or "claim_task_and_return_facts",
            "blockers": spec.blockers,
            "evidence_refs": tuple(global_state.evidence_refs)
            if spec.worker_kind in {"evidence_judge", "skill_distiller", "host_pentest"}
            else (),
            "updated_at": timestamp,
            "metadata": metadata,
        }
    )
    event = emit_control_plane_event(store,
        engagement_id,
        event_type="agent_runtime.task_created",
        actor=actor,
        run_id=spec.host_run_id,
        mission_id=task.mission_id or None,
        conversation_id=task.conversation_id or task.session_id or None,
        graph_run_id=task.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_runtime_task_created/1",
            "task": task.model_dump(mode="json"),
            "source": "agent_framework_service_handler",
            "handler_mode": "production_plan",
            "graph_node_id": call.node_id,
            "worker_kind": spec.worker_kind,
            "dedupe_key": dedupe_key,
            "reason": reason,
            "session_id": task.session_id,
        },
    )
    return task, event, True


def _existing_graph_runtime_task(events: tuple[AgentEvent, ...], dedupe_key: str) -> AgentRuntimeTask | None:
    created_task: AgentRuntimeTask | None = None
    created_index = -1
    for index in range(len(events) - 1, -1, -1):
        event = events[index]
        if event.event_type != "agent_runtime.task_created":
            continue
        task_payload = _dict(event.payload.get("task"))
        metadata = _dict(task_payload.get("metadata"))
        if str(metadata.get("graph_service_dedupe_key") or "") != dedupe_key:
            continue
        try:
            created_task = AgentRuntimeTask.model_validate(task_payload)
            created_index = index
            break
        except Exception:
            continue
    if created_task is None:
        return None

    # Runtime tasks are event-sourced. Reusing only the task_created payload
    # makes a completed Worker look permanently ready to the Supervisor and
    # prevents the graph from advancing to the next Stage 1 generation.
    status = str(created_task.status)
    for event in events[created_index + 1 :]:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if str(payload.get("task_id") or "") != created_task.task_id:
            continue
        if event.event_type == "agent_runtime.task_leased":
            status = "running"
        elif event.event_type == "agent_runtime.task_updated":
            update = _dict(payload.get("update"))
            if update.get("status") is not None:
                status = str(update.get("status") or status)
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            status = str(payload.get("status") or status)
    return created_task.model_copy(update={"status": status})


def _graph_runtime_task_dedupe_key(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
) -> str:
    return _sha256(
        {
            "engagement_id": global_state.engagement_id,
            "branch_id": global_state.branch_id,
            "node_id": call.node_id,
            "worker_kind": spec.worker_kind,
            "agent_role": spec.agent_role,
            "target_asset_ids": list(spec.target_asset_ids),
            "host_run_id": spec.host_run_id,
            "scope_snapshot_id": global_state.scope_snapshot_id,
            "generation_inputs": _graph_runtime_task_generation_inputs(global_state, spec),
        }
    )


def _graph_runtime_task_generation_inputs(
    global_state: NetSecAgentGlobalState,
    spec: _RuntimeTaskSpec,
) -> dict[str, object]:
    """Return only facts that legitimately create a new executable generation.

    Knowledge, Skill and Evidence refs grow as sibling workers complete. Using
    the entire mutable graph state in every task's identity caused the daemon
    to recreate already materialized Stage 1 work after each worker result.
    Evidence-consuming terminal nodes remain versioned by their evidence set;
    discovery and assessment nodes are keyed by their stable scope/targets.
    """

    inputs: dict[str, object] = {}
    if spec.worker_kind in {"evidence_judge", "skill_distiller", "report_generation"}:
        inputs["evidence_refs"] = list(global_state.evidence_refs)
    # skill_refs grow every time a skill_loader worker completes, so keying
    # skill_loader identity on them made the daemon re-materialize the whole
    # Stage 1 generation on every graph pass (24+ duplicate workers per run).
    # The load decision is stable per assessment; explicit skill additions
    # should be signaled as a new intent instead of leaking into the key.
    if spec.worker_kind == "skill_loader":
        inputs["web_assessment_id"] = global_state.web_assessment_id
    if spec.worker_kind == "safe_validation":
        inputs["web_assessment_id"] = global_state.web_assessment_id
    return inputs


def _graph_service_fact_fingerprint(global_state: NetSecAgentGlobalState) -> str:
    return _sha256(
        {
            "scope_snapshot_id": global_state.scope_snapshot_id,
            "candidate_asset_ids": list(global_state.candidate_asset_ids),
            "approved_asset_ids": list(global_state.approved_asset_ids),
            "web_assessment_id": global_state.web_assessment_id,
            "selected_target_ids": list(global_state.selected_target_ids),
            "host_run_ids": list(global_state.host_run_ids),
            "evidence_refs": list(global_state.evidence_refs),
            "knowledge_refs": list(global_state.knowledge_refs),
            "skill_refs": list(global_state.skill_refs),
            "tool_manifest_hashes": list(global_state.tool_manifest_hashes),
        }
    )


def _web_surface_target_asset_ids(global_state: NetSecAgentGlobalState) -> tuple[str, ...]:
    metadata = global_state.metadata if isinstance(global_state.metadata, dict) else {}
    missing = metadata.get("web_coverage_missing_asset_ids")
    missing_ids = tuple(_strings(missing))
    if missing_ids:
        return missing_ids
    return tuple(global_state.approved_asset_ids)


def _prioritized_web_target_ids(
    web_target_ids: tuple[str, ...],
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    cap: int = 24,
) -> tuple[str, ...]:
    """Return a bounded, attention-prioritized subset for LLM Web workers.

    Kept for callers that only need the batch; a caller that hands the batch to a model should
    use :func:`_web_target_batch` instead, because a batch without its remainder leaves the model
    unable to tell "these are the approved Web targets" from "these are the ones the platform
    chose to show me" (measured 2026-09-20).
    """

    kept, _omitted = _web_target_batch(
        web_target_ids, store, engagement_id, cap=cap
    )
    return kept


def _web_target_batch(
    web_target_ids: tuple[str, ...],
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    cap: int = 24,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """``(offered, omitted)`` for one Stage-1 Web batch.

    The cap keeps the worker's payload bounded, and the platform's risk-flag ordering is a
    *hint* for which of them to send first -- but a target that is never offered cannot be
    mapped, and "the batch was capped" used to be nowhere: neither the worker nor any reading
    said how many approved targets the batch left out.  The caller now names the remainder to
    the model, so "the run covered what it was shown" and "the run covered every approved Web
    target" stop reading the same.
    """

    if len(web_target_ids) <= cap:
        return web_target_ids, ()
    try:
        assets = {asset.asset_id: asset for asset in store.list_assets(engagement_id)}
    except Exception:  # noqa: BLE001 - fall back to deterministic ordering.
        return web_target_ids[:cap], web_target_ids[cap:]

    def sort_key(asset_id: str) -> tuple[int, str]:
        asset = assets.get(asset_id)
        if asset is None:
            return (0, asset_id)
        flags = set(asset.risk_flags)
        score = sum(
            2 if flag in {"waf", "shared_ip", "third_party_saas"} else 1
            for flag in flags
        )
        return (-score, asset.value)

    ordered = tuple(sorted(web_target_ids, key=sort_key))
    return ordered[:cap], ordered[cap:]


#: How many omitted target ids a batch note names before it switches to a count.
_STAGE1_TARGET_NOTE_IDS = 20


def _stage1_target_batch_note(
    *,
    offered: tuple[str, ...],
    omitted: tuple[str, ...],
    approved: tuple[str, ...],
) -> str:
    """The sentence that stops a capped batch from reading as "these are the approved targets".

    Empty when nothing was left out -- a batch that is the whole set needs no disclaimer, and a
    note on every batch would train the reader to ignore it.
    """

    if not omitted:
        return ""
    shown = ", ".join(omitted[:_STAGE1_TARGET_NOTE_IDS])
    extra = (
        ""
        if len(omitted) <= _STAGE1_TARGET_NOTE_IDS
        else f" (+{len(omitted) - _STAGE1_TARGET_NOTE_IDS} more)"
    )
    return (
        f"\nThis batch carries {len(offered)} of {len(approved)} approved Web targets; the "
        "platform ordered the batch by risk-flag weight, so these are not in front of you: "
        f"{shown}{extra}. If this batch cannot cover the run's scope, say which of them you want "
        "next instead of concluding that coverage is complete."
    )


def _runtime_generation_status(
    task_records: tuple[dict[str, Any], ...],
) -> tuple[Literal["completed", "deferred", "blocked", "failed"], tuple[str, ...]]:
    if not task_records:
        return "completed", ()
    statuses = {
        str(record.get("task_id") or ""): str(record.get("status") or "ready").strip().lower()
        for record in task_records
    }
    failed = tuple(
        task_id for task_id, status in statuses.items() if status in {"failed", "cancelled", "blocked"}
    )
    if failed:
        return "failed", tuple(f"stage1_worker_failed:{task_id}" for task_id in failed)
    if any(status != "completed" for status in statuses.values()):
        return "deferred", ()
    return "completed", ()


def _generation_has_active_tasks(task_records: tuple[dict[str, Any], ...]) -> bool:
    """Return True when any generation task can still be claimed or is running."""

    active_statuses = {"ready", "running", "leased", "claimed", "queued", "started"}
    return any(
        str(record.get("status") or "").strip().lower() in active_statuses
        for record in task_records
    )


_HOST_ONLY_ASSET_ID_PREFIXES = ("asset_cidr_", "asset_ip_", "asset_service_", "asset_asn_")


def _is_host_only_asset_id(asset_id: str) -> bool:
    """True for assets the web-surface lane can never cover.

    Stage-1 coverage is a *web* coverage question.  A CIDR / single IP / service
    asset is a Stage-2 host target; counting it as missing web coverage makes
    Stage 1 un-completable for any URL-target run that also carries a host root.
    """

    return str(asset_id or "").strip().lower().startswith(_HOST_ONLY_ASSET_ID_PREFIXES)


def _stage1_completion(global_state: NetSecAgentGlobalState) -> tuple[str, str]:
    metadata = global_state.metadata if isinstance(global_state.metadata, dict) else {}
    stage2_ready = tuple(_strings(metadata.get("stage2_ready_asset_ids")))
    # Only web-capable assets can be "missing web coverage".  A bare IP / CIDR
    # approved for direct host testing can never be covered by the web-surface
    # lane, so requiring it made Stage 1 permanently "blocked": measured live
    # (`eng_v2d_accept_20260914_dvwa_full_r3`) the approved set was
    # [asset_cidr_..., asset_url_...] and `web_coverage_missing_asset_ids` held
    # the CIDR, so `_stage1_completion` returned blocked on every pass and the
    # graph ping-ponged `stage1_summary` <-> `report_recovery` (17 executions
    # each) without ever creating a gate or a handoff -- while the URL-target
    # path is exactly the one that goes through this node (direct-host intake
    # calls prepare_host_runs itself and never asks).
    unmeasured_web = tuple(
        asset_id
        for asset_id in _strings(metadata.get("web_coverage_missing_asset_ids"))
        if not _is_host_only_asset_id(asset_id)
    )
    if global_state.candidate_asset_ids:
        return "waiting_user", "Review and resolve every discovered candidate asset before Web/API assessment."
    if global_state.blockers:
        return "blocked", "Review the Stage 1 failure summary, then retry, narrow scope, change tools, or pause the Mission."
    if global_state.approved_asset_ids and unmeasured_web:
        return (
            "blocked",
            "Web/API 攻击面评估未完成："
            + ", ".join(unmeasured_web[:8])
            + " 尚未完成覆盖；先完成 web_surface 评估再进入交接。",
        )
    if stage2_ready or global_state.selected_target_ids or global_state.host_run_ids:
        return "handoff_ready", "Review the Stage 1 summary and choose which eligible targets should enter isolated Host Missions."
    if global_state.approved_asset_ids and not global_state.web_assessment_id:
        return "blocked", "Web/API 攻击面评估未完成；检查失败归因并重试 web_surface 节点后再进入交接。"
    if global_state.web_assessment_id or global_state.approved_asset_ids:
        return "completed_without_handoff", "Stage 1 is complete; no current target satisfies the Host handoff criteria."
    return "blocked", "No usable Stage 1 observation was produced; inspect Worker failures and retry discovery."


def _stage1_next_action_code(status: str) -> str:
    """Translate a Stage-1 completion state into the console's next-action code."""

    if status == "waiting_user":
        return "review_candidate_assets"
    return "review_stage1_coverage"


def _append_stage1_summary_event(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    global_state: NetSecAgentGlobalState,
    status: str,
    next_action: str,
    actor: str,
) -> AgentEvent | None:
    metadata = global_state.metadata if isinstance(global_state.metadata, dict) else {}
    stage2_ready = tuple(_strings(metadata.get("stage2_ready_asset_ids")))
    assessment = store.get_web_assessment(engagement_id)
    surface = assessment.web_surface if assessment is not None else None
    assessed_asset_ids = tuple(assessment.asset_ids) if assessment is not None else ()
    attempted_asset_ids = tuple(assessment.attempted_asset_ids) if assessment is not None else ()
    evaluated_asset_ids = _dedupe_tuple((*assessed_asset_ids, *attempted_asset_ids))
    # Stage-1 coverage is a *web* coverage question.  An approved IP/CIDR/service
    # asset enters Stage 2 directly (``is_direct_host_stage2_asset``) and the web
    # lane can never cover it, so counting it as "unassessed" made a fully covered
    # run read as "1/2 assets assessed / coverage reduced" (r8 and r9 both did:
    # the approved set was a URL plus a /32).  Host-stage assets are reported
    # separately and excluded from the web coverage verdict.
    approved_asset_ids = tuple(str(item) for item in global_state.approved_asset_ids)
    host_stage_asset_ids = tuple(
        asset_id for asset_id in approved_asset_ids if _is_host_only_asset_id(asset_id)
    )
    host_stage_set = set(host_stage_asset_ids)
    web_approved_asset_ids = tuple(
        asset_id for asset_id in approved_asset_ids if asset_id not in host_stage_set
    )
    unassessed_asset_ids = tuple(
        asset_id
        for asset_id in web_approved_asset_ids
        if asset_id not in set(evaluated_asset_ids)
    )
    stage1_events = store.list_events(engagement_id)
    tool_failures: list[dict[str, Any]] = []
    worker_failures: list[dict[str, Any]] = []
    for event in stage1_events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.tool_call_failed" and not event.run_id:
            tool_failures.append(
                {
                    "tool_id": str(payload.get("tool_id") or "unknown_tool"),
                    "summary": str(payload.get("summary") or payload.get("error_message") or "")[:500],
                    "error_type": str(payload.get("error_type") or ""),
                    "turn_index": int(payload.get("turn_index") or 0),
                }
            )
        if event.event_type == "agent_runtime.worker_reported" and not event.run_id:
            worker_status = str(payload.get("status") or "").lower()
            worker_kind = str(payload.get("worker_kind") or "")
            if worker_status in {"failed", "blocked", "deferred"} and worker_kind in {
                "passive_recon",
                "dns_ownership",
                "web_surface",
                "technology_waf",
                "safe_validation",
            }:
                worker_failures.append(
                    {
                        "worker_kind": worker_kind,
                        "status": worker_status,
                        "summary": str(payload.get("summary") or "")[:500],
                        "next_action": str(payload.get("next_action") or "")[:500],
                    }
                )
    coverage = {
        "approved_asset_count": len(global_state.approved_asset_ids),
        # Web coverage denominator: everything except direct Host-stage assets.
        "web_approved_asset_count": len(web_approved_asset_ids),
        "web_approved_asset_ids": list(web_approved_asset_ids),
        "host_stage_asset_count": len(host_stage_asset_ids),
        "host_stage_asset_ids": list(host_stage_asset_ids),
        "assessed_asset_count": len(evaluated_asset_ids),
        "assessed_asset_ids": list(assessed_asset_ids),
        "attempted_asset_ids": list(attempted_asset_ids),
        "unassessed_asset_ids": list(unassessed_asset_ids),
        "coverage_status": (
            "empty"
            if not evaluated_asset_ids
            else ("partial" if unassessed_asset_ids else "complete")
        ),
        "url_count": len(surface.urls) if surface is not None else 0,
        "observed_path_count": len(surface.observed_paths) if surface is not None else 0,
        "api_endpoint_count": len(surface.api_endpoints) if surface is not None else 0,
        "admin_interface_count": len(surface.admin_interfaces) if surface is not None else 0,
        "login_interface_count": len(surface.login_interfaces) if surface is not None else 0,
        "service_count": len(surface.services) if surface is not None else 0,
        "service_observation_count": len(surface.service_observations) if surface is not None else 0,
        "candidate_finding_count": len(assessment.candidate_findings) if assessment is not None else 0,
    }
    summary = (
        f"Stage 1 {status.replace('_', ' ')}: assessed {coverage['assessed_asset_count']}/"
        f"{coverage['approved_asset_count']} approved assets; observed {coverage['url_count']} URL(s), "
        f"{coverage['api_endpoint_count']} API endpoint(s), {coverage['service_observation_count']} service observation(s), "
        f"and {coverage['candidate_finding_count']} candidate finding(s)."
    )
    if tool_failures or worker_failures or unassessed_asset_ids:
        summary += (
            f" Coverage is reduced by {len(unassessed_asset_ids)} unassessed asset(s), "
            f"{len(tool_failures)} failed tool call(s), and {len(worker_failures)} incomplete worker result(s)."
        )
    if host_stage_asset_ids:
        summary += (
            f" {len(host_stage_asset_ids)} approved host-stage asset(s) (IP/service) are "
            "handled by the Host stage and are not part of Web coverage."
        )
    fingerprint = _sha256(
        {
            "status": status,
            "candidate_asset_ids": list(global_state.candidate_asset_ids),
            "approved_asset_ids": list(global_state.approved_asset_ids),
            "web_assessment_id": global_state.web_assessment_id,
            "stage2_ready_asset_ids": list(stage2_ready),
            "evidence_refs": list(global_state.evidence_refs),
            "knowledge_refs": list(global_state.knowledge_refs),
            "skill_refs": list(global_state.skill_refs),
            "blockers": list(global_state.blockers),
            "coverage": coverage,
            "tool_failures": tool_failures[-12:],
            "worker_failures": worker_failures[-12:],
        }
    )
    if any(
        event.event_type == "stage1.summary"
        and str(event.payload.get("source_fingerprint") or "") == fingerprint
        for event in store.list_events(engagement_id)
    ):
        return None
    return emit_control_plane_event(store,
        engagement_id,
        event_type="stage1.summary",
        actor=actor,
        mission_id=global_state.mission_id or None,
        conversation_id=global_state.conversation_id or None,
        graph_run_id=global_state.graph_run_id or None,
        payload={
            "schema_version": "netsec.stage1_summary/1",
            "status": status,
            "summary": summary,
            "candidate_asset_ids": list(global_state.candidate_asset_ids),
            "approved_asset_ids": list(global_state.approved_asset_ids),
            "web_assessment_id": global_state.web_assessment_id,
            "stage2_ready_asset_ids": list(stage2_ready),
            "evidence_refs": list(global_state.evidence_refs),
            "knowledge_refs": list(global_state.knowledge_refs),
            "skill_refs": list(global_state.skill_refs),
            "blockers": list(global_state.blockers),
            "coverage": coverage,
            "web_surface": (
                {
                    "urls": list(surface.urls[:80]),
                    "observed_paths": list(surface.observed_paths[:80]),
                    "api_endpoints": list(surface.api_endpoints[:80]),
                    "admin_interfaces": list(surface.admin_interfaces[:40]),
                    "login_interfaces": list(surface.login_interfaces[:40]),
                    "exposure_signals": list(surface.exposure_signals[:40]),
                    "technologies": list(surface.technologies[:40]),
                    "waf": surface.waf,
                    "cdn": surface.cdn,
                    "services": list(surface.services[:80]),
                    "service_observations": [
                        item.model_dump(mode="json") for item in surface.service_observations[:80]
                    ],
                }
                if surface is not None
                else {}
            ),
            "candidate_findings": (
                [item.model_dump(mode="json") for item in assessment.candidate_findings[:40]]
                if assessment is not None
                else []
            ),
            "tool_failures": tool_failures[-12:],
            "worker_failures": worker_failures[-12:],
            "next_action": next_action,
            "source_fingerprint": fingerprint,
        },
    )


def _production_service_status(
    call: AgentGraphServiceCall,
    global_state: NetSecAgentGlobalState,
    *,
    approved_assets: tuple[Asset, ...] = (),
    candidate_asset_ids: tuple[str, ...] | None = None,
    web_assessment: WebAssessmentRecord | None = None,
    host_runs: tuple[HostRunRecord, ...] = (),
    specs: tuple[_RuntimeTaskSpec, ...],
    task_records: tuple[dict[str, Any], ...],
) -> tuple[Literal["completed", "deferred", "blocked", "failed"], tuple[str, ...]]:
    fresh_candidate_asset_ids = (
        tuple(global_state.candidate_asset_ids)
        if candidate_asset_ids is None
        else tuple(candidate_asset_ids)
    )
    fresh_approved_asset_count = len(approved_assets)
    if call.node_id == "scope_confirmation" and not global_state.scope_snapshot_id:
        return "blocked", ("scope_snapshot_missing",)
    if call.node_id == "web_asset_discovery" and not task_records:
        return ("completed" if (fresh_candidate_asset_ids or fresh_approved_asset_count) else "deferred"), ()
    if call.node_id == "web_asset_discovery":
        status, failures = _runtime_generation_status(task_records)
        if status != "completed" and not _generation_has_active_tasks(task_records):
            # The deterministic passive-discovery bootstrap already ingested
            # candidate assets; a terminal-but-failed LLM generation must not
            # stall the pipeline behind enrichment that already happened.
            if fresh_candidate_asset_ids or fresh_approved_asset_count:
                return "completed", ()
        return status, failures
    if call.node_id == "asset_review":
        return ("completed" if not fresh_candidate_asset_ids else "deferred"), ()
    if call.node_id == "enumerate" and not task_records:
        if not global_state.web_assessment_id:
            return "deferred", ()
        assessed_ids = set(web_assessment.asset_ids) if web_assessment is not None else set()
        unmeasured_asset_ids = tuple(
            asset.asset_id
            for asset in approved_assets
            if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
            and asset.asset_id not in assessed_ids
        )
        return ("completed" if not unmeasured_asset_ids else "deferred"), ()
    if call.node_id == "enumerate":
        # Knowledge retrieval, skill loading and attack correlation are
        # best-effort context enrichment for the Web generation.  After their
        # own retry budget is exhausted they must not keep the node deferred
        # forever: the Web worker still has forced skills and its own
        # observations.  Only the actual assessment lanes gate completion.
        gating_records = tuple(
            record
            for record in task_records
            if record.get("worker_kind") not in {"knowledge_retriever", "skill_loader", "attack_correlator"}
        )
        status, failures = _runtime_generation_status(gating_records)
        if global_state.web_assessment_id:
            # An active LLM generation still owns the node; never complete
            # past running workers just because deterministic coverage exists.
            if _generation_has_active_tasks(gating_records):
                return (status if status in {"failed", "blocked"} else "deferred"), failures
            # A deterministic probe may already have recorded a target-bound
            # assessment (the safety net behind this node).  The node is only
            # complete when every approved Web/domain asset has been measured
            # (successful coverage or a recorded no-response attempt); assets
            # that were never attempted keep the node active so the
            # deterministic bootstrap keeps making progress.  Terminal-but-
            # failed LLM workers no longer force completion on their own.
            assessed_ids = set(web_assessment.asset_ids) if web_assessment is not None else set()
            # `attempted` only means the probe started; it must not count as
            # measured.  Counting it here let the graph advance to
            # target_selection before the assessment landed, silently dropping
            # every URL from the Web branch handoff.
            unmeasured_asset_ids = tuple(
                asset.asset_id
                for asset in approved_assets
                if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.URL}
                and asset.asset_id not in assessed_ids
            )
            if not unmeasured_asset_ids:
                return "completed", ()
            # No LLM generation is running and coverage is still incomplete;
            # stay on this node and let the deterministic bootstrap converge it.
            return "deferred", ()
        return status, failures
    if call.node_id == "stage1_summary":
        # The attack-correlator generation is an enrichment lane, not a
        # Stage 1 completion gate: the operator summary must be produced as
        # soon as Web coverage and safe validation are finished.  Worker
        # failures remain visible in the summary payload and audit trail.
        return "completed", ()
    if call.node_id == "decide":
        if global_state.selected_target_ids and not global_state.host_run_ids:
            # A terminal host_handoff failure must surface as a blocked/failed
            # node instead of a forever-deferred one.  The operator can retry
            # the handoff task from the task center once the cause is fixed.
            handoff_records = tuple(
                record
                for record in task_records
                if record.get("worker_kind") == "host_handoff"
            )
            if any(
                str(record.get("status") or "").strip().lower() in {"failed", "blocked", "cancelled"}
                for record in handoff_records
            ):
                failed_ids = tuple(
                    str(record.get("task_id") or "")
                    for record in handoff_records
                    if str(record.get("status") or "").strip().lower() in {"failed", "blocked", "cancelled"}
                )
                return "failed", tuple(f"stage2_handoff_failed:{task_id}" for task_id in failed_ids)
            return "deferred", ("host_runs_not_prepared_for_selected_targets",)
        return "completed", ()
    if call.node_id == "prove":
        if any(spec.blockers for spec in specs):
            return "deferred", tuple(blocker for spec in specs for blocker in spec.blockers)
        host_run_count = len(global_state.host_run_ids)
        running_host_run_count = sum(
            1
            for run in host_runs
            if run.status in {HostRunStatus.PREPARED, HostRunStatus.QUEUED, HostRunStatus.RUNNING}
        )
        terminal_host_run_count = sum(
            1
            for run in host_runs
            if run.status
            in {
                HostRunStatus.SUCCEEDED,
                HostRunStatus.BUDGET_EXHAUSTED,
                HostRunStatus.FAILED,
                HostRunStatus.CANCELLED,
            }
        )
        host_runs_terminal = bool(
            host_run_count > 0
            and running_host_run_count == 0
            and terminal_host_run_count >= host_run_count
        )
        return ("completed" if host_runs_terminal else "deferred"), ()
    if call.node_id == "verify":
        return ("completed" if specs else "deferred"), ()
    if call.node_id == "skill_distiller":
        return ("completed" if specs else "deferred"), ()
    return "completed", ()


def _production_service_notes(
    call: AgentGraphServiceCall,
    *,
    created_task_ids: tuple[str, ...],
    reused_task_ids: tuple[str, ...],
) -> tuple[str, ...]:
    if created_task_ids:
        return (
            f"Production service handler materialized {len(created_task_ids)} Runtime task(s) for {call.node_id}.",
            "Workers own tool execution; LangGraph owns durable orchestration, checkpoints and Human-in-the-Loop state.",
        )
    if reused_task_ids:
        return (
            f"Production service handler reused {len(reused_task_ids)} existing Runtime task(s) for {call.node_id}.",
            "No duplicate task was created because the graph-service fact fingerprint is unchanged.",
        )
    return (
        f"Production service handler recorded {call.node_id} without materializing a new Runtime task.",
    )


def _single_host_run_id(host_run_ids: tuple[str, ...]) -> str | None:
    return host_run_ids[0] if len(host_run_ids) == 1 else None


def _graph_run_runtime_trace(graph_run: AgentGraphRunResponse) -> dict[str, Any]:
    trace = graph_run.final_state.metadata.get("graph_runtime_trace")
    if isinstance(trace, dict):
        return dict(trace)
    return {
        "runtime_id": str(graph_run.final_state.metadata.get("graph_runtime_id") or ""),
        "mode": str(graph_run.final_state.metadata.get("graph_runtime_mode") or ""),
        "checkpoint_backend": str(graph_run.final_state.metadata.get("graph_runtime_checkpoint_backend") or ""),
        "checkpointer_active": bool(graph_run.final_state.metadata.get("graph_runtime_checkpointer_active", False)),
        "checkpointer_type": str(graph_run.final_state.metadata.get("graph_runtime_checkpointer_type") or ""),
        "effective_thread_id": graph_run.final_state.graph_thread_id,
        "effective_branch_id": graph_run.final_state.branch_id,
        "parent_branch_id": graph_run.final_state.parent_branch_id,
        "requested_resume_from_checkpoint_id": str(
            graph_run.final_state.metadata.get("graph_runtime_requested_resume_from_checkpoint_id")
            or graph_run.final_state.metadata.get("requested_resume_from_checkpoint_id")
            or ""
        ),
        "requested_fork_from_checkpoint_id": str(
            graph_run.final_state.metadata.get("graph_runtime_requested_fork_from_checkpoint_id")
            or graph_run.final_state.metadata.get("requested_fork_from_checkpoint_id")
            or ""
        ),
        "checkpoint_count": len(graph_run.checkpoints),
        "checkpoint_ids": [checkpoint.checkpoint_id for checkpoint in graph_run.checkpoints],
        "last_checkpoint_id": graph_run.checkpoints[-1].checkpoint_id if graph_run.checkpoints else "",
        "pending_interrupt_ids": [interrupt.interrupt_id for interrupt in graph_run.pending_interrupts],
    }


def append_graph_interrupt_action_requests(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    actor: str,
) -> tuple[AgentEvent, ...]:
    """Persist LangGraph interrupt() values as the single Human Gate model."""

    if not graph_run.pending_interrupts:
        return ()
    state = graph_run.final_state
    if not (state.mission_id and state.conversation_id and state.graph_run_id):
        return ()
    # `interrupt()` checkpoints before the wrapped node can return its
    # authoritative Control Plane patch. A previous Human Gate may therefore
    # have approved assets in the store while the resumed checkpoint still
    # carries the older empty lane. Rebuild only the mutable fact lane at the
    # moment this new gate is persisted, while preserving graph lineage from
    # the durable state.
    authoritative_state = build_engagement_agent_framework_state_from_store(
        store,
        engagement_id,
        branch_id=state.branch_id,
        mission_id=state.mission_id,
        conversation_id=state.conversation_id,
        graph_run_id=state.graph_run_id,
        graph_thread_id=state.graph_thread_id,
        parent_mission_id=state.parent_mission_id,
    ).global_state
    checkpoint_id = graph_run.checkpoints[-1].checkpoint_id if graph_run.checkpoints else ""
    existing_ids = {
        str((event.payload.get("action_request") or {}).get("action_request_id") or "")
        for event in store.list_events(engagement_id)
        if event.event_type == "action_request.created"
        and isinstance(event.payload.get("action_request"), dict)
    }
    existing_interrupts = {
        (
            str((event.payload.get("action_request") or {}).get("graph_run_id") or ""),
            str(
                ((event.payload.get("action_request") or {}).get("resume_payload") or {}).get("interrupt_id")
                or ""
            ),
        )
        for event in store.list_events(engagement_id)
        if event.event_type == "action_request.created"
        and isinstance(event.payload.get("action_request"), dict)
        and isinstance((event.payload.get("action_request") or {}).get("resume_payload"), dict)
    }
    host_run_id = state.host_run_ids[0] if len(state.host_run_ids) == 1 else None
    created: list[AgentEvent] = []
    for pending in graph_run.pending_interrupts:
        if (
            pending.interrupt_id == "select_stage2_targets"
            and not authoritative_state.web_assessment_id
            and not _engagement_has_direct_host_assets(store, engagement_id)
        ):
            # No Web assessment exists and there are no explicit IP/service
            # targets: a Host selection gate must never appear over an
            # unassessed asset set, even if a stale checkpoint still marks
            # assets eligible.  Discovery/assessment must run first.
            continue
        if (
            pending.interrupt_id == "select_stage2_targets"
            and (
                _graph_runtime_nodes_have_unfinished_tasks(
                    store.list_events(engagement_id),
                    node_ids=frozenset({"web_asset_discovery", "enumerate"}),
                )
                or _engagement_has_probing_web_assets(store, engagement_id)
            )
        ):
            # LangGraph may reach the target-selection checkpoint immediately
            # after materializing Stage 1 Runtime work.  The checkpoint is
            # durable, but it is not yet a user decision: showing it before
            # discovery/assessment workers finish lets the operator hand off
            # a partial asset snapshot.  The embedded/external scheduler will
            # re-run the authoritative graph once the whole worker generation
            # is complete, at which point the Gate is persisted with the final
            # eligible target set.
            continue
        action_request_id = stable_product_id(
            "action_request",
            state.graph_run_id,
            checkpoint_id,
            pending.interrupt_id,
        )
        if action_request_id in existing_ids:
            continue
        if (state.graph_run_id, pending.interrupt_id) in existing_interrupts:
            continue
        resume_payload: dict[str, Any] = {
            "interrupt_id": pending.interrupt_id,
            "node_id": pending.node_id,
            "decision_options": list(pending.decision_options),
            "state_refs": list(pending.state_refs),
            "checkpoint_id": checkpoint_id,
            "source_thread_id": state.graph_thread_id,
            "source_checkpoint_namespace": "",
        }
        # Persist the exact fact set presented by interrupt().  Decisions are
        # then applied to these immutable IDs before the checkpoint resumes;
        # the Control Plane never guesses from a newer Engagement snapshot.
        if pending.interrupt_id == "approve_assets":
            resume_payload.update(
                {
                    "candidate_asset_ids": list(authoritative_state.candidate_asset_ids),
                    "approved_asset_ids": list(authoritative_state.approved_asset_ids),
                }
            )
        elif pending.interrupt_id == "select_stage2_targets":
            ready_ids = tuple(
                str(item)
                for item in (authoritative_state.metadata.get("stage2_ready_asset_ids") or ())
                if str(item)
            )
            if not ready_ids:
                # Never present a Host selection gate over an empty eligible
                # set: a stale Stage-1 state must recover through re-discovery
                # instead of asking the operator to confirm nothing.
                continue
            resume_payload.update(
                {
                    "eligible_asset_ids": list(ready_ids),
                    "approved_asset_ids": list(authoritative_state.approved_asset_ids),
                    "web_assessment_id": authoritative_state.web_assessment_id,
                    "prepare_host_runs": True,
                }
            )
        elif pending.interrupt_id == "publish_skill":
            resume_payload.update(
                {
                    "skill_refs": list(state.skill_refs),
                    "evidence_refs": list(state.evidence_refs),
                }
            )
        request = ActionRequest(
            action_request_id=action_request_id,
            engagement_id=engagement_id,
            mission_id=state.mission_id,
            conversation_id=state.conversation_id,
            graph_run_id=state.graph_run_id,
            host_run_id=host_run_id,
            gate_type=pending.gate_type,
            risk="high" if pending.gate_type == "high_risk_action" else "operator_gate",
            title=_interrupt_title(pending.gate_type),
            proposed_action=pending.reason,
            status=ActionRequestStatus.WAITING_USER,
            resume_payload=resume_payload,
        )
        created.append(
            emit_control_plane_event(store,
                engagement_id,
                event_type="action_request.created",
                actor=actor,
                run_id=host_run_id,
                mission_id=state.mission_id,
                conversation_id=state.conversation_id,
                graph_run_id=state.graph_run_id,
                payload={
                    "schema_version": "netsec.action_request_event/1",
                    "action_request": request.model_dump(mode="json"),
                    "checkpoint_id": checkpoint_id,
                    "graph_thread_id": state.graph_thread_id,
                },
            )
        )
    return tuple(created)


def _graph_runtime_nodes_have_unfinished_tasks(
    events: tuple[AgentEvent, ...],
    *,
    node_ids: frozenset[str],
) -> bool:
    """Project the completion barrier for graph-materialized Runtime tasks.

    This intentionally consumes the same append-only task events used by the
    runtime read model, while keeping the Agent Framework bridge independent
    of the Control Plane application's closure-owned snapshot builder.
    """

    statuses: dict[str, str] = {}
    tracked_ids: set[str] = set()
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.task_created":
            task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
            metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            task_id = str(task.get("task_id") or "").strip()
            if (
                task_id
                and str(metadata.get("source") or "") == "agent_framework_service_handler"
                and str(metadata.get("graph_node_id") or "") in node_ids
            ):
                tracked_ids.add(task_id)
                statuses[task_id] = str(task.get("status") or "ready").strip().lower()
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if not task_id or task_id not in tracked_ids:
            continue
        if event.event_type == "agent_runtime.task_updated":
            update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or "").strip().lower()
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            statuses[task_id] = str(payload.get("status") or "").strip().lower()
    # A task is only a successful barrier completion when it reached a clean
    # terminal state. deferred/blocked/failed still require retry or operator
    # repair and must not allow Stage 2 target selection over partial Stage 1
    # coverage.
    terminal_statuses = {"completed", "cancelled"}
    return any(status not in terminal_statuses for status in statuses.values())


def _graph_worker_generation_wait_reason(
    store: ControlPlaneStore,
    engagement_id: str,
) -> str:
    """Whether Runtime still has claimable/running graph-materialized work.

    The task event stream is the shared projection used by both graph entry and
    worker dispatch.  Only completed/cancelled release the graph generation.  A
    failed, blocked or deferred worker is a pause, not authorization to advance:
    r62 showed a failed Stage 1 provider call being followed by Stage 2 handoff.
    A retry/resume successor supersedes the failed source and releases the graph
    only after that successor completes.
    """

    statuses: dict[str, str] = {}
    successor_sources: dict[str, str] = {}
    for event in store.list_events(engagement_id):
        payload = event.payload if isinstance(event.payload, dict) else {}
        if event.event_type == "agent_runtime.task_created":
            task = payload.get("task") if isinstance(payload.get("task"), dict) else {}
            metadata = task.get("metadata") if isinstance(task.get("metadata"), dict) else {}
            task_id = str(task.get("task_id") or "").strip()
            if not task_id or str(metadata.get("source") or "") != "agent_framework_service_handler":
                continue
            task_status = str(task.get("status") or "ready").strip().lower()
            statuses[task_id] = task_status
            source_task_id = str(task.get("source_task_id") or "").strip()
            branch_mode = str(metadata.get("branch_mode") or "").strip().lower()
            if source_task_id and branch_mode in {"retry", "resume"}:
                successor_sources[task_id] = source_task_id
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if not task_id or task_id not in statuses:
            continue
        if event.event_type == "agent_runtime.task_updated":
            update = payload.get("update") if isinstance(payload.get("update"), dict) else {}
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or "").strip().lower()
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            statuses[task_id] = str(payload.get("status") or "").strip().lower()
    active = {
        "ready",
        "running",
        "leased",
        "claimed",
        "queued",
        "started",
        "deferred",
        "blocked",
        "failed",
    }
    superseded: set[str] = set()
    for successor_id, status in statuses.items():
        if status != "completed":
            continue
        source_task_id = successor_sources.get(successor_id)
        seen: set[str] = set()
        while source_task_id and source_task_id not in seen:
            seen.add(source_task_id)
            superseded.add(source_task_id)
            source_task_id = successor_sources.get(source_task_id)
    return (
        "runtime_worker_generation_active"
        if any(
            status in active and task_id not in superseded
            for task_id, status in statuses.items()
        )
        else ""
    )


def _engagement_has_probing_web_assets(store: ControlPlaneStore, engagement_id: str) -> bool:
    """Return True while the deterministic Web probe is still covering assets."""

    try:
        assets = store.list_assets(engagement_id)
    except Exception:  # noqa: BLE001 - gate projection is best-effort.
        return False
    return any(str(asset.web_coverage or "") == "probing" for asset in assets)


def _engagement_has_direct_host_assets(store: ControlPlaneStore, engagement_id: str) -> bool:
    """Return True when approved IP/service assets can enter Stage 2 directly."""

    try:
        assets = store.list_assets(engagement_id)
    except Exception:  # noqa: BLE001 - gate projection is best-effort.
        return False
    return any(
        asset.status is AssetStatus.APPROVED
        and asset.asset_type in {AssetType.IP, AssetType.SERVICE}
        for asset in assets
    )


def _interrupt_title(gate_type: str) -> str:
    return {
        "scope_confirmation": "Confirm scope",
        "asset_approval": "Approve discovered assets",
        "target_selection": "Confirm Host targets",
        "high_risk_action": "Review high-risk action",
        "evidence_claim_review": "Review evidence claim",
        "skill_publication": "Review Skill publication",
        "resume_or_fork": "Resume or fork checkpoint",
    }.get(gate_type, "Review Agent action")


def append_engagement_agent_graph_run_event(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    state: EngagementAgentFrameworkStateResponse,
    actor: str,
    reason: str,
    event_type: str = "agent_framework.graph_dry_run",
    handler_mode: Literal["binding", "production_plan"] | None = None,
) -> AgentEvent:
    runtime_trace = _graph_run_runtime_trace(graph_run)
    event = emit_control_plane_event(store,
        engagement_id,
        event_type=event_type,
        actor=actor,
        mission_id=graph_run.final_state.mission_id or None,
        conversation_id=graph_run.final_state.conversation_id or None,
        graph_run_id=graph_run.final_state.graph_run_id or None,
        payload={
            "schema_version": "netsec.agent_framework_graph_run_event/1",
            "handler_mode": handler_mode or ("production_plan" if not graph_run.dry_run else "binding"),
            "reason": reason,
            "run_id": graph_run.run_id,
            "backend": graph_run.backend,
            "status": graph_run.status,
            "dry_run": graph_run.dry_run,
            "graph_runtime_id": str(graph_run.final_state.metadata.get("graph_runtime_id") or ""),
            "graph_runtime_mode": str(graph_run.final_state.metadata.get("graph_runtime_mode") or ""),
            "graph_runtime_thread_id": str(graph_run.final_state.metadata.get("graph_runtime_thread_id") or ""),
            "graph_runtime_branch_id": str(graph_run.final_state.metadata.get("graph_runtime_branch_id") or ""),
            "graph_runtime_effective_thread_id": str(graph_run.final_state.metadata.get("graph_runtime_effective_thread_id") or graph_run.final_state.graph_thread_id),
            "graph_runtime_effective_branch_id": str(graph_run.final_state.metadata.get("graph_runtime_effective_branch_id") or graph_run.final_state.branch_id),
            "graph_runtime_parent_branch_id": graph_run.final_state.parent_branch_id,
            "graph_runtime_event_sink": str(graph_run.final_state.metadata.get("graph_runtime_event_sink") or ""),
            "graph_runtime_checkpoint_backend": str(graph_run.final_state.metadata.get("graph_runtime_checkpoint_backend") or ""),
            "graph_runtime_checkpointer_active": bool(graph_run.final_state.metadata.get("graph_runtime_checkpointer_active", False)),
            "graph_runtime_checkpointer_type": str(graph_run.final_state.metadata.get("graph_runtime_checkpointer_type") or ""),
            "graph_runtime_requested_resume_from_checkpoint_id": str(graph_run.final_state.metadata.get("graph_runtime_requested_resume_from_checkpoint_id") or ""),
            "graph_runtime_requested_fork_from_checkpoint_id": str(graph_run.final_state.metadata.get("graph_runtime_requested_fork_from_checkpoint_id") or ""),
            "graph_runtime_trace": runtime_trace,
            "initial_state_sha256": graph_run.initial_state_sha256,
            "final_state_sha256": graph_run.final_state_sha256,
            "source_sha256": state.source_sha256,
            "current_node": graph_run.final_state.current_node,
            "current_phase": graph_run.final_state.current_phase,
            "next_action": graph_run.final_state.next_action,
            "checkpoint_ids": [checkpoint.checkpoint_id for checkpoint in graph_run.checkpoints],
            "pending_interrupt_ids": [interrupt.interrupt_id for interrupt in graph_run.pending_interrupts],
            "node_runs": [
                {
                    "node_id": record.node_id,
                    "status": record.status,
                    "phase": record.phase,
                    "checkpoint_id": record.checkpoint_id,
                    "interrupt_ids": list(record.interrupt_ids),
                }
                for record in graph_run.node_runs
            ],
            "state_summary": {
                "candidate_asset_count": len(graph_run.final_state.candidate_asset_ids),
                "approved_asset_count": len(graph_run.final_state.approved_asset_ids),
                "selected_target_count": len(graph_run.final_state.selected_target_ids),
                "host_run_count": len(graph_run.final_state.host_run_ids),
                "evidence_ref_count": len(graph_run.final_state.evidence_refs),
                "knowledge_ref_count": len(graph_run.final_state.knowledge_refs),
                "skill_ref_count": len(graph_run.final_state.skill_refs),
                "context_cache_key": graph_run.final_state.context_cache_key,
                "graph_runtime_mode": str(graph_run.final_state.metadata.get("graph_runtime_mode") or ""),
                "graph_runtime_effective_thread_id": runtime_trace.get("effective_thread_id", ""),
                "graph_runtime_effective_branch_id": runtime_trace.get("effective_branch_id", ""),
                "graph_runtime_last_checkpoint_id": runtime_trace.get("last_checkpoint_id", ""),
                "graph_runtime_checkpoint_count": runtime_trace.get("checkpoint_count", 0),
            },
            "final_state": graph_run.final_state.model_dump(mode="json"),
            # Durable state snapshots live in the LangGraph checkpointer.  An
            # event only needs stable references for audit/history/fork UI;
            # embedding every full state snapshot here repeated the same
            # growing metadata once per node and made a small Stage 1 run
            # produce megabyte-scale `/events` responses.
            "checkpoints": [
                {
                    "checkpoint_id": checkpoint.checkpoint_id,
                    "node_id": checkpoint.node_id,
                    "branch_id": checkpoint.branch_id,
                    "graph_thread_id": checkpoint.graph_thread_id,
                    "state_sha256": checkpoint.state_sha256,
                }
                for checkpoint in graph_run.checkpoints
            ],
        },
        run_id=graph_run.final_state.host_run_ids[0] if len(graph_run.final_state.host_run_ids) == 1 else None,
    )
    _freeze_mission_coverage_once(
        store,
        engagement_id,
        graph_run=graph_run,
        event_type=event_type,
    )
    return event


def build_engagement_agent_graph_run_history(
    *,
    engagement_id: str,
    events: tuple[AgentEvent, ...],
    limit: int = 20,
) -> EngagementAgentGraphRunHistoryResponse:
    run_event_types = {"agent_framework.graph_dry_run", "agent_framework.graph_run"}
    runs = tuple(_history_record_from_event(event) for event in events if event.event_type in run_event_types)
    runs = tuple(record for record in runs if record is not None)
    runs = tuple(sorted(runs, key=lambda record: (record.created_at, record.event_id), reverse=True)[:limit])
    latest = runs[0] if runs else None
    return EngagementAgentGraphRunHistoryResponse(
        engagement_id=engagement_id,
        runs=runs,
        latest_run=latest,
        metrics={
            "run_count": len(runs),
            "interrupted_count": sum(1 for run in runs if run.status == "interrupted"),
            "blocked_count": sum(1 for run in runs if run.status == "blocked"),
            "completed_count": sum(1 for run in runs if run.status == "completed"),
            "latest_run_id": latest.run_id if latest else "",
            "latest_pending_interrupt_count": len(latest.pending_interrupt_ids) if latest else 0,
        },
    )


def _freeze_mission_coverage_once(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    graph_run: AgentGraphRunResponse,
    event_type: str,
) -> None:
    """Write one mission-coverage snapshot when a graph run stops for good.

    Once per (mission, graph run): a second tick must not add a second snapshot, because two
    snapshots of one fact is the same defect as two ledgers.  Dry runs and resumable statuses
    (interrupted / blocked) do not freeze anything -- those missions are still working.
    """

    from .obligation_runtime import MISSION_COVERAGE_EVENT, mission_coverage_payload

    if event_type != "agent_framework.graph_run" or graph_run.dry_run:
        return
    if str(graph_run.status) not in {"completed", "failed"}:
        return
    mission_id = str(graph_run.final_state.mission_id or "").strip()
    graph_run_id = str(graph_run.final_state.graph_run_id or "").strip()
    if not mission_id:
        return
    events = tuple(store.list_events(engagement_id))
    already = any(
        str(getattr(event, "event_type", "") or "") == MISSION_COVERAGE_EVENT
        and str(getattr(event, "mission_id", "") or "") == mission_id
        and str((getattr(event, "payload", None) or {}).get("graph_run_id") or "") == graph_run_id
        for event in events
    )
    if already:
        return
    emit_control_plane_event(store,
        engagement_id,
        event_type=MISSION_COVERAGE_EVENT,
        actor="control_plane",
        mission_id=mission_id,
        graph_run_id=graph_run_id or None,
        payload=mission_coverage_payload(
            engagement_id=engagement_id,
            mission_id=mission_id,
            graph_run_id=graph_run_id,
            graph_run_status=str(graph_run.status),
            events=events,
        ),
    )


def build_engagement_agent_graph_run_history_from_store(
    store: ControlPlaneStore,
    engagement_id: str,
    *,
    limit: int = 20,
) -> EngagementAgentGraphRunHistoryResponse:
    store.get_engagement(engagement_id)
    return build_engagement_agent_graph_run_history(
        engagement_id=engagement_id,
        events=store.list_events(engagement_id),
        limit=limit,
    )


def _latest_selected_target_ids(
    approvals: tuple[ApprovalDecision, ...],
    events: tuple[AgentEvent, ...],
) -> tuple[str, ...]:
    for decision in reversed(approvals):
        if decision.decision_type is ApprovalDecisionType.SELECT_TARGETS:
            return tuple(_strings(decision.payload.get("asset_ids")))
    for event in reversed(events):
        if event.event_type == "targets.selected":
            return tuple(_strings(event.payload.get("asset_ids")))
    return ()


def _durable_selected_target_ids(
    global_state: NetSecAgentGlobalState,
    store: ControlPlaneStore,
) -> tuple[str, ...]:
    """Prefer graph state, then fall back to durable control-plane events."""
    if global_state.selected_target_ids:
        return tuple(global_state.selected_target_ids)
    return _latest_selected_target_ids((), store.list_events(global_state.engagement_id))


def _latest_operator_intake_plan_payload(events: tuple[AgentEvent, ...]) -> dict[str, Any]:
    for event in reversed(events):
        if event.event_type != "operator_intake.committed" or not isinstance(event.payload, dict):
            continue
        plan = event.payload.get("plan")
        if isinstance(plan, dict):
            return plan
    return {}


def _operator_intake_route_payload(plan: dict[str, Any]) -> dict[str, Any]:
    route = plan.get("intake_route") if isinstance(plan, dict) else None
    return dict(route) if isinstance(route, dict) else {}


def _history_record_from_event(event: AgentEvent) -> EngagementAgentGraphRunHistoryRecord | None:
    payload = event.payload if isinstance(event.payload, dict) else {}
    run_id = str(payload.get("run_id") or "").strip()
    if not run_id:
        return None
    raw_state = payload.get("final_state")
    final_state: NetSecAgentGlobalState | None = None
    if isinstance(raw_state, dict):
        try:
            final_state = NetSecAgentGlobalState.model_validate(raw_state)
        except Exception:
            final_state = None
    return EngagementAgentGraphRunHistoryRecord(
        run_id=run_id,
        event_id=event.event_id,
        backend=str(payload.get("backend") or ""),
        status=str(payload.get("status") or ""),
        dry_run=bool(payload.get("dry_run", True)),
        graph_runtime_mode=str(payload.get("graph_runtime_mode") or _dict(payload.get("state_summary")).get("graph_runtime_mode") or ""),
        graph_runtime_trace=payload.get("graph_runtime_trace") if isinstance(payload.get("graph_runtime_trace"), dict) else {},
        source_sha256=str(payload.get("source_sha256") or ""),
        initial_state_sha256=str(payload.get("initial_state_sha256") or ""),
        final_state_sha256=str(payload.get("final_state_sha256") or ""),
        current_node=str(payload.get("current_node") or ""),
        current_phase=str(payload.get("current_phase") or ""),
        next_action=str(payload.get("next_action") or ""),
        checkpoint_ids=tuple(_strings(payload.get("checkpoint_ids"))),
        pending_interrupt_ids=tuple(_strings(payload.get("pending_interrupt_ids"))),
        node_run_count=len(payload.get("node_runs") or []) if isinstance(payload.get("node_runs"), list) else 0,
        checkpoint_count=len(payload.get("checkpoints") or []) if isinstance(payload.get("checkpoints"), list) else len(_strings(payload.get("checkpoint_ids"))),
        created_at=event.created_at,
        actor=event.actor,
        reason=str(payload.get("reason") or ""),
        state_summary=payload.get("state_summary") if isinstance(payload.get("state_summary"), dict) else {},
        final_state=final_state,
    )


def _all_evidence_refs(
    assessment: WebAssessmentRecord | None,
    events: tuple[AgentEvent, ...],
) -> tuple[EvidenceReference, ...]:
    assessment_refs: list[EvidenceReference] = []
    if assessment is not None:
        assessment_refs.extend(assessment.evidence_refs)
        assessment_refs.extend(assessment.web_surface.screenshots)
        for observation in assessment.web_surface.service_observations:
            assessment_refs.extend(observation.evidence_refs)
        for relation in assessment.relations:
            assessment_refs.extend(relation.evidence_refs)
        for finding in assessment.candidate_findings:
            assessment_refs.extend(finding.evidence_refs)
    refs = list(collect_evidence_refs(assessment_refs=tuple(assessment_refs), host_events=events))
    for event in events:
        refs.extend(event.evidence_refs)
    unique: dict[str, EvidenceReference] = {}
    for ref in refs:
        unique[ref.evidence_id] = ref
    return tuple(sorted(unique.values(), key=lambda ref: (ref.observed_at, ref.evidence_id)))


def _extract_skill_refs(events: tuple[AgentEvent, ...], host_runs: tuple[HostRunRecord, ...]) -> tuple[str, ...]:
    refs: list[str] = []
    for run in host_runs:
        refs.extend(run.handoff.skill_refs)
    latest_selection = next(
        (event for event in reversed(events) if event.event_type == "agent_context.skills_selected"),
        None,
    )
    if latest_selection is not None:
        payload = latest_selection.payload if isinstance(latest_selection.payload, dict) else {}
        refs.extend(_strings(payload.get("skill_refs")))
        return _dedupe_tuple(ref for ref in refs if ref)
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        refs.extend(_strings(payload.get("loaded_skill_refs")))
    return _dedupe_tuple(ref for ref in refs if ref)


def _extract_knowledge_refs(events: tuple[AgentEvent, ...], assessment: WebAssessmentRecord | None) -> tuple[str, ...]:
    refs: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        refs.extend(_strings(payload.get("knowledge_refs")))
        refs.extend(_strings(payload.get("knowledge_source_ids")))
        refs.extend(_strings(payload.get("imported_source_ids")))
        refs.extend(_strings(payload.get("source_ids")))
        for key in ("knowledge_ref", "source_id"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                refs.append(value.strip())
        hits = payload.get("knowledge_hits")
        if isinstance(hits, list):
            refs.extend(_source_ids_from_knowledge_hits(hits))
    if assessment is not None:
        for finding in assessment.candidate_findings:
            refs.extend(_strings(_model_dump(finding).get("knowledge_refs")))
    return _dedupe_tuple(ref for ref in refs if ref)


def _source_ids_from_knowledge_hits(hits: list[Any]) -> list[str]:
    source_ids: list[str] = []
    for item in hits:
        if not isinstance(item, dict):
            continue
        source = item.get("source") if isinstance(item.get("source"), dict) else {}
        citation = item.get("citation") if isinstance(item.get("citation"), dict) else {}
        for value in (source.get("source_id"), citation.get("source_id"), item.get("source_id")):
            if isinstance(value, str) and value.strip():
                source_ids.append(value.strip())
    return source_ids


def _tool_manifest_hashes(events: tuple[AgentEvent, ...], host_runs: tuple[HostRunRecord, ...]) -> tuple[str, ...]:
    hashes: list[str] = []
    for event in events:
        payload = event.payload if isinstance(event.payload, dict) else {}
        for key in ("tool_runtime_manifest_hash", "manifest_hash", "tool_manifest_hash"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
        manifest = payload.get("tool_runtime_manifest")
        if isinstance(manifest, dict):
            value = manifest.get("manifest_hash")
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
    for run in host_runs:
        metadata = _model_dump(run).get("metadata")
        if isinstance(metadata, dict):
            value = metadata.get("tool_runtime_manifest_hash")
            if isinstance(value, str) and value.strip():
                hashes.append(value.strip())
    return _dedupe_tuple(hashes)


def _operator_intent(explicit_goal: str, events: tuple[AgentEvent, ...], engagement: EngagementRecord) -> str:
    if explicit_goal.strip():
        return explicit_goal.strip()
    for event in reversed(events):
        if event.event_type == "operator_intake.committed":
            payload = event.payload if isinstance(event.payload, dict) else {}
            for key in ("operator_message", "normalized_goal", "message"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
    roots = ", ".join(engagement.scope_snapshot.allowed_roots)
    return f"Continue authorized NetSec V2 engagement for {roots}."


def _stage1_discovery_attempted(events: tuple[AgentEvent, ...]) -> bool:
    """Has Stage 1 already tried deterministic passive discovery?

    Used to guarantee discovery runs before Web surface assessment *without*
    creating a loop when discovery cannot run (tools missing, dry-run, ...).
    """

    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type in {
            "passive_discovery.completed",
            "passive_discovery.bootstrap_completed",
            "passive_discovery.bootstrap_failed",
        }:
            return True
        if event_type == "agent_framework.service_handler_executed":
            payload = getattr(event, "payload", None)
            node_id = str((payload or {}).get("node_id") or "") if isinstance(payload, dict) else ""
            if node_id == "web_asset_discovery":
                return True
    return False


def _intake_start_phase(events: tuple[AgentEvent, ...]) -> str:
    """The intake route the run was launched with ('' when unknown)."""

    for event in reversed(events):
        if str(getattr(event, "event_type", "") or "") != "operator_intake.committed":
            continue
        payload = getattr(event, "payload", None)
        if isinstance(payload, dict):
            return str(payload.get("start_phase") or "").strip()
    return ""


def _derive_current_node_and_phase(**kwargs: Any) -> tuple[str, str]:
    """Derive the graph entry.

    A generic "pull back to the earliest unfinished predecessor" guard was tried
    here and removed: it assumed a node without an
    ``agent_framework.service_handler_executed`` event never ran, which is false
    for a reconstructed/checkpointed state or an engagement created before the
    node existed -- it pulled a legitimate Host-stage state back to
    ``web_asset_discovery`` (three framework tests caught it).  The real defect
    is narrower and is handled inside the derivation: a Web engagement with
    approved-but-unmeasured assets short-circuits to ``web_surface_assessment``
    and never fires the passive-discovery bootstrap, so discovery is required
    once, bounded by a recorded attempt.
    """

    return _derive_current_node_and_phase_raw(**kwargs)


def _derive_current_node_and_phase_raw(
    *,
    candidate_asset_ids: tuple[str, ...],
    approved_asset_ids: tuple[str, ...],
    approved_unmeasured_ids: tuple[str, ...] = (),
    stage2_ready_asset_ids: tuple[str, ...],
    selected_target_ids: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    evidence_refs: tuple[EvidenceReference, ...],
    events: tuple[AgentEvent, ...],
) -> tuple[str, str]:
    if host_runs:
        if evidence_refs and all(
            run.status.value
            in {"succeeded", "budget_exhausted", "failed", "cancelled"}
            for run in host_runs
        ):
            return "evidence_judge", "evidence_judge"
        return "host_pentest", "host_pentest"
    if selected_target_ids:
        return "decide", "stage2_handoff"
    if candidate_asset_ids:
        ownership_status = graph_worker_generation_status(
            events,
            worker_kind="dns_ownership",
            target_asset_ids=_dedupe_tuple((*candidate_asset_ids, *approved_asset_ids)),
        )
        if ownership_status != "completed":
            return "enumerate", "asset_discovery"
        return "enumerate", "asset_review"
    # Stage 1 completes only when every approved Web/domain asset has been
    # measured (successful coverage or a recorded no-response attempt).
    # Direct IP/service readiness must NOT shortcut this: a URL asset that is
    # still unmeasured would otherwise be dropped from target selection and
    # the Web branch would never run.
    if approved_asset_ids and approved_unmeasured_ids:
        # Discovery must run before Web surface assessment.  The deterministic
        # passive-discovery bootstrap is only fired from the
        # ``web_asset_discovery`` node, so short-circuiting straight here meant
        # subfinder/amass never ran for a URL scope and every ownership
        # criterion stayed empty (recorded: r1/r4 emitted no
        # ``passive_discovery.completed`` at all, and the ASM ownership gate
        # could only report "skipped").  Bounded on purpose: once a discovery
        # pass or a ``web_asset_discovery`` attempt is on record we fall
        # through, so a scope where discovery cannot run still progresses
        # instead of looping on the node.
        if not _stage1_discovery_attempted(events):
            return "enumerate", "asset_discovery"
        return "enumerate", "web_surface_assessment"
    if assessment is not None:
        return "decide", "stage1_summary"
    if approved_asset_ids:
        if stage2_ready_asset_ids:
            return "decide", "stage2_handoff"
        if _stage1_discovery_generation_status(events) != "completed":
            # Auto-approval of the intake seed root must not skip discovery:
            # a fresh engagement still needs the passive/ownership generation
            # before Web surface assessment can be meaningful.
            return "enumerate", "asset_discovery"
        return "enumerate", "web_surface_assessment"
    if stage2_ready_asset_ids:
        return "decide", "stage2_handoff"
    return "enumerate", "intake"


def _stage1_discovery_generation_status(
    events: tuple[AgentEvent, ...],
) -> str:
    """Project the Stage 1 discovery generation (passive_recon/dns_ownership).

    The approved-asset lane alone cannot distinguish "discovery already ran"
    from "the intake seed was auto-approved before any worker generation was
    materialized".  Tracking both worker kinds together lets a fresh engagement
    resume at discovery while still skipping it on later re-runs.
    """

    statuses: dict[str, str] = {}
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        if event.event_type == "agent_runtime.task_created":
            task = _dict(payload.get("task"))
            metadata = _dict(task.get("metadata"))
            task_id = str(task.get("task_id") or "").strip()
            if not task_id:
                continue
            if str(metadata.get("source") or "") != "agent_framework_service_handler":
                continue
            if str(task.get("worker_kind") or "") not in {"passive_recon", "dns_ownership"}:
                continue
            statuses[task_id] = str(task.get("status") or "ready").strip().lower()
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if task_id not in statuses:
            continue
        if event.event_type == "agent_runtime.task_leased":
            statuses[task_id] = "running"
        elif event.event_type == "agent_runtime.task_updated":
            update = _dict(payload.get("update"))
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or statuses[task_id]).strip().lower()
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            statuses[task_id] = str(payload.get("status") or statuses[task_id]).strip().lower()
    if not statuses:
        return "missing"
    if any(status in {"failed", "cancelled", "blocked"} for status in statuses.values()):
        return "failed"
    if all(status == "completed" for status in statuses.values()):
        return "completed"
    return "active"


def graph_worker_generation_status(
    events: tuple[AgentEvent, ...],
    *,
    worker_kind: str,
    target_asset_ids: tuple[str, ...],
    metadata_match: dict[str, str] | None = None,
) -> str:
    """Project one graph Worker generation from the authoritative task log.

    Domain facts alone are not enough to choose the next Supervisor node: a
    discovery Worker may already have written candidates while its ownership
    sibling has not run, and a Web Worker may have written an assessment before
    safe validation exists.  This projection prevents those partial facts from
    skipping required Stage 1 generations.
    """

    expected_targets = frozenset(target_asset_ids)
    statuses: dict[str, str] = {}
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        if event.event_type == "agent_runtime.task_created":
            task = _dict(payload.get("task"))
            metadata = _dict(task.get("metadata"))
            task_id = str(task.get("task_id") or "").strip()
            if not task_id:
                continue
            if str(metadata.get("source") or "") != "agent_framework_service_handler":
                continue
            if str(task.get("worker_kind") or "") != worker_kind:
                continue
            if frozenset(_strings(task.get("target_asset_ids"))) != expected_targets:
                continue
            if metadata_match and any(str(metadata.get(key) or "") != value for key, value in metadata_match.items()):
                continue
            statuses[task_id] = str(task.get("status") or "ready").strip().lower()
            continue
        task_id = str(payload.get("task_id") or "").strip()
        if task_id not in statuses:
            continue
        if event.event_type == "agent_runtime.task_leased":
            statuses[task_id] = "running"
        elif event.event_type == "agent_runtime.task_updated":
            update = _dict(payload.get("update"))
            if update.get("status") is not None:
                statuses[task_id] = str(update.get("status") or statuses[task_id]).strip().lower()
        elif event.event_type == "agent_runtime.task_released" and payload.get("status") is not None:
            statuses[task_id] = str(payload.get("status") or statuses[task_id]).strip().lower()
    if not statuses:
        return "missing"
    if any(status in {"failed", "cancelled", "blocked"} for status in statuses.values()):
        return "failed"
    if all(status == "completed" for status in statuses.values()):
        return "completed"
    return "active"


def _derive_blockers(
    *,
    assets: tuple[Asset, ...],
    approved_asset_ids: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    selected_target_ids: tuple[str, ...],
    host_runs: tuple[HostRunRecord, ...],
) -> tuple[str, ...]:
    blockers: list[str] = []
    approved_lookup = {asset.asset_id: asset for asset in assets}
    approved_assets = tuple(approved_lookup[asset_id] for asset_id in approved_asset_ids if asset_id in approved_lookup)
    selected_assets = tuple(approved_lookup[asset_id] for asset_id in selected_target_ids if asset_id in approved_lookup)
    missing_assessment = (
        stage2_web_coverage_missing_assets(selected_assets, assessment)
        if selected_assets
        else stage2_web_coverage_missing_assets(approved_assets, assessment)
    )
    # Missing Web coverage is work for the Web Agent, not an Engagement
    # blocker.  It becomes a blocker only after the operator has explicitly
    # selected those Web/domain assets for Stage 2 handoff.
    if missing_assessment and selected_assets:
        blockers.append("approved_assets_missing_web_assessment_coverage")
    return tuple(blockers)


def _next_action_code(
    current_node: str,
    blockers: tuple[str, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
) -> str:
    """The flow's next step, as a code the console phrases.

    This used to return an English sentence ("Run passive discovery and ownership analysis,
    then present discovered assets for review."), which travelled straight onto a Chinese
    screen -- and the console kept a substring table to translate those sentences back, so one
    fact had two implementations and a reworded sentence silently fell through to English
    (ledger C.150).  `flow_state.recommended_actions` already publishes codes (C.53c) and the
    console already names them (`product/flow-messages.ts`); this is the same field's other
    half.  `tests/guard/test_the_flow_next_action_codes_are_named.py` fails when a code this
    function can return is missing from that table.
    """

    if blockers:
        if "approved_assets_missing_web_assessment_coverage" in blockers:
            # "approved assets have no fresh Web assessment" is work for the Web agent: probe
            # them, or hand over explicit IP/service targets.
            return "probe_unmeasured_assets"
    node_actions = {
        "operator_intake": "run_passive_discovery_or_ingest_candidates",
        "scope_confirmation": "confirm_root_scope",
        "asset_review": "review_candidate_assets",
        "web_asset_discovery": "run_passive_discovery_or_ingest_candidates",
        "web_surface_assessment": "probe_unmeasured_assets",
        "stage1_summary": "review_stage1_coverage",
        "evidence_judge": "review_evidence_and_next_steps",
    }
    if current_node in node_actions:
        return node_actions[current_node]
    if current_node == "target_selection":
        return "preview_handoff_and_prepare_host_runs"
    if current_node == "host_pentest":
        running = [run.run_id for run in host_runs if run.status.value == "running"]
        return "monitor_host_runs" if running else "prepare_direct_host_run"
    return "review_report_and_conformance"




def _metrics(
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    evidence_refs: tuple[EvidenceReference, ...],
    skill_refs: tuple[str, ...],
    knowledge_refs: tuple[str, ...],
    memory_item_count: int,
    retained_memory_item_count: int,
) -> dict[str, int | float | str | bool]:
    status_counts = Counter(asset.status.value for asset in assets)
    host_counts = Counter(run.status.value for run in host_runs)
    web_surface = assessment.web_surface if assessment else None
    return {
        "asset_count": len(assets),
        "candidate_asset_count": status_counts.get("candidate", 0),
        "approved_asset_count": status_counts.get("approved", 0),
        "rejected_asset_count": status_counts.get("rejected", 0),
        "web_assessment_present": assessment is not None,
        "web_url_count": len(web_surface.urls) if web_surface else 0,
        "web_service_observation_count": len(web_surface.service_observations) if web_surface else 0,
        "web_technology_count": len(web_surface.technologies) if web_surface else 0,
        "candidate_finding_count": len(assessment.candidate_findings) if assessment else 0,
        "host_run_count": len(host_runs),
        "running_host_run_count": host_counts.get("running", 0),
        "prepared_host_run_count": host_counts.get("prepared", 0),
        "terminal_host_run_count": sum(
            host_counts.get(status, 0)
            for status in ("succeeded", "budget_exhausted", "failed", "cancelled")
        ),
        "evidence_ref_count": len(evidence_refs),
        "skill_ref_count": len(skill_refs),
        "knowledge_ref_count": len(knowledge_refs),
        "approval_count": len(approvals),
        "event_count": len(events),
        "memory_item_count": memory_item_count,
        "retained_memory_item_count": retained_memory_item_count,
    }


def _warnings(
    *,
    engagement: EngagementRecord,
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    skill_refs: tuple[str, ...],
    knowledge_refs: tuple[str, ...],
    memory_cache_key: str,
) -> tuple[str, ...]:
    warnings: list[str] = []
    if not engagement.scope_snapshot.allowed_roots:
        warnings.append("ScopePolicySnapshot has no allowed roots; graph execution should not proceed.")
    if assessment is not None and not assessment.evidence_refs and not assessment.web_surface.service_observations:
        warnings.append("Web assessment exists but has no evidence references or service observations.")
    if host_runs and not skill_refs:
        warnings.append("Host runs do not have Skill refs; load or select relevant approved Skills before real execution.")
    if host_runs and not knowledge_refs:
        warnings.append("Host runs do not have Knowledge refs yet; refresh RAG context before model-driven execution.")
    if not memory_cache_key:
        warnings.append("Conversation memory cache key is empty; context compression cannot be reused.")
    return tuple(warnings)


def web_assessment_id(assessment: WebAssessmentRecord | None) -> str:
    if assessment is None:
        return ""
    payload = {
        "engagement_id": assessment.engagement_id,
        "asset_ids": list(assessment.asset_ids),
        "updated_at": assessment.updated_at.isoformat(),
        "surface": _web_surface_summary(assessment.web_surface),
        "candidate_findings": [finding.finding_id for finding in assessment.candidate_findings],
        "evidence_ids": [ref.evidence_id for ref in assessment.evidence_refs],
    }
    return f"web-assessment-{_sha256(payload)[:16]}"


def _web_surface_summary(surface: WebSurface | None) -> dict[str, Any]:
    if surface is None:
        return {}
    return {
        "urls": list(surface.urls[:20]),
        "technologies": list(surface.technologies[:20]),
        "services": list(surface.services[:20]),
        "waf": surface.waf,
        "cdn": surface.cdn,
        "observed_path_count": len(surface.observed_paths),
        "api_endpoint_count": len(surface.api_endpoints),
        "admin_interface_count": len(surface.admin_interfaces),
        "login_interface_count": len(surface.login_interfaces),
        "exposure_signal_count": len(surface.exposure_signals),
        "service_observation_count": len(surface.service_observations),
    }


def _source_hash(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    approvals: tuple[ApprovalDecision, ...],
    explicit_goal: str,
    branch_id: str,
) -> str:
    return _sha256(
        {
            "engagement": _model_dump(engagement.scope_snapshot),
            "created_at": engagement.created_at.isoformat(),
            "assets": [_model_dump(asset) for asset in assets],
            "assessment": _model_dump(assessment) if assessment else None,
            "host_runs": [_model_dump(run) for run in host_runs],
            "events": [_event_digest(event) for event in events],
            "approvals": [_model_dump(decision) for decision in approvals],
            "explicit_goal": explicit_goal,
            "branch_id": branch_id,
        }
    )


def _event_digest(event: AgentEvent) -> dict[str, Any]:
    return {
        "event_id": event.event_id,
        "event_type": event.event_type,
        "actor": event.actor,
        "run_id": event.run_id,
        "created_at": event.created_at.isoformat(),
        "payload_sha256": _sha256(event.payload),
        "evidence_ids": [ref.evidence_id for ref in event.evidence_refs],
    }


def _autonomy_mode_for_risk(risk_mode: str) -> str:
    if risk_mode == "open_mode":
        return "lab_expansive"
    if risk_mode == "manual_review":
        return "balanced_verification"
    return "bounded_exploration"


def _skill_name_from_ref(ref: str) -> str:
    return ref.split(":", 1)[-1].strip()


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def _dedupe_tuple(values: Any) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return tuple(result)


def _model_dump(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if hasattr(value, "__dict__"):
        return dict(value.__dict__)
    if isinstance(value, dict):
        return value
    return {"value": str(value)}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, dict))


_GRAPH_TASK_CREATION_LOCK = threading.Lock()


def _sha256(value: Any) -> str:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()
