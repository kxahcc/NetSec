from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Protocol
import threading
from uuid import uuid4

from netsec_v2_contracts import (
    AgentEvent,
    ApprovalDecision,
    ApprovalDecisionType,
    Asset,
    AssetRelation,
    AssetStatus,
    AttackPath,
    CandidateFinding,
    ContractViolation,
    EvidenceReference,
    HostRunRecord,
    LayeredQuotas,
    RiskMode,
    ScopePolicySnapshot,
    WebSurface,
    require_asset_approved,
    require_quota_available,
)
from netsec_web_intel_agent import (
    BoundaryAssessment,
    DiscoveredAsset,
    assess_asset_boundary,
    candidate_asset_from_discovery,
    merge_assets,
    split_multi_value_discoveries,
)

from .engagements import EngagementCreateRequest, create_scope_policy_snapshot
from .event_taxonomy import assert_event_type_is_classified
from .host_target_state_contract import validate_host_target_state_transition
from .obligations import existing_selection_for

if TYPE_CHECKING:
    from .agent_runtime import AgentRuntimeTaskLease



_DEFAULT_VIEW_PAYLOAD_TYPES: frozenset[str] = frozenset(
    {
        "assets.web_coverage_updated",
        "assets.ingested",
        "assets.approved",
        "assets.rejected",
        "passive_discovery.completed",
        "passive_discovery.bootstrap_completed",
        "passive_discovery.bootstrap_failed",
        "web_surface.bootstrap_failed",
        "web_surface.bootstrap_chunk_failed",
        "web_surface.probe_completed",
        "agent_framework.graph_run",
        "agent_framework.service_handler_executed",
        "agent_runtime.web_assessment_committed",
        "agent_runtime.hypotheses_proposed",
        "agent_context.knowledge_selected",
        "agent_context.skills_selected",
        "operator_intake.plan_committed",
        "host_run.prepared",
        "host_run.updated",
        "host_run.succeeded",
        "host_run.failed",
        "scope.amended",
        "engagement.created",
    }
)


@dataclass(frozen=True)
class AgentEventView:
    """Lightweight event metadata for read models that do not need full payloads."""

    event_id: str
    event_type: str
    actor: str
    created_at: datetime
    payload: dict[str, Any] = field(default_factory=dict)
    sequence_id: int = 0
    run_id: str = ""
    mission_id: str = ""
    conversation_id: str = ""
    graph_run_id: str = ""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


MAX_EVENT_CLOCK_SKEW_SECONDS = 300.0


def _normalize_event_created_at(event: AgentEvent) -> AgentEvent:
    """Reject far-off caller clocks at the durable event boundary.

    Event producers should construct ``AgentEvent`` without overriding
    ``created_at``. If a caller nevertheless supplies a clock far from the
    control plane's UTC clock, persisting it verbatim corrupts ordering,
    dashboards and lease calculations. Five minutes allows normal process and
    database latency without accepting a local-time timestamp mislabeled as UTC.
    """

    created_at = event.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    skew = (created_at - _utc_now()).total_seconds()
    if abs(skew) <= MAX_EVENT_CLOCK_SKEW_SECONDS:
        return event
    return event.model_copy(update={"created_at": _utc_now()})


def _event_request_matches(
    existing: AgentEvent,
    *,
    engagement_id: str,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
    run_id: str | None,
    mission_id: str | None,
    conversation_id: str | None,
    graph_run_id: str | None,
    evidence_refs: tuple[EvidenceReference, ...],
) -> bool:
    """Whether a retried deterministic event id denotes the same write."""

    return bool(
        existing.engagement_id == engagement_id
        and existing.event_type == event_type
        and existing.actor == actor
        and existing.payload == payload
        and existing.run_id == run_id
        and existing.mission_id == mission_id
        and existing.conversation_id == conversation_id
        and existing.graph_run_id == graph_run_id
        and tuple(existing.evidence_refs) == tuple(evidence_refs)
    )


def _normalize_event_sequence_clocks(events: tuple[AgentEvent, ...]) -> tuple[AgentEvent, ...]:
    """Remove old far-future timestamps that break sequence ordering.

    The durable write boundary now rejects far-off clocks, but historical rows
    written by a process that predated that guard can still contain a local-time
    timestamp mislabeled as UTC. Sequence id is the append authority: when an
    event claims to be hours newer than the event appended after it, readers get
    the following event's timestamp instead of a timeline that jumps into the
    future and back.
    """

    # Normalize every future event first, including the final row. The backward
    # pass below cannot repair a future timestamp on the last event because there
    # is no following row to compare against. Historical past timestamps remain
    # untouched: they are old facts, not clock-skewed writes.
    now = _utc_now()
    last_valid = now - timedelta(seconds=MAX_EVENT_CLOCK_SKEW_SECONDS + 1)
    normalized: list[AgentEvent] = []
    for event in events:
        created_at = event.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        if (created_at - now).total_seconds() > MAX_EVENT_CLOCK_SKEW_SECONDS:
            normalized.append(event.model_copy(update={"created_at": last_valid}))
        else:
            normalized.append(event)
            last_valid = created_at
    rows = normalized
    for index in range(len(rows) - 2, -1, -1):
        current = rows[index].created_at
        following = rows[index + 1].created_at
        if current.tzinfo is None:
            current = current.replace(tzinfo=timezone.utc)
        if following.tzinfo is None:
            following = following.replace(tzinfo=timezone.utc)
        if (current - following).total_seconds() > MAX_EVENT_CLOCK_SKEW_SECONDS:
            rows[index] = rows[index].model_copy(update={"created_at": following})
    return tuple(rows)


@dataclass(frozen=True)
class ModelUsageRecord:
    """Durable per-call LLM usage that survives event trimming/deletion.

    ``event_id`` is the model-call event's id and doubles as the idempotency
    key: a completed model call is recorded exactly once into the ledger even
    when the same event is re-appended by a retried worker.  The ledger is
    deliberately kept out of ``delete_engagement`` so aggregate cost/cache
    statistics stay honest after failed/problem engagements are cleaned up.
    """

    event_id: str
    engagement_id: str
    provider: str
    model: str
    worker_kind: str
    prompt_tokens: int
    completion_tokens: int
    cached_prompt_tokens: int
    uncached_prompt_tokens: int
    duration_ms: int
    created_at: datetime


def _model_usage_from_payload(event_id: str, engagement_id: str, payload: dict[str, Any], created_at: datetime) -> ModelUsageRecord | None:
    """Build a ledger record for a completed model call, or ``None``.

    Only completed model calls carry token usage; every other event returns
    ``None`` so the store can append a ledger row without branching on event
    type.  Prompt cache accounting is accepted under both the provider-native
    names (``prompt_cache_hit_tokens`` / ``prompt_cache_miss_tokens``) and the
    canonical names the runner already persists (``cached_prompt_tokens`` /
    ``uncached_prompt_tokens``).
    """

    usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}

    def _num(value: Any) -> int:
        if value is None or isinstance(value, bool):
            return 0
        try:
            return max(0, int(value))
        except (TypeError, ValueError):
            return 0

    prompt = _num(usage.get("prompt_tokens")) or _num(usage.get("prompt"))
    completion = _num(usage.get("completion_tokens")) or _num(usage.get("completion"))
    cached = _num(usage.get("cached_prompt_tokens")) or _num(usage.get("prompt_cache_hit_tokens"))
    uncached = _num(usage.get("uncached_prompt_tokens")) or _num(usage.get("prompt_cache_miss_tokens"))
    if prompt > 0:
        # Some OpenAI-compatible providers return only the cached prompt count.
        # The missing side is still deterministic from prompt_tokens; without
        # this fallback the ledger recorded uncached=0 and dashboards reported
        # a false 100% cache-hit rate.
        if cached > 0 and uncached == 0:
            uncached = max(0, prompt - cached)
        elif uncached > 0 and cached == 0:
            cached = max(0, prompt - uncached)
        cached = min(cached, prompt)
        uncached = min(uncached, max(0, prompt - cached))
    if prompt == 0 and completion == 0 and cached == 0 and uncached == 0:
        return None
    return ModelUsageRecord(
        event_id=event_id,
        engagement_id=engagement_id,
        provider=str(payload.get("provider") or ""),
        model=str(payload.get("model") or ""),
        worker_kind=str(payload.get("worker_kind") or "unknown"),
        prompt_tokens=prompt,
        completion_tokens=completion,
        cached_prompt_tokens=cached,
        uncached_prompt_tokens=uncached,
        duration_ms=max(0, _num(payload.get("duration_ms"))),
        created_at=created_at,
    )


@dataclass(frozen=True)
class EngagementRecord:
    engagement_id: str
    scope_snapshot: ScopePolicySnapshot
    created_at: datetime = field(default_factory=_utc_now)
    demo_mode: bool = False
    owner_user_id: str | None = None


@dataclass(frozen=True)
class AssetIngestionResult:
    engagement_id: str
    assets: tuple[Asset, ...]
    boundary_assessments: tuple[BoundaryAssessment, ...]
    event: AgentEvent


@dataclass(frozen=True)
class AssetApprovalResult:
    engagement_id: str
    decision: ApprovalDecision
    assets: tuple[Asset, ...]
    event: AgentEvent


@dataclass(frozen=True)
class TargetSelectionResult:
    engagement_id: str
    decision: ApprovalDecision
    selected_assets: tuple[Asset, ...]
    event: AgentEvent


@dataclass(frozen=True)
class QuotaAdjustmentResult:
    engagement_id: str
    decision: ApprovalDecision
    baseline_quotas: LayeredQuotas
    active_quotas: LayeredQuotas
    event: AgentEvent


@dataclass(frozen=True)
class WebAssessmentRecord:
    engagement_id: str
    asset_ids: tuple[str, ...] = field(default_factory=tuple)
    attempted_asset_ids: tuple[str, ...] = field(default_factory=tuple)
    web_surface: WebSurface = field(default_factory=WebSurface)
    relations: tuple[AssetRelation, ...] = field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = field(default_factory=tuple)
    attack_paths: tuple[AttackPath, ...] = field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = field(default_factory=tuple)
    updated_at: datetime = field(default_factory=_utc_now)


@dataclass(frozen=True)
class EngagementDeleteResult:
    engagement_id: str
    deleted: bool = True
    event_count: int = 0
    asset_count: int = 0
    approval_count: int = 0
    host_run_count: int = 0
    web_assessment_count: int = 0
    cancelled_task_ids: tuple[str, ...] = field(default_factory=tuple)


# Event prefixes whose append changes the product conversations/missions
# view.  A store-level mutation counter keyed on these lets app list caches
# invalidate automatically on any relevant write, without enumerating every
# mutation handler.
_VIEW_CACHE_INVALIDATING_EVENT_PREFIXES = (
    "assets.",
    "web_surface.",
    "passive_discovery.",
    "host_run.",
    "web_assessment",
    "engagement.",
    "scope.",
    "operator_intake",
    "stage1",
    "flow_state",
    "report.",
    "conversation.",
    "agent_runtime.task_created",
    "agent_runtime.task_leased",
    "agent_runtime.task_updated",
    "agent_runtime.task_released",
    "agent_runtime.session_",
    "action_request.",
    "agent_framework.graph_run",
)


class ControlPlaneStore(Protocol):
    def create_engagement(
        self,
        request: EngagementCreateRequest,
        *,
        owner_user_id: str | None = None,
    ) -> EngagementRecord: ...

    def list_engagements(self) -> tuple[EngagementRecord, ...]: ...

    def get_engagement(self, engagement_id: str) -> EngagementRecord: ...

    def append_scope_roots(
        self,
        engagement_id: str,
        roots: tuple[str, ...],
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent]: ...

    def rename_engagement(
        self,
        engagement_id: str,
        title: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent]: ...

    def update_engagement_authorization(
        self,
        engagement_id: str,
        *,
        title: str | None = None,
        risk_mode: RiskMode | None = None,
        quotas: LayeredQuotas | None = None,
        roe_notes: str | None = None,
        objectives: str | None = None,
        add_roots: tuple[str, ...] = (),
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent | None]: ...

    def delete_engagement(
        self,
        engagement_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> EngagementDeleteResult: ...

    def ingest_discovered_assets(
        self,
        engagement_id: str,
        discoveries: tuple[DiscoveredAsset, ...],
        *,
        actor: str = "web_asset_agent",
    ) -> AssetIngestionResult: ...

    def list_assets(self, engagement_id: str) -> tuple[Asset, ...]: ...

    def get_asset(self, engagement_id: str, asset_id: str) -> Asset: ...

    def update_asset_web_coverage(
        self,
        engagement_id: str,
        coverage: dict[str, str],
        *,
        actor_id: str,
    ) -> None: ...

    def approve_assets(
        self,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        *,
        actor_id: str,
        reason: str | None = None,
        basis: str = "operator",
    ) -> AssetApprovalResult: ...

    def reject_assets(
        self,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        *,
        actor_id: str,
        reason: str | None = None,
    ) -> AssetApprovalResult: ...

    def select_targets(
        self,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        *,
        actor_id: str,
        quotas: LayeredQuotas | None = None,
        reason: str | None = None,
        routes: tuple[dict[str, str], ...] = (),
    ) -> TargetSelectionResult: ...

    def adjust_quotas(
        self,
        engagement_id: str,
        quotas: LayeredQuotas,
        *,
        actor_id: str,
        reason: str | None = None,
    ) -> QuotaAdjustmentResult: ...

    def list_events(self, engagement_id: str) -> tuple[AgentEvent, ...]: ...

    def list_events_by_types(
        self,
        engagement_id: str,
        event_types: tuple[str, ...],
    ) -> tuple[AgentEvent, ...]: ...

    def list_events_by_types_globally(self, event_types: tuple[str, ...]) -> tuple[AgentEvent, ...]: ...

    def list_latest_events_by_type_globally(self, event_type: str) -> tuple[AgentEvent, ...]: ...

    def list_recent_events(
        self,
        engagement_id: str,
        *,
        limit: int,
        event_type_prefix: str | None = None,
    ) -> tuple[AgentEvent, ...]: ...

    def list_recent_event_views(
        self,
        engagement_id: str,
        *,
        limit: int,
        with_payload_types: frozenset[str] | None = None,
    ) -> tuple[AgentEventView, ...]: ...

    def list_events_after(
        self,
        engagement_id: str,
        *,
        after_event_id: str | None,
        limit: int,
    ) -> tuple[AgentEvent, ...]: ...

    def list_events_after_created_at(
        self,
        engagement_id: str,
        *,
        created_at: datetime,
        limit: int,
    ) -> tuple[AgentEvent, ...]: ...

    def event_exists(self, engagement_id: str, event_id: str) -> bool: ...

    def count_events(self, engagement_id: str, event_type: str | None = None) -> int: ...

    def event_ledger_signature(self, engagement_id: str) -> tuple[int, int]:
        """Cheap change signal for one Engagement's event ledger.

        ``(event_count, latest_sequence_id)`` reads two index-only aggregates
        instead of the last few hundred event rows (which cost a JSON decode per
        stateful event).  Projection caches use it to decide whether a rebuild
        is needed at all.
        """
        ...

    def list_model_usage(self, engagement_id: str | None = None) -> tuple[ModelUsageRecord, ...]: ...


    def load_runtime_lease(
        self,
        engagement_id: str,
        task_id: str,
    ) -> "AgentRuntimeTaskLease | None": ...

    def list_runtime_leases(
        self,
        engagement_id: str,
    ) -> dict[str, "AgentRuntimeTaskLease"]: ...

    def persist_runtime_lease(
        self,
        engagement_id: str,
        task_id: str,
        lease: "AgentRuntimeTaskLease",
    ) -> "AgentRuntimeTaskLease": ...
    def list_approvals(self, engagement_id: str) -> tuple[ApprovalDecision, ...]: ...


    def record_web_assessment(
        self,
        engagement_id: str,
        *,
        web_surface: WebSurface,
        asset_ids: tuple[str, ...] = (),
        attempted_asset_ids: tuple[str, ...] = (),
        relations: tuple[AssetRelation, ...] = (),
        candidate_findings: tuple[CandidateFinding, ...] = (),
        attack_paths: tuple[AttackPath, ...] = (),
        evidence_refs: tuple[EvidenceReference, ...] = (),
        actor: str = "web_asset_agent",
        payload: dict | None = None,
    ) -> WebAssessmentRecord: ...

    def get_web_assessment(self, engagement_id: str) -> WebAssessmentRecord | None: ...

    @property
    def mutation_version(self) -> int: ...

    def append_event(
        self,
        engagement_id: str,
        *,
        event_id: str | None = None,
        event_type: str,
        actor: str,
        payload: dict,
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        evidence_refs: tuple[EvidenceReference, ...] = (),
    ) -> AgentEvent: ...

    def create_host_run(self, record: HostRunRecord, *, actor: str = "control_plane") -> HostRunRecord: ...

    def update_host_run(
        self,
        record: HostRunRecord,
        *,
        actor: str = "control_plane",
        event_type: str = "host_run.updated",
        payload: dict | None = None,
    ) -> HostRunRecord: ...

    def get_host_run(self, engagement_id: str, run_id: str) -> HostRunRecord: ...

    def list_host_runs(self, engagement_id: str) -> tuple[HostRunRecord, ...]: ...

    def list_host_runs_globally(self) -> tuple[HostRunRecord, ...]: ...

    def save_host_target_state(
        self,
        engagement_id: str,
        run_id: str,
        state: dict[str, Any],
    ) -> None: ...

    def get_host_target_state(
        self,
        engagement_id: str,
        run_id: str,
    ) -> dict[str, Any] | None: ...


class InMemoryControlPlaneStore:
    """Append-only control-plane state store used before PostgreSQL persistence lands."""

    def __init__(self) -> None:
        self._mutation_version = 0
        self._engagements: dict[str, EngagementRecord] = {}
        self._assets: dict[str, dict[str, Asset]] = {}
        self._events: dict[str, list[AgentEvent]] = {}
        self._approvals: dict[str, list[ApprovalDecision]] = {}
        self._host_runs: dict[str, dict[str, HostRunRecord]] = {}
        self._host_target_states: dict[str, dict[str, dict[str, Any]]] = {}
        self._host_target_state_lock = threading.RLock()
        self._web_assessments: dict[str, WebAssessmentRecord] = {}
        self._model_usage: dict[str, ModelUsageRecord] = {}
        self._runtime_leases: dict[str, dict[str, "AgentRuntimeTaskLease"]] = {}

    def create_engagement(
        self,
        request: EngagementCreateRequest,
        *,
        owner_user_id: str | None = None,
    ) -> EngagementRecord:
        if request.engagement_id in self._engagements:
            raise ContractViolation(f"engagement {request.engagement_id} already exists")
        scope_snapshot = create_scope_policy_snapshot(request)
        record = EngagementRecord(
            engagement_id=request.engagement_id,
            scope_snapshot=scope_snapshot,
            demo_mode=request.demo_mode,
            owner_user_id=owner_user_id,
        )
        self._engagements[record.engagement_id] = record
        self._assets[record.engagement_id] = {}
        self._events[record.engagement_id] = []
        self._approvals[record.engagement_id] = []
        self._host_runs[record.engagement_id] = {}
        self._host_target_states[record.engagement_id] = {}
        self._runtime_leases[record.engagement_id] = {}
        self.append_event(
            record.engagement_id,
            event_type="engagement.created",
            actor="control_plane",
            payload={
                "scope_snapshot": scope_snapshot.model_dump(mode="json"),
                "response_language": request.response_language,
            },
        )
        return record

    def list_engagements(self, *, owner_user_id: str | None = None) -> tuple[EngagementRecord, ...]:
        rows = list(self._engagements.values())
        if owner_user_id is not None:
            # NULL owner means system/admin-owned (legacy data and admin-created
            # engagements); regular users only see their own rows.
            rows = [r for r in rows if r.owner_user_id == owner_user_id]
        return tuple(
            sorted(
                rows,
                key=lambda record: (record.created_at, record.engagement_id),
            )
        )

    def get_engagement(self, engagement_id: str) -> EngagementRecord:
        record = self._engagements.get(engagement_id)
        if record is None:
            raise ContractViolation(f"unknown engagement {engagement_id}")
        return record

    def append_scope_roots(
        self,
        engagement_id: str,
        roots: tuple[str, ...],
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent]:
        record = self.get_engagement(engagement_id)
        merged = tuple(dict.fromkeys((*record.scope_snapshot.allowed_roots, *roots)))
        previous_snapshot_id = record.scope_snapshot.snapshot_id
        updated_snapshot = record.scope_snapshot.model_copy(
            update={
                "snapshot_id": f"scope_{uuid4().hex}",
                "allowed_roots": merged,
            }
        )
        updated_record = replace(record, scope_snapshot=updated_snapshot)
        self._engagements[engagement_id] = updated_record
        event = self.append_event(
            engagement_id,
            event_type="scope.amended",
            actor=actor_id,
            payload={
                "added_roots": list(roots),
                "allowed_roots": list(merged),
                "previous_snapshot_id": previous_snapshot_id,
                "scope_snapshot_id": updated_snapshot.snapshot_id,
                "reason": reason,
            },
        )
        return updated_record, event

    def rename_engagement(
        self,
        engagement_id: str,
        title: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent]:
        record = self.get_engagement(engagement_id)
        previous_snapshot_id = record.scope_snapshot.snapshot_id
        updated_snapshot = record.scope_snapshot.model_copy(
            update={
                "snapshot_id": f"scope_{uuid4().hex}",
                "title": title.strip(),
            }
        )
        updated_record = replace(record, scope_snapshot=updated_snapshot)
        self._engagements[engagement_id] = updated_record
        event = self.append_event(
            engagement_id,
            event_type="engagement.renamed",
            actor=actor_id,
            payload={
                "schema_version": "netsec.engagement_rename/1",
                "engagement_id": engagement_id,
                "title": title.strip(),
                "previous_snapshot_id": previous_snapshot_id,
                "scope_snapshot_id": updated_snapshot.snapshot_id,
                "actor_id": actor_id,
                "reason": reason,
            },
        )
        return updated_record, event

    def update_engagement_authorization(
        self,
        engagement_id: str,
        *,
        title: str | None = None,
        risk_mode: RiskMode | None = None,
        quotas: LayeredQuotas | None = None,
        roe_notes: str | None = None,
        objectives: str | None = None,
        add_roots: tuple[str, ...] = (),
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent | None]:
        record = self.get_engagement(engagement_id)
        snapshot = record.scope_snapshot
        updates: dict[str, Any] = {}
        if title is not None and title.strip() != snapshot.title:
            updates["title"] = title.strip()
        if risk_mode is not None and risk_mode != snapshot.risk_mode:
            updates["risk_mode"] = risk_mode
        if quotas is not None and quotas != snapshot.quotas:
            updates["quotas"] = quotas
        if roe_notes is not None and roe_notes.strip() != snapshot.roe_notes:
            updates["roe_notes"] = roe_notes.strip()
        if objectives is not None and objectives.strip() != snapshot.objectives:
            updates["objectives"] = objectives.strip()
        requested_roots = tuple(dict.fromkeys(add_roots))
        added_roots = tuple(
            root for root in requested_roots if root not in snapshot.allowed_roots
        )
        if added_roots:
            updates["allowed_roots"] = tuple(
                dict.fromkeys((*snapshot.allowed_roots, *added_roots))
            )
        if not updates:
            return record, None
        previous_snapshot_id = snapshot.snapshot_id
        updated_snapshot = snapshot.model_copy(
            update={
                **updates,
                "snapshot_id": f"scope_{uuid4().hex}",
            }
        )
        updated_record = replace(record, scope_snapshot=updated_snapshot)
        self._engagements[engagement_id] = updated_record
        event = self.append_event(
            engagement_id,
            event_type="scope.amended",
            actor=actor_id,
            payload={
                "added_roots": list(added_roots),
                "allowed_roots": list(updated_snapshot.allowed_roots),
                "updated_fields": sorted(updates),
                "title": updated_snapshot.title,
                "risk_mode": updated_snapshot.risk_mode.value,
                "quotas": updated_snapshot.quotas.model_dump(mode="json"),
                "roe_notes": updated_snapshot.roe_notes,
                "objectives": updated_snapshot.objectives,
                "previous_snapshot_id": previous_snapshot_id,
                "scope_snapshot_id": updated_snapshot.snapshot_id,
                "reason": reason,
            },
        )
        return updated_record, event

    def delete_engagement(
        self,
        engagement_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> EngagementDeleteResult:
        del actor_id, reason
        self.get_engagement(engagement_id)
        event_count = len(self._events.get(engagement_id, ()))
        asset_count = len(self._assets.get(engagement_id, {}))
        approval_count = len(self._approvals.get(engagement_id, ()))
        host_run_count = len(self._host_runs.get(engagement_id, {}))
        web_assessment_count = int(engagement_id in self._web_assessments)
        self._engagements.pop(engagement_id, None)
        self._events.pop(engagement_id, None)
        self._assets.pop(engagement_id, None)
        self._approvals.pop(engagement_id, None)
        self._host_runs.pop(engagement_id, None)
        self._host_target_states.pop(engagement_id, None)
        self._web_assessments.pop(engagement_id, None)
        self._runtime_leases.pop(engagement_id, None)
        return EngagementDeleteResult(
            engagement_id=engagement_id,
            event_count=event_count,
            asset_count=asset_count,
            approval_count=approval_count,
            host_run_count=host_run_count,
            web_assessment_count=web_assessment_count,
        )

    def ingest_discovered_assets(
        self,
        engagement_id: str,
        discoveries: tuple[DiscoveredAsset, ...],
        *,
        actor: str = "web_asset_agent",
    ) -> AssetIngestionResult:
        if not discoveries:
            raise ContractViolation("asset ingestion requires at least one discovery")
        discoveries = split_multi_value_discoveries(discoveries)
        self.get_engagement(engagement_id)
        current_assets = list(self._assets[engagement_id].values())
        candidate_assets = [candidate_asset_from_discovery(discovery) for discovery in discoveries]
        merged_assets = merge_assets([*current_assets, *candidate_assets])
        self._assets[engagement_id] = {asset.asset_id: asset for asset in merged_assets}
        assessments = tuple(assess_asset_boundary(asset) for asset in candidate_assets)
        event = self.append_event(
            engagement_id,
            event_type="assets.ingested",
            actor=actor,
            payload={
                "asset_ids": [asset.asset_id for asset in candidate_assets],
                "boundary_assessments": [assessment.model_dump(mode="json") for assessment in assessments],
            },
        )
        return AssetIngestionResult(
            engagement_id=engagement_id,
            assets=tuple(candidate_assets),
            boundary_assessments=assessments,
            event=event,
        )

    def list_assets(self, engagement_id: str) -> tuple[Asset, ...]:
        self.get_engagement(engagement_id)
        return tuple(sorted(self._assets[engagement_id].values(), key=lambda asset: (asset.asset_type.value, asset.value)))

    def get_asset(self, engagement_id: str, asset_id: str) -> Asset:
        self.get_engagement(engagement_id)
        asset = self._assets[engagement_id].get(asset_id)
        if asset is None:
            raise ContractViolation(f"unknown asset {asset_id}")
        return asset

    def update_asset_web_coverage(
        self,
        engagement_id: str,
        coverage: dict[str, str],
        *,
        actor_id: str,
    ) -> None:
        self.get_engagement(engagement_id)
        if not coverage:
            return
        changes: dict[str, str] = {}
        for asset_id, status in coverage.items():
            asset = self._assets[engagement_id].get(asset_id)
            if asset is None:
                continue
            if asset.web_coverage == status:
                continue
            changes[asset_id] = status
            self._assets[engagement_id][asset_id] = asset.model_copy(update={"web_coverage": status})
        if not changes:
            return
        self.append_event(
            engagement_id,
            event_type="assets.web_coverage_updated",
            actor=actor_id,
            payload={"coverage": changes},
        )

    def approve_assets(
        self,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        *,
        actor_id: str,
        reason: str | None = None,
        basis: str = "operator",
    ) -> AssetApprovalResult:
        if not asset_ids:
            raise ContractViolation("approval requires at least one asset")
        record = self.get_engagement(engagement_id)
        approved_at = _utc_now()
        approved_assets: list[Asset] = []
        for asset_id in asset_ids:
            asset = self.get_asset(engagement_id, asset_id)
            updated = asset.model_copy(
                update={
                    "status": AssetStatus.APPROVED,
                    "scope_snapshot_id": record.scope_snapshot.snapshot_id,
                    "approved_at": approved_at,
                    "approval_basis": basis,
                }
            )
            self._assets[engagement_id][asset_id] = updated
            approved_assets.append(updated)
        decision = self._record_approval(
            engagement_id,
            decision_type=ApprovalDecisionType.APPROVE_ASSETS,
            actor_id=actor_id,
            payload={"asset_ids": list(asset_ids)},
            reason=reason,
        )
        event = self.append_event(
            engagement_id,
            event_type="assets.approved",
            actor=actor_id,
            payload={
                "decision_id": decision.decision_id,
                "asset_ids": list(asset_ids),
                "approval_basis": basis,
            },
        )
        return AssetApprovalResult(engagement_id=engagement_id, decision=decision, assets=tuple(approved_assets), event=event)

    def reject_assets(
        self,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        *,
        actor_id: str,
        reason: str | None = None,
    ) -> AssetApprovalResult:
        if not asset_ids:
            raise ContractViolation("rejection requires at least one asset")
        rejected_assets: list[Asset] = []
        for asset_id in asset_ids:
            asset = self.get_asset(engagement_id, asset_id)
            updated = asset.model_copy(update={"status": AssetStatus.REJECTED})
            self._assets[engagement_id][asset_id] = updated
            rejected_assets.append(updated)
        decision = self._record_approval(
            engagement_id,
            decision_type=ApprovalDecisionType.REJECT_ASSETS,
            actor_id=actor_id,
            payload={"asset_ids": list(asset_ids)},
            reason=reason,
        )
        event = self.append_event(
            engagement_id,
            event_type="assets.rejected",
            actor=actor_id,
            payload={"decision_id": decision.decision_id, "asset_ids": list(asset_ids)},
        )
        return AssetApprovalResult(engagement_id=engagement_id, decision=decision, assets=tuple(rejected_assets), event=event)

    def select_targets(
        self,
        engagement_id: str,
        asset_ids: tuple[str, ...],
        *,
        actor_id: str,
        quotas: LayeredQuotas | None = None,
        reason: str | None = None,
        routes: tuple[dict[str, str], ...] = (),
    ) -> TargetSelectionResult:
        if not asset_ids:
            raise ContractViolation("target selection requires at least one asset")
        record = self.get_engagement(engagement_id)
        effective_quotas = quotas or record.scope_snapshot.quotas
        require_quota_available(effective_quotas, "deep_test_targets", requested=len(asset_ids))
        selected_assets = tuple(self.get_asset(engagement_id, asset_id) for asset_id in asset_ids)
        for asset in selected_assets:
            require_asset_approved(asset)
        # A batch is decided once: the same batch must not be decided again.  A
        # caller that needs to reuse an existing decision reads it (the stage-2
        # hand-off builder does), so a second write here is a contract violation
        # rather than a second record.
        if existing_selection_for(self.list_events(engagement_id), targets=asset_ids):
            raise ContractViolation(
                "target selection already decided for this batch; reuse the recorded decision"
            )
        decision = self._record_approval(
            engagement_id,
            decision_type=ApprovalDecisionType.SELECT_TARGETS,
            actor_id=actor_id,
            payload={"asset_ids": list(asset_ids), "quota": "deep_test_targets"},
            reason=reason,
        )
        event = self.append_event(
            engagement_id,
            event_type="targets.selected",
            actor=actor_id,
            payload={
                "decision_id": decision.decision_id,
                "asset_ids": list(asset_ids),
                "reason": reason or "",
                # C42: which lane each selected target is handed to, and why.  Recorded on
                # the decision itself, so the route is as auditable as the target.
                "routes": [dict(route) for route in routes],
            },
        )
        return TargetSelectionResult(
            engagement_id=engagement_id,
            decision=decision,
            selected_assets=selected_assets,
            event=event,
        )

    def adjust_quotas(
        self,
        engagement_id: str,
        quotas: LayeredQuotas,
        *,
        actor_id: str,
        reason: str | None = None,
    ) -> QuotaAdjustmentResult:
        record = self.get_engagement(engagement_id)
        decision = self._record_approval(
            engagement_id,
            decision_type=ApprovalDecisionType.ADJUST_QUOTA,
            actor_id=actor_id,
            payload={
                "baseline_quotas": record.scope_snapshot.quotas.model_dump(mode="json"),
                "quotas": quotas.model_dump(mode="json"),
            },
            reason=reason,
        )
        event = self.append_event(
            engagement_id,
            event_type="quotas.adjusted",
            actor=actor_id,
            payload={
                "decision_id": decision.decision_id,
                "baseline_quotas": record.scope_snapshot.quotas.model_dump(mode="json"),
                "quotas": quotas.model_dump(mode="json"),
            },
        )
        return QuotaAdjustmentResult(
            engagement_id=engagement_id,
            decision=decision,
            baseline_quotas=record.scope_snapshot.quotas,
            active_quotas=quotas,
            event=event,
        )

    def list_events(self, engagement_id: str) -> tuple[AgentEvent, ...]:
        self.get_engagement(engagement_id)
        return _normalize_event_sequence_clocks(tuple(self._events[engagement_id]))

    def list_events_by_types(
        self,
        engagement_id: str,
        event_types: tuple[str, ...],
    ) -> tuple[AgentEvent, ...]:
        self.get_engagement(engagement_id)
        wanted = frozenset(event_types)
        if not wanted:
            return ()
        return _normalize_event_sequence_clocks(
            tuple(
                event
                for event in self._events[engagement_id]
                if event.event_type in wanted
            )
        )

    def list_events_by_types_globally(
        self,
        event_types: tuple[str, ...],
    ) -> tuple[AgentEvent, ...]:
        wanted = frozenset(event_types)
        rows = [
            event
            for engagement_id in sorted(self._events)
            for event in self._events[engagement_id]
            if event.event_type in wanted
        ]
        return _normalize_event_sequence_clocks(tuple(rows))

    def list_latest_events_by_type_globally(self, event_type: str) -> tuple[AgentEvent, ...]:
        rows: list[AgentEvent] = []
        for engagement_id in sorted(self._events):
            for event in reversed(self._events[engagement_id]):
                if event.event_type == event_type:
                    rows.append(event)
                    break
        return _normalize_event_sequence_clocks(tuple(rows))

    def list_recent_events(
        self,
        engagement_id: str,
        *,
        limit: int,
        event_type_prefix: str | None = None,
    ) -> tuple[AgentEvent, ...]:
        events = self.list_events(engagement_id)
        if event_type_prefix:
            events = tuple(event for event in events if event.event_type.startswith(event_type_prefix))
        return events[-max(1, min(int(limit), 20000)) :]

    def list_recent_event_views(
        self,
        engagement_id: str,
        *,
        limit: int,
        with_payload_types: frozenset[str] | None = None,
    ) -> tuple[AgentEventView, ...]:
        relevant = with_payload_types or _DEFAULT_VIEW_PAYLOAD_TYPES
        events = self.list_recent_events(engagement_id, limit=limit)
        return tuple(
            AgentEventView(
                event_id=event.event_id,
                event_type=event.event_type,
                actor=event.actor,
                created_at=event.created_at,
                payload=event.payload if event.event_type in relevant else {},
                sequence_id=index,
                run_id=event.run_id or "",
                mission_id=event.mission_id or "",
                conversation_id=event.conversation_id or "",
                graph_run_id=event.graph_run_id or "",
            )
            for index, event in enumerate(events)
        )

    def event_ledger_signature(self, engagement_id: str) -> tuple[int, int]:
        events = self.list_events(engagement_id)
        return len(events), len(events)

    def list_events_after(
        self,
        engagement_id: str,
        *,
        after_event_id: str | None,
        limit: int,
    ) -> tuple[AgentEvent, ...]:
        events = self.list_events(engagement_id)
        start = 0
        if after_event_id:
            for index, event in enumerate(events):
                if event.event_id == after_event_id:
                    start = index + 1
                    break
            else:
                return ()
        return events[start : start + max(1, min(int(limit), 5000))]

    def list_events_after_created_at(
        self,
        engagement_id: str,
        *,
        created_at: datetime,
        limit: int,
    ) -> tuple[AgentEvent, ...]:
        events = self.list_events(engagement_id)
        return tuple(
            event
            for event in events
            if event.created_at > created_at
        )[: max(1, min(int(limit), 5000))]

    def event_exists(self, engagement_id: str, event_id: str) -> bool:
        return any(event.event_id == event_id for event in self.list_events(engagement_id))

    def count_events(self, engagement_id: str, event_type: str | None = None) -> int:
        events = self.list_events(engagement_id)
        if event_type is None:
            return len(events)
        return sum(1 for event in events if event.event_type == event_type)

    def list_model_usage(self, engagement_id: str | None = None) -> tuple[ModelUsageRecord, ...]:
        rows = list(self._model_usage.values())
        if engagement_id is not None:
            rows = [row for row in rows if row.engagement_id == engagement_id]
        return tuple(sorted(rows, key=lambda row: (row.created_at, row.event_id)))

    def load_runtime_lease(
        self,
        engagement_id: str,
        task_id: str,
    ) -> "AgentRuntimeTaskLease | None":
        self.get_engagement(engagement_id)
        lease = self._runtime_leases.get(engagement_id, {}).get(task_id)
        return lease.model_copy(deep=True) if lease is not None else None

    def list_runtime_leases(
        self,
        engagement_id: str,
    ) -> dict[str, "AgentRuntimeTaskLease"]:
        self.get_engagement(engagement_id)
        return {
            task_id: lease.model_copy(deep=True)
            for task_id, lease in self._runtime_leases.get(engagement_id, {}).items()
        }

    def persist_runtime_lease(
        self,
        engagement_id: str,
        task_id: str,
        lease: "AgentRuntimeTaskLease",
    ) -> "AgentRuntimeTaskLease":
        self.get_engagement(engagement_id)
        if lease.task_id != task_id:
            raise ContractViolation("runtime lease task id does not match its owner row")
        self._runtime_leases.setdefault(engagement_id, {})[task_id] = lease.model_copy(deep=True)
        return lease.model_copy(deep=True)


    def list_approvals(self, engagement_id: str) -> tuple[ApprovalDecision, ...]:
        self.get_engagement(engagement_id)
        return tuple(self._approvals[engagement_id])

    def record_web_assessment(
        self,
        engagement_id: str,
        *,
        web_surface: WebSurface,
        asset_ids: tuple[str, ...] = (),
        attempted_asset_ids: tuple[str, ...] = (),
        relations: tuple[AssetRelation, ...] = (),
        candidate_findings: tuple[CandidateFinding, ...] = (),
        attack_paths: tuple[AttackPath, ...] = (),
        evidence_refs: tuple[EvidenceReference, ...] = (),
        actor: str = "web_asset_agent",
        payload: dict | None = None,
    ) -> WebAssessmentRecord:
        self.get_engagement(engagement_id)
        record = WebAssessmentRecord(
            engagement_id=engagement_id,
            asset_ids=tuple(asset_ids),
            attempted_asset_ids=tuple(attempted_asset_ids),
            web_surface=web_surface,
            relations=relations,
            candidate_findings=candidate_findings,
            attack_paths=attack_paths,
            evidence_refs=evidence_refs,
        )
        self._web_assessments[engagement_id] = record
        self.append_event(
            engagement_id,
            event_type="web_surface.assessed",
            actor=actor,
            payload={
                "url_count": len(web_surface.urls),
                "asset_ids": list(asset_ids),
                "technology_count": len(web_surface.technologies),
                "relation_count": len(relations),
                "finding_count": len(candidate_findings),
                "attack_path_count": len(attack_paths),
                "evidence_count": len(evidence_refs),
                **(payload or {}),
            },
        )
        return record

    def get_web_assessment(self, engagement_id: str) -> WebAssessmentRecord | None:
        self.get_engagement(engagement_id)
        return self._web_assessments.get(engagement_id)

    @property
    def mutation_version(self) -> int:
        return self._mutation_version

    def append_event(
        self,
        engagement_id: str,
        *,
        event_id: str | None = None,
        event_type: str,
        actor: str,
        payload: dict,
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        evidence_refs: tuple[EvidenceReference, ...] = (),
    ) -> AgentEvent:
        if engagement_id not in self._events:
            raise ContractViolation(f"unknown engagement {engagement_id}")
        assert_event_type_is_classified(event_type)
        requested_event_id = str(event_id or "").strip()
        if requested_event_id:
            existing = next(
                (
                    row
                    for rows in self._events.values()
                    for row in rows
                    if row.event_id == requested_event_id
                ),
                None,
            )
            if existing is not None:
                if _event_request_matches(
                    existing,
                    engagement_id=engagement_id,
                    event_type=event_type,
                    actor=actor,
                    payload=payload,
                    run_id=run_id,
                    mission_id=mission_id,
                    conversation_id=conversation_id,
                    graph_run_id=graph_run_id,
                    evidence_refs=evidence_refs,
                ):
                    return existing
                raise ContractViolation(
                    f"event id {requested_event_id} already exists with different content"
                )
        if event_type.startswith(_VIEW_CACHE_INVALIDATING_EVENT_PREFIXES):
            self._mutation_version += 1
        event = AgentEvent(
            event_id=requested_event_id or f"evt_{uuid4().hex}",
            engagement_id=engagement_id,
            mission_id=mission_id,
            conversation_id=conversation_id,
            graph_run_id=graph_run_id,
            run_id=run_id,
            actor=actor,
            event_type=event_type,
            payload=payload,
            evidence_refs=evidence_refs,
        )
        event = _normalize_event_created_at(event)
        self._events[engagement_id].append(event)
        if event_type == "agent_runtime.model_call_completed":
            usage_record = _model_usage_from_payload(event.event_id, engagement_id, payload, event.created_at)
            if usage_record is not None:
                self._model_usage[event.event_id] = usage_record
        return event

    def _record_approval(
        self,
        engagement_id: str,
        *,
        decision_type: ApprovalDecisionType,
        actor_id: str,
        payload: dict,
        reason: str | None,
    ) -> ApprovalDecision:
        self.get_engagement(engagement_id)
        decision = ApprovalDecision(
            decision_id=f"approval_{uuid4().hex}",
            engagement_id=engagement_id,
            decision_type=decision_type,
            actor_id=actor_id,
            payload=payload,
            reason=reason,
        )
        self._approvals[engagement_id].append(decision)
        return decision

    def create_host_run(self, record: HostRunRecord, *, actor: str = "control_plane") -> HostRunRecord:
        self.get_engagement(record.engagement_id)
        if record.run_id in self._host_runs[record.engagement_id]:
            raise ContractViolation(f"host run {record.run_id} already exists")
        self._host_runs[record.engagement_id][record.run_id] = record
        self.append_event(
            record.engagement_id,
            event_type="host_run.prepared",
            actor=actor,
            run_id=record.run_id,
            mission_id=record.mission_id,
            conversation_id=record.conversation_id,
            graph_run_id=record.graph_run_id,
            payload={
                "run_id": record.run_id,
                "handoff_id": record.handoff.handoff_id,
                "target": record.handoff.target.model_dump(mode="json"),
                "status": record.status.value,
                "execution_requested": record.execution_requested,
            },
        )
        return record

    def get_host_run(self, engagement_id: str, run_id: str) -> HostRunRecord:
        self.get_engagement(engagement_id)
        record = self._host_runs[engagement_id].get(run_id)
        if record is None:
            raise ContractViolation(f"unknown host run {run_id}")
        return record

    def update_host_run(
        self,
        record: HostRunRecord,
        *,
        actor: str = "control_plane",
        event_type: str = "host_run.updated",
        payload: dict | None = None,
    ) -> HostRunRecord:
        self.get_engagement(record.engagement_id)
        if record.run_id not in self._host_runs[record.engagement_id]:
            raise ContractViolation(f"unknown host run {record.run_id}")
        self._host_runs[record.engagement_id][record.run_id] = record
        self.append_event(
            record.engagement_id,
            event_type=event_type,
            actor=actor,
            run_id=record.run_id,
            mission_id=record.mission_id,
            conversation_id=record.conversation_id,
            graph_run_id=record.graph_run_id,
            payload={
                "run_id": record.run_id,
                "handoff_id": record.handoff.handoff_id,
                "status": record.status.value,
                "execution_requested": record.execution_requested,
                "execution_backend": record.execution_backend,
                "resume_checkpoint_id": record.resume_checkpoint_id,
                "exit_code": record.exit_code,
                "message": record.last_message,
                **(payload or {}),
            },
        )
        return record

    def list_host_runs(self, engagement_id: str) -> tuple[HostRunRecord, ...]:
        self.get_engagement(engagement_id)
        return tuple(sorted(self._host_runs[engagement_id].values(), key=lambda record: record.created_at))

    def list_host_runs_globally(self) -> tuple[HostRunRecord, ...]:
        rows = [
            record
            for engagement_id in sorted(self._host_runs)
            for record in self._host_runs[engagement_id].values()
        ]
        return tuple(sorted(rows, key=lambda record: (record.engagement_id, record.created_at)))

    def save_host_target_state(
        self,
        engagement_id: str,
        run_id: str,
        state: dict[str, Any],
    ) -> None:
        self.get_host_run(engagement_id, run_id)
        with self._host_target_state_lock:
            existing = self._host_target_states.get(engagement_id, {}).get(run_id)
            validate_host_target_state_transition(
                existing if isinstance(existing, Mapping) else None,
                state,
            )
            self._host_target_states.setdefault(engagement_id, {})[run_id] = deepcopy(
                dict(state)
            )
            self._mutation_version += 1

    def get_host_target_state(
        self,
        engagement_id: str,
        run_id: str,
    ) -> dict[str, Any] | None:
        self.get_host_run(engagement_id, run_id)
        with self._host_target_state_lock:
            value = self._host_target_states.get(engagement_id, {}).get(run_id)
            return deepcopy(value) if isinstance(value, dict) else None
