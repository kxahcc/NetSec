from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    JSON,
    Column,
    DateTime,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    UniqueConstraint,
    create_engine,
    delete,
    func,
    inspect,
    select,
    text,
    update,
)
from sqlalchemy.pool import NullPool
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import IntegrityError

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
    DiscoveredAsset,
    assess_asset_boundary,
    candidate_asset_from_discovery,
    merge_assets,
    split_multi_value_discoveries,
)

from .engagements import EngagementCreateRequest, create_scope_policy_snapshot
from .event_taxonomy import assert_event_type_is_classified
from .host_target_state_contract import (
    host_target_state_revision,
    validate_host_target_state_transition,
)

from .agent_runtime import AgentRuntimeTaskLease
from .obligations import existing_selection_for
from .store import (
    AgentEventView,
    AssetApprovalResult,
    AssetIngestionResult,
    ControlPlaneStore,
    EngagementDeleteResult,
    EngagementRecord,
    InMemoryControlPlaneStore,
    ModelUsageRecord,
    QuotaAdjustmentResult,
    TargetSelectionResult,
    WebAssessmentRecord,
    _DEFAULT_VIEW_PAYLOAD_TYPES,
    _event_request_matches,
    _model_usage_from_payload,
    _normalize_event_created_at,
    _normalize_event_sequence_clocks,
    _utc_now,
)

SCHEMA_VERSION = "netsec-control-plane/9"

metadata = MetaData()

control_plane_metadata = Table(
    "control_plane_metadata",
    metadata,
    Column("key", String(128), primary_key=True),
    Column("value", String(512), nullable=False),
)

engagements = Table(
    "control_plane_engagements",
    metadata,
    Column("engagement_id", String(128), primary_key=True),
    Column("scope_snapshot", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("demo_mode", Boolean, nullable=False, server_default="false"),
    Column("owner_user_id", String(120), nullable=True),
)

assets = Table(
    "control_plane_assets",
    metadata,
    Column("engagement_id", String(128), nullable=False),
    Column("asset_id", String(160), nullable=False),
    Column("asset_type", String(64), nullable=False),
    Column("value", String(1024), nullable=False),
    Column("status", String(64), nullable=False),
    Column("asset", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("engagement_id", "asset_id"),
)

approval_decisions = Table(
    "control_plane_approval_decisions",
    metadata,
    Column("sequence_id", Integer, primary_key=True, autoincrement=True),
    Column("decision_id", String(160), nullable=False),
    Column("engagement_id", String(128), nullable=False),
    Column("decision_type", String(96), nullable=False),
    Column("actor_id", String(160), nullable=False),
    Column("decision", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("decision_id"),
)

events = Table(
    "control_plane_events",
    metadata,
    Column("sequence_id", Integer, primary_key=True, autoincrement=True),
    Column("event_id", String(160), nullable=False),
    Column("engagement_id", String(128), nullable=False),
    Column("run_id", String(160), nullable=True),
    Column("event_type", String(160), nullable=False),
    Column("actor", String(160), nullable=False),
    Column("event", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    UniqueConstraint("event_id"),
)

host_runs = Table(
    "control_plane_host_runs",
    metadata,
    Column("engagement_id", String(128), nullable=False),
    Column("run_id", String(180), nullable=False),
    Column("handoff_id", String(160), nullable=False),
    Column("status", String(64), nullable=False),
    Column("host_run", JSON, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("engagement_id", "run_id"),
)

host_target_states = Table(
    "control_plane_host_target_states",
    metadata,
    Column("engagement_id", String(128), nullable=False),
    Column("run_id", String(180), nullable=False),
    Column("state", JSON, nullable=False),
    Column("write_revision", Integer, nullable=False, server_default="1"),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("engagement_id", "run_id"),
)

web_assessments = Table(
    "control_plane_web_assessments",
    metadata,
    Column("engagement_id", String(128), primary_key=True),
    Column("asset_ids", JSON, nullable=False),
    Column("attempted_asset_ids", JSON, nullable=False),
    Column("web_surface", JSON, nullable=False),
    Column("relations", JSON, nullable=False),
    Column("candidate_findings", JSON, nullable=False),
    Column("attack_paths", JSON, nullable=False),
    Column("evidence_refs", JSON, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

model_usage = Table(
    "control_plane_model_usage",
    metadata,
    Column("event_id", String(160), primary_key=True),
    Column("engagement_id", String(128), nullable=False),
    Column("provider", String(160), nullable=False),
    Column("model", String(160), nullable=False),
    Column("worker_kind", String(160), nullable=False),
    Column("prompt_tokens", Integer, nullable=False),
    Column("completion_tokens", Integer, nullable=False),
    Column("cached_prompt_tokens", Integer, nullable=False),
    Column("uncached_prompt_tokens", Integer, nullable=False),
    Column("duration_ms", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
)

runtime_leases = Table(
    "control_plane_runtime_leases",
    metadata,
    Column("engagement_id", String(128), nullable=False),
    Column("task_id", String(200), nullable=False),
    Column("lease_id", String(180), nullable=False),
    Column("worker_id", String(160), nullable=False),
    Column("holder_id", String(160), nullable=False),
    Column("status", String(32), nullable=False),
    Column("acquired_at", DateTime(timezone=True), nullable=False),
    Column("heartbeat_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("heartbeat_count", Integer, nullable=False),
    Column("release_reason", String(2000), nullable=False),
    Column("revision", Integer, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    PrimaryKeyConstraint("engagement_id", "task_id"),
    UniqueConstraint("lease_id"),
)


class SqlControlPlaneStore:
    """Durable control-plane store for SQLite development and PostgreSQL production URLs."""

    def __init__(self, database_url: str, *, create_schema: bool = True) -> None:
        if not database_url.strip():
            raise ValueError("database_url must not be empty")
        self.database_url = database_url
        self._mutation_version = 0
        connect_args: dict[str, Any] = {}
        engine_options: dict[str, Any] = {}
        poolclass: Any = None
        if database_url.startswith("sqlite"):
            # WAL lets readers and the single writer proceed concurrently, and a
            # busy timeout prevents "database is locked" storms when the agent
            # worker polls while turns are being recorded. check_same_thread is
            # disabled because FastAPI sync handlers run in a thread pool.
            # NullPool closes each connection after its transaction so Windows
            # never keeps a locked SQLite file handle behind a pooled
            # connection (tests, restarts and file cleanup all rely on this).
            connect_args = {"timeout": 15, "check_same_thread": False}
            poolclass = NullPool
        else:
            _enable_fast_json_decoding()
            # Server deployments run FastAPI sync handlers on the AnyIO worker
            # pool plus the Agent worker daemon and SSE streams.  SQLAlchemy's
            # default pool (5 + 10 overflow) was exhausted by ordinary console
            # polling, and every request behind it waited the full 30s
            # pool_timeout before failing with "QueuePool limit ... reached".
            # Size the pool for the real concurrency, keep connections warm with
            # pre-ping, and fail fast instead of stalling a whole page load.
            engine_options = {
                # AnyIO runs at most 40 sync handlers at once (its default
                # thread limiter), and the Agent worker daemon plus the
                # knowledge threads use the same store.  Sizing the pool just
                # above that bound means a burst of console tabs can no longer
                # exhaust it and turn into "QueuePool limit ... reached" 500s.
                "pool_size": 15,
                "max_overflow": 30,
                "pool_timeout": 15,
                "pool_recycle": 1800,
                "pool_pre_ping": True,
            }
        self.engine = create_engine(
            database_url,
            future=True,
            connect_args=connect_args,
            poolclass=poolclass,
            **engine_options,
        )
        if create_schema:
            self.initialize_schema(self.engine)
            self._enable_sqlite_wal()

    def _enable_sqlite_wal(self) -> None:
        if not self.database_url.startswith("sqlite"):
            return
        try:
            with self.engine.connect() as conn:
                conn.execute(text("PRAGMA journal_mode=WAL"))
                conn.execute(text("PRAGMA busy_timeout=15000"))
                conn.commit()
        except Exception:  # pragma: no cover - WAL is an optimization, never fatal.
            return

    def __del__(self) -> None:
        engine = getattr(self, "engine", None)
        if engine is None:
            return
        try:
            engine.dispose()
        except Exception:  # pragma: no cover - best-effort cleanup during GC/shutdown.
            pass

    @staticmethod
    def initialize_schema(engine: Engine) -> None:
        metadata.create_all(engine)
        with engine.begin() as conn:
            # The agent loop writes a model/tool event per turn and the runtime
            # projection reads all events for the engagement on every turn.
            # Without these indexes SQLite/PostgreSQL fall back to a full-table
            # scan, which serializes 4 parallel workers into multi-minute stalls.
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_control_plane_events_engagement_sequence "
                    "ON control_plane_events (engagement_id, sequence_id DESC)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_control_plane_events_engagement_created "
                    "ON control_plane_events (engagement_id, created_at DESC)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_control_plane_events_type_sequence "
                    "ON control_plane_events (event_type, sequence_id)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_control_plane_model_usage_engagement "
                    "ON control_plane_model_usage (engagement_id, created_at DESC)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_control_plane_runtime_leases_engagement_status "
                    "ON control_plane_runtime_leases (engagement_id, status, expires_at)"
                )
            )
            _reconcile_web_assessment_columns(conn)
            _reconcile_engagement_demo_column(conn)
            _reconcile_engagement_owner_column(conn)
            _reconcile_host_target_state_revision(conn)
            current_version = conn.execute(
                select(control_plane_metadata.c.value).where(control_plane_metadata.c.key == "schema_version")
            ).scalar_one_or_none()
            if current_version is None:
                conn.execute(
                    control_plane_metadata.insert().values(key="schema_version", value=SCHEMA_VERSION)
                )
            elif current_version in {
                "netsec-control-plane/1",
                "netsec-control-plane/2",
                "netsec-control-plane/3",
                "netsec-control-plane/4",
                "netsec-control-plane/8",
                "netsec-control-plane/5",
                "netsec-control-plane/6",
                "netsec-control-plane/7",
            }:
                _migrate_schema(conn, current_version)
                conn.execute(
                    update(control_plane_metadata)
                    .where(control_plane_metadata.c.key == "schema_version")
                    .values(value=SCHEMA_VERSION)
                )
            elif current_version != SCHEMA_VERSION:
                raise RuntimeError(
                    f"unsupported control-plane schema version {current_version!r}; expected {SCHEMA_VERSION!r}"
                )

    def create_engagement(self, request: EngagementCreateRequest, *, owner_user_id: str | None = None) -> EngagementRecord:
        scope_snapshot = create_scope_policy_snapshot(request)
        record = EngagementRecord(
            engagement_id=request.engagement_id,
            scope_snapshot=scope_snapshot,
            demo_mode=request.demo_mode,
            owner_user_id=owner_user_id,
        )
        with self.engine.begin() as conn:
            if self._engagement_exists(conn, request.engagement_id):
                raise ContractViolation(f"engagement {request.engagement_id} already exists")
            # A re-created engagement id must start with a fresh ledger: the
            # durable usage ledger intentionally survives deletes (so aggregate
            # cost/cache history stays truthful), but inheriting a deleted run's
            # tokens made a brand-new run begin at 12 calls / ~30k uncached
            # tokens (r10, created after an aborted probe with the same id).
            conn.execute(delete(model_usage).where(model_usage.c.engagement_id == request.engagement_id))
            conn.execute(delete(runtime_leases).where(runtime_leases.c.engagement_id == request.engagement_id))
            conn.execute(
                engagements.insert().values(
                    engagement_id=record.engagement_id,
                    scope_snapshot=scope_snapshot.model_dump(mode="json"),
                    created_at=record.created_at,
                    demo_mode=record.demo_mode,
                    owner_user_id=owner_user_id,
                )
            )
            self._append_event(
                conn,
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
        with self.engine.begin() as conn:
            stmt = select(engagements).order_by(engagements.c.created_at, engagements.c.engagement_id)
            if owner_user_id is not None:
                # NULL owner means system/admin-owned (legacy data and
                # admin-created engagements); regular users only see their own.
                stmt = stmt.where(engagements.c.owner_user_id == owner_user_id)
            rows = conn.execute(stmt).mappings()
            return tuple(
                EngagementRecord(
                    engagement_id=row["engagement_id"],
                    scope_snapshot=ScopePolicySnapshot.model_validate(row["scope_snapshot"]),
                    created_at=_coerce_datetime(row["created_at"]),
                    demo_mode=bool(row["demo_mode"]),
                    owner_user_id=row.get("owner_user_id"),
                )
                for row in rows
            )

    def get_engagement(self, engagement_id: str) -> EngagementRecord:
        with self.engine.begin() as conn:
            return self._get_engagement(conn, engagement_id)

    def append_scope_roots(
        self,
        engagement_id: str,
        roots: tuple[str, ...],
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent]:
        with self.engine.begin() as conn:
            record = self._get_engagement(conn, engagement_id)
            merged = tuple(dict.fromkeys((*record.scope_snapshot.allowed_roots, *roots)))
            previous_snapshot_id = record.scope_snapshot.snapshot_id
            updated_snapshot = record.scope_snapshot.model_copy(
                update={
                    "snapshot_id": f"scope_{uuid4().hex}",
                    "allowed_roots": merged,
                }
            )
            conn.execute(
                update(engagements)
                .where(engagements.c.engagement_id == engagement_id)
                .values(scope_snapshot=updated_snapshot.model_dump(mode="json"))
            )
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
        return self.get_engagement(engagement_id), event

    def rename_engagement(
        self,
        engagement_id: str,
        title: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> tuple[EngagementRecord, AgentEvent]:
        """Persist a project title change into the stored scope snapshot.

        The rename event alone is not enough: live reports and the Web project
        list read scope_snapshot.title from the engagements table, so the
        snapshot must be updated too or renamed projects keep their old title.
        """
        with self.engine.begin() as conn:
            record = self._get_engagement(conn, engagement_id)
            previous_snapshot_id = record.scope_snapshot.snapshot_id
            updated_snapshot = record.scope_snapshot.model_copy(
                update={
                    "snapshot_id": f"scope_{uuid4().hex}",
                    "title": title.strip(),
                }
            )
            conn.execute(
                update(engagements)
                .where(engagements.c.engagement_id == engagement_id)
                .values(scope_snapshot=updated_snapshot.model_dump(mode="json"))
            )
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
        return self.get_engagement(engagement_id), event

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
        with self.engine.begin() as conn:
            record = self._get_engagement(conn, engagement_id)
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
            conn.execute(
                update(engagements)
                .where(engagements.c.engagement_id == engagement_id)
                .values(
                    scope_snapshot=updated_snapshot.model_dump(mode="json")
                )
            )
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
        return self.get_engagement(engagement_id), event

    def delete_engagement(
        self,
        engagement_id: str,
        *,
        actor_id: str = "operator",
        reason: str = "",
    ) -> EngagementDeleteResult:
        del actor_id, reason
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            event_count = conn.execute(
                delete(events).where(events.c.engagement_id == engagement_id)
            ).rowcount or 0
            asset_count = conn.execute(
                delete(assets).where(assets.c.engagement_id == engagement_id)
            ).rowcount or 0
            approval_count = conn.execute(
                delete(approval_decisions).where(approval_decisions.c.engagement_id == engagement_id)
            ).rowcount or 0
            host_run_count = conn.execute(
                delete(host_runs).where(host_runs.c.engagement_id == engagement_id)
            ).rowcount or 0
            conn.execute(
                delete(host_target_states).where(
                    host_target_states.c.engagement_id == engagement_id
                )
            )
            conn.execute(
                delete(runtime_leases).where(runtime_leases.c.engagement_id == engagement_id)
            )
            web_assessment_count = conn.execute(
                delete(web_assessments).where(web_assessments.c.engagement_id == engagement_id)
            ).rowcount or 0
            engagement_count = conn.execute(
                delete(engagements).where(engagements.c.engagement_id == engagement_id)
            ).rowcount or 0
        return EngagementDeleteResult(
            engagement_id=engagement_id,
            deleted=engagement_count > 0,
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            current_assets = self._list_assets(conn, engagement_id)
            candidate_assets = [candidate_asset_from_discovery(discovery) for discovery in discoveries]
            merged_assets = merge_assets([*current_assets, *candidate_assets])
            for asset in merged_assets:
                self._upsert_asset(conn, engagement_id, asset)
            assessments = tuple(assess_asset_boundary(asset) for asset in candidate_assets)
            event = self._append_event(
                conn,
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            return self._list_assets(conn, engagement_id)

    def get_asset(self, engagement_id: str, asset_id: str) -> Asset:
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            return self._get_asset(conn, engagement_id, asset_id)

    def update_asset_web_coverage(
        self,
        engagement_id: str,
        coverage: dict[str, str],
        *,
        actor_id: str,
    ) -> None:
        if not coverage:
            return
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            changes: dict[str, str] = {}
            for asset_id, status in coverage.items():
                try:
                    asset = self._get_asset(conn, engagement_id, asset_id)
                except ContractViolation:
                    continue
                if asset.web_coverage == status:
                    continue
                changes[asset_id] = status
                self._upsert_asset(conn, engagement_id, asset.model_copy(update={"web_coverage": status}))
            if changes:
                self._append_event(
                    conn,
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
        with self.engine.begin() as conn:
            record = self._get_engagement(conn, engagement_id)
            approved_at = _utc_now()
            approved_assets: list[Asset] = []
            for asset_id in asset_ids:
                asset = self._get_asset(conn, engagement_id, asset_id)
                updated = asset.model_copy(
                    update={
                        "status": AssetStatus.APPROVED,
                        "scope_snapshot_id": record.scope_snapshot.snapshot_id,
                        "approved_at": approved_at,
                        "approval_basis": basis,
                    }
                )
                self._upsert_asset(conn, engagement_id, updated)
                approved_assets.append(updated)
            decision = self._record_approval(
                conn,
                engagement_id,
                decision_type=ApprovalDecisionType.APPROVE_ASSETS,
                actor_id=actor_id,
                payload={"asset_ids": list(asset_ids)},
                reason=reason,
            )
            event = self._append_event(
                conn,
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rejected_assets: list[Asset] = []
            for asset_id in asset_ids:
                asset = self._get_asset(conn, engagement_id, asset_id)
                updated = asset.model_copy(update={"status": AssetStatus.REJECTED})
                self._upsert_asset(conn, engagement_id, updated)
                rejected_assets.append(updated)
            decision = self._record_approval(
                conn,
                engagement_id,
                decision_type=ApprovalDecisionType.REJECT_ASSETS,
                actor_id=actor_id,
                payload={"asset_ids": list(asset_ids)},
                reason=reason,
            )
            event = self._append_event(
                conn,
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
        # A batch is decided once (see the in-memory store for the rationale): a
        # second decision over the same batch is refused, not recorded twice.
        if existing_selection_for(self.list_events(engagement_id), targets=asset_ids):
            raise ContractViolation(
                "target selection already decided for this batch; reuse the recorded decision"
            )
        with self.engine.begin() as conn:
            record = self._get_engagement(conn, engagement_id)
            effective_quotas = quotas or record.scope_snapshot.quotas
            require_quota_available(effective_quotas, "deep_test_targets", requested=len(asset_ids))
            selected_assets = tuple(self._get_asset(conn, engagement_id, asset_id) for asset_id in asset_ids)
            for asset in selected_assets:
                require_asset_approved(asset)
            decision = self._record_approval(
                conn,
                engagement_id,
                decision_type=ApprovalDecisionType.SELECT_TARGETS,
                actor_id=actor_id,
                payload={"asset_ids": list(asset_ids), "quota": "deep_test_targets"},
                reason=reason,
            )
            event = self._append_event(
                conn,
                engagement_id,
                event_type="targets.selected",
                actor=actor_id,
                payload={
                    "decision_id": decision.decision_id,
                    "asset_ids": list(asset_ids),
                    "reason": reason or "",
                    # C42: the lane each selected target is handed to, recorded on the
                    # decision itself.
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
        with self.engine.begin() as conn:
            record = self._get_engagement(conn, engagement_id)
            decision = self._record_approval(
                conn,
                engagement_id,
                decision_type=ApprovalDecisionType.ADJUST_QUOTA,
                actor_id=actor_id,
                payload={
                    "baseline_quotas": record.scope_snapshot.quotas.model_dump(mode="json"),
                    "quotas": quotas.model_dump(mode="json"),
                },
                reason=reason,
            )
            event = self._append_event(
                conn,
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rows = conn.execute(
                select(events.c.event).where(events.c.engagement_id == engagement_id).order_by(events.c.sequence_id)
            ).scalars()
            return _normalize_event_sequence_clocks(
                tuple(AgentEvent.model_validate(row) for row in rows)
            )

    def list_events_by_types(
        self,
        engagement_id: str,
        event_types: tuple[str, ...],
    ) -> tuple[AgentEvent, ...]:
        """Read selected event types for one Engagement from the type index.

        Projections such as report lifecycle only need a small, stable event
        family. Reading ``list_events`` first made a 282-byte revision list
        decode every tool, evidence and model event in the project.
        """

        if not event_types:
            return ()
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rows = conn.execute(
                select(events.c.event)
                .where(
                    events.c.engagement_id == engagement_id,
                    events.c.event_type.in_(tuple(event_types)),
                )
                .order_by(events.c.sequence_id)
            ).scalars()
            return _normalize_event_sequence_clocks(
                tuple(AgentEvent.model_validate(row) for row in rows)
            )

    def list_events_by_types_globally(
        self,
        event_types: tuple[str, ...],
    ) -> tuple[AgentEvent, ...]:
        """Fetch selected event types across engagements in one SQL query."""

        if not event_types:
            return ()
        with self.engine.begin() as conn:
            rows = conn.execute(
                select(events.c.event)
                .where(events.c.event_type.in_(tuple(event_types)))
                .order_by(events.c.engagement_id, events.c.sequence_id)
            ).scalars()
            # Deliberately do not normalize clocks here.  The rows are grouped
            # by engagement, not by the global append sequence, so comparing a
            # row with the next engagement's older event would copy that old
            # timestamp onto this engagement's newer event.
            return tuple(AgentEvent.model_validate(row) for row in rows)

    def list_latest_events_by_type_globally(self, event_type: str) -> tuple[AgentEvent, ...]:
        """Fetch the newest event of one type for every engagement."""

        ranked = (
            select(
                events.c.event,
                func.row_number()
                .over(
                    partition_by=events.c.engagement_id,
                    order_by=events.c.sequence_id.desc(),
                )
                .label("row_number"),
            )
            .where(events.c.event_type == event_type)
            .subquery()
        )
        statement = select(ranked.c.event).where(ranked.c.row_number == 1)
        with self.engine.begin() as conn:
            rows = conn.execute(statement).scalars()
            # Each row is already the newest event within its own engagement.
            # Sequence-clock normalization is only valid on one engagement's
            # append-ordered history; applying it across these grouped rows
            # corrupted a new engagement's timestamp with the next row's old
            # historical timestamp.
            return tuple(AgentEvent.model_validate(row) for row in rows)

    def list_recent_events(
        self,
        engagement_id: str,
        *,
        limit: int,
        event_type_prefix: str | None = None,
    ) -> tuple[AgentEvent, ...]:
        """Return the most recent events without materializing the full history.

        The hottest read paths (snapshots, tool-loop history, event feeds) only
        need the latest window.  Bounding the SQL query keeps page loads and
        worker polling cheap even after thousands of events.
        """

        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            statement = (
                select(events.c.event)
                .where(events.c.engagement_id == engagement_id)
                .order_by(events.c.sequence_id.desc())
                .limit(max(1, min(int(limit), 20000)))
            )
            if event_type_prefix:
                statement = statement.where(events.c.event_type.like(f"{event_type_prefix}%"))
            rows = conn.execute(
                statement
            ).scalars()
            return _normalize_event_sequence_clocks(
                tuple(reversed([AgentEvent.model_validate(row) for row in rows]))
            )

    def list_recent_event_views(
        self,
        engagement_id: str,
        *,
        limit: int,
        with_payload_types: frozenset[str] | None = None,
    ) -> tuple[AgentEventView, ...]:
        """Return recent event metadata without parsing heavy JSON payloads.

        Dashboard/flow-state read models only need payloads for a small set of
        state-changing event types; everything else (tool-loop turns, model
        calls, task churn) stays as metadata so page loads stay fast even with
        thousands of fat events.
        """

        relevant = with_payload_types or _DEFAULT_VIEW_PAYLOAD_TYPES
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rows = conn.execute(
                select(
                    events.c.sequence_id,
                    events.c.event_id,
                    events.c.event_type,
                    events.c.actor,
                    events.c.created_at,
                    events.c.event,
                )
                .where(events.c.engagement_id == engagement_id)
                .order_by(events.c.sequence_id.desc())
                .limit(max(1, min(int(limit), 20000)))
            ).all()
            rows = list(reversed(rows))
            normalized_events = _normalize_event_sequence_clocks(
                tuple(AgentEvent.model_validate(row.event) for row in rows)
            )
        return tuple(
            AgentEventView(
                event_id=normalized_events[index].event_id,
                event_type=normalized_events[index].event_type,
                actor=normalized_events[index].actor,
                created_at=normalized_events[index].created_at,
                payload=(
                    normalized_events[index].payload
                    if normalized_events[index].event_type in relevant
                    else {}
                ),
                sequence_id=row.sequence_id,
                run_id=normalized_events[index].run_id or "",
                mission_id=normalized_events[index].mission_id or "",
                conversation_id=normalized_events[index].conversation_id or "",
                graph_run_id=normalized_events[index].graph_run_id or "",
            )
            for index, row in enumerate(rows)
        )

    def list_events_after(
        self,
        engagement_id: str,
        *,
        after_event_id: str | None,
        limit: int,
    ) -> tuple[AgentEvent, ...]:
        """Return events strictly after a cursor event id using a SQL cursor."""

        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            query = select(events.c.event).where(events.c.engagement_id == engagement_id)
            if after_event_id:
                anchor = conn.execute(
                    select(events.c.sequence_id).where(events.c.event_id == after_event_id)
                ).scalar_one_or_none()
                if anchor is None:
                    return ()
                query = query.where(events.c.sequence_id > int(anchor))
            rows = conn.execute(
                query.order_by(events.c.sequence_id.asc()).limit(max(1, min(int(limit), 5000)))
            ).scalars()
            return _normalize_event_sequence_clocks(
                tuple(AgentEvent.model_validate(row) for row in rows)
            )

    def list_events_after_created_at(
        self,
        engagement_id: str,
        *,
        created_at: datetime,
        limit: int,
    ) -> tuple[AgentEvent, ...]:
        """Read only the event delta after a timestamp.

        Persisted-report currentness used to decode the complete project ledger
        just to compare one report timestamp with the newest event. The
        ``(engagement_id, created_at)`` index makes this a bounded delta read.
        """

        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rows = conn.execute(
                select(events.c.event)
                .where(
                    events.c.engagement_id == engagement_id,
                    events.c.created_at > created_at,
                )
                .order_by(events.c.sequence_id)
                .limit(max(1, min(int(limit), 5000)))
            ).scalars()
            return _normalize_event_sequence_clocks(
                tuple(AgentEvent.model_validate(row) for row in rows)
            )

    def event_exists(self, engagement_id: str, event_id: str) -> bool:
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            value = conn.execute(
                select(events.c.sequence_id).where(
                    events.c.engagement_id == engagement_id,
                    events.c.event_id == event_id,
                )
            ).scalar_one_or_none()
            return value is not None

    def count_events(self, engagement_id: str, event_type: str | None = None) -> int:
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            query = select(func.count()).select_from(events).where(events.c.engagement_id == engagement_id)
            if event_type is not None:
                query = query.where(events.c.event_type == event_type)
            return int(
                conn.execute(
                    query
                ).scalar_one()
            )

    def event_ledger_signature(self, engagement_id: str) -> tuple[int, int]:
        """Return ``(event_count, latest_sequence_id)`` for one Engagement.

        Both aggregates come from the ``(engagement_id, sequence_id)`` index, so
        a projection cache can decide "nothing changed" without reading (and
        JSON-decoding) the last few hundred event rows.
        """

        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            row = conn.execute(
                select(func.count(), func.max(events.c.sequence_id))
                .select_from(events)
                .where(events.c.engagement_id == engagement_id)
            ).one()
        return int(row[0] or 0), int(row[1] or 0)

    def event_ledger_signatures(self) -> dict[str, tuple[int, int]]:
        """Batch form of :meth:`event_ledger_signature` for every Engagement."""

        with self.engine.begin() as conn:
            rows = conn.execute(
                select(events.c.engagement_id, func.count(), func.max(events.c.sequence_id))
                .select_from(events)
                .group_by(events.c.engagement_id)
            ).all()
        return {str(row[0]): (int(row[1] or 0), int(row[2] or 0)) for row in rows}

    def list_model_usage(self, engagement_id: str | None = None) -> tuple[ModelUsageRecord, ...]:
        """Return the durable model-usage ledger, optionally scoped to one engagement.

        The ledger intentionally lives outside the engagement's event history:
        it is not trimmed by ``list_recent_events`` windows and it is not removed
        by ``delete_engagement``, so aggregate cost/cache statistics remain
        truthful even after failed runs are cleaned up.
        """

        with self.engine.begin() as conn:
            statement = select(
                model_usage.c.event_id,
                model_usage.c.engagement_id,
                model_usage.c.provider,
                model_usage.c.model,
                model_usage.c.worker_kind,
                model_usage.c.prompt_tokens,
                model_usage.c.completion_tokens,
                model_usage.c.cached_prompt_tokens,
                model_usage.c.uncached_prompt_tokens,
                model_usage.c.duration_ms,
                model_usage.c.created_at,
            )
            if engagement_id is not None:
                statement = statement.where(model_usage.c.engagement_id == engagement_id)
            rows = conn.execute(statement.order_by(model_usage.c.created_at, model_usage.c.event_id)).mappings()
            return tuple(
                ModelUsageRecord(
                    event_id=row["event_id"],
                    engagement_id=row["engagement_id"],
                    provider=row["provider"],
                    model=row["model"],
                    worker_kind=row["worker_kind"],
                    prompt_tokens=int(row["prompt_tokens"] or 0),
                    completion_tokens=int(row["completion_tokens"] or 0),
                    cached_prompt_tokens=int(row["cached_prompt_tokens"] or 0),
                    uncached_prompt_tokens=int(row["uncached_prompt_tokens"] or 0),
                    duration_ms=int(row["duration_ms"] or 0),
                    created_at=_coerce_datetime(row["created_at"]),
                )
                for row in rows
            )


    @staticmethod
    def _runtime_lease_from_row(row: Any) -> AgentRuntimeTaskLease:
        return AgentRuntimeTaskLease(
            lease_id=str(row["lease_id"]),
            task_id=str(row["task_id"]),
            worker_id=str(row["worker_id"]),
            holder_id=str(row["holder_id"]),
            status=str(row["status"]),  # type: ignore[arg-type]
            acquired_at=_coerce_datetime(row["acquired_at"]),
            heartbeat_at=_coerce_datetime(row["heartbeat_at"]),
            expires_at=_coerce_datetime(row["expires_at"]),
            heartbeat_count=int(row["heartbeat_count"] or 0),
            release_reason=str(row["release_reason"] or ""),
        )

    def load_runtime_lease(
        self,
        engagement_id: str,
        task_id: str,
    ) -> AgentRuntimeTaskLease | None:
        with self.engine.begin() as conn:
            row = (
                conn.execute(
                    select(runtime_leases).where(
                        runtime_leases.c.engagement_id == engagement_id,
                        runtime_leases.c.task_id == task_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
            return self._runtime_lease_from_row(row) if row is not None else None

    def list_runtime_leases(
        self,
        engagement_id: str,
    ) -> dict[str, AgentRuntimeTaskLease]:
        with self.engine.begin() as conn:
            rows = (
                conn.execute(
                    select(runtime_leases).where(
                        runtime_leases.c.engagement_id == engagement_id
                    )
                )
                .mappings()
                .all()
            )
            return {
                str(row["task_id"]): self._runtime_lease_from_row(row)
                for row in rows
            }

    def persist_runtime_lease(
        self,
        engagement_id: str,
        task_id: str,
        lease: AgentRuntimeTaskLease,
    ) -> AgentRuntimeTaskLease:
        if lease.task_id != task_id:
            raise ContractViolation("runtime lease task id does not match its owner row")
        now = _utc_now()
        values = {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "lease_id": lease.lease_id,
            "worker_id": lease.worker_id,
            "holder_id": lease.holder_id,
            "status": lease.status,
            "acquired_at": lease.acquired_at,
            "heartbeat_at": lease.heartbeat_at,
            "expires_at": lease.expires_at,
            "heartbeat_count": lease.heartbeat_count,
            "release_reason": lease.release_reason,
            "updated_at": now,
        }
        with self.engine.begin() as conn:
            existing = conn.execute(
                select(runtime_leases.c.revision)
                .where(
                    runtime_leases.c.engagement_id == engagement_id,
                    runtime_leases.c.task_id == task_id,
                )
                .with_for_update()
            ).scalar_one_or_none()
            if existing is None:
                conn.execute(runtime_leases.insert().values(**values, revision=1))
            else:
                conn.execute(
                    update(runtime_leases)
                    .where(
                        runtime_leases.c.engagement_id == engagement_id,
                        runtime_leases.c.task_id == task_id,
                    )
                    .values(**values, revision=int(existing) + 1)
                )
        return lease

    def list_approvals(self, engagement_id: str) -> tuple[ApprovalDecision, ...]:
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rows = conn.execute(
                select(approval_decisions.c.decision)
                .where(approval_decisions.c.engagement_id == engagement_id)
                .order_by(approval_decisions.c.sequence_id)
            ).scalars()
            return tuple(ApprovalDecision.model_validate(row) for row in rows)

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
        payload: dict[str, Any] | None = None,
    ) -> WebAssessmentRecord:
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            exists = (
                conn.execute(
                    select(web_assessments.c.engagement_id).where(web_assessments.c.engagement_id == engagement_id)
                ).scalar_one_or_none()
                is not None
            )
            values = {
                "engagement_id": engagement_id,
                "asset_ids": list(asset_ids),
                "attempted_asset_ids": list(attempted_asset_ids),
                "web_surface": web_surface.model_dump(mode="json"),
                "relations": [relation.model_dump(mode="json") for relation in relations],
                "candidate_findings": [finding.model_dump(mode="json") for finding in candidate_findings],
                "attack_paths": [path.model_dump(mode="json") for path in attack_paths],
                "evidence_refs": [ref.model_dump(mode="json") for ref in evidence_refs],
                "updated_at": record.updated_at,
            }
            if exists:
                conn.execute(
                    update(web_assessments)
                    .where(web_assessments.c.engagement_id == engagement_id)
                    .values(**values)
                )
            else:
                conn.execute(web_assessments.insert().values(**values))
            self._append_event(
                conn,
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            row = (
                conn.execute(select(web_assessments).where(web_assessments.c.engagement_id == engagement_id))
                .mappings()
                .one_or_none()
            )
            if row is None:
                return None
            return WebAssessmentRecord(
                engagement_id=engagement_id,
                asset_ids=tuple(row["asset_ids"] or ()),
                attempted_asset_ids=tuple(
                    row["attempted_asset_ids"] or ()
                    if "attempted_asset_ids" in row
                    else ()
                ),
                web_surface=WebSurface.model_validate(row["web_surface"]),
                relations=tuple(AssetRelation.model_validate(item) for item in row["relations"]),
                candidate_findings=tuple(
                    CandidateFinding.model_validate(item) for item in row["candidate_findings"]
                ),
                attack_paths=tuple(AttackPath.model_validate(item) for item in (row["attack_paths"] or ())),
                evidence_refs=tuple(EvidenceReference.model_validate(item) for item in row["evidence_refs"]),
                updated_at=_coerce_datetime(row["updated_at"]),
            )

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
        payload: dict[str, Any],
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        evidence_refs: tuple[EvidenceReference, ...] = (),
    ) -> AgentEvent:
        from netsec_control_plane.store import _VIEW_CACHE_INVALIDATING_EVENT_PREFIXES

        requested_event_id = str(event_id or "").strip()
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            existed_before = bool(
                requested_event_id
                and conn.execute(
                    select(events.c.sequence_id).where(
                        events.c.event_id == requested_event_id
                    )
                ).scalar_one_or_none()
            )
            event = self._append_event(
                conn,
                engagement_id,
                event_id=event_id,
                event_type=event_type,
                actor=actor,
                payload=payload,
                run_id=run_id,
                mission_id=mission_id,
                conversation_id=conversation_id,
                graph_run_id=graph_run_id,
                evidence_refs=evidence_refs,
            )
            if (
                not existed_before
                and event_type.startswith(_VIEW_CACHE_INVALIDATING_EVENT_PREFIXES)
            ):
                self._mutation_version += 1
            return event

    def create_host_run(self, record: HostRunRecord, *, actor: str = "control_plane") -> HostRunRecord:
        with self.engine.begin() as conn:
            self._get_engagement(conn, record.engagement_id)
            if self._host_run_exists(conn, record.engagement_id, record.run_id):
                raise ContractViolation(f"host run {record.run_id} already exists")
            document = record.model_dump(mode="json")
            conn.execute(
                host_runs.insert().values(
                    engagement_id=record.engagement_id,
                    run_id=record.run_id,
                    handoff_id=record.handoff.handoff_id,
                    status=record.status.value,
                    host_run=document,
                    created_at=record.created_at,
                    updated_at=record.updated_at,
                )
            )
            self._append_event(
                conn,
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
        missing_run_error: ContractViolation | None = None
        try:
            with self.engine.connect() as conn:
                self._get_engagement(conn, engagement_id)
                return self._get_host_run(conn, engagement_id, run_id)
        except ContractViolation as exc:
            missing_run_error = exc

        # Retry only after the first read connection is closed. A pooled read
        # can expose a stale snapshot while the list view still sees the row;
        # the API must never report a phantom-missing Host run in that case.
        for record in self.list_host_runs(engagement_id):
            if record.run_id == run_id:
                return record
        raise missing_run_error

    def update_host_run(
        self,
        record: HostRunRecord,
        *,
        actor: str = "control_plane",
        event_type: str = "host_run.updated",
        payload: dict[str, Any] | None = None,
    ) -> HostRunRecord:
        with self.engine.begin() as conn:
            self._get_engagement(conn, record.engagement_id)
            if not self._host_run_exists(conn, record.engagement_id, record.run_id):
                raise ContractViolation(f"unknown host run {record.run_id}")
            conn.execute(
                update(host_runs)
                .where(host_runs.c.engagement_id == record.engagement_id, host_runs.c.run_id == record.run_id)
                .values(
                    status=record.status.value,
                    host_run=record.model_dump(mode="json"),
                    updated_at=record.updated_at,
                )
            )
            self._append_event(
                conn,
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
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            rows = conn.execute(
                select(host_runs.c.host_run)
                .where(host_runs.c.engagement_id == engagement_id)
                .order_by(host_runs.c.created_at, host_runs.c.run_id)
            ).scalars()
            return tuple(HostRunRecord.model_validate(row) for row in rows)

    def list_host_runs_globally(self) -> tuple[HostRunRecord, ...]:
        with self.engine.begin() as conn:
            rows = conn.execute(
                select(host_runs.c.host_run).order_by(
                    host_runs.c.engagement_id,
                    host_runs.c.created_at,
                    host_runs.c.run_id,
                )
            ).scalars()
            return tuple(HostRunRecord.model_validate(row) for row in rows)

    def save_host_target_state(
        self,
        engagement_id: str,
        run_id: str,
        state: dict[str, Any],
    ) -> None:
        with self.engine.begin() as conn:
            self._get_engagement(conn, engagement_id)
            if not self._host_run_exists(conn, engagement_id, run_id):
                raise ContractViolation(f"unknown host run {run_id}")
            existing_row = conn.execute(
                select(
                    host_target_states.c.state,
                    host_target_states.c.write_revision,
                ).where(
                    host_target_states.c.engagement_id == engagement_id,
                    host_target_states.c.run_id == run_id,
                ).with_for_update()
            ).mappings().first()
            existing = existing_row["state"] if existing_row is not None else None
            validate_host_target_state_transition(
                existing if isinstance(existing, dict) else None,
                state,
            )
            values = {
                "state": dict(state),
                "updated_at": _utc_now(),
            }
            if existing_row is None:
                conn.execute(
                    host_target_states.insert().values(
                        engagement_id=engagement_id,
                        run_id=run_id,
                        write_revision=1,
                        **values,
                    )
                )
            else:
                prior_revision = int(existing_row["write_revision"] or 0)
                values["write_revision"] = prior_revision + 1
                result = conn.execute(
                    update(host_target_states)
                    .where(
                        host_target_states.c.engagement_id == engagement_id,
                        host_target_states.c.run_id == run_id,
                        host_target_states.c.write_revision == prior_revision,
                    )
                    .values(**values)
                )
                if int(result.rowcount or 0) != 1:
                    raise ContractViolation(
                        "concurrent host target state write lost the revision race"
                    )
        self._mutation_version += 1

    def get_host_target_state(
        self,
        engagement_id: str,
        run_id: str,
    ) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            self._get_engagement(conn, engagement_id)
            if not self._host_run_exists(conn, engagement_id, run_id):
                raise ContractViolation(f"unknown host run {run_id}")
            value = conn.execute(
                select(host_target_states.c.state).where(
                    host_target_states.c.engagement_id == engagement_id,
                    host_target_states.c.run_id == run_id,
                )
            ).scalar_one_or_none()
        return dict(value) if isinstance(value, dict) else None

    def _engagement_exists(self, conn: Connection, engagement_id: str) -> bool:
        return (
            conn.execute(select(engagements.c.engagement_id).where(engagements.c.engagement_id == engagement_id))
            .scalar_one_or_none()
            is not None
        )

    def _get_engagement(self, conn: Connection, engagement_id: str) -> EngagementRecord:
        row = (
            conn.execute(select(engagements).where(engagements.c.engagement_id == engagement_id))
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise ContractViolation(f"unknown engagement {engagement_id}")
        return EngagementRecord(
            engagement_id=row["engagement_id"],
            scope_snapshot=ScopePolicySnapshot.model_validate(row["scope_snapshot"]),
            created_at=_coerce_datetime(row["created_at"]),
            demo_mode=bool(row["demo_mode"]),
            owner_user_id=row.get("owner_user_id"),
        )

    def _list_assets(self, conn: Connection, engagement_id: str) -> tuple[Asset, ...]:
        rows = conn.execute(
            select(assets.c.asset)
            .where(assets.c.engagement_id == engagement_id)
            .order_by(assets.c.asset_type, assets.c.value)
        ).scalars()
        return tuple(Asset.model_validate(row) for row in rows)

    def _get_asset(self, conn: Connection, engagement_id: str, asset_id: str) -> Asset:
        row = conn.execute(
            select(assets.c.asset).where(assets.c.engagement_id == engagement_id, assets.c.asset_id == asset_id)
        ).scalar_one_or_none()
        if row is None:
            raise ContractViolation(f"unknown asset {asset_id}")
        return Asset.model_validate(row)

    def _host_run_exists(self, conn: Connection, engagement_id: str, run_id: str) -> bool:
        return (
            conn.execute(
                select(host_runs.c.run_id).where(
                    host_runs.c.engagement_id == engagement_id,
                    host_runs.c.run_id == run_id,
                )
            ).scalar_one_or_none()
            is not None
        )

    def _get_host_run(self, conn: Connection, engagement_id: str, run_id: str) -> HostRunRecord:
        row = conn.execute(
            select(host_runs.c.host_run).where(
                host_runs.c.engagement_id == engagement_id,
                host_runs.c.run_id == run_id,
            )
        ).scalar_one_or_none()
        if row is None:
            raise ContractViolation(f"unknown host run {run_id}")
        return HostRunRecord.model_validate(row)

    def _upsert_asset(self, conn: Connection, engagement_id: str, asset: Asset) -> None:
        now = _utc_now()
        document = asset.model_dump(mode="json")
        exists = (
            conn.execute(
                select(assets.c.asset_id).where(
                    assets.c.engagement_id == engagement_id,
                    assets.c.asset_id == asset.asset_id,
                )
            ).scalar_one_or_none()
            is not None
        )
        if exists:
            conn.execute(
                update(assets)
                .where(assets.c.engagement_id == engagement_id, assets.c.asset_id == asset.asset_id)
                .values(
                    asset_type=asset.asset_type.value,
                    value=asset.value,
                    status=asset.status.value,
                    asset=document,
                    updated_at=now,
                )
            )
            return
        conn.execute(
            assets.insert().values(
                engagement_id=engagement_id,
                asset_id=asset.asset_id,
                asset_type=asset.asset_type.value,
                value=asset.value,
                status=asset.status.value,
                asset=document,
                created_at=now,
                updated_at=now,
            )
        )

    def _record_approval(
        self,
        conn: Connection,
        engagement_id: str,
        *,
        decision_type: ApprovalDecisionType,
        actor_id: str,
        payload: dict[str, Any],
        reason: str | None,
    ) -> ApprovalDecision:
        self._get_engagement(conn, engagement_id)
        decision = ApprovalDecision(
            decision_id=f"approval_{uuid4().hex}",
            engagement_id=engagement_id,
            decision_type=decision_type,
            actor_id=actor_id,
            payload=payload,
            reason=reason,
        )
        conn.execute(
            approval_decisions.insert().values(
                decision_id=decision.decision_id,
                engagement_id=engagement_id,
                decision_type=decision_type.value,
                actor_id=actor_id,
                decision=decision.model_dump(mode="json"),
                created_at=decision.created_at,
            )
        )
        return decision

    def _append_event(
        self,
        conn: Connection,
        engagement_id: str,
        *,
        event_id: str | None = None,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        run_id: str | None = None,
        mission_id: str | None = None,
        conversation_id: str | None = None,
        graph_run_id: str | None = None,
        evidence_refs: tuple[EvidenceReference, ...] = (),
    ) -> AgentEvent:
        assert_event_type_is_classified(event_type)
        if not self._engagement_exists(conn, engagement_id):
            raise ContractViolation(f"unknown engagement {engagement_id}")
        requested_event_id = str(event_id or "").strip()
        if requested_event_id:
            existing_document = conn.execute(
                select(events.c.event).where(
                    events.c.event_id == requested_event_id
                )
            ).scalar_one_or_none()
            if existing_document is not None:
                existing = AgentEvent.model_validate(existing_document)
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
        insert_values = {
            "event_id": event.event_id,
            "engagement_id": engagement_id,
            "run_id": run_id,
            "event_type": event_type,
            "actor": actor,
            "event": event.model_dump(mode="json"),
            "created_at": event.created_at,
        }
        try:
            if requested_event_id:
                with conn.begin_nested():
                    conn.execute(events.insert().values(**insert_values))
            else:
                conn.execute(events.insert().values(**insert_values))
        except IntegrityError:
            if not requested_event_id:
                raise
            existing_document = conn.execute(
                select(events.c.event).where(
                    events.c.event_id == requested_event_id
                )
            ).scalar_one_or_none()
            if existing_document is None:
                raise
            existing = AgentEvent.model_validate(existing_document)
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
            ) from None
        if event_type == "agent_runtime.model_call_completed":
            usage_record = _model_usage_from_payload(event.event_id, engagement_id, payload, event.created_at)
            if usage_record is not None:
                conn.execute(
                    model_usage.insert().values(
                        event_id=usage_record.event_id,
                        engagement_id=usage_record.engagement_id,
                        provider=usage_record.provider,
                        model=usage_record.model,
                        worker_kind=usage_record.worker_kind,
                        prompt_tokens=usage_record.prompt_tokens,
                        completion_tokens=usage_record.completion_tokens,
                        cached_prompt_tokens=usage_record.cached_prompt_tokens,
                        uncached_prompt_tokens=usage_record.uncached_prompt_tokens,
                        duration_ms=usage_record.duration_ms,
                        created_at=usage_record.created_at,
                    )
                )
        return event

def _migrate_schema(conn: Connection, current_version: str) -> None:
    if current_version not in {
        "netsec-control-plane/1",
        "netsec-control-plane/2",
        "netsec-control-plane/3",
        "netsec-control-plane/4",
        "netsec-control-plane/5",
        "netsec-control-plane/6",
    }:
        return
    _reconcile_web_assessment_columns(conn)


def _reconcile_web_assessment_columns(conn: Connection) -> None:
    """Idempotently add JSON columns that newer control-plane builds require."""

    columns = {column["name"] for column in inspect(conn).get_columns("control_plane_web_assessments")}
    _add_json_column_if_missing(conn, columns, "asset_ids")
    _add_json_column_if_missing(conn, columns, "attempted_asset_ids")
    _add_json_column_if_missing(conn, columns, "relations")
    _add_json_column_if_missing(conn, columns, "attack_paths")


def _reconcile_engagement_demo_column(conn: Connection) -> None:
    """Idempotently add the demo-mode column to existing engagement tables."""

    columns = {column["name"] for column in inspect(conn).get_columns("control_plane_engagements")}
    if "demo_mode" in columns:
        return
    if conn.dialect.name == "postgresql":
        conn.execute(
            text("ALTER TABLE control_plane_engagements ADD COLUMN demo_mode BOOLEAN NOT NULL DEFAULT FALSE")
        )
        return
    conn.execute(text("ALTER TABLE control_plane_engagements ADD COLUMN demo_mode BOOLEAN NOT NULL DEFAULT 0"))


def _reconcile_engagement_owner_column(conn: Connection) -> None:
    """Idempotently add the multi-tenant owner column to legacy engagement tables.

    Fresh databases get the column from the table definition; existing
    SQLite/PostgreSQL databases created before multi-tenant isolation need an
    ALTER TABLE so ``create_engagement(..., owner_user_id=...)`` does not fail.
    Existing rows keep NULL owner, which the platform treats as system/admin
    owned data.
    """

    columns = {column["name"] for column in inspect(conn).get_columns("control_plane_engagements")}
    if "owner_user_id" in columns:
        return
    conn.execute(text("ALTER TABLE control_plane_engagements ADD COLUMN owner_user_id VARCHAR(120)"))


def _reconcile_host_target_state_revision(conn: Connection) -> None:
    """Add and backfill the optimistic-concurrency revision column.

    The JSON state already carries a revision, but using it as an update
    predicate is dialect-dependent. A dedicated integer column gives SQLite and
    PostgreSQL the same compare-and-swap boundary and prevents two stale Host
    checkpoints from both overwriting the newest state.
    """

    columns = {
        column["name"]
        for column in inspect(conn).get_columns("control_plane_host_target_states")
    }
    if "write_revision" not in columns:
        conn.execute(
            text(
                "ALTER TABLE control_plane_host_target_states "
                "ADD COLUMN write_revision INTEGER NOT NULL DEFAULT 1"
            )
        )
    rows = conn.execute(
        select(
            host_target_states.c.engagement_id,
            host_target_states.c.run_id,
            host_target_states.c.state,
            host_target_states.c.write_revision,
        )
    ).mappings()
    for row in rows:
        state = row["state"] if isinstance(row["state"], Mapping) else {}
        revision = host_target_state_revision(state)
        if int(row["write_revision"] or 0) >= 1:
            continue
        conn.execute(
            update(host_target_states)
            .where(
                host_target_states.c.engagement_id == row["engagement_id"],
                host_target_states.c.run_id == row["run_id"],
            )
            .values(write_revision=max(1, revision + 1))
        )


def _add_json_column_if_missing(conn: Connection, columns: set[str], column_name: str) -> None:
    if column_name in columns:
        return
    if conn.dialect.name == "postgresql":
        conn.execute(
            text(f"ALTER TABLE control_plane_web_assessments ADD COLUMN {column_name} JSON NOT NULL DEFAULT '[]'::json")
        )
        return
    conn.execute(text(f"ALTER TABLE control_plane_web_assessments ADD COLUMN {column_name} JSON NOT NULL DEFAULT '[]'"))


def create_control_plane_store(database_url: str | None = None) -> ControlPlaneStore:
    if database_url:
        return SqlControlPlaneStore(database_url)
    return InMemoryControlPlaneStore()


_FAST_JSON_DECODING_ENABLED = False


def _enable_fast_json_decoding() -> None:
    """Decode PostgreSQL ``json`` columns with orjson instead of the stdlib.

    Every event payload is JSON.  Profiling the console showed ``json.decoder``
    at ~20% of process CPU while the control plane served ordinary polling, and
    psycopg's default loader is the pure-Python decoder.  Registering orjson is
    process-wide and purely an implementation swap: the parsed value is the
    same Python object graph.
    """

    global _FAST_JSON_DECODING_ENABLED
    if _FAST_JSON_DECODING_ENABLED:
        return
    _FAST_JSON_DECODING_ENABLED = True
    try:
        import orjson
        from psycopg.types.json import set_json_loads
    except Exception:  # noqa: BLE001 - the stdlib decoder is a valid fallback.
        return
    try:
        set_json_loads(orjson.loads)
    except Exception:  # noqa: BLE001 - never fail startup over a decode optimization.
        return


def _coerce_datetime(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        return datetime.fromisoformat(value)
    raise TypeError(f"expected datetime-compatible value, got {type(value)!r}")
