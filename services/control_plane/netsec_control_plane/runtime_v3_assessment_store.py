"""SQLite persistence for V4.1 plans, work items, proposals and launch links."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .runtime_v3_assessment_models import (
    AssessmentPlanRecord,
    PlanProposalIntent,
    PlanProposalRecord,
    PlanProposalStatus,
    WorkItemLaunchLink,
    WorkItemOrigin,
    WorkItemRecord,
)
from .runtime_v3_product_models import WorkSessionDeliveryContract
from .runtime_v3_product_store_helpers import json_load, parse_dt
from .runtime_v3_product_utils import canonical_json


ASSESSMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS runtime_v3_assessment_plans (
    plan_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    title TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    assessment_focus_json TEXT NOT NULL DEFAULT '[]',
    coverage_blueprint_refs_json TEXT NOT NULL DEFAULT '[]',
    default_delivery_contract_json TEXT NOT NULL DEFAULT 'null',
    source_proposal_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_rv3_assessment_plans_project
ON runtime_v3_assessment_plans(project_id, archived_at, updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rv3_assessment_plans_proposal
ON runtime_v3_assessment_plans(source_proposal_id)
WHERE source_proposal_id <> '';

CREATE TABLE IF NOT EXISTS runtime_v3_work_items (
    work_item_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    plan_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    assessment_focus_json TEXT NOT NULL DEFAULT '[]',
    coverage_blueprint_refs_json TEXT NOT NULL DEFAULT '[]',
    origin TEXT NOT NULL,
    agent_profile_id TEXT NOT NULL DEFAULT '',
    delivery_contract_json TEXT NOT NULL DEFAULT 'null',
    resource_scope_targets_json TEXT NOT NULL DEFAULT '[]',
    max_steps INTEGER NOT NULL DEFAULT 96,
    source_proposal_id TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_rv3_work_items_project
ON runtime_v3_work_items(project_id, plan_id, archived_at, updated_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rv3_work_items_proposal
ON runtime_v3_work_items(source_proposal_id)
WHERE source_proposal_id <> '';

CREATE TABLE IF NOT EXISTS runtime_v3_plan_proposals (
    proposal_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    work_session_id TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    action_id TEXT NOT NULL DEFAULT '',
    observation_id TEXT NOT NULL DEFAULT '',
    proposal_sha256 TEXT NOT NULL,
    intent TEXT NOT NULL,
    target_plan_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    assessment_focus_json TEXT NOT NULL DEFAULT '[]',
    template_id TEXT NOT NULL DEFAULT '',
    coverage_blueprint_refs_json TEXT NOT NULL DEFAULT '[]',
    agent_profile_id TEXT NOT NULL DEFAULT '',
    delivery_contract_json TEXT NOT NULL DEFAULT 'null',
    resource_scope_targets_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT NOT NULL DEFAULT '',
    created_object_kind TEXT NOT NULL DEFAULT '',
    created_object_id TEXT NOT NULL DEFAULT '',
    rejection_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_rv3_plan_proposals_project
ON runtime_v3_plan_proposals(project_id, status, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rv3_plan_proposals_run_payload
ON runtime_v3_plan_proposals(run_id, proposal_sha256)
WHERE run_id <> '';

CREATE TABLE IF NOT EXISTS runtime_v3_work_item_launches (
    work_item_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    work_session_id TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
    operation_id TEXT NOT NULL DEFAULT '',
    config_snapshot_id TEXT NOT NULL DEFAULT '',
    capability_packs_json TEXT NOT NULL DEFAULT '[]',
    environment_profile TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (work_item_id, idempotency_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rv3_work_item_launch_run
ON runtime_v3_work_item_launches(run_id)
WHERE run_id <> '';
CREATE INDEX IF NOT EXISTS ix_rv3_work_item_launch_session
ON runtime_v3_work_item_launches(work_session_id, created_at DESC);
"""


def _contract_from_json(raw: str) -> WorkSessionDeliveryContract | None:
    payload = json_load(raw, None)
    if payload is None:
        return None
    return WorkSessionDeliveryContract.model_validate(payload)


class AssessmentStoreMixin:
    _lock: Any

    def _connection(self):  # pragma: no cover - supplied by composite store
        raise NotImplementedError

    @staticmethod
    def _plan_from_row(row: Mapping[str, Any]) -> AssessmentPlanRecord:
        return AssessmentPlanRecord(
            plan_id=str(row["plan_id"]),
            project_id=str(row["project_id"]),
            title=str(row["title"]),
            objective=str(row["objective"] or ""),
            assessment_focus=tuple(str(item) for item in (json_load(str(row["assessment_focus_json"]), []) or ())),
            coverage_blueprint_refs=tuple(str(item) for item in (json_load(str(row["coverage_blueprint_refs_json"]), []) or ())),
            default_delivery_contract=_contract_from_json(str(row["default_delivery_contract_json"])),
            source_proposal_id=str(row["source_proposal_id"] or ""),
            metadata=dict(json_load(str(row["metadata_json"]), {}) or {}),
            created_by=str(row["created_by"]),
            created_at=parse_dt(str(row["created_at"])),
            updated_at=parse_dt(str(row["updated_at"])),
            archived_at=parse_dt(str(row["archived_at"])) if row["archived_at"] else None,
        )

    @staticmethod
    def _work_item_from_row(row: Mapping[str, Any]) -> WorkItemRecord:
        return WorkItemRecord(
            work_item_id=str(row["work_item_id"]),
            project_id=str(row["project_id"]),
            plan_id=str(row["plan_id"] or ""),
            title=str(row["title"]),
            objective=str(row["objective"] or ""),
            assessment_focus=tuple(str(item) for item in (json_load(str(row["assessment_focus_json"]), []) or ())),
            coverage_blueprint_refs=tuple(str(item) for item in (json_load(str(row["coverage_blueprint_refs_json"]), []) or ())),
            origin=WorkItemOrigin(str(row["origin"])),
            agent_profile_id=str(row["agent_profile_id"] or ""),
            delivery_contract=_contract_from_json(str(row["delivery_contract_json"])),
            resource_scope_targets=tuple(str(item) for item in (json_load(str(row["resource_scope_targets_json"]), []) or ())),
            max_steps=int(row["max_steps"]),
            source_proposal_id=str(row["source_proposal_id"] or ""),
            metadata=dict(json_load(str(row["metadata_json"]), {}) or {}),
            created_by=str(row["created_by"]),
            created_at=parse_dt(str(row["created_at"])),
            updated_at=parse_dt(str(row["updated_at"])),
            archived_at=parse_dt(str(row["archived_at"])) if row["archived_at"] else None,
        )

    @staticmethod
    def _proposal_from_row(row: Mapping[str, Any]) -> PlanProposalRecord:
        return PlanProposalRecord(
            proposal_id=str(row["proposal_id"]),
            project_id=str(row["project_id"]),
            work_session_id=str(row["work_session_id"] or ""),
            run_id=str(row["run_id"] or ""),
            action_id=str(row["action_id"] or ""),
            observation_id=str(row["observation_id"] or ""),
            proposal_sha256=str(row["proposal_sha256"]),
            intent=PlanProposalIntent(str(row["intent"])),
            target_plan_id=str(row["target_plan_id"] or ""),
            title=str(row["title"]),
            objective=str(row["objective"] or ""),
            assessment_focus=tuple(str(item) for item in (json_load(str(row["assessment_focus_json"]), []) or ())),
            template_id=str(row["template_id"] or ""),
            coverage_blueprint_refs=tuple(str(item) for item in (json_load(str(row["coverage_blueprint_refs_json"]), []) or ())),
            agent_profile_id=str(row["agent_profile_id"] or ""),
            delivery_contract=_contract_from_json(str(row["delivery_contract_json"])),
            resource_scope_targets=tuple(str(item) for item in (json_load(str(row["resource_scope_targets_json"]), []) or ())),
            metadata=dict(json_load(str(row["metadata_json"]), {}) or {}),
            status=PlanProposalStatus(str(row["status"])),
            created_at=parse_dt(str(row["created_at"])),
            expires_at=parse_dt(str(row["expires_at"])),
            decided_at=parse_dt(str(row["decided_at"])) if row["decided_at"] else None,
            decided_by=str(row["decided_by"] or ""),
            created_object_kind=str(row["created_object_kind"] or ""),
            created_object_id=str(row["created_object_id"] or ""),
            rejection_reason=str(row["rejection_reason"] or ""),
        )

    @staticmethod
    def _launch_from_row(row: Mapping[str, Any]) -> WorkItemLaunchLink:
        return WorkItemLaunchLink(
            work_item_id=str(row["work_item_id"]),
            idempotency_key=str(row["idempotency_key"]),
            work_session_id=str(row["work_session_id"] or ""),
            run_id=str(row["run_id"] or ""),
            operation_id=str(row["operation_id"] or ""),
            config_snapshot_id=str(row["config_snapshot_id"] or ""),
            capability_packs=tuple(str(item) for item in (json_load(str(row["capability_packs_json"]), []) or ())),
            environment_profile=str(row["environment_profile"] or ""),
            created_at=parse_dt(str(row["created_at"])),
        )

    def insert_assessment_plan(
        self,
        plan: AssessmentPlanRecord,
    ) -> AssessmentPlanRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                if plan.source_proposal_id:
                    existing = connection.execute(
                        "SELECT * FROM runtime_v3_assessment_plans "
                        "WHERE source_proposal_id = ?",
                        (plan.source_proposal_id,),
                    ).fetchone()
                    if existing is not None:
                        connection.commit()
                        return self._plan_from_row(existing)
                connection.execute(
                    """
                    INSERT INTO runtime_v3_assessment_plans
                    (plan_id, project_id, title, objective, assessment_focus_json,
                     coverage_blueprint_refs_json, default_delivery_contract_json,
                     source_proposal_id, metadata_json, created_by, created_at,
                     updated_at, archived_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        plan.plan_id,
                        plan.project_id,
                        plan.title,
                        plan.objective,
                        canonical_json(plan.assessment_focus),
                        canonical_json(plan.coverage_blueprint_refs),
                        canonical_json(plan.default_delivery_contract),
                        plan.source_proposal_id,
                        canonical_json(plan.metadata),
                        plan.created_by,
                        plan.created_at.isoformat(),
                        plan.updated_at.isoformat(),
                        plan.archived_at.isoformat() if plan.archived_at else None,
                    ),
                )
                connection.commit()
                return plan
            except Exception:
                connection.rollback()
                raise

    def get_assessment_plan(self, plan_id: str) -> AssessmentPlanRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_assessment_plans WHERE plan_id = ?",
                (plan_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown assessment plan: {plan_id}")
        return self._plan_from_row(row)

    def list_assessment_plans(
        self,
        project_id: str,
        *,
        include_archived: bool = False,
    ) -> tuple[AssessmentPlanRecord, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_assessment_plans
                WHERE project_id = ?
                  AND (? = 1 OR archived_at IS NULL)
                ORDER BY updated_at DESC, plan_id
                """,
                (project_id, 1 if include_archived else 0),
            ).fetchall()
        return tuple(self._plan_from_row(row) for row in rows)

    def update_assessment_plan(
        self,
        plan: AssessmentPlanRecord,
    ) -> AssessmentPlanRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                current = connection.execute(
                    "SELECT * FROM runtime_v3_assessment_plans WHERE plan_id = ?",
                    (plan.plan_id,),
                ).fetchone()
                if current is None:
                    raise KeyError(f"unknown assessment plan: {plan.plan_id}")
                if current["archived_at"]:
                    raise ValueError("archived assessment plan is read-only")
                connection.execute(
                    """
                    UPDATE runtime_v3_assessment_plans
                    SET title = ?, objective = ?, assessment_focus_json = ?,
                        coverage_blueprint_refs_json = ?,
                        default_delivery_contract_json = ?, metadata_json = ?,
                        updated_at = ?
                    WHERE plan_id = ?
                    """,
                    (
                        plan.title,
                        plan.objective,
                        canonical_json(plan.assessment_focus),
                        canonical_json(plan.coverage_blueprint_refs),
                        canonical_json(plan.default_delivery_contract),
                        canonical_json(plan.metadata),
                        plan.updated_at.isoformat(),
                        plan.plan_id,
                    ),
                )
                connection.commit()
                return plan
            except Exception:
                connection.rollback()
                raise

    def archive_assessment_plan(
        self,
        plan_id: str,
        archived_at: Any,
    ) -> AssessmentPlanRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM runtime_v3_assessment_plans WHERE plan_id = ?",
                    (plan_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown assessment plan: {plan_id}")
                if not row["archived_at"]:
                    connection.execute(
                        "UPDATE runtime_v3_assessment_plans "
                        "SET archived_at = ?, updated_at = ? WHERE plan_id = ?",
                        (
                            archived_at.isoformat(),
                            archived_at.isoformat(),
                            plan_id,
                        ),
                    )
                connection.commit()
                return self.get_assessment_plan(plan_id)
            except Exception:
                connection.rollback()
                raise

    def insert_work_item(self, item: WorkItemRecord) -> WorkItemRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                if item.source_proposal_id:
                    existing = connection.execute(
                        "SELECT * FROM runtime_v3_work_items "
                        "WHERE source_proposal_id = ?",
                        (item.source_proposal_id,),
                    ).fetchone()
                    if existing is not None:
                        connection.commit()
                        return self._work_item_from_row(existing)
                connection.execute(
                    """
                    INSERT INTO runtime_v3_work_items
                    (work_item_id, project_id, plan_id, title, objective,
                     assessment_focus_json, coverage_blueprint_refs_json, origin,
                     agent_profile_id, delivery_contract_json,
                     resource_scope_targets_json, max_steps, source_proposal_id,
                     metadata_json, created_by, created_at, updated_at, archived_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.work_item_id,
                        item.project_id,
                        item.plan_id,
                        item.title,
                        item.objective,
                        canonical_json(item.assessment_focus),
                        canonical_json(item.coverage_blueprint_refs),
                        item.origin.value,
                        item.agent_profile_id,
                        canonical_json(item.delivery_contract),
                        canonical_json(item.resource_scope_targets),
                        item.max_steps,
                        item.source_proposal_id,
                        canonical_json(item.metadata),
                        item.created_by,
                        item.created_at.isoformat(),
                        item.updated_at.isoformat(),
                        item.archived_at.isoformat() if item.archived_at else None,
                    ),
                )
                connection.commit()
                return item
            except Exception:
                connection.rollback()
                raise

    def get_work_item(self, work_item_id: str) -> WorkItemRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_work_items WHERE work_item_id = ?",
                (work_item_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown work item: {work_item_id}")
        return self._work_item_from_row(row)

    def list_work_items(
        self,
        project_id: str,
        *,
        plan_id: str = "",
        include_archived: bool = False,
    ) -> tuple[WorkItemRecord, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_work_items
                WHERE project_id = ?
                  AND (? = '' OR plan_id = ?)
                  AND (? = 1 OR archived_at IS NULL)
                ORDER BY updated_at DESC, work_item_id
                """,
                (
                    project_id,
                    plan_id,
                    plan_id,
                    1 if include_archived else 0,
                ),
            ).fetchall()
        return tuple(self._work_item_from_row(row) for row in rows)

    def update_work_item(self, item: WorkItemRecord) -> WorkItemRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                current = connection.execute(
                    "SELECT * FROM runtime_v3_work_items WHERE work_item_id = ?",
                    (item.work_item_id,),
                ).fetchone()
                if current is None:
                    raise KeyError(f"unknown work item: {item.work_item_id}")
                if current["archived_at"]:
                    raise ValueError("archived work item is read-only")
                connection.execute(
                    """
                    UPDATE runtime_v3_work_items
                    SET plan_id = ?, title = ?, objective = ?,
                        assessment_focus_json = ?,
                        coverage_blueprint_refs_json = ?, agent_profile_id = ?,
                        delivery_contract_json = ?,
                        resource_scope_targets_json = ?, max_steps = ?,
                        metadata_json = ?, updated_at = ?
                    WHERE work_item_id = ?
                    """,
                    (
                        item.plan_id,
                        item.title,
                        item.objective,
                        canonical_json(item.assessment_focus),
                        canonical_json(item.coverage_blueprint_refs),
                        item.agent_profile_id,
                        canonical_json(item.delivery_contract),
                        canonical_json(item.resource_scope_targets),
                        item.max_steps,
                        canonical_json(item.metadata),
                        item.updated_at.isoformat(),
                        item.work_item_id,
                    ),
                )
                connection.commit()
                return item
            except Exception:
                connection.rollback()
                raise

    def archive_work_item(
        self,
        work_item_id: str,
        archived_at: Any,
    ) -> WorkItemRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM runtime_v3_work_items WHERE work_item_id = ?",
                    (work_item_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown work item: {work_item_id}")
                if not row["archived_at"]:
                    connection.execute(
                        "UPDATE runtime_v3_work_items "
                        "SET archived_at = ?, updated_at = ? "
                        "WHERE work_item_id = ?",
                        (
                            archived_at.isoformat(),
                            archived_at.isoformat(),
                            work_item_id,
                        ),
                    )
                connection.commit()
                return self.get_work_item(work_item_id)
            except Exception:
                connection.rollback()
                raise

    def insert_plan_proposal(self, proposal: PlanProposalRecord) -> PlanProposalRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    "SELECT * FROM runtime_v3_plan_proposals WHERE proposal_id = ?",
                    (proposal.proposal_id,),
                ).fetchone()
                if existing is not None:
                    connection.commit()
                    return self._proposal_from_row(existing)
                connection.execute(
                    """
                    INSERT INTO runtime_v3_plan_proposals
                    (proposal_id, project_id, work_session_id, run_id, action_id,
                     observation_id, proposal_sha256, intent, target_plan_id, title,
                     objective, assessment_focus_json, template_id,
                     coverage_blueprint_refs_json, agent_profile_id,
                     delivery_contract_json, resource_scope_targets_json,
                     metadata_json, status, created_at, expires_at, decided_at,
                     decided_by, created_object_kind, created_object_id,
                     rejection_reason)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proposal.proposal_id,
                        proposal.project_id,
                        proposal.work_session_id,
                        proposal.run_id,
                        proposal.action_id,
                        proposal.observation_id,
                        proposal.proposal_sha256,
                        proposal.intent.value,
                        proposal.target_plan_id,
                        proposal.title,
                        proposal.objective,
                        canonical_json(proposal.assessment_focus),
                        proposal.template_id,
                        canonical_json(proposal.coverage_blueprint_refs),
                        proposal.agent_profile_id,
                        canonical_json(proposal.delivery_contract),
                        canonical_json(proposal.resource_scope_targets),
                        canonical_json(proposal.metadata),
                        proposal.status.value,
                        proposal.created_at.isoformat(),
                        proposal.expires_at.isoformat(),
                        proposal.decided_at.isoformat()
                        if proposal.decided_at
                        else None,
                        proposal.decided_by,
                        proposal.created_object_kind,
                        proposal.created_object_id,
                        proposal.rejection_reason,
                    ),
                )
                connection.commit()
                return proposal
            except Exception:
                connection.rollback()
                raise

    def get_plan_proposal(self, proposal_id: str) -> PlanProposalRecord:
        with self._connection() as connection:
            row = connection.execute(
                "SELECT * FROM runtime_v3_plan_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown plan proposal: {proposal_id}")
        return self._proposal_from_row(row)

    def list_plan_proposals(
        self,
        project_id: str,
        *,
        status: str = "",
    ) -> tuple[PlanProposalRecord, ...]:
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT * FROM runtime_v3_plan_proposals
                WHERE project_id = ? AND (? = '' OR status = ?)
                ORDER BY created_at DESC, proposal_id
                """,
                (project_id, status, status),
            ).fetchall()
        return tuple(self._proposal_from_row(row) for row in rows)

    def count_pending_plan_proposals(
        self,
        project_id: str,
        *,
        work_session_id: str = "",
        run_id: str = "",
    ) -> int:
        with self._connection() as connection:
            clauses = ["project_id = ?", "status = ?"]
            params: list[Any] = [
                project_id,
                PlanProposalStatus.PENDING_CONFIRMATION.value,
            ]
            if run_id:
                clauses.append("run_id = ?")
                params.append(run_id)
            elif work_session_id:
                clauses.append("work_session_id = ?")
                params.append(work_session_id)
            row = connection.execute(
                "SELECT COUNT(*) AS total FROM runtime_v3_plan_proposals "
                "WHERE " + " AND ".join(clauses),
                tuple(params),
            ).fetchone()
        return int(row["total"] or 0) if row is not None else 0

    def mark_expired_plan_proposals(self, now: Any) -> int:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                cursor = connection.execute(
                    """
                    UPDATE runtime_v3_plan_proposals
                    SET status = ?, decided_at = ?
                    WHERE status = ? AND expires_at <= ?
                    """,
                    (
                        PlanProposalStatus.EXPIRED.value,
                        now.isoformat(),
                        PlanProposalStatus.PENDING_CONFIRMATION.value,
                        now.isoformat(),
                    ),
                )
                connection.commit()
                return int(cursor.rowcount or 0)
            except Exception:
                connection.rollback()
                raise

    def mark_plan_proposal_accepted(
        self,
        proposal_id: str,
        *,
        created_object_kind: str,
        created_object_id: str,
        decided_at: Any,
        decided_by: str,
    ) -> PlanProposalRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM runtime_v3_plan_proposals WHERE proposal_id = ?",
                    (proposal_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown plan proposal: {proposal_id}")
                proposal = self._proposal_from_row(row)
                if proposal.status is PlanProposalStatus.ACCEPTED:
                    if (
                        proposal.created_object_kind == created_object_kind
                        and proposal.created_object_id == created_object_id
                    ):
                        connection.commit()
                        return proposal
                    raise ValueError(
                        "proposal was already accepted for another object"
                    )
                if proposal.status is not PlanProposalStatus.PENDING_CONFIRMATION:
                    raise ValueError(
                        "proposal cannot be accepted from status "
                        + proposal.status.value
                    )
                connection.execute(
                    """
                    UPDATE runtime_v3_plan_proposals
                    SET status = ?, decided_at = ?, decided_by = ?,
                        created_object_kind = ?, created_object_id = ?
                    WHERE proposal_id = ?
                    """,
                    (
                        PlanProposalStatus.ACCEPTED.value,
                        decided_at.isoformat(),
                        decided_by,
                        created_object_kind,
                        created_object_id,
                        proposal_id,
                    ),
                )
                connection.commit()
                return self.get_plan_proposal(proposal_id)
            except Exception:
                connection.rollback()
                raise

    def mark_plan_proposal_rejected(
        self,
        proposal_id: str,
        *,
        decided_at: Any,
        decided_by: str,
        reason: str,
    ) -> PlanProposalRecord:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    "SELECT * FROM runtime_v3_plan_proposals WHERE proposal_id = ?",
                    (proposal_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"unknown plan proposal: {proposal_id}")
                proposal = self._proposal_from_row(row)
                if proposal.status is PlanProposalStatus.REJECTED:
                    connection.commit()
                    return proposal
                if proposal.status is not PlanProposalStatus.PENDING_CONFIRMATION:
                    raise ValueError(
                        "proposal cannot be rejected from status "
                        + proposal.status.value
                    )
                connection.execute(
                    """
                    UPDATE runtime_v3_plan_proposals
                    SET status = ?, decided_at = ?, decided_by = ?,
                        rejection_reason = ?
                    WHERE proposal_id = ?
                    """,
                    (
                        PlanProposalStatus.REJECTED.value,
                        decided_at.isoformat(),
                        decided_by,
                        reason[:1000],
                        proposal_id,
                    ),
                )
                connection.commit()
                return self.get_plan_proposal(proposal_id)
            except Exception:
                connection.rollback()
                raise

    def reserve_work_item_launch(
        self,
        work_item_id: str,
        idempotency_key: str,
        created_at: Any,
    ) -> tuple[WorkItemLaunchLink, bool]:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                existing = connection.execute(
                    """
                    SELECT * FROM runtime_v3_work_item_launches
                    WHERE work_item_id = ? AND idempotency_key = ?
                    """,
                    (work_item_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    connection.commit()
                    return self._launch_from_row(existing), True
                connection.execute(
                    """
                    INSERT INTO runtime_v3_work_item_launches
                    (work_item_id, idempotency_key, work_session_id, run_id,
                     operation_id, config_snapshot_id, capability_packs_json,
                     environment_profile, created_at)
                    VALUES (?, ?, '', '', '', '', '[]', '', ?)
                    """,
                    (work_item_id, idempotency_key, created_at.isoformat()),
                )
                connection.commit()
                return (
                    WorkItemLaunchLink(
                        work_item_id=work_item_id,
                        idempotency_key=idempotency_key,
                        work_session_id="",
                        created_at=created_at,
                    ),
                    False,
                )
            except Exception:
                connection.rollback()
                raise

    def complete_work_item_launch(self, link: WorkItemLaunchLink) -> WorkItemLaunchLink:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                row = connection.execute(
                    """
                    SELECT * FROM runtime_v3_work_item_launches
                    WHERE work_item_id = ? AND idempotency_key = ?
                    """,
                    (link.work_item_id, link.idempotency_key),
                ).fetchone()
                if row is None:
                    raise KeyError("work item launch reservation is missing")
                current = self._launch_from_row(row)
                if current.run_id and current.run_id != link.run_id:
                    raise ValueError(
                        "work item launch already completed for another run"
                    )
                connection.execute(
                    """
                    UPDATE runtime_v3_work_item_launches
                    SET work_session_id = ?, run_id = ?, operation_id = ?,
                        config_snapshot_id = ?, capability_packs_json = ?,
                        environment_profile = ?
                    WHERE work_item_id = ? AND idempotency_key = ?
                    """,
                    (
                        link.work_session_id,
                        link.run_id,
                        link.operation_id,
                        link.config_snapshot_id,
                        canonical_json(link.capability_packs),
                        link.environment_profile,
                        link.work_item_id,
                        link.idempotency_key,
                    ),
                )
                connection.commit()
                return link
            except Exception:
                connection.rollback()
                raise

    def release_work_item_launch(
        self,
        work_item_id: str,
        idempotency_key: str,
    ) -> None:
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    DELETE FROM runtime_v3_work_item_launches
                    WHERE work_item_id = ? AND idempotency_key = ? AND run_id = ''
                    """,
                    (work_item_id, idempotency_key),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def get_work_item_launch(
        self,
        work_item_id: str,
        idempotency_key: str,
    ) -> WorkItemLaunchLink | None:
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM runtime_v3_work_item_launches
                WHERE work_item_id = ? AND idempotency_key = ?
                """,
                (work_item_id, idempotency_key),
            ).fetchone()
        return self._launch_from_row(row) if row is not None else None

    def sync_work_item_launch_links(self, runtime_store: Any) -> int:
        links: list[WorkItemLaunchLink] = []
        for row in runtime_store.scan_runs():
            run_id = str(row["run_id"])
            task = runtime_store.task(run_id)
            work_item_id = str(task.metadata.get("work_item_id") or "")
            key = str(
                task.metadata.get("work_item_launch_idempotency_key") or ""
            )
            if not work_item_id or not key:
                continue
            links.append(
                WorkItemLaunchLink(
                    work_item_id=work_item_id,
                    idempotency_key=key,
                    work_session_id=str(
                        task.metadata.get("work_session_id") or ""
                    ),
                    run_id=run_id,
                    operation_id=str(
                        task.metadata.get("sustained_operation_id") or ""
                    ),
                    config_snapshot_id=str(
                        task.metadata.get("config_snapshot_id") or ""
                    ),
                    capability_packs=task.capability_packs,
                    environment_profile=str(
                        task.metadata.get("environment_profile") or ""
                    ),
                    created_at=parse_dt(str(row["created_at"])),
                )
            )
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute("DELETE FROM runtime_v3_work_item_launches")
                for link in links:
                    connection.execute(
                        """
                        INSERT INTO runtime_v3_work_item_launches
                        (work_item_id, idempotency_key, work_session_id, run_id,
                         operation_id, config_snapshot_id, capability_packs_json,
                         environment_profile, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            link.work_item_id,
                            link.idempotency_key,
                            link.work_session_id,
                            link.run_id,
                            link.operation_id,
                            link.config_snapshot_id,
                            canonical_json(link.capability_packs),
                            link.environment_profile,
                            link.created_at.isoformat(),
                        ),
                    )
                connection.commit()
                return len(links)
            except Exception:
                connection.rollback()
                raise
