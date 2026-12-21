"""Bounded project triggers and fair Run launch queue for Runtime V3."""

from __future__ import annotations

import logging
import sqlite3
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from agent.harness.harness_metrics import project_harness_metrics
from netsec_runtime_v3_contracts import RunEventType

from .runtime_v3_admission import AdmissionBlockedError
from .runtime_v3_assessment_errors import (
    AssessmentConflictError,
    AssessmentOperationError,
)
from .runtime_v3_assessment_models import (
    TriggerConditionKind,
    TriggerRuleDefinition,
    WorkItemCreateRequest,
    WorkItemLaunchRequest,
    WorkItemOrigin,
)
from .runtime_v3_trigger_models import (
    ACTIVE_DISPATCH_STATUSES,
    TriggerAuditEvent,
    TriggerDispatchBatchView,
    TriggerDispatchCancelRequest,
    TriggerDispatchConfirmRequest,
    TriggerDispatchCreateRequest,
    TriggerDispatchRecord,
    TriggerDispatchStatus,
    TriggerDispatchView,
    TriggerRuleArchiveRequest,
    TriggerRuleRecord,
    TriggerRuleUpdateRequest,
    TriggerRuleView,
)


logger = logging.getLogger(__name__)
_ALLOWED_STOP_CONDITIONS = frozenset(
    {"", "none", "budget_exhausted", "total_run_limit"}
)
_READ_ONLY_DELIVERY_MODES = frozenset({"report", "trace"})
_BLOCKED_RETRY_SECONDS = 30


class RuntimeV3TriggerService:
    """Persist trigger rules and dispatch standard Runs through admission gates."""

    def __init__(
        self,
        *,
        product_service: Any,
        assessment_service: Any,
        cancel_run: Callable[[str, str], Any] | None = None,
        clock: Callable[[], datetime] | None = None,
        owner_id: str = "",
        lease_ttl_seconds: int = 60,
        max_batch_size: int = 8,
        runtime_policy_service: Any | None = None,
    ) -> None:
        self.product_service = product_service
        self.assessment_service = assessment_service
        self.product_store = product_service.product_store
        self.runtime_store = product_service.runtime_store
        self.cancel_run = cancel_run
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.owner_id = owner_id or f"runtime-v3-trigger-{uuid4().hex}"
        self.lease_ttl_seconds = max(10, int(lease_ttl_seconds))
        self.max_batch_size = max(1, int(max_batch_size))
        self.runtime_policy_service = runtime_policy_service

    def quota_usage(self) -> dict[str, Any]:
        now = self._now()
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        usage = self.product_store.trigger_quota_usage(day_start=day_start)
        policy = (
            self.runtime_policy_service.trigger_policy()
            if self.runtime_policy_service is not None
            else None
        )
        return {
            "day": now.date().isoformat(),
            "dispatches_today": int(usage["dispatches_today"]),
            "active_dispatches": int(usage["active_dispatches"]),
            "tokens_today": self._consumed_tokens_for_run_ids(
                usage["run_ids_today"]
            ),
            "limits": (
                policy.model_dump(mode="json")
                if policy is not None
                else {
                    "max_dispatches_per_day_global": 0,
                    "max_active_dispatches_global": 0,
                    "max_tokens_per_day_global": 0,
                }
            ),
        }

    def list_rules(self, project_id: str) -> tuple[TriggerRuleView, ...]:
        self.product_service.ensure_project(project_id)
        records = self.product_store.list_trigger_rules(project_id)
        return tuple(self._rule_view(record) for record in records)

    def get_rule(self, rule_id: str) -> TriggerRuleView:
        return self._rule_view(self.product_store.get_trigger_rule(rule_id))

    def create_rule(
        self,
        project_id: str,
        definition: TriggerRuleDefinition,
        *,
        actor_id: str = "operator",
    ) -> TriggerRuleView:
        now = self._now()
        if definition.project_id != project_id:
            raise AssessmentOperationError(
                "project_mismatch",
                "trigger rule project_id does not match the request path",
                status_code=400,
            )
        payload = definition.model_dump(mode="python")
        if not payload.get("rule_id"):
            payload["rule_id"] = f"trg-{uuid4().hex}"
        definition = TriggerRuleDefinition(**payload)
        self._validate_definition(project_id, definition)
        record = TriggerRuleRecord(
            definition=definition,
            next_run_at=self._next_run_at(definition, now),
            created_at=now,
            updated_at=now,
            revision=1,
        )
        try:
            self.product_store.insert_trigger_rule(record)
        except sqlite3.IntegrityError as exc:
            raise AssessmentConflictError(
                "trigger_rule_exists",
                "trigger rule id already exists",
            ) from exc
        self._audit(
            project_id=project_id,
            rule_id=record.rule_id,
            event_type="rule_created",
            actor_id=actor_id,
            summary="trigger rule created",
            metadata={"enabled": definition.enabled, "condition": definition.condition_kind.value},
            now=now,
        )
        return self._rule_view(record)

    def update_rule(
        self,
        rule_id: str,
        request: TriggerRuleUpdateRequest,
    ) -> TriggerRuleView:
        now = self._now()
        current = self.product_store.get_trigger_rule(rule_id)
        if current.archived_at is not None:
            raise AssessmentConflictError(
                "trigger_rule_archived",
                "archived trigger rule cannot be updated",
            )
        payload = current.definition.model_dump(mode="python")
        fields = request.model_fields_set
        for field in (
            "enabled",
            "cooldown_seconds",
            "max_runs_per_day",
            "max_total_runs",
            "budget_tokens",
            "requires_confirmation",
            "stop_condition",
            "metadata",
        ):
            if field in fields and getattr(request, field) is not None:
                payload[field] = getattr(request, field)
        condition_changed = "condition_kind" in fields and request.condition_kind is not None
        if condition_changed:
            payload["condition_kind"] = request.condition_kind
            payload["interval_seconds"] = request.interval_seconds
            payload["event_type"] = request.event_type or ""
        else:
            if "interval_seconds" in fields:
                payload["interval_seconds"] = request.interval_seconds
            if "event_type" in fields:
                payload["event_type"] = request.event_type or ""
        try:
            definition = TriggerRuleDefinition(**payload)
        except Exception as exc:  # noqa: BLE001 - pydantic validation
            raise AssessmentOperationError("invalid_trigger_rule", str(exc)) from exc
        self._validate_definition(current.project_id, definition)
        next_run = current.next_run_at
        if not definition.enabled:
            next_run = None
        elif definition.condition_kind is TriggerConditionKind.TIME and (
            condition_changed
            or "interval_seconds" in fields
            or current.next_run_at is None
        ):
            next_run = now + timedelta(seconds=int(definition.interval_seconds or 60))
        updated = current.model_copy(
            update={
                "definition": definition,
                "next_run_at": next_run,
                "updated_at": now,
                "revision": current.revision + 1,
            }
        )
        self.product_store.update_trigger_rule(updated, expected_revision=current.revision)
        self._audit(
            project_id=current.project_id,
            rule_id=rule_id,
            event_type="rule_updated",
            actor_id=request.actor_id,
            summary=request.reason,
            metadata={"enabled": definition.enabled, "condition": definition.condition_kind.value},
            now=now,
        )
        return self._rule_view(updated)

    def archive_rule(
        self,
        rule_id: str,
        request: TriggerRuleArchiveRequest,
    ) -> TriggerRuleView:
        now = self._now()
        current = self.product_store.get_trigger_rule(rule_id)
        if current.archived_at is not None:
            return self._rule_view(current)
        definition = current.definition.model_copy(update={"enabled": False})
        updated = current.model_copy(
            update={
                "definition": definition,
                "archived_at": now,
                "updated_at": now,
                "revision": current.revision + 1,
            }
        )
        self.product_store.update_trigger_rule(updated, expected_revision=current.revision)
        for status in (
            TriggerDispatchStatus.QUEUED,
            TriggerDispatchStatus.BLOCKED,
            TriggerDispatchStatus.LEASED,
        ):
            while True:
                dispatches = self.product_store.list_trigger_dispatches(
                    rule_id=rule_id,
                    status=status.value,
                    limit=500,
                )
                if not dispatches:
                    break
                for dispatch in dispatches:
                    self._cancel_record(
                        dispatch,
                        reason="trigger rule archived",
                        actor_id=request.actor_id,
                        now=now,
                    )
        self._audit(
            project_id=current.project_id,
            rule_id=rule_id,
            event_type="rule_archived",
            actor_id=request.actor_id,
            summary=request.reason,
            now=now,
        )
        return self._rule_view(updated)

    def enqueue_rule(
        self,
        rule_id: str,
        request: TriggerDispatchCreateRequest | None = None,
    ) -> TriggerDispatchView:
        request = request or TriggerDispatchCreateRequest()
        now = self._now()
        record = self.product_store.get_trigger_rule(rule_id)
        if record.archived_at is not None:
            raise AssessmentConflictError(
                "trigger_rule_archived",
                "archived trigger rule cannot be enqueued",
            )
        if not record.definition.enabled:
            raise AssessmentConflictError(
                "trigger_rule_disabled",
                "enable the trigger rule before enqueueing",
            )
        idempotency_key = request.idempotency_key.strip() or f"manual:{uuid4().hex}"
        existing = self.product_store.get_trigger_dispatch_by_idempotency(
            rule_id,
            idempotency_key,
        )
        if existing is not None:
            return self._dispatch_view(existing)
        view = self._enqueue(
            record,
            now=now,
            idempotency_key=idempotency_key,
            scheduled_for=request.scheduled_for or now,
            reason=request.reason,
            actor_id=request.actor_id,
            automatic=False,
            metadata={},
        )
        assert view is not None
        return view

    def confirm_dispatch(
        self,
        dispatch_id: str,
        request: TriggerDispatchConfirmRequest | None = None,
    ) -> TriggerDispatchView:
        request = request or TriggerDispatchConfirmRequest()
        now = self._now()
        record = self.product_store.get_trigger_dispatch(dispatch_id)
        if (
            record.status is not TriggerDispatchStatus.BLOCKED
            or record.error_code != "confirmation_required"
        ):
            raise AssessmentConflictError(
                "dispatch_not_awaiting_confirmation",
                "trigger dispatch is not awaiting confirmation",
            )
        rule = self.product_store.get_trigger_rule(record.rule_id)
        if rule.archived_at is not None:
            raise AssessmentConflictError(
                "trigger_rule_archived",
                "archived trigger rule cannot be confirmed",
            )
        if not rule.definition.enabled:
            raise AssessmentConflictError(
                "trigger_rule_disabled",
                "disabled trigger rule cannot be confirmed",
            )
        updated = record.model_copy(
            update={
                "status": TriggerDispatchStatus.QUEUED,
                "error_code": "",
                "error_message": "",
                "not_before": now,
                "metadata": {**record.metadata, "confirmed_by": request.actor_id},
                "updated_at": now,
                "revision": record.revision + 1,
            }
        )
        self.product_store.update_trigger_dispatch(updated, expected_revision=record.revision)
        latest_rule = self.product_store.get_trigger_rule(record.rule_id)
        self._with_rule_updates(
            latest_rule,
            {"last_enqueued_at": now},
            now=now,
        )
        self._audit(
            project_id=record.project_id,
            rule_id=record.rule_id,
            dispatch_id=dispatch_id,
            event_type="dispatch_confirmed",
            actor_id=request.actor_id,
            summary="operator confirmed trigger dispatch",
            now=now,
        )
        return self._dispatch_view(updated)

    def cancel_dispatch(
        self,
        dispatch_id: str,
        request: TriggerDispatchCancelRequest | None = None,
    ) -> TriggerDispatchView:
        request = request or TriggerDispatchCancelRequest()
        now = self._now()
        record = self.product_store.get_trigger_dispatch(dispatch_id)
        if record.status is TriggerDispatchStatus.CANCELLED:
            return self._dispatch_view(record)
        if record.status in {
            TriggerDispatchStatus.SUCCEEDED,
            TriggerDispatchStatus.FAILED,
            TriggerDispatchStatus.EXPIRED,
        }:
            raise AssessmentConflictError(
                "dispatch_already_terminal",
                "terminal trigger dispatch cannot be cancelled",
            )
        if record.status is TriggerDispatchStatus.RUNNING and record.run_id:
            if self.cancel_run is None:
                raise AssessmentOperationError(
                    "cancel_unavailable",
                    "runtime cancellation service is unavailable",
                    status_code=503,
                )
            try:
                self.cancel_run(record.run_id, request.reason)
            except Exception as exc:  # noqa: BLE001 - surface an honest retryable error
                raise AssessmentOperationError(
                    "cancel_failed",
                    "runtime cancellation request failed",
                    details={"run_id": record.run_id},
                    status_code=503,
                ) from exc
            if self._runtime_status(record.run_id) not in {
                "succeeded",
                "failed",
                "partial",
                "cancelled",
                "missing",
            }:
                metadata = {
                    **record.metadata,
                    "cancel_requested": True,
                    "cancel_requested_by": request.actor_id,
                    "cancel_requested_at": now.isoformat(),
                }
                updated = record.model_copy(
                    update={
                        "metadata": metadata,
                        "updated_at": now,
                        "revision": record.revision + 1,
                    }
                )
                self.product_store.update_trigger_dispatch(
                    updated,
                    expected_revision=record.revision,
                )
                self._audit(
                    project_id=record.project_id,
                    rule_id=record.rule_id,
                    dispatch_id=record.dispatch_id,
                    event_type="dispatch_cancel_requested",
                    actor_id=request.actor_id,
                    summary="run cancellation requested; target lock retained until terminal",
                    metadata={"run_id": record.run_id},
                    now=now,
                )
                return self._dispatch_view(updated)
        return self._dispatch_view(
            self._cancel_record(
                record,
                reason=request.reason,
                actor_id=request.actor_id,
                now=now,
            )
        )

    def list_dispatches(
        self,
        project_id: str,
        *,
        status: str = "",
        rule_id: str = "",
        limit: int = 100,
    ) -> tuple[TriggerDispatchView, ...]:
        self.product_service.ensure_project(project_id)
        rows = self.product_store.list_trigger_dispatches(
            project_id,
            rule_id=rule_id,
            status=status,
            limit=limit,
        )
        return tuple(self._dispatch_view(row) for row in rows)

    def get_dispatch(self, dispatch_id: str) -> TriggerDispatchView:
        return self._dispatch_view(self.product_store.get_trigger_dispatch(dispatch_id))

    def dispatch_batch(
        self,
        *,
        project_id: str = "",
        max_batch: int | None = None,
        now: datetime | None = None,
    ) -> TriggerDispatchBatchView:
        current = now or self._now()
        reconciled = self._reconcile_running_dispatches(
            current,
            project_id=project_id,
        )
        self._enqueue_due_rules(current, project_id=project_id)
        limit = max(1, min(int(max_batch or self.max_batch_size), 32))
        processed_ids: list[str] = []
        launched = 0
        blocked = 0
        for candidate in self._fair_candidates(current, project_id=project_id)[:limit]:
            claimed = self.product_store.claim_trigger_dispatch(
                candidate.dispatch_id,
                owner_id=self.owner_id,
                lease_expires_at=current + timedelta(seconds=self.lease_ttl_seconds),
                now=current,
            )
            if claimed is None:
                continue
            result = self._process_claimed(claimed, now=current)
            processed_ids.append(result.dispatch_id)
            if result.status is TriggerDispatchStatus.RUNNING:
                launched += 1
            elif result.status is TriggerDispatchStatus.BLOCKED:
                blocked += 1
        return TriggerDispatchBatchView(
            generated_at=current,
            reconciled=reconciled,
            processed=len(processed_ids),
            launched=launched,
            blocked=blocked,
            dispatches=tuple(self.get_dispatch(item) for item in processed_ids),
        )

    def _enqueue_due_rules(self, now: datetime, *, project_id: str = "") -> None:
        for record in self.product_store.list_trigger_rules(
            project_id or None,
            include_archived=False,
        ):
            definition = record.definition
            if not definition.enabled:
                continue
            if definition.condition_kind is TriggerConditionKind.TIME:
                if record.next_run_at is None:
                    self._with_rule_updates(
                        record,
                        {
                            "next_run_at": now
                            + timedelta(seconds=int(definition.interval_seconds or 60))
                        },
                        now=now,
                    )
                    continue
                if record.next_run_at > now:
                    continue
                slot = int(record.next_run_at.timestamp())
                self._enqueue(
                    record,
                    now=now,
                    idempotency_key=f"schedule:{record.rule_id}:{slot}",
                    scheduled_for=record.next_run_at,
                    reason="time trigger",
                    actor_id="scheduler",
                    automatic=True,
                    metadata={},
                )
                latest = self.product_store.get_trigger_rule(record.rule_id)
                if latest.definition.enabled:
                    self._with_rule_updates(
                        latest,
                        {
                            "next_run_at": now
                            + timedelta(seconds=int(definition.interval_seconds or 60))
                        },
                        now=now,
                    )
            elif definition.condition_kind is TriggerConditionKind.EVENT:
                event = self._next_matching_event(
                    record.project_id,
                    definition.event_type,
                    record.last_event_at or record.created_at,
                )
                if event is None:
                    continue
                self._enqueue(
                    record,
                    now=now,
                    idempotency_key=f"event:{record.rule_id}:{event.event_id}",
                    scheduled_for=event.occurred_at,
                    reason=f"event trigger: {definition.event_type}",
                    actor_id="scheduler",
                    automatic=True,
                    metadata={
                        "event_id": event.event_id,
                        "event_type": event.event_type.value,
                        "source_run_id": event.run_id,
                    },
                )
                latest = self.product_store.get_trigger_rule(record.rule_id)
                self._with_rule_updates(
                    latest,
                    {"last_event_at": event.occurred_at},
                    now=now,
                )

    def _enqueue(
        self,
        record: TriggerRuleRecord,
        *,
        now: datetime,
        idempotency_key: str,
        scheduled_for: datetime,
        reason: str,
        actor_id: str,
        automatic: bool,
        metadata: dict[str, Any],
    ) -> TriggerDispatchView | None:
        existing = self.product_store.get_trigger_dispatch_by_idempotency(
            record.rule_id,
            idempotency_key,
        )
        if existing is not None:
            return self._dispatch_view(existing)
        gate = self._dispatch_gate(record, now, automatic=automatic)
        if automatic and gate["error_code"] not in {"", "confirmation_required"}:
            error_code = str(gate["error_code"])
            stop_error_code = {
                "budget_exhausted": "budget_exhausted",
                "total_run_limit": "total_limit_exceeded",
            }.get(record.definition.stop_condition, "")
            if (
                stop_error_code
                and stop_error_code == error_code
            ):
                latest = self.product_store.get_trigger_rule(record.rule_id)
                stopped_definition = latest.definition.model_copy(
                    update={"enabled": False}
                )
                self._with_rule_updates(
                    latest,
                    {
                        "definition": stopped_definition,
                        "next_run_at": None,
                    },
                    now=now,
                )
                self._audit(
                    project_id=record.project_id,
                    rule_id=record.rule_id,
                    event_type="rule_stopped",
                    actor_id=actor_id,
                    summary=f"trigger rule stopped: {error_code}",
                    metadata={"stop_condition": error_code},
                    now=now,
                )
                return None
            self._audit(
                project_id=record.project_id,
                rule_id=record.rule_id,
                event_type="rule_skipped",
                actor_id=actor_id,
                summary=error_code,
                metadata={"error_code": error_code},
                now=now,
            )
            return None
        status = TriggerDispatchStatus.QUEUED
        error_code = ""
        error_message = ""
        blocked_scope = ""
        not_before = scheduled_for if scheduled_for > now else now
        if gate["error_code"]:
            status = TriggerDispatchStatus.BLOCKED
            error_code = str(gate["error_code"])
            error_message = str(gate["error_message"])
            blocked_scope = str(gate.get("blocked_scope") or "")
            not_before = gate.get("not_before") or now
        metadata = {
            **metadata,
            "automatic": automatic,
            "rule_revision": record.revision,
        }
        if not automatic:
            metadata["confirmed_by"] = actor_id
        dispatch = TriggerDispatchRecord(
            dispatch_id=f"trgdisp-{uuid4().hex}",
            rule_id=record.rule_id,
            project_id=record.project_id,
            work_item_id=record.definition.work_item_id,
            template_id=record.definition.template_id,
            intent=record.definition.condition_kind,
            reason=reason,
            idempotency_key=idempotency_key,
            status=status,
            blocked_scope=blocked_scope,
            error_code=error_code,
            error_message=error_message,
            scheduled_for=scheduled_for,
            queued_at=now,
            not_before=not_before,
            metadata=metadata,
            created_at=now,
            updated_at=now,
            revision=1,
        )
        try:
            self.product_store.insert_trigger_dispatch(dispatch)
        except sqlite3.IntegrityError:
            existing = self.product_store.get_trigger_dispatch_by_idempotency(
                record.rule_id,
                idempotency_key,
            )
            if existing is None:
                raise
            return self._dispatch_view(existing)
        if status is TriggerDispatchStatus.QUEUED:
            latest = self.product_store.get_trigger_rule(record.rule_id)
            self._with_rule_updates(latest, {"last_enqueued_at": now}, now=now)
        self._audit(
            project_id=record.project_id,
            rule_id=record.rule_id,
            dispatch_id=dispatch.dispatch_id,
            event_type=(
                "dispatch_enqueued"
                if status is TriggerDispatchStatus.QUEUED
                else "dispatch_blocked"
            ),
            actor_id=actor_id,
            summary=reason,
            metadata={"status": status.value, "error_code": error_code},
            now=now,
        )
        return self._dispatch_view(dispatch)

    def _dispatch_gate(
        self,
        record: TriggerRuleRecord,
        now: datetime,
        *,
        automatic: bool,
        confirmed: bool = False,
        check_cooldown: bool = True,
        check_active: bool = False,
        exclude_dispatch_id: str = "",
    ) -> dict[str, Any]:
        definition = record.definition
        if automatic and definition.requires_confirmation and not confirmed:
            return {
                "error_code": "confirmation_required",
                "error_message": "automatic trigger requires operator confirmation",
                "not_before": now,
            }
        day_key = now.date().isoformat()
        run_today = record.run_count_day if record.run_day_key == day_key else 0
        if run_today >= definition.max_runs_per_day:
            return {
                "error_code": "daily_limit_exceeded",
                "error_message": "trigger max_runs_per_day limit reached",
                "not_before": now + timedelta(days=1),
            }
        if record.run_count_total >= definition.max_total_runs:
            return {
                "error_code": "total_limit_exceeded",
                "error_message": "trigger max_total_runs limit reached",
                "not_before": now + timedelta(days=3650),
            }
        if definition.budget_tokens > 0:
            if self._consumed_tokens_for_rule(record.rule_id) >= definition.budget_tokens:
                return {
                    "error_code": "budget_exhausted",
                    "error_message": "trigger token budget is exhausted",
                    "not_before": now + timedelta(days=3650),
                }
        global_gate = self._global_quota_gate(
            now,
            check_active=check_active,
            exclude_dispatch_id=exclude_dispatch_id,
        )
        if global_gate["error_code"]:
            return global_gate
        if check_cooldown and record.last_enqueued_at is not None:
            cooldown_until = record.last_enqueued_at + timedelta(
                seconds=definition.cooldown_seconds
            )
            if cooldown_until > now:
                return {
                    "error_code": "cooldown_active",
                    "error_message": "trigger cooldown is still active",
                    "not_before": cooldown_until,
                }
        return {"error_code": "", "error_message": "", "not_before": now}

    def _process_claimed(
        self,
        dispatch: TriggerDispatchRecord,
        *,
        now: datetime,
    ) -> TriggerDispatchRecord:
        try:
            rule = self.product_store.get_trigger_rule(dispatch.rule_id)
        except KeyError:
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="rule_missing",
                error_message="trigger rule no longer exists",
            )
        if rule.archived_at is not None or not rule.definition.enabled:
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="rule_disabled",
                error_message="trigger rule is disabled or archived",
            )
        gate = self._dispatch_gate(
            rule,
            now,
            automatic=dispatch.metadata.get("automatic") is True,
            confirmed=bool(dispatch.metadata.get("confirmed_by")),
            check_cooldown=False,
            check_active=True,
            exclude_dispatch_id=dispatch.dispatch_id,
        )
        if gate["error_code"]:
            return self._block_claimed(
                dispatch,
                now=now,
                error_code=str(gate["error_code"]),
                error_message=str(gate["error_message"]),
                not_before=gate.get("not_before"),
            )
        try:
            work_item_id = self._resolve_work_item(rule, dispatch)
            item = self.assessment_service.get_work_item(work_item_id).item
        except AssessmentOperationError as exc:
            return self._block_claimed(
                dispatch,
                now=now,
                error_code=exc.code,
                error_message=exc.message,
            )
        except (KeyError, ValueError) as exc:
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="work_item_unavailable",
                error_message=str(exc),
            )
        delivery = item.delivery_contract
        read_only = _is_read_only_delivery(delivery)
        automatic = dispatch.metadata.get("automatic") is True
        if automatic and not read_only:
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="write_capable_automatic_trigger_blocked",
                error_message="automatic triggers only allow report or trace delivery",
            )
        _, config = self.product_service.ensure_project(dispatch.project_id)
        snapshot = self.product_service.admission_service.snapshot(
            project_id=dispatch.project_id,
            environment_profile=delivery.environment_profile if delivery else "",
        )
        if not snapshot.get("can_start"):
            scope = str(snapshot.get("blocked_scope") or "resources")
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="admission_blocked",
                error_message=scope,
                blocked_scope=scope,
            )
        target_keys = self._target_keys_for_item(dispatch.project_id, item, config=config)
        if not read_only and target_keys:
            if not self.product_store.acquire_target_locks(
                project_id=dispatch.project_id,
                dispatch_id=dispatch.dispatch_id,
                run_id="",
                target_keys=target_keys,
                now=now,
                expires_at=now + timedelta(seconds=self.lease_ttl_seconds * 10),
            ):
                return self._block_claimed(
                    dispatch,
                    now=now,
                    error_code="target_locked",
                    error_message="another write-capable run holds the same target",
                )
        current = self.product_store.get_trigger_dispatch(dispatch.dispatch_id)
        if (
            current.status is not TriggerDispatchStatus.LEASED
            or current.revision != dispatch.revision
            or current.lease_owner != self.owner_id
        ):
            self.product_store.release_target_locks(
                dispatch_id=dispatch.dispatch_id
            )
            return current
        try:
            launched = self.assessment_service.launch_work_item(
                work_item_id,
                WorkItemLaunchRequest(
                    idempotency_key=f"trigger:{dispatch.dispatch_id}",
                    reason=dispatch.reason or "trigger dispatch",
                ),
                actor_id="trigger-scheduler",
            )
        except AdmissionBlockedError as exc:
            self.product_store.release_target_locks(dispatch_id=dispatch.dispatch_id)
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="admission_blocked",
                error_message=exc.message,
                blocked_scope=str(exc.details.get("blocked_scope") or "resources"),
            )
        except AssessmentOperationError as exc:
            self.product_store.release_target_locks(dispatch_id=dispatch.dispatch_id)
            return self._block_claimed(
                dispatch,
                now=now,
                error_code=exc.code,
                error_message=exc.message,
                blocked_scope=str(exc.details.get("blocked_scope") or ""),
            )
        except Exception as exc:  # noqa: BLE001 - queue records honest failure
            self.product_store.release_target_locks(dispatch_id=dispatch.dispatch_id)
            logger.exception("trigger dispatch %s failed to launch", dispatch.dispatch_id)
            return self._block_claimed(
                dispatch,
                now=now,
                error_code="launch_failed",
                error_message=str(exc),
            )
        if not read_only and target_keys:
            self.product_store.acquire_target_locks(
                project_id=dispatch.project_id,
                dispatch_id=dispatch.dispatch_id,
                run_id=launched.run_id,
                target_keys=target_keys,
                now=now,
                expires_at=now + timedelta(seconds=self.lease_ttl_seconds * 10),
            )
        metadata = dict(dispatch.metadata)
        if not read_only and target_keys:
            metadata["target_lock_keys"] = list(target_keys)
        updated = dispatch.model_copy(
            update={
                "work_item_id": work_item_id,
                "status": TriggerDispatchStatus.RUNNING,
                "error_code": "",
                "error_message": "",
                "blocked_scope": "",
                "lease_owner": "",
                "lease_expires_at": None,
                "run_id": launched.run_id,
                "work_session_id": launched.work_session_id,
                "config_snapshot_id": launched.config_snapshot_id,
                "operation_id": launched.operation_id,
                "metadata": metadata,
                "updated_at": now,
                "revision": dispatch.revision + 1,
            }
        )
        try:
            self.product_store.update_trigger_dispatch(
                updated,
                expected_revision=dispatch.revision,
            )
        except ValueError:
            current = self.product_store.get_trigger_dispatch(dispatch.dispatch_id)
            if current.status is not TriggerDispatchStatus.CANCELLED:
                raise
            if self.cancel_run is not None:
                try:
                    self.cancel_run(
                        launched.run_id,
                        "trigger dispatch cancelled during launch",
                    )
                except Exception:  # noqa: BLE001 - preserve the cancellation audit
                    logger.exception(
                        "trigger dispatch %s launched a run during cancellation",
                        dispatch.dispatch_id,
                    )
            metadata = {
                **current.metadata,
                "cancel_requested": True,
                "cancel_requested_by": "operator",
                "cancel_requested_during": "launch",
                "late_run_id": launched.run_id,
                "late_work_session_id": launched.work_session_id,
            }
            reconciled = current.model_copy(
                update={
                    "status": TriggerDispatchStatus.RUNNING,
                    "error_code": "",
                    "error_message": "",
                    "blocked_scope": "",
                    "lease_owner": "",
                    "lease_expires_at": None,
                    "run_id": launched.run_id,
                    "work_session_id": launched.work_session_id,
                    "config_snapshot_id": launched.config_snapshot_id,
                    "operation_id": launched.operation_id,
                    "metadata": metadata,
                    "updated_at": now,
                    "revision": current.revision + 1,
                }
            )
            try:
                self.product_store.update_trigger_dispatch(
                    reconciled,
                    expected_revision=current.revision,
                )
            except ValueError:
                logger.exception(
                    "could not attach late run %s to cancelled trigger dispatch %s",
                    launched.run_id,
                    dispatch.dispatch_id,
                )
            self._audit(
                project_id=dispatch.project_id,
                rule_id=dispatch.rule_id,
                dispatch_id=dispatch.dispatch_id,
                event_type="dispatch_cancel_race",
                actor_id=self.owner_id,
                summary="cancelled dispatch attempted launch; cancellation was forwarded",
                metadata={"run_id": launched.run_id},
                now=now,
            )
            self._increment_rule_run(dispatch.rule_id, now)
            return reconciled
        self._increment_rule_run(dispatch.rule_id, now)
        self._audit(
            project_id=dispatch.project_id,
            rule_id=dispatch.rule_id,
            dispatch_id=dispatch.dispatch_id,
            event_type="dispatch_started",
            actor_id=self.owner_id,
            summary="standard Runtime V3 run started",
            metadata={
                "run_id": launched.run_id,
                "work_session_id": launched.work_session_id,
                "operation_id": launched.operation_id,
            },
            now=now,
        )
        return updated

    def _block_claimed(
        self,
        dispatch: TriggerDispatchRecord,
        *,
        now: datetime,
        error_code: str,
        error_message: str,
        blocked_scope: str = "",
        not_before: datetime | None = None,
    ) -> TriggerDispatchRecord:
        updated = dispatch.model_copy(
            update={
                "status": TriggerDispatchStatus.BLOCKED,
                "blocked_scope": blocked_scope,
                "error_code": error_code,
                "error_message": error_message,
                "lease_owner": "",
                "lease_expires_at": None,
                "not_before": not_before or (now + timedelta(seconds=_BLOCKED_RETRY_SECONDS)),
                "updated_at": now,
                "revision": dispatch.revision + 1,
            }
        )
        self.product_store.release_target_locks(dispatch_id=dispatch.dispatch_id)
        self.product_store.update_trigger_dispatch(updated, expected_revision=dispatch.revision)
        self._audit(
            project_id=dispatch.project_id,
            rule_id=dispatch.rule_id,
            dispatch_id=dispatch.dispatch_id,
            event_type="dispatch_blocked",
            actor_id=self.owner_id,
            summary=error_code,
            metadata={"error_code": error_code, "blocked_scope": blocked_scope},
            now=now,
        )
        return updated

    def _reconcile_running_dispatches(
        self,
        now: datetime,
        *,
        project_id: str = "",
    ) -> int:
        reconciled = 0
        for dispatch in self.product_store.list_trigger_dispatches(
            project_id or None,
            status=TriggerDispatchStatus.RUNNING.value,
            limit=500,
        ):
            if not dispatch.run_id:
                continue
            try:
                row = self.runtime_store.run_row(dispatch.run_id)
            except Exception:  # noqa: BLE001 - missing run is terminal evidence
                status = "failed"
                reason = "run_missing"
            else:
                status = str(row.get("status") or "")
                reason = str(row.get("terminal_reason") or "")
            if status not in {"succeeded", "failed", "partial", "cancelled"}:
                self._renew_running_target_locks(dispatch, now)
                continue
            mapped = (
                TriggerDispatchStatus.SUCCEEDED
                if status == "succeeded"
                else TriggerDispatchStatus.CANCELLED
                if status == "cancelled"
                else TriggerDispatchStatus.FAILED
            )
            updated = dispatch.model_copy(
                update={
                    "status": mapped,
                    "error_code": "run_partial" if status == "partial" else "",
                    "error_message": reason,
                    "updated_at": now,
                    "revision": dispatch.revision + 1,
                }
            )
            self.product_store.release_target_locks(
                dispatch_id=dispatch.dispatch_id,
                run_id=dispatch.run_id,
            )
            self.product_store.update_trigger_dispatch(updated, expected_revision=dispatch.revision)
            self._audit(
                project_id=dispatch.project_id,
                rule_id=dispatch.rule_id,
                dispatch_id=dispatch.dispatch_id,
                event_type="dispatch_finished",
                actor_id=self.owner_id,
                summary=status,
                metadata={"run_status": status, "reason": reason},
                now=now,
            )
            reconciled += 1
        # Renew live write locks before releasing stale leases so a healthy
        # long-running dispatch never loses its target to an expiry sweep.
        self.product_store.release_expired_target_locks(
            now,
            project_id=project_id,
        )
        return reconciled

    def _target_keys_for_item(
        self,
        project_id: str,
        item: Any,
        *,
        config: Any | None = None,
    ) -> tuple[str, ...]:
        raw_targets = tuple(item.resource_scope_targets or ())
        if not raw_targets:
            if config is None:
                project = self.product_store.get_project(project_id)
                raw_targets = tuple(project.scope_snapshot.allowed_roots)
            else:
                raw_targets = tuple(config.scope_snapshot.allowed_roots)
        normalized: set[str] = set()
        for value in raw_targets:
            key = _normalize_target_key(str(value))
            if key:
                normalized.add(key)
        return tuple(sorted(normalized))

    def _running_target_keys(
        self,
        dispatch: TriggerDispatchRecord,
    ) -> tuple[str, ...]:
        stored = dispatch.metadata.get("target_lock_keys")
        if isinstance(stored, list):
            normalized = {
                _normalize_target_key(str(value))
                for value in stored
                if str(value).strip()
            }
            normalized.discard("")
            return tuple(sorted(normalized))
        if not dispatch.work_item_id:
            return ()
        try:
            item = self.assessment_service.get_work_item(
                dispatch.work_item_id
            ).item
        except Exception:  # noqa: BLE001 - retain expiry as the safety bound
            logger.warning(
                "could not derive target lock keys for running trigger dispatch %s",
                dispatch.dispatch_id,
                exc_info=True,
            )
            return ()
        if _is_read_only_delivery(item.delivery_contract):
            return ()
        try:
            return self._target_keys_for_item(dispatch.project_id, item)
        except Exception:  # noqa: BLE001 - retain expiry as the safety bound
            logger.warning(
                "could not derive project target lock keys for running trigger dispatch %s",
                dispatch.dispatch_id,
                exc_info=True,
            )
            return ()

    def _renew_running_target_locks(
        self,
        dispatch: TriggerDispatchRecord,
        now: datetime,
    ) -> None:
        target_keys = self._running_target_keys(dispatch)
        if not target_keys:
            return
        renewed = self.product_store.acquire_target_locks(
            project_id=dispatch.project_id,
            dispatch_id=dispatch.dispatch_id,
            run_id=dispatch.run_id,
            target_keys=target_keys,
            now=now,
            expires_at=now + timedelta(seconds=self.lease_ttl_seconds * 10),
        )
        if not renewed:
            logger.warning(
                "target lock renewal lost ownership for running trigger dispatch %s",
                dispatch.dispatch_id,
            )

    def _resolve_work_item(
        self,
        rule: TriggerRuleRecord,
        dispatch: TriggerDispatchRecord,
    ) -> str:
        if rule.definition.work_item_id:
            item = self.assessment_service.get_work_item(
                rule.definition.work_item_id
            ).item
            if item.project_id != rule.project_id:
                raise ValueError("work item does not belong to trigger project")
            if item.archived_at is not None:
                raise ValueError("work item is archived")
            return item.work_item_id
        if dispatch.work_item_id:
            return dispatch.work_item_id
        template = next(
            (
                item
                for item in self.assessment_service.assessment_templates(rule.project_id)
                if item.template_id == rule.definition.template_id
            ),
            None,
        )
        if template is None:
            raise KeyError("trigger template no longer exists")
        if template.availability != "ready":
            raise ValueError("trigger template is not ready")
        metadata = rule.definition.metadata
        title = str(metadata.get("work_item_title") or "").strip()
        if not title:
            raise ValueError("template trigger requires metadata.work_item_title")
        work_item_id = f"wi-trigger-{dispatch.dispatch_id}"
        try:
            return self.assessment_service.get_work_item(work_item_id).item.work_item_id
        except KeyError:
            pass
        created = self.assessment_service.create_work_item(
            rule.project_id,
            WorkItemCreateRequest(
                work_item_id=work_item_id,
                plan_id=str(metadata.get("plan_id") or ""),
                title=title,
                objective=str(metadata.get("work_item_objective") or title),
                assessment_focus=template.default_assessment_focus,
                coverage_blueprint_refs=template.coverage_blueprint_refs,
                origin=WorkItemOrigin.TRIGGER,
                agent_profile_id=(
                    template.suggested_agent_profile_ids[0]
                    if template.suggested_agent_profile_ids
                    else ""
                ),
                delivery_contract=template.default_delivery_contract,
                max_steps=int(metadata.get("max_steps") or 96),
                metadata={
                    "trigger_rule_id": rule.rule_id,
                    "trigger_dispatch_id": dispatch.dispatch_id,
                },
            ),
            actor_id="trigger-scheduler",
            allow_trigger_origin=True,
        )
        return created.item.work_item_id

    def _validate_definition(
        self,
        project_id: str,
        definition: TriggerRuleDefinition,
    ) -> None:
        self.product_service.ensure_project(project_id)
        if definition.stop_condition not in _ALLOWED_STOP_CONDITIONS:
            raise ValueError(
                "trigger stop_condition must be empty, budget_exhausted or total_run_limit"
            )
        if definition.condition_kind is TriggerConditionKind.EVENT:
            try:
                RunEventType(definition.event_type)
            except ValueError as exc:
                raise ValueError(
                    "event trigger requires a registered RunEventType value"
                ) from exc
        delivery = None
        if definition.work_item_id:
            item = self.assessment_service.get_work_item(
                definition.work_item_id
            ).item
            if item.project_id != project_id:
                raise ValueError("trigger work item belongs to another project")
            if item.archived_at is not None:
                raise AssessmentConflictError(
                    "work_item_archived",
                    "archived work item cannot be triggered",
                )
            delivery = item.delivery_contract
        elif definition.template_id:
            template = next(
                (
                    item
                    for item in self.assessment_service.assessment_templates(project_id)
                    if item.template_id == definition.template_id
                ),
                None,
            )
            if template is None:
                raise ValueError("unknown assessment template")
            if definition.enabled and template.availability != "ready":
                raise ValueError("trigger template is not ready")
            if not str(definition.metadata.get("work_item_title") or "").strip():
                raise ValueError("template trigger requires metadata.work_item_title")
            delivery = template.default_delivery_contract
        if (
            definition.enabled
            and definition.condition_kind is not TriggerConditionKind.MANUAL
            and not _is_read_only_delivery(delivery)
        ):
            raise ValueError("automatic trigger rules require report or trace delivery")

    def _fair_candidates(
        self,
        now: datetime,
        *,
        project_id: str = "",
    ) -> list[TriggerDispatchRecord]:
        rows = self.product_store.list_dispatchable_trigger_dispatches(now, limit=500)
        groups: dict[str, list[TriggerDispatchRecord]] = defaultdict(list)
        for row in rows:
            if project_id and row.project_id != project_id:
                continue
            groups[row.project_id].append(row)
        for values in groups.values():
            values.sort(key=lambda item: (item.queued_at, item.dispatch_id))
        projects = sorted(groups, key=lambda key: (groups[key][0].queued_at, key))
        ordered: list[TriggerDispatchRecord] = []
        index = 0
        while True:
            added = False
            for key in projects:
                values = groups[key]
                if index < len(values):
                    ordered.append(values[index])
                    added = True
            if not added:
                break
            index += 1
        return ordered

    def _next_matching_event(
        self,
        project_id: str,
        event_type: str,
        after: datetime,
    ) -> Any | None:
        earliest = None
        # Product run links are the project-scoped index maintained by the
        # control plane.  Reading only this project's recent links keeps the
        # event-trigger tick bounded instead of scanning every Run globally.
        for link in self.product_store.list_project_run_links(project_id)[:500]:
            run_id = link.run_id
            if not run_id or link.project_id != project_id:
                continue
            try:
                events = self.runtime_store.events(run_id)
            except Exception:  # noqa: BLE001 - skip corrupt rows
                continue
            for event in events:
                occurred = event.occurred_at
                if isinstance(occurred, str):
                    occurred = datetime.fromisoformat(occurred)
                if occurred.tzinfo is None:
                    occurred = occurred.replace(tzinfo=timezone.utc)
                if event.event_type.value != event_type or occurred <= after:
                    continue
                if earliest is None or (occurred, event.event_id) < (
                    earliest.occurred_at,
                    earliest.event_id,
                ):
                    earliest = event
        return earliest

    def _consumed_tokens_for_rule(self, rule_id: str) -> int:
        return self._consumed_tokens_for_run_ids(
            self.product_store.list_trigger_run_ids(rule_id)
        )

    def _consumed_tokens_for_run_ids(self, run_ids: tuple[str, ...]) -> int:
        total = 0
        for run_id in run_ids:
            try:
                task = self.runtime_store.task(run_id)
                events = self.runtime_store.events(run_id)
                report = project_harness_metrics(events, task)
            except Exception:  # noqa: BLE001 - count known usage only
                continue
            total += (
                int(report.model_usage.prompt_tokens)
                + int(report.model_usage.completion_tokens)
            )
        return total

    def _global_quota_gate(
        self,
        now: datetime,
        *,
        check_active: bool,
        exclude_dispatch_id: str,
    ) -> dict[str, Any]:
        if self.runtime_policy_service is None:
            return {"error_code": "", "error_message": "", "not_before": now}
        policy = self.runtime_policy_service.trigger_policy()
        if not any(
            value > 0
            for value in (
                policy.max_dispatches_per_day_global,
                policy.max_active_dispatches_global,
                policy.max_tokens_per_day_global,
            )
        ):
            return {"error_code": "", "error_message": "", "not_before": now}
        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        usage = self.product_store.trigger_quota_usage(
            day_start=day_start,
            exclude_dispatch_id=exclude_dispatch_id,
        )
        if (
            check_active
            and policy.max_active_dispatches_global > 0
            and int(usage["active_dispatches"])
            >= policy.max_active_dispatches_global
        ):
            return {
                "error_code": "global_active_limit_exceeded",
                "error_message": "global active trigger dispatch limit reached",
                "not_before": now + timedelta(seconds=_BLOCKED_RETRY_SECONDS),
            }
        if (
            policy.max_dispatches_per_day_global > 0
            and int(usage["dispatches_today"])
            >= policy.max_dispatches_per_day_global
        ):
            return {
                "error_code": "global_daily_limit_exceeded",
                "error_message": "global trigger daily dispatch quota reached",
                "not_before": now + timedelta(days=1),
            }
        if policy.max_tokens_per_day_global > 0:
            tokens = self._consumed_tokens_for_run_ids(usage["run_ids_today"])
            if tokens >= policy.max_tokens_per_day_global:
                return {
                    "error_code": "global_token_budget_exhausted",
                    "error_message": "global trigger daily token quota reached",
                    "not_before": now + timedelta(days=1),
                }
        return {"error_code": "", "error_message": "", "not_before": now}

    def _increment_rule_run(self, rule_id: str, now: datetime) -> None:
        for _ in range(4):
            current = self.product_store.get_trigger_rule(rule_id)
            day_key = now.date().isoformat()
            run_today = (
                current.run_count_day if current.run_day_key == day_key else 0
            ) + 1
            updated = current.model_copy(
                update={
                    "run_count_total": current.run_count_total + 1,
                    "run_count_day": run_today,
                    "run_day_key": day_key,
                    "updated_at": now,
                    "revision": current.revision + 1,
                }
            )
            try:
                self.product_store.update_trigger_rule(
                    updated,
                    expected_revision=current.revision,
                )
                return
            except ValueError:
                continue
        raise AssessmentConflictError(
            "trigger_rule_revision_conflict",
            "could not update trigger rule counters",
        )

    def _with_rule_updates(
        self,
        current: TriggerRuleRecord,
        updates: dict[str, Any],
        *,
        now: datetime,
    ) -> TriggerRuleRecord:
        for _ in range(4):
            updated = current.model_copy(
                update={
                    **updates,
                    "updated_at": now,
                    "revision": current.revision + 1,
                }
            )
            try:
                self.product_store.update_trigger_rule(
                    updated,
                    expected_revision=current.revision,
                )
                return updated
            except ValueError:
                current = self.product_store.get_trigger_rule(current.rule_id)
        raise AssessmentConflictError(
            "trigger_rule_revision_conflict",
            "could not update trigger rule",
        )

    def _cancel_record(
        self,
        record: TriggerDispatchRecord,
        *,
        reason: str,
        actor_id: str,
        now: datetime,
    ) -> TriggerDispatchRecord:
        updated = record.model_copy(
            update={
                "status": TriggerDispatchStatus.CANCELLED,
                "error_code": "cancelled",
                "error_message": reason,
                "lease_owner": "",
                "lease_expires_at": None,
                "updated_at": now,
                "revision": record.revision + 1,
            }
        )
        self.product_store.release_target_locks(
            dispatch_id=record.dispatch_id,
            run_id=record.run_id,
        )
        self.product_store.update_trigger_dispatch(
            updated,
            expected_revision=record.revision,
        )
        self._audit(
            project_id=record.project_id,
            rule_id=record.rule_id,
            dispatch_id=record.dispatch_id,
            event_type="dispatch_cancelled",
            actor_id=actor_id,
            summary=reason,
            now=now,
        )
        return updated

    def _rule_view(self, record: TriggerRuleRecord) -> TriggerRuleView:
        active = self.product_store.count_trigger_dispatches(
            record.rule_id,
            statuses=tuple(item.value for item in ACTIVE_DISPATCH_STATUSES),
        )
        queued = self.product_store.count_trigger_dispatches(
            record.rule_id,
            statuses=tuple(
                item.value
                for item in ACTIVE_DISPATCH_STATUSES
                if item
                not in {
                    TriggerDispatchStatus.RUNNING,
                    TriggerDispatchStatus.LEASED,
                }
            ),
        )
        today = self._now().date().isoformat()
        return TriggerRuleView(
            rule=record.definition,
            next_run_at=record.next_run_at,
            last_enqueued_at=record.last_enqueued_at,
            run_count_total=record.run_count_total,
            run_count_today=(
                record.run_count_day if record.run_day_key == today else 0
            ),
            archived_at=record.archived_at,
            active_dispatch_count=active,
            queued_dispatch_count=queued,
            revision=record.revision,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )

    def _dispatch_view(self, record: TriggerDispatchRecord) -> TriggerDispatchView:
        return TriggerDispatchView(
            dispatch=record,
            audit=self.product_store.list_trigger_audit(
                dispatch_id=record.dispatch_id,
                limit=20,
            ),
        )

    def _audit(
        self,
        *,
        project_id: str,
        event_type: str,
        actor_id: str,
        summary: str,
        rule_id: str = "",
        dispatch_id: str = "",
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> TriggerAuditEvent:
        event = TriggerAuditEvent(
            event_id=f"trgaud-{uuid4().hex}",
            rule_id=rule_id,
            dispatch_id=dispatch_id,
            project_id=project_id,
            event_type=event_type,
            actor_id=actor_id,
            summary=summary,
            metadata=dict(metadata or {}),
            created_at=now or self._now(),
        )
        return self.product_store.insert_trigger_audit(event)

    def _next_run_at(
        self,
        definition: TriggerRuleDefinition,
        now: datetime,
    ) -> datetime | None:
        if (
            definition.enabled
            and definition.condition_kind is TriggerConditionKind.TIME
        ):
            return now + timedelta(seconds=int(definition.interval_seconds or 60))
        return None

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value

    def _runtime_status(self, run_id: str) -> str:
        try:
            row = self.runtime_store.run_row(run_id)
        except Exception:  # noqa: BLE001 - missing run is terminal evidence
            return "missing"
        value = row.get("status") if hasattr(row, "get") else ""
        if hasattr(value, "value"):
            value = value.value
        return str(value or "").lower()


def _is_read_only_delivery(contract: Any | None) -> bool:
    if contract is None:
        return True
    return (
        str(getattr(contract, "verification_mode", "") or "")
        in _READ_ONLY_DELIVERY_MODES
    )


def _normalize_target_key(value: str) -> str:
    raw = str(value or "").strip().casefold()
    if not raw:
        return ""
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0]
    return raw.rstrip(".")


__all__ = ["RuntimeV3TriggerService"]
