"""Live runtime policy consumer facade over the product SQLite store."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from .runtime_v3_defaults import (
    RuntimeV3Defaults,
    load_runtime_v3_defaults,
)
from .runtime_v3_runtime_policy_models import (
    AdmissionPolicy,
    NotificationPolicy,
    RuntimePolicyDocument,
    RuntimePolicyRecord,
    RuntimePolicyUpdateRequest,
    RuntimePolicyView,
    TriggerQuotaPolicy,
)
from .runtime_v3_runtime_policy_store import RuntimePolicyRevisionConflict


class RuntimeV3RuntimePolicyService:
    """Single authority for global admission, trigger and notification quotas."""

    def __init__(
        self,
        *,
        product_store: Any,
        defaults_provider: Callable[[], RuntimeV3Defaults] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.product_store = product_store
        self._defaults_provider = defaults_provider or load_runtime_v3_defaults
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._defaults_loaded_at = self._clock()
        self._update_listeners: list[Callable[[], Any]] = []

    def add_update_listener(self, callback: Callable[[], Any]) -> None:
        if callback not in self._update_listeners:
            self._update_listeners.append(callback)

    def default_document(self) -> RuntimePolicyDocument:
        defaults = self._defaults_provider()
        return RuntimePolicyDocument(
            admission=AdmissionPolicy(
                max_active_runs_global=defaults.admission.max_active_runs_global,
                max_active_runs_per_project=(
                    defaults.admission.max_active_runs_per_project
                ),
                max_active_runs_per_session=1,
            ),
            triggers=TriggerQuotaPolicy(
                max_dispatches_per_day_global=(
                    defaults.trigger_quotas.max_dispatches_per_day_global
                ),
                max_active_dispatches_global=(
                    defaults.trigger_quotas.max_active_dispatches_global
                ),
                max_tokens_per_day_global=(
                    defaults.trigger_quotas.max_tokens_per_day_global
                ),
            ),
            notifications=NotificationPolicy(
                enabled=defaults.notifications.enabled,
                retention_limit=defaults.notifications.retention_limit,
            ),
        )

    def current(self) -> RuntimePolicyRecord:
        stored = self.product_store.read_runtime_policy()
        if stored is not None:
            return stored
        return RuntimePolicyRecord(
            document=self.default_document(),
            revision=0,
            source="runtime_defaults",
            updated_at=self._defaults_loaded_at,
            updated_by="runtime_defaults",
        )

    def update(self, request: RuntimePolicyUpdateRequest) -> RuntimePolicyRecord:
        current = self.current()
        if (
            request.expected_revision is not None
            and int(request.expected_revision) != int(current.revision)
        ):
            raise RuntimePolicyRevisionConflict(
                "runtime policy changed; reload before saving"
            )
        document = RuntimePolicyDocument(
            admission=request.admission,
            triggers=request.triggers,
            notifications=request.notifications,
        )
        now = self._clock()
        expected_revision = (
            int(request.expected_revision)
            if request.expected_revision is not None
            else int(current.revision)
        )
        record, _audit = self.product_store.write_runtime_policy(
            document,
            previous=current.document,
            actor_id=request.actor_id,
            reason=request.reason,
            expected_revision=expected_revision,
            now=now,
        )
        readback = self.product_store.read_runtime_policy()
        if readback is None or readback.document != document:
            raise RuntimeError("runtime policy readback did not match saved document")
        for callback in tuple(self._update_listeners):
            try:
                callback()
            except Exception:  # noqa: BLE001 - saved policy remains authoritative
                pass
        return readback

    def admission_limits(self) -> Any:
        from .runtime_v3_admission import AdmissionLimits

        admission = self.current().document.admission
        return AdmissionLimits(
            max_active_runs_global=admission.max_active_runs_global,
            max_active_runs_per_project=admission.max_active_runs_per_project,
            max_active_runs_per_session=1,
        )

    def admission_policy(self) -> AdmissionPolicy:
        return self.current().document.admission

    def trigger_policy(self) -> TriggerQuotaPolicy:
        return self.current().document.triggers

    def notification_policy(self) -> NotificationPolicy:
        return self.current().document.notifications

    def view(self, *, audit_limit: int = 20) -> RuntimePolicyView:
        current = self.current()
        source = current.source
        return RuntimePolicyView(
            policy=current.document,
            revision=current.revision,
            source=current.source,
            updated_at=current.updated_at,
            updated_by=current.updated_by,
            sources={
                "admission": source,
                "triggers": source,
                "notifications": source,
            },
            consumers={
                "admission": "RuntimeV3AdmissionService",
                "triggers": "RuntimeV3TriggerService",
                "notifications": (
                    "RuntimeV3NotificationService + Run terminal observer"
                ),
            },
            apply_modes={
                "admission": "immediate_for_new_run_launches",
                "triggers": "immediate_before_enqueue_and_launch",
                "notifications": "immediate",
            },
            live={},
            audit=self.product_store.list_runtime_policy_audit(
                limit=audit_limit
            ),
        )


__all__ = ["RuntimeV3RuntimePolicyService"]
