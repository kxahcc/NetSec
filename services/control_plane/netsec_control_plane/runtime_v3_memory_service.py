"""Project-scoped long-term memory visibility and operator deletion."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from netsec_runtime_v3_contracts import MemoryLayer, MemoryRecord

from .runtime_v3_memory_models import (
    ProjectMemoryAuditView,
    ProjectMemoryDeleteResponse,
    ProjectMemoryRecordView,
    ProjectMemoryView,
)


class RuntimeV3MemoryService:
    """Read and retire project memory without exposing another project's rows."""

    def __init__(
        self,
        *,
        memory_port: Any | None,
        memory_enabled: bool,
        product_service: Any,
    ) -> None:
        self.memory_port = memory_port
        self.memory_enabled = bool(memory_enabled and memory_port is not None)
        self.product_service = product_service

    @staticmethod
    def _layers(values: Sequence[MemoryLayer | str]) -> tuple[MemoryLayer, ...]:
        layers: list[MemoryLayer] = []
        for value in values:
            layer = value if isinstance(value, MemoryLayer) else MemoryLayer(str(value))
            if layer is MemoryLayer.GLOBAL_KNOWLEDGE:
                raise ValueError(
                    "global knowledge is managed outside project memory"
                )
            if layer not in layers:
                layers.append(layer)
        return tuple(layers)

    def project_memory(
        self,
        project_id: str,
        *,
        work_session_id: str = "",
        layers: Sequence[MemoryLayer | str] = (),
        include_deleted: bool = False,
        audit_memory_id: str = "",
        limit: int = 200,
        now: datetime | None = None,
    ) -> ProjectMemoryView:
        _project, config = self.product_service.ensure_project(project_id)
        normalized_layers = self._layers(layers)
        session_id = str(work_session_id or "").strip()
        if session_id:
            session = self.product_service.product_store.get_work_session(session_id)
            if session.project_id != project_id:
                raise ValueError("work session does not belong to the project")
        if not self.memory_enabled:
            return ProjectMemoryView(
                project_id=project_id,
                work_session_id=session_id,
                layers=tuple(layer.value for layer in normalized_layers),
                backend_enabled=False,
                backend="disabled",
                policy=config.memory_policy,
                include_deleted=include_deleted,
            )

        at = now or datetime.now(timezone.utc)
        raw_records = self.memory_port.list_project_records(
            project_id=project_id,
            work_session_id=session_id,
            layers=normalized_layers,
            include_deleted=True,
            limit=2048,
            now=at,
        )
        records = [MemoryRecord.model_validate(item) for item in raw_records]
        active_by_id: dict[str, bool] = {}
        for record in records:
            active_by_id[record.memory_id] = bool(
                record.deleted_at is None
                and (record.expires_at is None or record.expires_at > at)
            )
        active_records = [record for record in records if active_by_id[record.memory_id]]
        displayed = records if include_deleted else active_records
        record_ids = set(active_by_id)
        if audit_memory_id:
            audit_rows: tuple[dict[str, Any], ...] = (
                self.memory_port.audit_log(memory_id=audit_memory_id, limit=500)
                if audit_memory_id in record_ids
                else ()
            )
        else:
            audit_rows = tuple(
                row
                for row in self.memory_port.audit_log(limit=2000)
                if str(row.get("memory_id") or "") in record_ids
            )
        return ProjectMemoryView(
            project_id=project_id,
            work_session_id=session_id,
            layers=tuple(layer.value for layer in normalized_layers),
            backend_enabled=True,
            backend="sqlite",
            policy=config.memory_policy,
            include_deleted=include_deleted,
            records=tuple(
                ProjectMemoryRecordView.model_validate(
                    {
                        **record.model_dump(
                            mode="json",
                            exclude={"schema_version"},
                        ),
                        "active": active_by_id[record.memory_id],
                    }
                )
                for record in displayed[: max(0, min(int(limit), 500))]
            ),
            audit=tuple(
                ProjectMemoryAuditView(
                    audit_id=str(row.get("audit_id") or ""),
                    memory_id=str(row.get("memory_id") or ""),
                    layer=str(row.get("layer") or ""),
                    action=str(row.get("action") or ""),
                    actor=str(row.get("actor") or ""),
                    reason=str(row.get("reason") or ""),
                    occurred_at=row.get("occurred_at"),
                )
                for row in audit_rows[:500]
            ),
            total_count=len(records),
            active_count=len(active_records),
            tombstone_count=len(records) - len(active_records),
        )

    def delete_project_memory(
        self,
        project_id: str,
        memory_id: str,
        *,
        actor: str,
        reason: str = "operator_delete",
    ) -> ProjectMemoryDeleteResponse:
        self.product_service.ensure_project(project_id)
        if not self.memory_enabled:
            raise RuntimeError("long-term memory backend is disabled")
        deleted = bool(
            self.memory_port.delete_project_record(
                project_id=project_id,
                memory_id=str(memory_id),
                actor=actor,
                reason=reason,
            )
        )
        return ProjectMemoryDeleteResponse(
            project_id=project_id,
            memory_id=str(memory_id),
            deleted=deleted,
        )


__all__ = ["RuntimeV3MemoryService"]
