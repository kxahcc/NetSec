"""SQLite row codecs for Runtime V3 WorkSession records."""

from __future__ import annotations

import sqlite3
from typing import Any, Mapping

from .runtime_v3_product_store_helpers import json_load, parse_dt
from .runtime_v3_product_utils import canonical_json
from .runtime_v3_work_session_execution_models import WorkSessionExecutionDefaults
from .runtime_v3_work_session_models import (
    WorkSessionDeliveryContract,
    WorkSessionKind,
    WorkSessionRecord,
    WorkSessionRunLink,
    WorkSessionStatus,
    WorkSessionVersion,
)


def execution_defaults_from_row(row: Mapping[str, Any]) -> WorkSessionExecutionDefaults:
    raw = (
        str(row["execution_defaults_json"] or "{}")
        if "execution_defaults_json" in row.keys()
        else "{}"
    )
    return WorkSessionExecutionDefaults.model_validate(json_load(raw, {}) or {})


def session_from_row(row: Mapping[str, Any]) -> WorkSessionRecord:
    raw_contract = json_load(str(row["delivery_contract_json"]), None)
    contract = (
        WorkSessionDeliveryContract.model_validate(raw_contract)
        if raw_contract is not None
        else None
    )
    return WorkSessionRecord(
        work_session_id=str(row["work_session_id"]),
        project_id=str(row["project_id"] or ""),
        kind=WorkSessionKind(str(row["kind"])),
        title=str(row["title"]),
        status=WorkSessionStatus(str(row["status"])),
        current_version=int(row["current_version"]),
        objective=str(row["objective"] or ""),
        delivery_contract=contract,
        metadata=dict(json_load(str(row["metadata_json"]), {}) or {}),
        execution_defaults=execution_defaults_from_row(row),
        created_by=str(row["created_by"]),
        created_at=parse_dt(str(row["created_at"])),
        updated_at=parse_dt(str(row["updated_at"])),
    )


def version_from_row(row: Mapping[str, Any]) -> WorkSessionVersion:
    raw_contract = json_load(str(row["delivery_contract_json"]), None)
    contract = (
        WorkSessionDeliveryContract.model_validate(raw_contract)
        if raw_contract is not None
        else None
    )
    return WorkSessionVersion(
        version=int(row["version"]),
        title=str(row["title"]),
        objective=str(row["objective"] or ""),
        delivery_contract=contract,
        metadata=dict(json_load(str(row["metadata_json"]), {}) or {}),
        execution_defaults=execution_defaults_from_row(row),
        created_by=str(row["created_by"]),
        created_at=parse_dt(str(row["created_at"])),
        config_snapshot_id=str(row["config_snapshot_id"] or ""),
    )


def link_from_row(row: Mapping[str, Any]) -> WorkSessionRunLink:
    return WorkSessionRunLink(
        work_session_id=str(row["work_session_id"]),
        run_id=str(row["run_id"]),
        project_id=str(row["project_id"]),
        source_kind=str(row["source_kind"]),
        work_session_version=int(row["work_session_version"]),
        config_snapshot_id=str(row["config_snapshot_id"] or ""),
        created_at=parse_dt(str(row["created_at"])),
    )


def insert_work_session_version(
    connection: sqlite3.Connection,
    work_session_id: str,
    version: WorkSessionVersion,
) -> None:
    connection.execute(
        """
        INSERT INTO runtime_v3_work_session_versions
        (work_session_id, version, title, objective,
         delivery_contract_json, metadata_json, execution_defaults_json, created_by,
         created_at, config_snapshot_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            work_session_id,
            version.version,
            version.title,
            version.objective,
            canonical_json(version.delivery_contract),
            canonical_json(version.metadata),
            canonical_json(version.execution_defaults),
            version.created_by,
            version.created_at.isoformat(),
            version.config_snapshot_id,
        ),
    )


__all__ = [
    "insert_work_session_version",
    "link_from_row",
    "session_from_row",
    "version_from_row",
]
