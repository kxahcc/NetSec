"""SPA surface snapshots (routes / API calls / DOM features).

Traditional crawlers miss JavaScript-driven surfaces.  After a browser
interaction, the Agent can record a SPA snapshot: routes visited, API calls
observed, DOM features and JS evaluation results.  These snapshots feed the
spa-js-surface-mapping skill and the channel journal so JS-only endpoints are
never skipped.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


SPA_SNAPSHOT_SCHEMA_VERSION = "netsec.spa_snapshot/1"


class SpaSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    snapshot_id: str
    engagement_id: str
    target: str = Field(default="", max_length=2048)
    title: str = Field(default="", max_length=500)
    final_url: str = Field(default="", max_length=2048)
    routes: tuple[str, ...] = Field(default_factory=tuple)
    api_calls: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    dom_features: tuple[str, ...] = Field(default_factory=tuple)
    js_evaluations: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    source: str = "browser_verify"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SpaSnapshotCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    target: str = Field(min_length=1, max_length=2048)
    title: str = Field(default="", max_length=500)
    final_url: str = Field(default="", max_length=2048)
    routes: tuple[str, ...] = Field(default_factory=tuple)
    api_calls: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    dom_features: tuple[str, ...] = Field(default_factory=tuple)
    js_evaluations: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    source: str = "browser_verify"


class SpaSnapshotListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SPA_SNAPSHOT_SCHEMA_VERSION
    engagement_id: str
    snapshots: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class SpaSnapshotStore:
    """Persisted SPA snapshots (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/spa-snapshots.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def create(self, engagement_id: str, request: SpaSnapshotCreateRequest) -> SpaSnapshot:
        record = SpaSnapshot(
            snapshot_id=f"spa_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            target=request.target.strip(),
            title=request.title.strip(),
            final_url=request.final_url.strip(),
            routes=tuple(request.routes),
            api_calls=tuple(request.api_calls),
            dom_features=tuple(request.dom_features),
            js_evaluations=tuple(request.js_evaluations),
            source=request.source,
        )
        with self._lock:
            document = self._read()
            rows = list(document.snapshots)
            rows.append(record)
            self._write(document.model_copy(update={"snapshots": tuple(rows[-500:])}))
        return record

    def list(self, engagement_id: str) -> tuple[SpaSnapshot, ...]:
        return tuple(
            row
            for row in self._read().snapshots
            if row.engagement_id == engagement_id
        )

    def get(self, engagement_id: str, snapshot_id: str) -> SpaSnapshot | None:
        return next(
            (
                row
                for row in self._read().snapshots
                if row.engagement_id == engagement_id and row.snapshot_id == snapshot_id
            ),
            None,
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(snapshots=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(snapshots=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(snapshots=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        for attempt in (1, 2, 3):
            try:
                temporary.replace(self.path)
                return
            except PermissionError:
                if attempt == 3:
                    raise
                import time

                time.sleep(0.05)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SPA_SNAPSHOT_SCHEMA_VERSION
    snapshots: tuple[SpaSnapshot, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
