"""Learning loop: failure attribution -> skill recommendations.

When the same failure mode (WAF challenge, auth wall, upload filter, ...)
recurs across multiple channels, the platform must not just report it: it
should recommend the skill that addresses it, attach the channel evidence so
the recommendation is auditable (fixing the historical zero-evidence draft
problem), and let operators queue or ignore the recommendation.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


LEARNING_LOOP_SCHEMA_VERSION = "netsec.learning_loop/1"


class LearningRecommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recommendation_id: str
    engagement_id: str
    failure_mode: str
    channel_count: int = 0
    attempt_count: int = 0
    suggested_skill_ids: tuple[str, ...] = Field(default_factory=tuple)
    suggested_action: str = Field(default="", max_length=2000)
    evidence_ref_ids: tuple[str, ...] = Field(default_factory=tuple)
    status: Literal["open", "recommended", "queued", "ignored"] = "open"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class LearningLoopStore:
    """Persisted learning recommendations (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/learning-loop.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def replace_recommendations(
        self,
        engagement_id: str,
        recommendations: tuple[LearningRecommendation, ...],
    ) -> tuple[LearningRecommendation, ...]:
        with self._lock:
            document = self._read()
            kept = tuple(
                row
                for row in document.recommendations
                if row.engagement_id != engagement_id or row.status == "ignored"
            )
            self._write(
                document.model_copy(
                    update={"recommendations": tuple((*kept, *recommendations))[-500:]}
                )
            )
        return recommendations

    def list(self, engagement_id: str) -> tuple[LearningRecommendation, ...]:
        return tuple(
            row for row in self._read().recommendations if row.engagement_id == engagement_id
        )

    def ignore(self, engagement_id: str, recommendation_id: str) -> LearningRecommendation | None:
        return self._set_status(engagement_id, recommendation_id, "ignored")

    def queue(self, engagement_id: str, recommendation_id: str) -> LearningRecommendation | None:
        return self._set_status(engagement_id, recommendation_id, "queued")

    def _set_status(
        self,
        engagement_id: str,
        recommendation_id: str,
        status: Literal["queued", "ignored"],
    ) -> LearningRecommendation | None:
        with self._lock:
            document = self._read()
            rows = list(document.recommendations)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == engagement_id
                    and row.recommendation_id == recommendation_id
                ),
                None,
            )
            if index is None:
                return None
            updated = rows[index].model_copy(
                update={
                    "status": status,
                    "updated_at": datetime.now(timezone.utc),
                }
            )
            rows[index] = updated
            self._write(document.model_copy(update={"recommendations": tuple(rows)}))
            return updated

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(recommendations=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(recommendations=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(recommendations=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


DEFAULT_SKILL_CATALOG: dict[str, tuple[str, ...]] = {
    "waf": ("waf-challenge-handling",),
    "challenge": ("waf-challenge-handling",),
    "captcha": ("captcha-challenge-handling",),
    "auth": ("credential-leak-search", "web-access-control-validation"),
    "login": ("credential-leak-search",),
    "credential": ("credential-leak-search",),
    "upload": ("file-upload-validation",),
    "spa": ("spa-js-surface-mapping",),
    "source": ("exposed-source-and-config-discovery",),
    "config": ("exposed-source-and-config-discovery",),
    "request": ("web-request-crafting",),
    "redirect": ("web-request-crafting",),
}


def build_learning_recommendations(
    channel_entries: tuple[Any, ...],
    *,
    engagement_id: str,
    skill_catalog: dict[str, tuple[str, ...]] | None = None,
    min_channels: int = 2,
) -> tuple[LearningRecommendation, ...]:
    """Aggregate dominant failure modes into auditable skill recommendations."""

    catalog = skill_catalog or DEFAULT_SKILL_CATALOG
    grouped: dict[str, dict[str, Any]] = {}
    for entry in channel_entries:
        mode = str(getattr(entry, "dominant_failure_mode", "") or "").strip()
        if not mode:
            continue
        bucket = grouped.setdefault(mode, {"channels": set(), "attempts": 0, "evidence": set()})
        bucket["channels"].add(str(getattr(entry, "channel_id", "") or ""))
        bucket["attempts"] += len(getattr(entry, "attempts", ()) or ())
        for ref in getattr(entry, "evidence_ref_ids", ()) or ():
            bucket["evidence"].add(str(ref))
    recommendations: list[LearningRecommendation] = []
    for mode, bucket in grouped.items():
        if len(bucket["channels"]) < min_channels:
            continue
        mode_lower = mode.lower()
        skill_ids: tuple[str, ...] = ()
        for keyword, skills in catalog.items():
            if keyword in mode_lower:
                skill_ids = tuple(dict.fromkeys((*skill_ids, *skills)))
        suggestions = tuple(skill_ids)
        recommendations.append(
            LearningRecommendation(
                recommendation_id=f"learn_{uuid4().hex[:16]}",
                engagement_id=engagement_id,
                failure_mode=mode,
                channel_count=len(bucket["channels"]),
                attempt_count=bucket["attempts"],
                suggested_skill_ids=suggestions,
                suggested_action=(
                    f"load/refine skills {', '.join(suggestions)} and retry affected channels with "
                    "the updated playbook" if suggestions else "review failure mode and author a new skill"
                ),
                evidence_ref_ids=tuple(sorted(bucket["evidence"]))[:32],
                status="recommended" if suggestions else "open",
            )
        )
    return tuple(recommendations)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = LEARNING_LOOP_SCHEMA_VERSION
    recommendations: tuple[LearningRecommendation, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
