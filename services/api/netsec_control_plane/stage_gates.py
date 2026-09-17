"""Stage-gate readings: a checklist an operator can read, not a gate.

This module used to describe itself as "every Stage must satisfy these
requirements before the workflow can promote".  That is no longer true, and it
must not become true again: progression is decided by obligation terminal states
and the evidence standard, and a per-stage count table is exactly the kind of
bookkeeping that made a run look complete while nothing was proven.

What it is now: an operator-facing **reading**.  It evaluates a snapshot against
a checklist and records, per requirement, whether it is met and what is still
missing (``gaps``).  Nothing in the runtime refuses to progress on it -- the
import-graph guard ``tests/guard/test_stage_gates_are_a_reading.py`` keeps the
judgement and completion modules from ever depending on it.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .external_policy import load_stage_gate_requirements


STAGE_GATE_SCHEMA_VERSION = "netsec.stage_gates/1"

StageName = Literal[
    "asset_discovery",
    "web_surface",
    "channel_review",
    "existence_validation",
    "access_validation",
    "l1_service",
    "l2_hypothesis",
    "l3_validation",
    "poc",
    "exploitation",
    "impact",
    "report",
]


class StageGateResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gate_id: str
    engagement_id: str
    stage: StageName
    passed: bool
    requirements: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    blocker: str = Field(default="", max_length=2000)
    #: What is still missing, one entry per unmet requirement.  This is the
    #: reading an operator reads; ``passed``/``blocker`` stay for the existing
    #: console, which shows the same checklist.
    gaps: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class StageGateEvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    stage: StageName
    state: dict[str, Any] = Field(default_factory=dict)


class StageGateListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = STAGE_GATE_SCHEMA_VERSION
    engagement_id: str
    results: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class StageGateStore:
    """Persisted stage gate evaluation history (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/stage-gates.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def record(self, engagement_id: str, request: StageGateEvaluateRequest, result: StageGateResult) -> StageGateResult:
        with self._lock:
            document = self._read()
            rows = list(document.results)
            rows.append(result)
            self._write(document.model_copy(update={"results": tuple(rows[-500:])}))
        return result

    def list(self, engagement_id: str) -> tuple[StageGateResult, ...]:
        return tuple(
            row for row in self._read().results if row.engagement_id == engagement_id
        )

    def latest_for_stage(self, engagement_id: str, stage: StageName) -> StageGateResult | None:
        matches = [
            row
            for row in self._read().results
            if row.engagement_id == engagement_id and row.stage == stage
        ]
        if not matches:
            return None
        return max(matches, key=lambda item: item.evaluated_at)

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(results=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(results=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(results=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def evaluate_stage_gate(stage: StageName, state: dict[str, Any]) -> StageGateResult:
    """Evaluate one stage gate against a state snapshot."""

    requirements: list[dict[str, Any]] = []
    for requirement in _GATE_REQUIREMENTS.get(stage, ()):
        key = (
            requirement.get("key")
            or requirement.get("ratio_numerator")
            or requirement.get("name")
        )
        current = _int_state(state, key or "")
        min_value = requirement.get("min")
        ratio = _ratio_state(
            state,
            requirement.get("ratio_numerator"),
            requirement.get("ratio_denominator"),
            requirement.get("ratio_threshold"),
        )
        if min_value is not None:
            met = current >= min_value
            detail = f"{key}={current} required>={min_value}"
        elif ratio is not None:
            met = ratio["met"]
            detail = ratio["detail"]
        else:
            met = bool(state.get(key or ""))
            detail = f"{key}={state.get(key or '')}"
        requirements.append(
            {
                "name": requirement["name"],
                "key": key,
                "met": met,
                "detail": detail,
            }
        )
    failed = [item for item in requirements if not item["met"]]
    passed = not failed
    gaps = tuple(
        {
            "name": item["name"],
            "key": item["key"],
            "detail": item["detail"],
            "missing": item["key"] or item["name"],
        }
        for item in failed
    )
    blocker = (
        ""
        if passed
        else f"Stage {stage} still missing: " + "; ".join(
            f"{item['name']} ({item['detail']})" for item in failed[:4]
        )
    )
    return StageGateResult(
        gate_id=f"gate_{uuid4().hex[:16]}",
        engagement_id=str(state.get("engagement_id") or ""),
        stage=stage,
        passed=passed,
        requirements=tuple(requirements),
        blocker=blocker[:2000],
        gaps=gaps,
    )


def _int_state(state: dict[str, Any], key: str) -> int:
    try:
        return int(state.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def _ratio_state(
    state: dict[str, Any],
    numerator_key: str | None,
    denominator_key: str | None,
    threshold: float | None,
) -> dict[str, Any] | None:
    if not numerator_key or not denominator_key or threshold is None:
        return None
    numerator = _int_state(state, numerator_key)
    denominator = max(1, _int_state(state, denominator_key))
    ratio = numerator / denominator
    return {
        "met": ratio >= threshold,
        "detail": f"{numerator_key}={numerator}/{denominator_key}={denominator} ratio={ratio:.2f} required>={threshold}",
    }


_GATE_REQUIREMENTS = {
    key: tuple(requirements)
    for key, requirements in load_stage_gate_requirements()["requirements"].items()
}

class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = STAGE_GATE_SCHEMA_VERSION
    results: tuple[StageGateResult, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
