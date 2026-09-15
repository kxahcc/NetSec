"""Applicability judging: which classes a unit can *actually* carry.

Decision (review 03, 2026-09-15): the platform owns the **framework**, the model
owns the **content**.  A location->class table may exist only as a *floor* (a
safety net so nothing silently disappears); the judgement "this input can carry
this class here" belongs to the model, and must be recorded so it can be audited,
narrowed and extended.

This module defines that record and the readings derived from it:

* an ``ApplicabilityRecord`` per unit key ``(endpoint, method, location, name)``
  -- the same identity the coverage figures and the ledger use;
* floor units the model never reviewed become ``not_attempted`` with
  ``missing=["applicability_unreviewed"]``: invisible coverage is not allowed;
* the model may **extend** (add classes/units) or **narrow** (drop a floor
  class), but narrowing without a stated observation ("no echo", "no sink",
  "same response authenticated") counts as *not reviewed*;
* readings: ``model_authored_unit_count`` / ``model_authored_unit_ratio`` /
  ``narrowed_with_reason_ratio`` / ``zero_model_units_run``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

APPLICABILITY_SCHEMA_VERSION = "netsec.applicability/1"

DECIDED_BY_MODEL = "model"
DECIDED_BY_FLOOR = "floor"

MISSING_APPLICABILITY_UNREVIEWED = "applicability_unreviewed"
MISSING_NARROWING_REASON = "narrowing_reason"

#: Narrowing reasons must reference an observed fact, not a feeling.  Free text
#: is allowed, but it has to be non-empty *and* mention one of these observation
#: shapes (case-insensitive) to count as justified.
_OBSERVATION_REASON_HINTS = (
    "no echo",
    "not reflected",
    "not printed",
    "no sink",
    "no output",
    "same response",
    "identical",
    "static",
    "typed",
    "numeric only",
    "no parameter",
    "unreachable",
    "authenticated only",
    "not reachable",
)

UnitKey = tuple[str, str, str, str]


def unit_key_of(row: Mapping[str, Any]) -> UnitKey:
    return (
        str(row.get("endpoint") or ""),
        str(row.get("method") or "GET").upper(),
        str(row.get("location") or "").strip().lower(),
        str(row.get("name") or ""),
    )


@dataclass(frozen=True)
class ApplicabilityRecord:
    """One unit's class judgement, with its basis and provenance."""

    unit_key: UnitKey
    classes: tuple[str, ...] = ()
    basis: tuple[str, ...] = ()
    decided_by: str = DECIDED_BY_FLOOR
    narrowed: tuple[str, ...] = ()
    reason: str = ""
    missing: tuple[str, ...] = field(default_factory=tuple)

    @property
    def reviewed(self) -> bool:
        return self.decided_by == DECIDED_BY_MODEL

    @property
    def narrowing_justified(self) -> bool:
        if not self.narrowed:
            return True
        text = self.reason.strip().lower()
        if not text:
            return False
        return any(hint in text for hint in _OBSERVATION_REASON_HINTS)

    def to_payload(self) -> dict[str, Any]:
        endpoint, method, location, name = self.unit_key
        return {
            "endpoint": endpoint,
            "method": method,
            "location": location,
            "name": name,
            "classes": list(self.classes),
            "basis": list(self.basis),
            "decided_by": self.decided_by,
            "narrowed": list(self.narrowed),
            "reason": self.reason,
            "missing": list(self.missing),
        }


def record_from_item(item: Mapping[str, Any]) -> ApplicabilityRecord | None:
    """Build a record from a model-emitted applicability item."""

    key = unit_key_of(item)
    if not all((key[0], key[3])):
        return None
    classes = tuple(
        str(value).strip().lower().replace("-", "_")
        for value in (item.get("classes") or item.get("class") or ())
        if str(value).strip()
    )
    basis = tuple(str(value).strip() for value in (item.get("basis") or ()) if str(value).strip())
    narrowed = tuple(
        str(value).strip().lower().replace("-", "_")
        for value in (item.get("narrowed") or item.get("narrowed_classes") or ())
        if str(value).strip()
    )
    reason = str(item.get("reason") or "").strip()
    decided_by = str(item.get("decided_by") or DECIDED_BY_MODEL).strip().lower()
    decided_by = DECIDED_BY_MODEL if decided_by == "model" else DECIDED_BY_FLOOR
    missing: list[str] = []
    if narrowed and not reason:
        missing.append(MISSING_NARROWING_REASON)
    record = ApplicabilityRecord(
        unit_key=key,
        classes=classes,
        basis=basis,
        decided_by=decided_by,
        narrowed=narrowed,
        reason=reason,
        missing=tuple(missing),
    )
    if narrowed and not record.narrowing_justified:
        # A narrowing without an observation is not a judgement: keep the unit
        # reviewed=false so it still counts against the model's participation.
        return ApplicabilityRecord(
            unit_key=record.unit_key,
            classes=record.classes,
            basis=record.basis,
            decided_by=DECIDED_BY_FLOOR,
            narrowed=record.narrowed,
            reason=record.reason,
            missing=tuple(
                dict.fromkeys([*record.missing, MISSING_NARROWING_REASON])
            ),
        )
    return record


def build_applicability(
    *,
    units: Iterable[Mapping[str, Any]],
    floor_classes_for: Any,
    model_records: Sequence[Mapping[str, Any]] = (),
) -> tuple[ApplicabilityRecord, ...]:
    """Merge the structural floor with what the model actually judged.

    ``floor_classes_for(location) -> tuple[str, ...]`` supplies the safety net.
    Units the model did not review are returned as ``decided_by=floor`` with
    ``missing=[applicability_unreviewed]`` so a reader can see the difference
    between "the model decided this unit carries nothing" and "nobody looked".
    """

    reviewed: dict[UnitKey, ApplicabilityRecord] = {}
    for item in model_records:
        record = record_from_item(item)
        if record is not None:
            reviewed[record.unit_key] = record
    records: list[ApplicabilityRecord] = []
    for unit in units:
        key = unit_key_of(unit)
        if not all((key[0], key[3])):
            continue
        record = reviewed.get(key)
        if record is not None:
            records.append(record)
            continue
        floor = tuple(str(value) for value in (floor_classes_for(key[2]) or ()))
        if not floor:
            continue
        records.append(
            ApplicabilityRecord(
                unit_key=key,
                classes=floor,
                decided_by=DECIDED_BY_FLOOR,
                missing=(MISSING_APPLICABILITY_UNREVIEWED,),
            )
        )
    return tuple(records)


def summarize_applicability(records: Sequence[ApplicabilityRecord]) -> dict[str, Any]:
    """The four readings that say whether the model is really in the loop."""

    total = len(records)
    model_authored = [record for record in records if record.reviewed]
    narrowed = [record for record in records if record.narrowed]
    narrowed_justified = [record for record in narrowed if record.narrowing_justified]
    return {
        "schema_version": APPLICABILITY_SCHEMA_VERSION,
        "unit_count": total,
        "model_authored_unit_count": len(model_authored),
        "model_authored_unit_ratio": round(len(model_authored) / total, 4) if total else 0.0,
        "narrowed_unit_count": len(narrowed),
        "narrowed_with_reason_ratio": (
            round(len(narrowed_justified) / len(narrowed), 4) if narrowed else 1.0
        ),
        "unreviewed_unit_count": sum(
            1 for record in records if MISSING_APPLICABILITY_UNREVIEWED in record.missing
        ),
        "zero_model_units_run": bool(total) and not model_authored,
    }
