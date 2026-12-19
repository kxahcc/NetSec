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
  class); a narrowing counts as reviewed only when it states a reason **and**
  names the recorded observation/evidence it rested on (``basis``).  The check
  is structural and language-independent -- F87 (2026-09-17) removed the
  English phrase list that used to decide this by matching the model's prose;
* readings: ``model_authored_unit_count`` / ``model_authored_unit_ratio`` /
  ``narrowed_with_reason_ratio`` / ``zero_model_units_run``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from netsec_v2_contracts.class_names import canonical_class_name
from netsec_v2_contracts.input_semantics import context_only_input_reason

APPLICABILITY_SCHEMA_VERSION = "netsec.applicability/1"

DECIDED_BY_MODEL = "model"
DECIDED_BY_FLOOR = "floor"

MISSING_APPLICABILITY_UNREVIEWED = "applicability_unreviewed"
MISSING_NARROWING_REASON = "narrowing_reason"
MISSING_NARROWING_BASIS = "narrowing_basis"


def narrowing_justified(
    *,
    narrowed: Sequence[Any] = (),
    reason: Any = "",
    basis: Sequence[Any] = (),
) -> bool:
    """Structural test for a narrowing: it must cite what it rested on.

    F87 (2026-09-17 external review).  The first version matched the model's
    *prose* against a 14-phrase English list ("no echo", "static", …), so the
    same observation written in Chinese -- or in any other wording -- was filed
    as "never judged", and the very same ratio was computed a second way in the
    ledger (non-empty reason only).  The platform has no business judging the
    model's wording, and one fact may not have two readings.

    A narrowing therefore counts as a judgement when the model states a reason
    **and** names the recorded observation/evidence it read (``basis``).  Either
    half missing is an explicit, countable gap -- not a keyword test.
    """

    if not tuple(narrowed or ()):
        return True
    return bool(str(reason or "").strip()) and bool(tuple(basis or ()))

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
        return narrowing_justified(
            narrowed=self.narrowed,
            reason=self.reason,
            basis=self.basis,
        )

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
        canonical_class_name(value)
        for value in (item.get("classes") or item.get("class") or ())
        if str(value).strip()
    )
    basis = tuple(str(value).strip() for value in (item.get("basis") or ()) if str(value).strip())
    narrowed = tuple(
        canonical_class_name(value)
        for value in (item.get("narrowed") or item.get("narrowed_classes") or ())
        if str(value).strip()
    )
    reason = str(item.get("reason") or "").strip()
    decided_by = str(item.get("decided_by") or DECIDED_BY_MODEL).strip().lower()
    decided_by = DECIDED_BY_MODEL if decided_by == "model" else DECIDED_BY_FLOOR
    missing: list[str] = []
    if narrowed:
        if not reason:
            missing.append(MISSING_NARROWING_REASON)
        if not basis:
            # the basis is the observation reference.  A reason without a
            # reference is prose the platform cannot check, so it is a gap.
            missing.append(MISSING_NARROWING_BASIS)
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
        # The missing codes say which half is absent (reason vs basis).
        return ApplicabilityRecord(
            unit_key=record.unit_key,
            classes=record.classes,
            basis=record.basis,
            decided_by=DECIDED_BY_FLOOR,
            narrowed=record.narrowed,
            reason=record.reason,
            missing=tuple(dict.fromkeys(record.missing)),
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
        if context_only_input_reason(unit):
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
    """The readings that say whether the model is really in the loop."""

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
        # the ratio has exactly one source (this function).  The ledger
        # summary calls in here instead of re-deriving it from a non-empty
        # reason string, and the gap count says how many narrowings are missing
        # the observation reference rather than being silently forgiven.
        "narrowed_with_reason_ratio": (
            round(len(narrowed_justified) / len(narrowed), 4) if narrowed else 1.0
        ),
        "narrowed_unjustified_count": len(narrowed) - len(narrowed_justified),
        "unreviewed_unit_count": sum(
            1 for record in records if MISSING_APPLICABILITY_UNREVIEWED in record.missing
        ),
        "zero_model_units_run": bool(total) and not model_authored,
    }
