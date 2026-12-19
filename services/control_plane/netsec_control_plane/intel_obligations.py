"""A fingerprint that produced CVE candidates is a legal source of obligations (C17).

The intel layer can say "this component, at this version, has known CVEs" -- and that is
where its authority ends.  It cannot say whether *this target* is vulnerable: only a
proof about this unit can, and the judgement ledger is where that lives.  So the intel
path produces exactly two things, both provisional:

* **candidates**, which the CVE store already records per engagement; and
* **obligations** -- one per (unit x class) -- so "this fingerprint suggests a class"
  becomes work on the table instead of a sentence in a transcript.

Two rules keep this from becoming the "intel hit = confirmation" path the ledger deletes:

1. the **class** comes from the model, not from the platform: the lookup carries the
   classes the model wants checked for that component (it is the one that knows what
   "jQuery XSS" or "OpenSSH user enumeration" means).  A lookup without that request
   produces no obligation, and the reading names it as a miss rather than guessing.
2. the obligation starts **open**; only the judge, on target-bound evidence, can give it
   a terminal state.  Nothing here writes a verdict.

The traceability the reading asks for is in ``created_from`` / ``reason``: the CVE ids
and the fingerprint that produced them travel with the obligation, so "where did this
work come from" is answerable from the ledger alone.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .obligations import (
    STATUS_PENDING,
    ObligationKey,
    ObligationLedger,
    obligation_id,
)

INTEL_LOOKUP_EVENT_TYPE = "cve_intel.looked_up"

#: Keys a fingerprint snapshot may use for the thing it was taken from.  The model
#: supplies the snapshot, so the reader accepts the spellings a model actually writes
#: rather than inventing one.
_TARGET_KEYS = ("url", "endpoint", "target", "host", "asset", "asset_id")

#: How many classes one lookup may open obligations for.  A CVE list is not a mandate to
#: test everything: the model names the classes it means, and a handful is a plan while
#: a dozen is a wish.
MAX_INTEL_CLASSES = 6


@dataclass(frozen=True)
class IntelLookup:
    """One recorded fingerprint-to-CVE lookup, read from the event stream."""

    component: str = ""
    version: str = ""
    target: str = ""
    classes: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    fingerprint: str = ""

    @property
    def trace(self) -> str:
        cves = ",".join(self.cve_ids[:4]) or "no-cve-listed"
        fingerprint = self.fingerprint or f"{self.component} {self.version}".strip()
        return f"{cves} @ {fingerprint}"[:240]


def _text(value: Any, *, limit: int = 240) -> str:
    return " ".join(str(value or "").split())[:limit]


def _payload_of(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if isinstance(payload, Mapping) and isinstance(payload.get("payload"), Mapping):
        return payload["payload"]
    return payload if isinstance(payload, Mapping) else {}


def _event_type_of(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _target_from_snapshot(snapshot: Any) -> str:
    if not isinstance(snapshot, Mapping):
        return ""
    for key in _TARGET_KEYS:
        value = _text(snapshot.get(key))
        if value:
            return value
    provided = snapshot.get("provided")
    if isinstance(provided, (list, tuple)):
        for item in provided:
            text = _text(item)
            if "://" in text or text.count(".") >= 1 and "/" not in text:
                return text
    return ""


def intel_lookups_from_events(events: Iterable[Any]) -> tuple[IntelLookup, ...]:
    """Every recorded fingerprint-to-CVE lookup, in the order it was recorded."""

    lookups: list[IntelLookup] = []
    for event in events or ():
        if _event_type_of(event) != INTEL_LOOKUP_EVENT_TYPE:
            continue
        body = _payload_of(event)
        classes = [
            _text(item, limit=80).lower().replace("-", "_").replace(" ", "_")
            for item in (body.get("expected_classes") or body.get("classes") or ())
            if _text(item)
        ]
        target = _text(body.get("target") or body.get("unit")) or _target_from_snapshot(
            body.get("fingerprint_snapshot")
        )
        lookups.append(
            IntelLookup(
                component=_text(body.get("component"), limit=120),
                version=_text(body.get("version"), limit=60),
                target=target,
                classes=tuple(dict.fromkeys(classes))[:MAX_INTEL_CLASSES],
                cve_ids=tuple(
                    _text(item, limit=40)
                    for item in (body.get("cve_ids") or ())
                    if _text(item, limit=40)
                ),
                fingerprint=_text(body.get("matched_fingerprint")),
            )
        )
    return tuple(lookups)


def obligations_from_intel(events: Iterable[Any]) -> ObligationLedger:
    """Obligations a recorded intel lookup names: (unit x class), all still open."""

    items: list[dict[str, Any]] = []
    for lookup in intel_lookups_from_events(events):
        if not lookup.target or not lookup.classes or not lookup.cve_ids:
            continue
        is_url = "://" in lookup.target
        for claim_class in lookup.classes:
            key = ObligationKey.build(
                domain="web" if is_url else "host",
                unit_kind="endpoint" if is_url else "service",
                claim_class=claim_class,
                endpoint=lookup.target,
            )
            items.append(
                {
                    "key": key,
                    "origin": "intel",
                    "created_from": f"intel:{lookup.trace}",
                    "status": STATUS_PENDING,
                    "reason": (
                        "Known-vulnerability candidate recorded for this component; the class "
                        f"still has to be proven on this unit ({lookup.trace})."
                    ),
                }
            )
    # One obligation per identity: the same component seen twice is the same work.
    deduped: dict[str, dict[str, Any]] = {}
    for item in items:
        key: ObligationKey = item["key"]
        deduped.setdefault(obligation_id(key), item)
    return ObligationLedger.from_items(deduped.values())


def summarize_intel_obligations(events: Iterable[Any]) -> dict[str, Any]:
    """What the intel path produced, and what it could not (C17 readings)."""

    lookups = intel_lookups_from_events(events)
    ledger = obligations_from_intel(events)
    without_class = [
        lookup.component
        for lookup in lookups
        if lookup.cve_ids and not lookup.classes
    ]
    without_target = [
        lookup.component
        for lookup in lookups
        if lookup.cve_ids and lookup.classes and not lookup.target
    ]
    return {
        "intel_lookup_count": len(lookups),
        "intel_lookup_with_candidates_count": sum(1 for lookup in lookups if lookup.cve_ids),
        "intel_obligation_count": len(ledger.records),
        "intel_obligation_origins": tuple(
            sorted({record.origin for record in ledger.records.values()})
        ),
        # Two ways a fingerprint-to-obligation chain stops, both named rather than
        # silently producing nothing.
        "intel_lookup_without_class_request": tuple(dict.fromkeys(without_class)),
        "intel_lookup_without_target": tuple(dict.fromkeys(without_target)),
        "intel_obligation_readable": (
            f"lookups={len(lookups)} with_candidates="
            f"{sum(1 for lookup in lookups if lookup.cve_ids)} obligations={len(ledger.records)}"
            + (
                f" missing_class={len(without_class)}"
                if without_class
                else ""
            )
            + (f" missing_target={len(without_target)}" if without_target else "")
        ),
    }
