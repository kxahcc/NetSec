"""Run-to-run stability of "unit x class -> verdict" (F7).

Variance was the one quality property with no reading at all: four runs of the
same target produced 5 / 32 / 35 / 13 channels and nobody could say whether that
was the target, the budget, or luck.  A result you cannot compare is a result you
cannot trust -- the user's own standard is "same target, same result set, and a
difference that can be attributed".

The comparison is deliberately conservative:

* two runs are compared only when their **recorded scope** matches.  Comparing a
  lab box against a production host would produce a stability number that means
  nothing, so a mismatch reports ``comparable=False`` with the reason instead of a
  delta;
* the unit is ``(class, target)`` taken from the judgement ledger -- the same
  identity the coverage readings use -- and the verdict carries its ``missing``
  list, because "accepted vs needs_evidence" is a different fact from
  "needs_evidence for a different reason";
* every difference is reported **with the recorded facts around it** (scope roots,
  the run's cost/turn budget when it was recorded), so "this changed" can be read
  next to "and here is what was different about the run".

Pure functions over recorded events: no run, no model, no disk.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: Accepted verdicts (the ledger's own vocabulary).
_ACCEPTED = frozenset({"accepted", "supported", "valid", "completed", "verified", "proven"})


def _roots_from_events(events: Iterable[Any]) -> list[str]:
    """Scope roots as *recorded* on the engagement (never inferred from traffic)."""

    roots: list[str] = []
    for event in events or ():
        if str(getattr(event, "event_type", "") or "") != "engagement.created":
            continue
        payload = _body(getattr(event, "payload", None))
        if not payload:
            continue
        scope = payload.get("scope_snapshot")
        allowed = scope.get("allowed_roots") if isinstance(scope, Mapping) else None
        for root in allowed or ():
            text = str(root).strip()
            if text and text not in roots:
                roots.append(text)
    return roots


#: One level of envelope nesting: the store keeps ``{"payload": {...}}`` while the
#: runner hands over the inner body.  Readers accept both, or half the readers
#: silently see an empty event (the H1b lesson).
def _body(payload: Any) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    if isinstance(inner, Mapping) and inner is not payload:
        return inner
    return payload


def _budget_from_events(events: Iterable[Any]) -> dict[str, Any]:
    """The run's recorded caps, when the daemon logged them into the event stream."""

    budget: dict[str, Any] = {}
    for event in events or ():
        payload = _body(getattr(event, "payload", None))
        if not payload:
            continue
        candidate = payload.get("budget") if isinstance(payload.get("budget"), Mapping) else None
        if candidate:
            budget = dict(candidate)
    return budget


def _unit_key(record: Any) -> str:
    """``class @ target`` -- the identity the coverage readings already use."""

    claim_class = str(getattr(record, "claim_class", "") or "").strip() or "unclassified"
    target = str(getattr(record, "target", "") or "").strip()
    return f"{claim_class} @ {target}" if target else claim_class


def run_signature(events: Iterable[Any]) -> dict[str, Any]:
    """One run's ``unit x class -> verdict`` map plus the facts around it."""

    from .judgement_ledger import ledger_from_events

    sequence = tuple(events or ())
    ledger = ledger_from_events(sequence)
    verdicts: dict[str, dict[str, Any]] = {}
    excluded_by_kind: dict[str, int] = {}
    findings_without_target = 0
    for record in ledger.records.values():
        if record.record_type != "judgement":
            continue
        # F35: only *finding* claims are a finding set.  Observation rows carry
        # whatever class-ish string the producer had ("technology",
        # "skill_selection" in r21) and comparing those across runs produces
        # numbers that look like variance and mean nothing.  The excluded counts
        # are reported so the filter is visible.
        if str(record.claim_kind or "") != "finding":
            excluded_by_kind[str(record.claim_kind or "unknown")] = (
                excluded_by_kind.get(str(record.claim_kind or "unknown"), 0) + 1
            )
            continue
        key = _unit_key(record)
        if " @ " not in key:
            # A finding whose target nobody recorded cannot be matched across runs;
            # the count is the reading that says so (F36).
            findings_without_target += 1
        verdicts[key] = {
            "status": str(record.status or ""),
            "missing": sorted(str(item) for item in (record.missing or ())),
            "evidence_refs": len(record.evidence_refs or ()),
            "claim_id": str(record.claim_id or ""),
        }
    # The accepted set is derived from the *same* filtered map, so an observation
    # with a class-ish string ("technology") can never show up as an accepted class.
    accepted_classes = sorted(
        {key.split(" @ ", 1)[0] for key, row in verdicts.items() if row["status"] in _ACCEPTED}
    )
    class_counts: dict[str, int] = {}
    for key, row in verdicts.items():
        if row["status"] not in _ACCEPTED:
            continue
        claim_class = key.split(" @ ", 1)[0]
        class_counts[claim_class] = class_counts.get(claim_class, 0) + 1
    return {
        "scope_roots": _roots_from_events(sequence),
        "budget": _budget_from_events(sequence),
        "verdicts": verdicts,
        "accepted_classes": accepted_classes,
        "accepted_by_class": dict(sorted(class_counts.items())),
        "accepted_total": sum(class_counts.values()),
        "unit_count": len(verdicts),
        "excluded_non_finding_claims": dict(sorted(excluded_by_kind.items())),
        "findings_without_target": findings_without_target,
        "unit_identity_complete": findings_without_target == 0,
    }


def compare_runs(
    events_a: Iterable[Any],
    events_b: Iterable[Any],
    *,
    label_a: str = "A",
    label_b: str = "B",
) -> dict[str, Any]:
    """Compare two runs' verdict maps, refusing to compare different scopes."""

    first = run_signature(events_a)
    second = run_signature(events_b)
    roots_a = set(first["scope_roots"])
    roots_b = set(second["scope_roots"])
    reasons: list[str] = []
    if roots_a != roots_b:
        if not roots_a or not roots_b:
            reasons.append("one run recorded no scope roots, so the targets cannot be compared")
        else:
            reasons.append(
                f"different scope roots: {sorted(roots_a)} vs {sorted(roots_b)}"
            )
    comparable = not reasons

    keys = sorted(set(first["verdicts"]) | set(second["verdicts"]))
    stable: list[str] = []
    changed: list[dict[str, Any]] = []
    only_a: list[str] = []
    only_b: list[str] = []
    for key in keys:
        left = first["verdicts"].get(key)
        right = second["verdicts"].get(key)
        if left and right:
            if left["status"] == right["status"] and left["missing"] == right["missing"]:
                stable.append(key)
                continue
            changed.append(
                {
                    "unit": key,
                    "a": {"status": left["status"], "missing": left["missing"]},
                    "b": {"status": right["status"], "missing": right["missing"]},
                }
            )
            continue
        (only_a if left else only_b).append(key)

    classes_a = set(first["accepted_classes"])
    classes_b = set(second["accepted_classes"])
    return {
        "comparable": comparable,
        "not_comparable_reasons": reasons,
        "labels": {label_a: first, label_b: second},
        # Identity health: a comparison is only as good as the identity of what it
        # compares, so the two gaps are part of the report rather than a caveat in
        # somebody's head.
        "unit_identity_complete": first["unit_identity_complete"] and second["unit_identity_complete"],
        "findings_without_target_a": first["findings_without_target"],
        "findings_without_target_b": second["findings_without_target"],
        "excluded_non_finding_claims_a": first["excluded_non_finding_claims"],
        "excluded_non_finding_claims_b": second["excluded_non_finding_claims"],
        "stable_unit_count": len(stable),
        "changed_verdicts": changed,
        "only_in_a": only_a,
        "only_in_b": only_b,
        "accepted_classes_shared": sorted(classes_a & classes_b),
        "accepted_classes_only_in_a": sorted(classes_a - classes_b),
        "accepted_classes_only_in_b": sorted(classes_b - classes_a),
        "accepted_total_a": first["accepted_total"],
        "accepted_total_b": second["accepted_total"],
        # Attribution material: what was different about the two runs, as recorded.
        "budget_a": first["budget"],
        "budget_b": second["budget"],
        "budget_differs": bool(first["budget"] and second["budget"]) and first["budget"] != second["budget"],
    }
