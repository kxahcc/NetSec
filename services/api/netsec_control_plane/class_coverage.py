"""Per-class coverage: "how many input points could carry this class, and how
many of them reached a verdict".

Two layers, deliberately separated:

* the **floor** -- which classes are *structurally applicable* to an input point
  (a query parameter can carry SQLi/XSS; an upload control can carry an upload
  flaw; a path identifier can carry an object-access flaw).  This is a small,
  target-neutral rule set; it is a floor, never a ceiling;
* the **model's own claims** -- a hypothesis that names a class for a target
  binding adds a unit too, so the model can extend coverage beyond the floor
  (design review 02 §1.1: the fixed part is the floor, the model does the
  judging and the extending).

The numerator comes from the judgement ledger: only an accepted *finding* claim
of that class counts.  Anything else stays untried, with its reason.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from netsec_v2_contracts.input_semantics import (
    context_only_input_reason,
    is_context_only_input,
)

from .class_vocabulary import class_alias

CLASS_COVERAGE_SCHEMA_VERSION = "netsec.class_coverage/1"

#: Structure -> applicable class families.  Keys are the input-point locations
#: the surface model records; values are classes any target can plausibly carry
#: in that location.  Target-neutral by construction.
LOCATION_CLASS_FLOOR: dict[str, tuple[str, ...]] = {
    "query": ("sqli", "xss", "command_injection", "open_redirect", "ssti", "path_traversal"),
    "body_form": ("sqli", "xss", "command_injection", "open_redirect", "ssti", "path_traversal", "csrf"),
    "body_json": ("sqli", "command_injection", "ssti", "mass_assignment", "ssrf", "xxe"),
    "upload": ("file_upload",),
    "cookie": ("access_control", "session_fixation", "weak_session"),
    "path": ("idor", "access_control"),
}

#: Extra classes an *operation* (state-changing endpoint) makes applicable.
OPERATION_CLASS_FLOOR: tuple[str, ...] = ("csrf", "business_logic")

MAX_CLASSES_REPORTED = 40


def _normalize_class(value: Any) -> str:
    """The canonical spelling of a class, so one class is one key.

    This used to be a bare lower-case/underscore pass, which left
    ``information_disclosure`` and ``info_disclosure`` as two classes: their claims sat
    under one key and their units under the other, and the coverage row read "attempted
    with no claims" while the claim existed.  The alias table is the one place that
    decides which spellings are the same class.
    """

    return class_alias(str(value or "").strip().lower().replace("-", "_").replace(" ", "_"))


#: The same rule, published: every surface that keys a class (the coverage rows,
#: the ledger's per-class counters) has to spell it the same way, or a class
#: shows up as "attempted with no claims" while its claims sit under another key.
normalize_class_name = _normalize_class


def classes_for_input(location: str) -> tuple[str, ...]:
    return LOCATION_CLASS_FLOOR.get(str(location or "").strip().lower(), ())


def build_class_coverage(
    *,
    inputs: Iterable[Mapping[str, Any]] = (),
    operations: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Per-class unit counts and verdicts.

    ``inputs`` rows are the surface model's input points
    (``{endpoint, method, location, name}``); ``operations`` rows are observed
    state-changing endpoints.  ``accepted_by_class`` comes from the judgement
    ledger summary (``accepted_claims_by_class``).
    """

    units: dict[str, set[tuple[str, str, str, str]]] = {}
    context_only: set[tuple[str, str, str, str]] = set()
    for row in inputs:
        location = str(row.get("location") or "").strip().lower()
        unit = (
            str(row.get("endpoint") or ""),
            str(row.get("method") or "GET").upper(),
            location,
            str(row.get("name") or ""),
        )
        if not unit[0] or not unit[3]:
            continue
        if is_context_only_input(row):
            context_only.add(unit)
            continue
        for class_name in classes_for_input(location):
            units.setdefault(class_name, set()).add(unit)
    for row in operations:
        unit = (
            str(row.get("endpoint") or ""),
            str(row.get("method") or "POST").upper(),
            "operation",
            str(row.get("effect") or "state_change"),
        )
        if not unit[0]:
            continue
        for class_name in OPERATION_CLASS_FLOOR:
            units.setdefault(class_name, set()).add(unit)

    return {
        "schema_version": CLASS_COVERAGE_SCHEMA_VERSION,
        "classes": {
            class_name: {"units": len(members)}
            for class_name, members in sorted(units.items())
        },
        "unit_count": sum(len(members) for members in units.values()),
        "class_count": len(units),
        "context_only_input_count": len(context_only),
        "note": (
            "floor only: model hypotheses may add further class/unit pairs; "
            "the numerator comes from the judgement ledger; structural controls "
            "remain context, not class/input obligations"
        ),
    }


def class_unit_map(
    *,
    inputs: Iterable[Mapping[str, Any]] = (),
    operations: Iterable[Mapping[str, Any]] = (),
    per_class_limit: int = 3,
) -> dict[str, list[dict[str, str]]]:
    """class -> the input units that could carry it, bounded and structural.

    ``build_class_coverage`` reports *how many* units a class has; a work order
    needs to name at least one of them, otherwise "sqli has 13 units" is not
    something an agent can act on.  The pairing comes from the same floor table
    (one source), so this cannot drift from the counts the coverage readings use.
    """

    rows: dict[str, list[dict[str, str]]] = {}
    seen: dict[str, set[tuple[str, str, str, str]]] = {}
    context_only: set[tuple[str, str, str, str]] = set()
    for row in inputs:
        location = str(row.get("location") or "").strip().lower()
        endpoint = str(row.get("endpoint") or "").strip()
        name = str(row.get("name") or "").strip()
        if not endpoint or not name:
            continue
        unit = (endpoint, str(row.get("method") or "GET").upper(), location, name)
        if context_only_input_reason(row):
            context_only.add(unit)
            continue
        for class_name in classes_for_input(location):
            members = seen.setdefault(class_name, set())
            if unit in members or len(rows.get(class_name, ())) >= max(1, per_class_limit):
                continue
            members.add(unit)
            rows.setdefault(class_name, []).append(
                {"endpoint": unit[0][:200], "method": unit[1], "location": unit[2], "name": unit[3][:80]}
            )
    for row in operations:
        endpoint = str(row.get("endpoint") or "").strip()
        if not endpoint:
            continue
        unit = (
            endpoint,
            str(row.get("method") or "POST").upper(),
            "operation",
            str(row.get("effect") or "state_change"),
        )
        for class_name in OPERATION_CLASS_FLOOR:
            members = seen.setdefault(class_name, set())
            if unit in members or len(rows.get(class_name, ())) >= max(1, per_class_limit):
                continue
            members.add(unit)
            rows.setdefault(class_name, []).append(
                {"endpoint": unit[0][:200], "method": unit[1], "location": unit[2], "name": unit[3][:80]}
            )
    # This map feeds work orders, so it follows the same boundary as the
    # coverage count. Controls remain available through the context-only
    # reading instead of becoming proof work.
    return rows


def merge_ledger_verdicts(
    coverage: dict[str, Any],
    accepted_by_class: Mapping[str, Any] | None,
    claims_by_class: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach the ledger's accepted/claim counts per class."""

    accepted = {_normalize_class(key): int(value) for key, value in (accepted_by_class or {}).items()}
    claims = {_normalize_class(key): int(value) for key, value in (claims_by_class or {}).items()}
    classes = coverage.get("classes") or {}
    merged: dict[str, Any] = {}
    for class_name, row in classes.items():
        merged[class_name] = {
            **row,
            "accepted_claims": accepted.get(class_name, 0),
            "claims": claims.get(class_name, 0),
        }
    for class_name, count in accepted.items():
        if class_name in merged:
            continue
        merged[class_name] = {
            "units": 0,
            "accepted_claims": count,
            "claims": claims.get(class_name, 0),
            "note": "model-declared class outside the structural floor",
        }
    trimmed = dict(list(sorted(merged.items()))[:MAX_CLASSES_REPORTED])
    return {
        **coverage,
        "classes": trimmed,
        "class_count": len(trimmed),
        "classes_with_accepted_claim": sum(
            1 for row in trimmed.values() if row.get("accepted_claims")
        ),
        "classes_without_any_claim": sum(
            1 for row in trimmed.values() if not row.get("claims")
        ),
    }
