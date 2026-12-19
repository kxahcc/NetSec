"""The disposal side of enumeration: what the run decided to test, and why.

Mapping obligations say a unit exists, and they close the moment the unit is observed.
A ledger holding only those reaches a perfect terminal rate without anyone examining a
vulnerability class -- measured live: a fresh engagement finished four graph
generations of three nodes each, ``obligation_total=51, open=0``, no host run, and no
work done at all.

This module produces the second legal source of obligations: hypotheses the model
raises over the surface the run has already observed, recorded as the platform's
``agent_hypotheses`` rows so the hypothesis ledger (and therefore the obligation
ledger) sees them.  A hypothesis the run cannot ground in an observed unit is dropped
here, and the ones that survive carry the unit, the class and the reason they were
raised.
"""

from __future__ import annotations
from __future__ import annotations
from .event_emitter import emit_control_plane_event

from collections.abc import Mapping, Sequence
import re
from typing import Any

from .class_vocabulary import is_surface_category, normalize_class_token
from .endpoint_coverage import canonical_endpoint, observation_slices
from .input_coverage import build_input_coverage

#: How many hypotheses one enumeration may raise.  A bounded proposal keeps the ledger
#: readable and stops the model from turning "enumerate" into an unbounded brainstorm.
MAX_HYPOTHESES = 12

#: A class has to be a token the rest of the system can carry (it becomes part of an
#: obligation id and a judgement row).  New classes are allowed on purpose -- the model
#: may know one the platform's list does not -- but prose is not a class.
_CLASS_TOKEN = re.compile(r"^[a-z][a-z0-9_\-]{1,63}$")

#: Classes whose evidence necessarily starts from a user-controlled input unit.
#: A URL path or a static stylesheet is not an input merely because its text
#: contains a slash; allowing that promoted link-resolution artifacts into
#: file-inclusion/CSRF obligations during reconnaissance.
_INPUT_REQUIRED_CLASSES = frozenset(
    {
        "sqli",
        "sql_injection",
        "xss",
        "command_injection",
        "os_command_injection",
        "path_traversal",
        "file_inclusion",
        "lfi",
        "rfi",
        "ssrf",
        "xxe",
        "csrf",
        "unrestricted_file_upload",
    }
)

#: The event type the platform records proposals under; the hypothesis ledger reads the
#: ``agent_hypotheses`` rows of any event, and this one names where they came from.
HYPOTHESES_EVENT_TYPE = "agent_runtime.hypotheses_proposed"


def observed_units(events: Sequence[Any]) -> dict[str, Any]:
    """What the run has actually seen: endpoints (with evidence) and input points."""

    endpoints: dict[str, str] = {}
    for canonical, _tool_id, _source in observation_slices(events):
        endpoints.setdefault(canonical, canonical)
    coverage = build_input_coverage(tuple(events))
    inputs: list[dict[str, str]] = []
    for row in list(coverage.get("discovered") or ()) + list(coverage.get("untested") or ()):
        if not isinstance(row, Mapping):
            continue
        endpoint = canonical_endpoint(str(row.get("endpoint") or ""))
        name = str(row.get("param") or row.get("name") or "").strip()
        if not endpoint or not name:
            continue
        inputs.append(
            {
                "endpoint": endpoint,
                "method": str(row.get("method") or "GET").upper(),
                "location": str(row.get("location") or "query"),
                "name": name,
            }
        )
    return {"endpoints": sorted(endpoints), "inputs": inputs}


_RISK_LEVELS = frozenset({"critical", "high", "medium", "low"})


def _risk_level(row: Mapping[str, Any]) -> str:
    """The model's risk call for a unit, kept only when it is one of the four levels.

    A rating the model did not make is empty, not a default: the mapping deliverable says
    "unrated" and the reading counts it (``risk_unrated_count``), which is how an unrated
    surface stays visible instead of being ranked by a platform table.
    """

    value = (
        row.get("risk")
        or row.get("risk_level")
        or row.get("severity")
        or row.get("severity_signal")
    )
    token = str(value or "").strip().lower()
    if token in _RISK_LEVELS:
        return token
    for level in _RISK_LEVELS:
        if level in token:
            return level
    return ""


def _unit_target(row: Mapping[str, Any], units: Mapping[str, Any]) -> str:
    """The observed endpoint a hypothesis is about, or "" when it names none.

    A hypothesis about a unit the run never observed is not a lead, it is a guess about
    something outside the surface -- dropping it here is what keeps the ledger honest.
    """

    raw = str(
        row.get("target")
        or row.get("url")
        or row.get("endpoint")
        or row.get("target_binding")
        or ""
    ).strip()
    canonical = canonical_endpoint(raw)
    if not canonical:
        return ""
    known = set(units.get("endpoints") or ())
    inputs = units.get("inputs") or ()
    if canonical in known:
        return canonical
    for item in inputs:
        if isinstance(item, Mapping) and str(item.get("endpoint") or "") == canonical:
            return canonical
    return ""


def normalize_hypotheses(
    payload: Any,
    *,
    units: Mapping[str, Any],
) -> tuple[dict[str, Any], ...]:
    """Keep the proposals that name an observed unit and a real class."""

    rows = payload.get("hypotheses") if isinstance(payload, Mapping) else payload
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        return ()
    kept: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        target = _unit_target(row, units)
        claim_class = normalize_class_token(
            row.get("class") or row.get("category") or row.get("vulnerability_class")
        )
        if (
            not target
            or not claim_class
            or is_surface_category(claim_class)
            or not _CLASS_TOKEN.match(claim_class)
        ):
            continue
        if claim_class in _INPUT_REQUIRED_CLASSES:
            observed_input_rows = tuple(
                item
                for item in units.get("inputs") or ()
                if isinstance(item, Mapping)
            )
            has_observed_input = any(
                str(item.get("endpoint") or "") == target
                for item in observed_input_rows
            )
            declared_input = str(
                row.get("parameter") or row.get("param") or row.get("input") or ""
            ).strip()
            if observed_input_rows and not has_observed_input and not declared_input:
                continue
        statement = str(
            row.get("claim") or row.get("statement") or row.get("summary") or ""
        ).strip()
        hypothesis = {
            "target": target,
            "class": claim_class,
            "claim": statement[:400] or f"{claim_class} is worth testing on this unit",
            "why": str(row.get("why") or row.get("reason") or "").strip()[:400],
            # C41: the model's own risk call for this unit, kept verbatim when it made one.
            # The mapping deliverable ranks a target set, and the rating is a judgement
            # about this surface -- the platform records it, it does not invent it.
            "risk": _risk_level(row),
            "evidence_criteria": [
                str(item).strip()
                for item in (row.get("evidence_criteria") or row.get("criteria") or ())
                if str(item).strip()
            ][:6],
            "origin": "model_hypothesis",
        }
        if hypothesis not in kept:
            kept.append(hypothesis)
        if len(kept) >= MAX_HYPOTHESES:
            break
    return tuple(kept)


def propose_hypotheses(
    *,
    store: Any,
    engagement_id: str,
    model_hook: Any,
    actor: str = "agent_worker",
    events: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """Ask the model what to test, keep what names observed units, and record it.

    Returns a reading either way: how many units were offered, how many hypotheses
    survived, and why nothing was recorded when nothing was.
    """

    recorded = tuple(events if events is not None else store.list_events(engagement_id))
    units = observed_units(recorded)
    offered = len(units["endpoints"]) + len(units["inputs"])
    if not offered:
        return {"offered_units": 0, "recorded": 0, "reason": "no_observed_units"}
    if model_hook is None:
        return {"offered_units": offered, "recorded": 0, "reason": "no_model_hook"}
    try:
        payload = model_hook(units) or {}
    except Exception as exc:  # noqa: BLE001 - a failed proposal is a recorded reason
        return {
            "offered_units": offered,
            "recorded": 0,
            "reason": f"model_hook_failed:{type(exc).__name__}",
        }
    hypotheses = normalize_hypotheses(payload, units=units)
    if not hypotheses:
        return {"offered_units": offered, "recorded": 0, "reason": "no_usable_hypothesis"}
    emit_control_plane_event(store,
        engagement_id,
        event_type=HYPOTHESES_EVENT_TYPE,
        actor=actor,
        payload={
            "schema_version": "netsec.agent_hypotheses/1",
            "offered_units": offered,
            "agent_hypotheses": list(hypotheses),
        },
    )
    return {
        "offered_units": offered,
        "recorded": len(hypotheses),
        "reason": "",
        "classes": sorted({str(item["class"]) for item in hypotheses}),
    }
