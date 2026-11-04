"""The mapping agent's own priority for what it found (C.46).

The platform used to answer "test this first" with a weight table plus a URL keyword match, and
published the answer as if it were an assessment -- the same heuristic even existed twice, once
in the control plane and once in the console.  The model is the one that can weigh "the login
page and the upload form are the same box, testing it once answers several questions"; a rule
table cannot.

So the agent records a prioritisation: for each unit it cares about, a priority, a reason in the
operator's language, the evidence that reason rests on, and how it would validate the finding.
The platform's only job is to check the shape -- a reason that says nothing, an evidence id that
does not exist, a tool the deployment does not have, a gate outside the allowed set are all
rejected, and the reading then falls back to the rules *with that stated*.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

PRIORITISATION_EVENT = "stage1.prioritisation.recorded"

PRIORITIES = ("high", "medium", "low")

#: Gates a validation plan may ask for.  Anything else is refused here rather than at execution
#: time, so a plan can never quietly widen its own authority.
ALLOWED_VALIDATION_GATES = (
    "manual_review",
    "safe_validation",
    "open_mode",
    "human_gate",
    "operator_gate",
)


@dataclass(frozen=True)
class PrioritisationItem:
    unit: str
    priority: str
    reason: str
    evidence_refs: tuple[str, ...]
    validation_tools: tuple[str, ...]
    validation_gate: str
    validation_rationale: str

    def as_payload(self) -> dict[str, Any]:
        return {
            "unit": self.unit,
            "priority": self.priority,
            "reason": self.reason,
            "evidence_refs": list(self.evidence_refs),
            "validation": {
                "tools": list(self.validation_tools),
                "gate": self.validation_gate,
                "rationale": self.validation_rationale,
            },
        }


@dataclass(frozen=True)
class PrioritisationDecision:
    accepted: tuple[PrioritisationItem, ...]
    rejected: tuple[dict[str, str], ...]


def _text(value: Any) -> str:
    return str(value or "").strip()


def _seq(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple, set)):
        return tuple(item for item in (_text(entry) for entry in value) if item)
    single = _text(value)
    return (single,) if single else ()


def evaluate_prioritisation(
    raw_items: Iterable[Mapping[str, Any]],
    *,
    known_evidence_ids: Iterable[str] = (),
    known_tools: Iterable[str] = (),
) -> PrioritisationDecision:
    """Check a prioritisation block; keep what is answerable, name what is not.

    A rejection is not an error to hide: the caller gets the item back with a reason, so the run
    can see that its own judgement was not accepted and why.
    """

    evidence_ids = {_text(item) for item in known_evidence_ids if _text(item)}
    tools = {_text(item) for item in known_tools if _text(item)}
    accepted: list[PrioritisationItem] = []
    rejected: list[dict[str, str]] = []
    seen_units: set[str] = set()

    def resolve_evidence_ref(ref: str) -> str:
        """Resolve one unambiguous evidence-id prefix, otherwise return empty.

        Tool envelopes and model-facing summaries can display stable prefixes of
        a longer opaque id.  A unique prefix still names exactly one recorded
        object; an ambiguous prefix never gets to decide which evidence the
        model meant.
        """

        if ref in evidence_ids:
            return ref
        if len(ref) < 12:
            return ""
        matches = [candidate for candidate in evidence_ids if candidate.startswith(ref)]
        return matches[0] if len(matches) == 1 else ""

    for index, raw in enumerate(raw_items or ()):
        if not isinstance(raw, Mapping):
            rejected.append({"unit": "", "reason": f"item {index} is not an object"})
            continue
        unit = _text(raw.get("unit") or raw.get("asset_id") or raw.get("finding_id"))
        if not unit:
            rejected.append({"unit": "", "reason": f"item {index} has no unit"})
            continue
        if unit in seen_units:
            rejected.append({"unit": unit, "reason": "duplicate unit in one block"})
            continue
        priority = _text(raw.get("priority")).lower()
        if priority not in PRIORITIES:
            rejected.append({"unit": unit, "reason": f"priority {priority or '(empty)'!r} is not one of {PRIORITIES}"})
            continue
        reason = _text(raw.get("reason"))
        if len(reason) < 12:
            # "high" with no reason is exactly the shape this whole mechanism exists to stop.
            rejected.append({"unit": unit, "reason": "reason is empty or too short to be a reason"})
            continue
        raw_evidence_refs = _seq(raw.get("evidence_refs"))
        evidence_refs = tuple(
            dict.fromkeys(
                resolved
                for ref in raw_evidence_refs
                if (resolved := resolve_evidence_ref(ref))
            )
        )
        if evidence_ids and len(evidence_refs) != len(raw_evidence_refs):
            unknown = sorted(
                {
                    ref
                    for ref in raw_evidence_refs
                    if not resolve_evidence_ref(ref)
                }
            )
            rejected.append({"unit": unit, "reason": f"evidence refs not found: {', '.join(unknown[:4])}"})
            continue
        if not evidence_refs:
            rejected.append({"unit": unit, "reason": "no evidence id given; an unsupported priority is not a priority"})
            continue
        validation_raw = raw.get("validation")
        validation: Mapping[str, Any] = validation_raw if isinstance(validation_raw, Mapping) else {}
        validation_tools = _seq(validation.get("tools"))
        if tools:
            unknown_tools = [tool for tool in validation_tools if tool not in tools]
            if unknown_tools:
                rejected.append({"unit": unit, "reason": f"tools not available in this deployment: {', '.join(unknown_tools[:4])}"})
                continue
        validation_gate = _text(validation.get("gate"))
        if validation_gate and validation_gate not in ALLOWED_VALIDATION_GATES:
            rejected.append({"unit": unit, "reason": f"gate {validation_gate!r} is not allowed"})
            continue
        accepted.append(
            PrioritisationItem(
                unit=unit,
                priority=priority,
                reason=reason,
                evidence_refs=evidence_refs,
                validation_tools=validation_tools,
                validation_gate=validation_gate,
                validation_rationale=_text(validation.get("rationale")),
            )
        )
        seen_units.add(unit)
    return PrioritisationDecision(accepted=tuple(accepted), rejected=tuple(rejected))


def latest_prioritisation(events: Sequence[Any]) -> dict[str, PrioritisationItem]:
    """The most recent decision per unit, from the run's own events."""

    by_unit: dict[str, PrioritisationItem] = {}
    for event in events or ():
        event_type = getattr(event, "event_type", None)
        if event_type != PRIORITISATION_EVENT:
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        for raw in payload.get("items") or ():
            if not isinstance(raw, Mapping):
                continue
            unit = _text(raw.get("unit"))
            if not unit:
                continue
            validation = raw.get("validation") if isinstance(raw.get("validation"), Mapping) else {}
            by_unit[unit] = PrioritisationItem(
                unit=unit,
                priority=_text(raw.get("priority")).lower(),
                reason=_text(raw.get("reason")),
                evidence_refs=_seq(raw.get("evidence_refs")),
                validation_tools=_seq(validation.get("tools")),
                validation_gate=_text(validation.get("gate")),
                validation_rationale=_text(validation.get("rationale")),
            )
    return by_unit
