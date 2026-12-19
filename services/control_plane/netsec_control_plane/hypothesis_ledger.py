"""Hypotheses as first-class, durable objects (F84, 2026-09-17).

Until now a hypothesis lived inside one node's turn metadata and, at most, was
copied into the Stage-2 handoff (``host_run.handoff.hypotheses``).  Nothing kept
its lifecycle: what was proposed, what evidence would settle it, whether anyone
ever tested it, how it ended.  A run could therefore have "two to four competing
hypotheses alive" and no way to say what became of them.

This module projects a hypothesis ledger from the **recorded facts only** -- the
model's ``agent_hypotheses`` declarations plus the judgement ledger -- so it adds
no new event and cannot disagree with the judge:

* ``proposed``  -- declared, no matching judgement yet;
* ``testing``   -- a judgement names the same class on the same target, but is
                   not terminal;
* ``confirmed`` -- a matching judgement became an accepted finding;
* ``refuted``   -- a matching judgement was refuted (with its reason).

The identity is the hypothesis id when the producer wrote one; otherwise it is
derived from (target binding, class, claim text) so the same thought re-stated
in a later turn stays one row instead of spawning duplicates.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .class_vocabulary import class_alias, is_surface_category


def _body(payload: Any) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        return {}
    nested = payload.get("payload")
    return nested if isinstance(nested, Mapping) else payload


def _event_payload(event: Any) -> Any:
    """The payload of an event, whether it arrives as a record or as a raw document.

    The store hands over ``AgentEvent`` records; the offline replay tools read the same
    events back as plain mappings.  Reading only the attribute made every hypothesis
    invisible to the tools (and to any test that used mappings), which is exactly the
    shape of "the reading exists and nobody sees it".
    """

    if isinstance(event, Mapping):
        return event.get("payload")
    return getattr(event, "payload", None)


def _iter_hypotheses(events: Iterable[Any]) -> Iterable[Mapping[str, Any]]:
    for event in events or ():
        body = _body(_event_payload(event))
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        for container in (body, metadata):
            for key in ("agent_hypotheses", "hypotheses"):
                for item in container.get(key) or ():
                    if isinstance(item, Mapping):
                        yield item


def _first_text(item: Mapping[str, Any], keys: Sequence[str]) -> str:
    for key in keys:
        value = str(item.get(key) or "").strip()
        if value:
            return value
    return ""


def _class_of(item: Mapping[str, Any]) -> str:
    # Host target hypotheses use ``claim_class``. Omitting that spelling made
    # every real r35 hypothesis classless, so accepted/refuted obligations could
    # never close their matching hypothesis rows.
    for key in (
        "class",
        "claim_class",
        "category",
        "vulnerability_class",
        "claim_code",
    ):
        # One identity per class: the model's own spelling of a class the vocabulary
        # already names is that class, so two spellings cannot become two hypotheses
        # (and, through them, two obligations on one unit).
        token = class_alias(item.get(key))
        if token and not is_surface_category(token):
            return token
    return ""


@dataclass(frozen=True)
class HypothesisRecord:
    hypothesis_id: str
    claim: str
    target_binding: str
    claim_class: str
    evidence_criteria: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    status: str = "proposed"
    reason: str = ""
    origin: str = ""
    matched_claim_id: str = ""

    @property
    def open(self) -> bool:
        return self.status in {"proposed", "testing"}


@dataclass
class HypothesisLedger:
    records: dict[str, HypothesisRecord] = field(default_factory=dict)


def hypothesis_id_for(item: Mapping[str, Any]) -> str:
    declared = _first_text(item, ("hypothesis_id", "id", "claim_id"))
    if declared:
        return declared
    material = "|".join(
        (
            _first_text(item, ("target_binding", "target", "url", "endpoint")),
            _class_of(item),
            _first_text(item, ("claim", "statement", "summary"))[:200],
        )
    )
    return f"hypothesis:derived:{abs(hash(material)):x}"


def _targets_match(left: str, right: str) -> bool:
    left = str(left or "").strip().lower()
    right = str(right or "").strip().lower()
    if not left or not right:
        return False
    return left == right or left in right or right in left


def ledger_from_events(
    events: Sequence[Any],
    *,
    judgement_ledger: Any = None,
) -> HypothesisLedger:
    """Project the hypothesis ledger from recorded facts (no new events)."""

    ledger = HypothesisLedger()
    ordered_events = sorted(
        events,
        key=lambda event: (
            str(
                event.get("created_at")
                if isinstance(event, Mapping)
                else getattr(event, "created_at", "")
                or ""
            ),
            str(
                event.get("event_id")
                if isinstance(event, Mapping)
                else getattr(event, "event_id", "")
                or ""
            ),
        ),
    )
    for item in _iter_hypotheses(ordered_events):
        hypothesis_id = hypothesis_id_for(item)
        prior = ledger.records.get(hypothesis_id)
        criteria = tuple(
            str(entry).strip()
            for entry in (
                item.get("evidence_criteria")
                or item.get("criteria")
                or (item.get("why") if isinstance(item.get("why"), (list, tuple)) else ())
                or ()
            )
            if str(entry).strip()
        )
        refs = tuple(
            str(entry).strip()
            for entry in (item.get("evidence_refs") or item.get("evidence_ref_ids") or ())
            if str(entry).strip()
        )
        declared_status = str(item.get("status") or "").strip().lower()
        # ``proposed`` and ``testing`` are Agent-owned lifecycle states.  A
        # producer's terminal-looking token is ignored here: confirmation and
        # refutation remain Judge-owned and are filled from the judgement
        # ledger below.  r35 stored four ``testing`` hypotheses in Host state
        # while this projection reported all four as ``proposed``.
        status = (
            declared_status
            if declared_status in {"proposed", "testing"}
            else "proposed"
        )
        # Stage 1 and Host currently use local IDs such as ``H-03``.  The later
        # producer is the current owner of that local ID; keeping the first
        # occurrence made a Host finding permanently shadowed by a Stage-1 row
        # with the same number and a different target.
        ledger.records[hypothesis_id] = HypothesisRecord(
            hypothesis_id=hypothesis_id,
            claim=_first_text(item, ("claim", "statement", "summary")),
            target_binding=_first_text(item, ("target_binding", "target", "url", "endpoint")),
            claim_class=_class_of(item),
            evidence_criteria=criteria or (prior.evidence_criteria if prior else ()),
            evidence_refs=refs or (prior.evidence_refs if prior else ()),
            status=status,
            origin=str(item.get("origin") or (prior.origin if prior else "")),
        )
    if judgement_ledger is None:
        return ledger
    # Close what the judge already decided: a hypothesis ends the way the
    # judgement for the same class on the same target ends.
    for claim_id, record in (getattr(judgement_ledger, "records", {}) or {}).items():
        claim_class = class_alias(
            str(getattr(record, "claim_class", "") or "")
        )
        target = str(getattr(record, "target", "") or "")
        status = str(getattr(record, "status", "") or "")
        if not claim_class or not target:
            continue
        # Host obligations include the exact hypothesis identity. Use it before
        # the class+target fallback, otherwise two hypotheses about the same
        # parameter (for example quoted SQLi vs UNION SQLi) overwrite each other.
        declared_hypothesis_id = (
            claim_id.removeprefix("obligation:hypothesis:")
            if claim_id.startswith("obligation:hypothesis:")
            else ""
        )
        candidates = (
            (
                (declared_hypothesis_id, ledger.records[declared_hypothesis_id]),
            )
            if declared_hypothesis_id in ledger.records
            else tuple(ledger.records.items())
        )
        for hypothesis_id, hypothesis in candidates:
            if hypothesis.claim_class != claim_class:
                continue
            if not _targets_match(hypothesis.target_binding, target):
                continue
            if status == "accepted":
                new_status, reason = "confirmed", "judgement accepted"
            elif status == "refuted":
                new_status, reason = "refuted", str(getattr(record, "reason", "") or "refuted")
            elif status in {"inconclusive", "not_attempted"}:
                new_status, reason = status, str(getattr(record, "reason", "") or status)
            else:
                new_status, reason = "testing", status
            rank = {
                "proposed": 0,
                "testing": 1,
                "inconclusive": 2,
                "not_attempted": 2,
                # A successful Host judgement outranks a stage-local
                # not_attempted row for the same class/target.  Equal rank let
                # unrelated web obligations overwrite accepted Host findings.
                "confirmed": 3,
                "refuted": 3,
            }
            if rank.get(new_status, 0) < rank.get(hypothesis.status, 0):
                continue
            ledger.records[hypothesis_id] = HypothesisRecord(
                **{
                    **hypothesis.__dict__,
                    "status": new_status,
                    "reason": reason,
                    "matched_claim_id": claim_id,
                }
            )
    return ledger


def summarize(ledger: HypothesisLedger) -> dict[str, Any]:
    records = tuple(ledger.records.values())
    counts = {
        "proposed": 0,
        "testing": 0,
        "confirmed": 0,
        "refuted": 0,
        "inconclusive": 0,
        "not_attempted": 0,
    }
    for record in records:
        counts[record.status] = counts.get(record.status, 0) + 1
    open_count = counts["proposed"] + counts["testing"]
    return {
        "hypothesis_count": len(records),
        "hypotheses_open_count": open_count,
        "hypotheses_proposed_count": counts["proposed"],
        "hypotheses_testing_count": counts["testing"],
        "hypotheses_confirmed_count": counts["confirmed"],
        "hypotheses_refuted_count": counts["refuted"],
        "hypotheses_inconclusive_count": counts["inconclusive"],
        "hypotheses_not_attempted_count": counts["not_attempted"],
        "hypotheses_unresolved_count": (
            counts["inconclusive"] + counts["not_attempted"]
        ),
        "hypotheses_without_evidence_criteria_count": sum(
            1 for record in records if not record.evidence_criteria
        ),
        "hypotheses_never_tested_count": (
            counts["proposed"] + counts["not_attempted"]
        ),
        "hypotheses_closed_ratio": (
            round((counts["confirmed"] + counts["refuted"]) / len(records), 4)
            if records
            else 0.0
        ),
    }
