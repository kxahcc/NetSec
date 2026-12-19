"""The obligation graph's roles, as compositions of the ledgers that exist.

This module is the wiring half of the orchestration swap: the graph spec names
five roles (enumerate / decide / prove / verify / close), and each role is a
composition of pieces the platform already has, not a new engine:

* **enumerate** merges the three legal sources of an obligation into one ledger
  -- recorded observations (the mapping layer), the judgement ledger (verdicts
  already recorded) and the hypothesis ledger (what the model proposed).  One
  ledger, one identity space: the same unit x class cannot appear twice.
* **decide** asks the model which obligations to work next and validates the
  answer against the ledger.  A missing or invalid answer is a recorded fallback
  (:attr:`DECIDED_BY_FALLBACK`), never a silent default.
* **close** mirrors the completion gate: a run may end only when every obligation
  is terminal, and the remaining work is named.

The proof and verification of a single obligation stay where they already are:
``prove`` runs the existing host tool loop, and ``verify`` is the judgement ledger
plus the class standard.  Keeping those two out of this module is deliberate --
they are the parts that must keep working exactly as they do today.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping, Sequence

from netsec_v2_contracts.class_names import canonical_class_name

from .obligations import (
    ObligationLedger,
    ObligationRecord,
    ObligationKey,
    STATUS_ACCEPTED,
    STATUS_INCONCLUSIVE,
    STATUS_NOT_ATTEMPTED,
    STATUS_PENDING,
    STATUS_REFUTED,
    TERMINAL_STATUSES,
    is_surface_fact_class,
    obligation_id as build_obligation_id,
    merge_records,
    obligations_from_hypotheses,
    obligations_from_judgements,
)
from .recon_obligations import build_recon_obligations
from .role_registry import role_for_domain

DECIDED_BY_MODEL = "model"
DECIDED_BY_FALLBACK = "fallback"

#: Why a fallback happened, so the reading can distinguish the causes.
FALLBACK_NO_MODEL = "no_model_selection_available"
FALLBACK_INVALID_SELECTION = "model_selection_did_not_match_the_ledger"

#: Why a batch was not chosen again: nothing about the open set changed since the
#: recorded one.  The model owns the order, and re-asking it the same question is not
#: a second opinion -- measured on eng_8de26749375f4715b088, after the phase-2 handoff
#: the lane asked the selector 95 more times over 55 minutes while the same nine
#: obligations sat open in the running disposal lane.
REUSE_NO_NEW_OBLIGATION = "no_new_obligation_since_the_previous_batch"


def merge_ledgers(*ledgers: ObligationLedger) -> ObligationLedger:
    """Union of ledgers, keyed by obligation id; a terminal state always wins."""

    merged = ObligationLedger()
    for ledger in ledgers:
        if ledger is None:
            continue
        for obligation_id, record in ledger.records.items():
            previous = merged.records.get(obligation_id)
            merged.records[obligation_id] = (
                merge_records(previous, record) if previous is not None else record
            )
    return merged


def _event_body(event: Any) -> Mapping[str, Any]:
    """An event's own payload, whether it arrives as a record or as a stored document."""

    payload = (
        event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    )
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, Mapping) else payload


def _event_type(event: Any) -> str:
    return str(
        event.get("event_type") if isinstance(event, Mapping) else getattr(event, "event_type", "")
        or ""
    )


def _surface_identity(
    *, target: Any, method: Any, parameter: Any, claim_class: Any
) -> tuple[str, str, str, str]:
    normalized_method = str(method or "GET").strip().upper()
    normalized_parameter = str(parameter or "").strip().lower()
    normalized_class = canonical_class_name(claim_class)
    key = ObligationKey.build(
        domain="web",
        unit_kind="input",
        claim_class=normalized_class,
        endpoint=str(target or "").strip(),
        method=normalized_method,
        location="query" if normalized_parameter else "",
        name=normalized_parameter,
    )
    return (
        key.unit_id,
        normalized_method,
        normalized_parameter,
        normalized_class,
    )


def obligations_from_applicability_records(events: Sequence[Any]) -> ObligationLedger:
    """The model's per-unit applicability calls, as work on the table.

    Measured on the second acceptance run (r24): the model wrote **158** applicability
    records -- per unit, which classes can apply with a basis, or which it narrowed away and
    why -- and **not one of them became an obligation**.  The ledger's classes came from the
    mapping lane's facts and the model's hypotheses only, so "sqli applies to this input
    point" never turned into "decide sqli on this input point": the coverage reading said 52
    of 54 input points were never tested in a run that had just judged every one of them.

    A record that names classes opens one obligation per unit x class.  A record that only
    *narrows* classes away opens nothing: "this does not apply here" is a decision, and the
    record itself is where a reader finds it.
    """

    latest: dict[tuple[str, str, str, str], Mapping[str, Any]] = {}
    judged: dict[tuple[str, str, str, str], Mapping[str, Any]] = {}
    for event in events or ():
        body = _event_body(event)
        if not body:
            continue
        if _event_type(event) == "host.evidence.judged":
            for hypothesis in body.get("hypotheses") or ():
                if not isinstance(hypothesis, Mapping):
                    continue
                status = str(hypothesis.get("status") or "").strip().lower()
                if status not in TERMINAL_STATUSES:
                    continue
                identity = _surface_identity(
                    target=hypothesis.get("target"),
                    method=hypothesis.get("method"),
                    parameter=hypothesis.get("parameter"),
                    claim_class=hypothesis.get("claim_class") or hypothesis.get("class"),
                )
                if all(identity):
                    judged[identity] = dict(hypothesis)
        metadata = body.get("metadata") if isinstance(body.get("metadata"), Mapping) else {}
        for holder in (body, metadata):
            for row in holder.get("applicability_records") or ():
                if not isinstance(row, Mapping):
                    continue
                endpoint = str(
                    row.get("endpoint") or row.get("url") or row.get("target") or ""
                ).strip()
                classes = [
                    str(item).strip() for item in (row.get("classes") or ()) if str(item).strip()
                ]
                if not endpoint or not classes:
                    continue
                identity = (
                    endpoint,
                    str(row.get("method") or "GET").strip().upper() or "GET",
                    str(row.get("location") or "").strip().lower(),
                    str(row.get("name") or "").strip(),
                )
                latest[identity] = row

    ledger = ObligationLedger()
    for row in latest.values():
        endpoint = str(row.get("endpoint") or row.get("url") or row.get("target") or "").strip()
        location = str(row.get("location") or "").strip()
        name = str(row.get("name") or "").strip()
        method = str(row.get("method") or "GET").strip().upper() or "GET"
        narrowed = {
            canonical_class_name(item)
            for item in (row.get("narrowed") or row.get("narrowed_classes") or ())
            if str(item).strip()
        }
        basis = tuple(str(item) for item in (row.get("basis") or ()) if str(item).strip())
        has_narrowing_basis = bool(basis) and bool(str(row.get("reason") or "").strip())
        for claim_class in (
            str(item).strip() for item in (row.get("classes") or ()) if str(item).strip()
        ):
            normalized_class = canonical_class_name(claim_class)
            if is_surface_fact_class(normalized_class):
                # Login fields and technology labels are observations, not proof work.
                continue
            identity = _surface_identity(
                target=endpoint,
                method=method,
                parameter=name,
                claim_class=normalized_class,
            )
            verdict = judged.get(identity)
            verdict_status = (
                str(verdict.get("status") or "").strip().lower() if verdict else ""
            )
            counterexample = verdict.get("counterexample") if verdict else None
            if verdict_status in {STATUS_ACCEPTED, STATUS_REFUTED, STATUS_INCONCLUSIVE, STATUS_NOT_ATTEMPTED}:
                status = verdict_status
                evidence_refs = tuple(
                    str(item) for item in (verdict.get("evidence_refs") or ()) if str(item).strip()
                )
                reason = str(verdict.get("reason") or "")[:400]
                missing: tuple[str, ...] = ()
            elif normalized_class in narrowed and has_narrowing_basis:
                status = STATUS_NOT_ATTEMPTED
                evidence_refs = basis
                reason = "Applicability narrowed with recorded basis: " + str(
                    row.get("reason") or ""
                )[:300]
                missing = ()
            else:
                status = STATUS_PENDING
                evidence_refs = basis
                reason = str(row.get("reason") or "")[:400]
                missing = ("prove",)
            key = ObligationKey.build(
                domain=str(row.get("domain") or "web"),
                unit_kind="input" if (name or location) else "endpoint",
                claim_class=claim_class,
                endpoint=endpoint,
                method=method,
                location=location or ("query" if name else ""),
                name=name,
            )
            record = ObligationRecord(
                obligation_id=build_obligation_id(key),
                key=key,
                status=status,
                origin="applicability",
                reason=reason,
                evidence_refs=evidence_refs,
                missing=missing,
                counterexample=counterexample,
            )
            ledger.records.setdefault(record.obligation_id, record)
    return ledger


def build_obligations_for_run(
    *,
    events: Sequence[Any] = (),
    assessment: Any = None,
    judgement_ledger: Any = None,
    hypothesis_ledger: Any = None,
    evidence_by_unit: Mapping[str, Sequence[str]] | None = None,
    extra_urls: Iterable[str] = (),
    extra_inputs: Iterable[Mapping[str, Any]] = (),
) -> ObligationLedger:
    """Enumerate a run's obligations from every legal source, into one ledger.

    The three sources answer different questions -- what was observed, what has
    already been judged, and what the model proposed -- and they deliberately
    share one identity space, so a unit x class judged by the judge and proposed
    again by the model is one obligation, not two.
    """

    from_judgements = (
        obligations_from_judgements(judgement_ledger) if judgement_ledger is not None else None
    )
    from_hypotheses = (
        obligations_from_hypotheses(hypothesis_ledger) if hypothesis_ledger is not None else None
    )
    # The intel source (C17): a fingerprint that produced CVE candidates names classes
    # the model asked about, so "this component has known issues" becomes work on the
    # table.  It never carries a verdict -- the obligation starts open like any other.
    from .intel_obligations import obligations_from_intel
    from .recon_ratings import unit_ratings_from_events

    from_intel = obligations_from_intel(events) if events else None
    # The mapping layer's risk grading is the model's recorded call (C41); the ledger and
    # the ranked target set read the same source, so a unit cannot be ranked here and
    # unrated there.
    recon = build_recon_obligations(
        events=tuple(events) or (),
        assessment=assessment,
        evidence_by_unit=evidence_by_unit,
        extra_urls=tuple(extra_urls),
        extra_inputs=tuple(extra_inputs),
        risk_by_unit=unit_ratings_from_events(events) if events else None,
    )
    # The model's own per-unit calls (r24): 158 applicability records decided which classes
    # apply to which input points, and until now they opened no work at all.
    from_applicability = obligations_from_applicability_records(events) if events else None
    return merge_ledgers(
        recon, from_judgements, from_hypotheses, from_intel, from_applicability
    )


def open_obligations(ledger: ObligationLedger) -> tuple[ObligationRecord, ...]:
    """The work still on the table, in a stable order (hypotheses first)."""

    return tuple(sorted(ledger.open_records(), key=_order_key))


def obligation_summary_from_events(events: Sequence[Any]) -> dict[str, Any]:
    """The run's obligation reading, derived from what the run recorded.

    One source, the same events the judge and the workspace projection read: the
    judgement ledger supplies the verdicts (the obligation ledger adopts them, it
    does not copy them), the hypothesis ledger supplies what the model proposed, and
    the recorded observations supply the units.  The returned mapping is the
    ledger's own summary, published unrenamed so the graph and the reports read one
    vocabulary.
    """

    return obligation_ledger_from_events(events).summarize()


def obligation_ledger_from_events(events: Sequence[Any]) -> ObligationLedger:
    """The run's obligation ledger, derived only from what the run recorded."""

    from .endpoint_coverage import probed_evidence
    from .hypothesis_ledger import ledger_from_events as hypothesis_ledger_from_events
    from .judgement_ledger import ledger_from_events as judgement_ledger_from_events

    recorded = tuple(events)
    judgements = judgement_ledger_from_events(recorded)
    hypotheses = hypothesis_ledger_from_events(recorded, judgement_ledger=judgements)
    return build_obligations_for_run(
        events=recorded,
        judgement_ledger=judgements,
        hypothesis_ledger=hypotheses,
        # Observations ground the units they actually fetched; everything else stays
        # open with a name for what it is missing.
        evidence_by_unit=probed_evidence(recorded),
    )


#: One mission's coverage, frozen at the moment it stopped working.
MISSION_COVERAGE_EVENT = "mission.coverage_snapshot.recorded"


def mission_coverage_payload(
    *,
    engagement_id: str,
    mission_id: str,
    graph_run_id: str,
    graph_run_status: str,
    events: Sequence[Any],
) -> dict[str, Any]:
    """The mission's coverage as of the terminal transition, for the record.

    A mission's coverage is derived from the engagement's live event log, so without a
    snapshot a *finished* mission's numbers keep moving as its sibling lane records more --
    the same mission reads 95% one day and 90% the next, and two runs cannot be compared.
    One snapshot at the terminal transition is what makes "this mission: N accepted, M open"
    a fact rather than a reading that depends on when somebody looked.

    Live work is unaffected: an open mission still reads the live ledger, and the snapshot is
    only ever written when the graph run reached a terminal status.
    """

    from datetime import datetime, timezone

    ledger = obligation_ledger_from_events(events_of_mission(events, mission_id))
    gaps = [
        {
            "obligation_id": record.obligation_id,
            "status": record.status,
            "class": record.key.claim_class,
            "unit": record.key.unit_id,
            "missing": list(record.missing),
            "reason": record.reason,
        }
        for record in ledger.open_records()
    ]
    return {
        "schema_version": "netsec.mission_coverage/1",
        "engagement_id": engagement_id,
        "mission_id": mission_id,
        "graph_run_id": graph_run_id,
        "graph_run_status": graph_run_status,
        "summary": ledger.summarize(),
        "gaps": gaps[:20],
        "frozen_at": datetime.now(timezone.utc).isoformat(),
    }


def events_of_mission(events: Sequence[Any], mission_id: str) -> tuple[Any, ...]:
    """The events whose obligations one mission owns: its own, plus the engagement's.

    Both lanes of a two-stage engagement write into the same event log, so an unscoped
    ledger lets one mission's open work decide another mission's completion -- and lets
    a *finished* mission's coverage reading move when its sibling lane records
    something new.  Measured on r22 (2026-09-18): a completed Recon mission and five
    open recon obligations inside one reading, in the same engagement.

    An owner-less event (no ``mission_id``) is an engagement-level fact -- scope,
    approvals, the candidate list -- and belongs to every mission that reads the log.
    """

    wanted = str(mission_id or "").strip()
    if not wanted:
        return tuple(events or ())
    scoped: list[Any] = []
    for event in events or ():
        if isinstance(event, Mapping):
            owner = str(event.get("mission_id") or "").strip()
        else:
            owner = str(getattr(event, "mission_id", "") or "").strip()
        if not owner or owner == wanted:
            scoped.append(event)
    return tuple(scoped)


def _order_key(record: ObligationRecord) -> tuple[int, str, str]:
    """A hypothesis is the model's own lead, so it goes first; then deterministic."""

    origin_rank = 0 if record.origin == "hypothesis" else 1
    return (origin_rank, record.key.unit_kind, record.obligation_id)


def decide_next_batch(
    ledger: ObligationLedger,
    *,
    limit: int = 3,
    model_hook: Callable[[Sequence[Mapping[str, Any]]], Any] | None = None,
    previous_batch: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Choose the next batch of obligations, with a stated reason.

    ``model_hook`` receives the open obligations (as payloads) and returns the ids
    it wants to work next.  The platform validates the answer against the ledger:
    an id the ledger does not hold, or no answer at all, falls back to the
    deterministic order and *says so* -- a fallback is a recorded state, never a
    silent default (`decided_by` and `fallback_reason` are always present).

    ``previous_batch`` is the batch this run already recorded.  When the set of open
    obligations is exactly the one that batch was chosen over, the recorded batch
    stands and the hook is not asked again: it is the same question, and answering it
    again cannot be a second opinion.  The result says ``reused`` so a reader can tell
    "the model just chose" from "the earlier choice still holds".
    """

    open_records = open_obligations(ledger)
    open_ids = {record.obligation_id for record in open_records}
    ordered_open_ids = [record.obligation_id for record in open_records]
    wanted = min(max(1, int(limit)), len(open_records))

    reuse = _reusable_batch(previous_batch, ordered_open_ids)
    if reuse is not None:
        return reuse

    if model_hook is not None and open_records:
        try:
            proposed = model_hook(tuple(record.to_payload() for record in open_records))
        except Exception:  # noqa: BLE001 - a broken hook is a fallback, not a crash
            proposed = None
        proposed_ids = _ids_of(proposed)
        if proposed_ids and set(proposed_ids) <= open_ids:
            return {
                "selected": list(proposed_ids[:wanted]),
                "decided_by": DECIDED_BY_MODEL,
                "fallback_reason": "",
                "reason": _reason_of(proposed),
                "open_count": len(open_records),
            }
        if proposed_ids:
            return _fallback(
                open_records[:wanted],
                len(open_records),
                FALLBACK_INVALID_SELECTION,
            )
    return _fallback(open_records[:wanted], len(open_records), FALLBACK_NO_MODEL)


def _reusable_batch(
    previous_batch: Mapping[str, Any] | None,
    ordered_open_ids: Sequence[str],
) -> dict[str, Any] | None:
    """The recorded batch, when nothing about the open set has changed since it was made."""

    if not isinstance(previous_batch, Mapping) or not ordered_open_ids:
        return None
    recorded = [str(item) for item in (previous_batch.get("open_ids") or ())]
    if recorded != list(ordered_open_ids):
        return None
    open_set = set(ordered_open_ids)
    selected = [
        item
        for item in (str(entry) for entry in (previous_batch.get("selected") or ()))
        if item in open_set
    ]
    if not selected:
        return None
    return {
        "selected": selected,
        "decided_by": str(previous_batch.get("decided_by") or DECIDED_BY_MODEL),
        "fallback_reason": str(previous_batch.get("fallback_reason") or ""),
        "reason": str(previous_batch.get("selection_reason") or ""),
        "open_count": len(ordered_open_ids),
        "reused": True,
        "reuse_reason": REUSE_NO_NEW_OBLIGATION,
    }


def _reason_of(proposed: Any) -> str:
    """The one sentence a chooser gave for its order, when it gave one."""

    if not isinstance(proposed, Mapping):
        return ""
    for key in ("reason", "selection_reason", "why", "reasoning"):
        text = str(proposed.get(key) or "").strip()
        if text:
            return text[:600]
    return ""


def _ids_of(proposed: Any) -> tuple[str, ...]:
    if isinstance(proposed, Mapping):
        proposed = proposed.get("obligation_ids") or proposed.get("selected") or ()
    if isinstance(proposed, str):
        proposed = (proposed,)
    return tuple(str(item).strip() for item in (proposed or ()) if str(item).strip())


def _fallback(
    records: Sequence[ObligationRecord],
    open_count: int,
    reason: str,
) -> dict[str, Any]:
    return {
        "selected": [record.obligation_id for record in records],
        "decided_by": DECIDED_BY_FALLBACK,
        "fallback_reason": reason,
        "reason": "",
        "open_count": open_count,
    }


def close_state(ledger: ObligationLedger) -> dict[str, Any]:
    """Whether the run may close, and what is still missing if it may not.

    This is the same question the completion gate asks (the ledger is the single
    source), expressed for the graph's ``close`` role: ready means every obligation
    reached a terminal state, and the gaps name the ones that did not.

    **Two questions, two readings** (found on the 2026-09-18 stage-boundary run): "may
    this run close?" is ``open == 0`` -- the four terminal states are all terminal, and a
    terminal state always carries the reason it ended that way.  "What did this run not
    prove?" is ``ledger.gaps()``, which is *wider*: it also lists obligations that ended
    terminally with nothing accepted, and that is what the report's coverage-gap section
    reads.  Using the wider reading as the gate made a run closable only if *every*
    obligation was accepted -- measured live: the ledger read ``open_obligation_count=0``
    (65 obligations, 53 accepted, 6 not_attempted, 6 inconclusive) while this gate
    reported ``gap_count=12``, so the run could never close, no report was written, and
    the worker pool kept advancing generations that had nowhere to go.

    An *empty* ledger is not a closed run: nothing was enumerated, so the coverage
    denominator is zero and every rate derived from it is vacuous.  A probe run of
    the obligation graph closed exactly this way (``obligation_total=0``,
    ``obligation_terminal_rate=1.0``, ``node_runs=enumerate,decide,close``) while the
    engagement was still producing its surface -- a clean-looking completion that
    had worked on nothing.

    ``unproved_count`` travels with the answer as a *reading*: how many terminal
    obligations ended without an acceptance.  It is not part of "ready".
    """

    summary = ledger.summarize()
    total = int(summary.get("obligation_total") or 0)
    open_records = ledger.open_records()
    gaps = [
        {
            "obligation_id": record.obligation_id,
            "status": record.status,
            "domain": record.key.domain,
            "class": record.key.claim_class,
            "unit": record.key.unit_id,
            "missing": list(record.missing),
            "reason": record.reason,
        }
        for record in open_records
    ]
    if total == 0:
        gaps = [
            {
                "obligation_id": "",
                "missing": ["obligations_empty"],
                "reason": (
                    "nothing was enumerated from this run's recorded observations; "
                    "an empty ledger cannot be a closed run"
                ),
            }
        ]
    return {
        "ready": bool(total) and not open_records,
        "gap_count": len(gaps),
        "gaps": gaps,
        "unproved_count": len(ledger.gaps()),
        "obligations_empty": total == 0,
        "summary": summary,
    }


#: domain -> the lane that proves it.  A lane owns its equipment and the evidence its
#: verdict has to satisfy; this table is the disposition layer's routing, and an
#: obligation whose domain has no lane is a *gap*, never a quiet fallback into
#: another lane's machinery (the host lane's Stage-2 handoff proved that the hard
#: way: every web obligation was sent there and the handoff refused them).
#: One lane per domain.  ``recon`` is the mapping lane: proving "this endpoint/input
#: exists" means observing it, which is what the surface lane does.  ``web`` and
#: ``host`` are disposal lanes that today prove through the same machinery (the Host
#: run's channel validation), so both enter through the Host stage -- what differs is
#: the obligation's evidence standard, not the entry point.  A domain with no lane is
#: a gap, never a quiet detour into another lane.
def prove_lane_for(domain: str) -> dict[str, Any]:
    """Where an obligation of this domain is proved, or the gap that says where not.

    The routing is the role registry's (C23): a role owns a domain and names the lane that
    proves it.  Adding a division is adding a role, not editing the graph -- and a domain
    with no role keeps its named gap instead of being sent through equipment that does not
    own its evidence.
    """

    key = str(domain or "").strip().lower()
    role = role_for_domain(key)
    if role is not None:
        return {
            "lane": role.lane,
            "node_id": role.node_id,
            "gap": "",
            "reason": "",
            "capability_surface": role.capability_surface,
            "evidence_owner": role.evidence_owner,
        }
    name = key or "unknown"
    return {
        "lane": "",
        "node_id": "",
        "gap": f"lane_not_built_for_domain:{name}",
        "reason": (
            f"no lane proves {name} obligations yet; sending them through another lane "
            "would decide with equipment that does not own them"
        ),
    }


def decide_patch(
    ledger: ObligationLedger,
    *,
    limit: int = 3,
    model_hook: Any = None,
    previous_batch: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The supervisor's choice as a state patch, with its reason and its lane plan.

    The model owns the order: ``model_hook`` is how it answers.  A missing or invalid
    answer falls back to the ledger's deterministic order and *says so*
    (``decided_by`` / ``fallback_reason``), so "the model chose" and "nobody chose"
    are different readings.
    """

    decision = decide_next_batch(
        ledger, limit=limit, model_hook=model_hook, previous_batch=previous_batch
    )
    selected = [str(item) for item in decision.get("selected") or ()]
    open_ids = [
        str(record.obligation_id) for record in open_obligations(ledger)
    ]
    records = {record.obligation_id: record for record in ledger.records.values()}
    lanes: dict[str, int] = {}
    lane_gaps: list[str] = []
    for obligation_id in selected:
        record = records.get(obligation_id)
        plan = prove_lane_for(record.key.domain if record is not None else "")
        lanes[plan["lane"] or "unassigned"] = lanes.get(plan["lane"] or "unassigned", 0) + 1
        if plan["gap"]:
            lane_gaps.append(f"{plan['gap']}:{obligation_id}")
    return {
        "selected_obligation_ids": selected,
        "current_obligation_id": selected[0] if selected else "",
        "next_action": (
            f"work_selected_obligation:{selected[0]}" if selected else "no_work_look_for_more_surface"
        ),
        "metadata": {
            "obligation_batch": {
                "schema_version": "netsec.obligation_batch/1",
                "selected": selected,
                # What was open when this batch was chosen.  The next decision compares
                # against it, so "nothing changed" is a reading rather than a guess.
                "open_ids": open_ids,
                "decided_by": decision.get("decided_by", ""),
                "fallback_reason": decision.get("fallback_reason", ""),
                "reused": bool(decision.get("reused")),
                "reuse_reason": str(decision.get("reuse_reason") or ""),
                # Why this order: the model's sentence when it chose, and the reason
                # the platform ordered the batch when nobody chose.
                "selection_reason": decision.get("reason", ""),
                "open_count": int(decision.get("open_count") or 0),
                "lanes": lanes,
                "lane_gaps": lane_gaps[:20],
            }
        },
    }
