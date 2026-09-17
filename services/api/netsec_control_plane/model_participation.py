"""How much of the routing did the model actually do (F15), and did it recover (F16).

Model participation was wired point by point and every failure mode looked the same
from outside: the patch was empty.  Measured 2026-09-17, that hid a real defect --
the only call site sat inside a node that is **not** a decision point, so the
proposal was never applied even with routing enabled.

The wiring now records a decision per node visit (``resolve_global_model_route``
puts it in the service result's audit payload).  This module turns those records
into the readings the design asked for:

* per outcome: ``present`` / ``absent`` / ``illegal`` / ``error`` /
  ``routing_disabled`` / ``not_a_decision_point``;
* per decision point, and the alarms that matter: a decision point that never got
  to see a proposal (``absent``) or got one it could not use (``illegal``);
* whether the model **recovered** after a rejection: the next ask at that node
  produced a legal proposal (``model_proposal_recovered_count``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from netsec_agent_framework.graph_semantics import MODEL_ROUTABLE_NODES, MODEL_ROUTE_OUTCOMES

#: Outcomes that mean "this decision point did not get a usable proposal".
_NEEDS_ATTENTION = ("absent", "illegal", "error")


#: Report snapshots embed the same run state, so the decisions inside them are
#: copies of decisions another event already carries.  Counting them made the
#: reading look like the model was asked three times as often as it was.
_SNAPSHOT_EVENT_PREFIXES = ("report.",)


def _audit_decisions(body: Any) -> list[Mapping[str, Any]]:
    if not isinstance(body, Mapping):
        return []
    audit = body.get("audit_payload")
    if isinstance(audit, Mapping) and isinstance(audit.get("model_route_decision"), Mapping):
        return [audit["model_route_decision"]]
    return []


def _decisions_of(event: Any) -> list[Mapping[str, Any]]:
    """Every routing decision carried by one event, wherever it is recorded.

    F77 (r22, 2026-09-17): the router records one decision per conditional node
    visit inside the service result's audit payload, which the durable event
    reaches as ``payload.final_state.metadata.service_handler_results[*]
    .audit_payload.model_route_decision``.  The first version only looked at a
    top-level ``audit_payload`` and therefore reported ``decisions=0`` for a run
    that recorded sixteen -- a reading that told the operator the model was
    never consulted, which was false.
    """

    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return []
    if str(getattr(event, "event_type", "") or "").startswith(_SNAPSHOT_EVENT_PREFIXES):
        return []
    found: list[Mapping[str, Any]] = []
    nested = payload.get("payload")
    for body in (payload, nested):
        found.extend(_audit_decisions(body))
    final_state = payload.get("final_state")
    metadata = final_state.get("metadata") if isinstance(final_state, Mapping) else None
    for container in (payload, final_state, metadata, payload.get("metadata")):
        if not isinstance(container, Mapping):
            continue
        results = container.get("service_handler_results")
        if not isinstance(results, (list, tuple)):
            continue
        for result in results:
            found.extend(_audit_decisions(result))
    return found


def collect_model_route_decisions(events: Iterable[Any]) -> list[dict[str, Any]]:
    """Every recorded routing decision, in order."""

    rows: list[dict[str, Any]] = []
    for event in events or ():
        event_id = str(getattr(event, "event_id", "") or "")
        seen: set[str] = set()
        for decision in _decisions_of(event):
            node_id = str(decision.get("node_id") or "")
            key = f"{event_id}:{node_id}:{decision.get('outcome')}"
            if key in seen:
                continue
            seen.add(key)
            rows.append(dict(decision))
    return rows


def summarize_model_participation(events: Iterable[Any]) -> dict[str, Any]:
    """The F15/F16 readings over one engagement's recorded decisions."""

    rows = collect_model_route_decisions(events)
    outcomes: dict[str, int] = {name: 0 for name in MODEL_ROUTE_OUTCOMES}
    by_node: dict[str, dict[str, int]] = {}
    alarms: list[str] = []
    recovered = 0
    # "Recovered" is per decision point: a rejection, then a legal proposal at the
    # same node later in the stream.  Decisions at other nodes in between do not
    # reset it -- the model's next attempt at that branch point is what counts.
    pending_rejection: dict[str, str] = {}
    for row in rows:
        outcome = str(row.get("outcome") or "not_a_decision_point")
        node = str(row.get("node_id") or "")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        counts = by_node.setdefault(node, {name: 0 for name in MODEL_ROUTE_OUTCOMES})
        counts[outcome] = counts.get(outcome, 0) + 1
        if outcome in _NEEDS_ATTENTION:
            pending_rejection[node] = outcome
            if node in MODEL_ROUTABLE_NODES:
                alarms.append(
                    f"{node}: model proposal {outcome}"
                    + (f" ({row.get('reason')})" if row.get("reason") else "")
                )
            continue
        if outcome == "present" and node in pending_rejection:
            recovered += 1
            pending_rejection.pop(node, None)
    decision_points = {
        node: by_node.get(node, {name: 0 for name in MODEL_ROUTE_OUTCOMES})
        for node in sorted(MODEL_ROUTABLE_NODES)
    }
    return {
        "model_route_decision_count": len(rows),
        "model_route_outcomes": outcomes,
        "model_route_by_node": dict(sorted(by_node.items())),
        "model_route_decision_points": decision_points,
        "model_proposal_present_count": outcomes.get("present", 0),
        "model_proposal_absent_count": outcomes.get("absent", 0),
        "model_proposal_illegal_count": outcomes.get("illegal", 0),
        "model_proposal_error_count": outcomes.get("error", 0),
        "model_proposal_recovered_count": recovered,
        "model_route_alarms": alarms,
        "readable": (
            f"decisions={len(rows)} present={outcomes.get('present', 0)} "
            f"absent={outcomes.get('absent', 0)} illegal={outcomes.get('illegal', 0)} "
            f"recovered={recovered}"
        ),
    }
