"""Subagents as obligation twins, and whether anyone actually worked them (C24/C25).

Two questions this answers, both from recorded facts:

* **C24 -- is the child bound to work?**  A subagent spawned for a channel is a *twin* of
  the (unit x class) obligation that channel stands for.  The binding is computed from the
  one obligation ledger and travels in the task metadata, so "this child's verdict closes
  which obligation" is answerable; a child whose channel is not in the ledger says so
  (``not_in_ledger``) instead of looking identical to a bound one.
* **C25 -- did anybody work it?**  F55 left this undiagnosed: tasks sat ``ready`` for
  60-80s with matching owner/kind and no evidence to say whether a worker tried and was
  skipped, or was never offered.  The reading distinguishes the three states a spawned
  task can be in: claimed, claim-missed (someone tried; a filter said no), or neither --
  and only the last one is the blind spot.

Nothing here gates spawning: the ledger's own discipline is to get the reading
first and not to tighten on a guess.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .obligations import STATUS_PENDING, ObligationKey, obligation_id

TASK_CREATED_EVENT = "agent_runtime.task_created"
AGENT_REGISTERED_EVENT = "agent_graph.registered"
CLAIM_EVENT = "agent_runtime.task_claimed"
CLAIM_MISSED_EVENT = "agent_runtime.task_claim_missed"
LEASE_EVENTS = frozenset({"agent_runtime.task_leased", "agent_runtime.task_lease_acquired"})

def _event_type(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _payload(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if isinstance(payload, Mapping) and isinstance(payload.get("payload"), Mapping):
        return payload["payload"]
    return payload if isinstance(payload, Mapping) else {}


def obligation_id_for_channel(channel: Mapping[str, Any]) -> str:
    """The obligation identity a channel stands for ("" when it cannot be formed).

    Unit = the channel's URL, class = the channel's category, and both have to be
    present: the ledger refuses to invent an identity, so this does too.
    """

    target = str(channel.get("url") or channel.get("target") or channel.get("endpoint") or "").strip()
    claim_class = str(channel.get("category") or channel.get("class") or "").strip()
    if not target or not claim_class:
        return ""
    key = ObligationKey.build(
        domain="web" if "://" in target else "host",
        unit_kind="endpoint" if "://" in target else "service",
        claim_class=claim_class,
        endpoint=target,
    )
    return obligation_id(key)


def bind_subagent_to_obligation(
    channel: Mapping[str, Any],
    *,
    ledger: Any = None,
) -> dict[str, Any]:
    """The binding a spawned child carries: the obligation id, or why there is none."""

    candidate = obligation_id_for_channel(channel)
    if not candidate:
        return {"obligation_ids": [], "obligation_binding": "no_unit_or_class"}
    known = getattr(ledger, "records", None) if ledger is not None else None
    if isinstance(known, Mapping) and candidate in known:
        record = known[candidate]
        return {
            "obligation_ids": [candidate],
            "obligation_binding": "ledger",
            "obligation_status": str(getattr(record, "status", STATUS_PENDING) or STATUS_PENDING),
        }
    return {
        "obligation_ids": [],
        "obligation_binding": "not_in_ledger",
        "obligation_id_candidate": candidate,
    }


def _spawned_tasks(events: Iterable[Any]) -> dict[str, dict[str, Any]]:
    tasks: dict[str, dict[str, Any]] = {}
    for event in events or ():
        if _event_type(event) != TASK_CREATED_EVENT:
            continue
        body = _payload(event)
        task = body.get("task") if isinstance(body.get("task"), Mapping) else body
        metadata = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
        if not (
            metadata.get("spawned_by")
            or str(metadata.get("source") or "") == "agent_spawn"
            or str(metadata.get("spawn_reason") or "") == "model_delegation"
        ):
            continue
        task_id = str(task.get("task_id") or "")
        if not task_id:
            continue
        tasks[task_id] = {
            "task_id": task_id,
            "worker_kind": str(task.get("worker_kind") or ""),
            "obligation_ids": [
                str(item) for item in (metadata.get("obligation_ids") or ()) if str(item)
            ],
            "obligation_binding": str(metadata.get("obligation_binding") or ""),
            "assigned_channel": (
                (metadata.get("parent_context") or {}).get("assigned_channel")
                if isinstance(metadata.get("parent_context"), Mapping)
                else {}
            ),
        }
    return tasks


def summarize_subagent_binding(events: Iterable[Any]) -> dict[str, Any]:
    """Bound vs unbound children, and whether each spawned task was ever offered work."""

    recorded = tuple(events or ())
    tasks = _spawned_tasks(recorded)
    claimed: set[str] = set()
    claim_missed: set[str] = set()
    for event in recorded:
        event_type = _event_type(event)
        if event_type not in {CLAIM_EVENT, CLAIM_MISSED_EVENT, *LEASE_EVENTS}:
            continue
        body = _payload(event)
        task_id = str(body.get("task_id") or body.get("id") or "")
        if not task_id:
            continue
        if event_type == CLAIM_MISSED_EVENT:
            claim_missed.add(task_id)
        else:
            claimed.add(task_id)

    # C24's second half: a child that finished should have moved its obligation.
    terminal_bound: list[str] = []
    settled: dict[str, str] = {}
    ledger_records: dict[str, Any] = {}
    try:
        from .obligation_runtime import obligation_ledger_from_events

        ledger = obligation_ledger_from_events(recorded)
        ledger_records = dict(ledger.records)
        settled = {
            record.obligation_id: record.status for record in ledger.records.values()
        }
    except Exception:  # noqa: BLE001 - the reading must not break the report
        settled = {}

    # Older fan-out tasks carried the full assigned channel but no obligation id
    # because the board id and the channel id had drifted.  The read model can
    # recompute the deterministic identity from the channel the spawn actually
    # assigned; it never invents a channel or a verdict.
    for task in tasks.values():
        if task["obligation_ids"]:
            continue
        candidate = obligation_id_for_channel(task["assigned_channel"])
        if candidate and candidate in ledger_records:
            task["obligation_ids"] = [candidate]
            task["obligation_binding"] = "ledger_replay"

    bound = [task for task in tasks.values() if task["obligation_ids"]]
    unbound = [task for task in tasks.values() if not task["obligation_ids"]]
    bindings = {task["obligation_binding"] for task in tasks.values() if task["obligation_binding"]}
    never_claimed = [
        task["task_id"]
        for task in tasks.values()
        if task["task_id"] not in claimed
    ]
    blind_spots = [
        task_id
        for task_id in never_claimed
        if task_id not in claim_missed
    ]
    opened_by_children = {
        obligation_id_value
        for task in bound
        for obligation_id_value in task["obligation_ids"]
    }
    terminal_bound = [
        obligation_id_value
        for obligation_id_value in sorted(opened_by_children)
        if settled.get(obligation_id_value) not in {None, STATUS_PENDING}
    ]
    writeback_gap = [
        obligation_id_value
        for obligation_id_value in sorted(opened_by_children)
        if obligation_id_value not in terminal_bound
    ]

    return {
        "subagent_spawned_count": len(tasks),
        "subagent_obligation_bound_count": len(bound),
        "subagent_obligation_unbound_count": len(unbound),
        "subagent_obligation_bindings": tuple(sorted(bindings)),
        "subagent_obligation_claimed_count": sum(
            1 for task in bound if task["task_id"] in claimed
        ),
        "subagent_obligation_terminal_count": len(terminal_bound),
        # Named, not guessed: this is what F55 could not answer.
        "subagent_never_claimed_count": len(never_claimed),
        "subagent_claim_missed_count": len(claim_missed),
        "subagent_claim_blind_spot_count": len(blind_spots),
        "subagent_claim_blind_spot_ids": tuple(blind_spots[:5]),
        "subagent_writeback_gap": tuple(writeback_gap[:5]),
        "subagent_binding_readable": (
            f"spawned={len(tasks)} bound={len(bound)} unbound={len(unbound)} "
            f"claimed={len(claimed)} claim_missed={len(claim_missed)} "
            f"blind_spot={len(blind_spots)} terminal_obligations={len(terminal_bound)}"
        ),
    }
