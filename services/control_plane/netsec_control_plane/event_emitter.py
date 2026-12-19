from __future__ import annotations

from typing import Any

from netsec_v2_contracts import ContractViolation

from .event_taxonomy import assert_event_type_is_classified


def emit_control_plane_event(
    store: Any,
    engagement_id: str,
    *,
    event_id: str | None = None,
    event_type: str,
    actor: str,
    payload: dict[str, Any],
    run_id: str | None = None,
    mission_id: str | None = None,
    conversation_id: str | None = None,
    graph_run_id: str | None = None,
    evidence_refs: tuple[Any, ...] = (),
) -> Any:
    """The explicit durable-event boundary for control-plane producers.

    Stores remain append-only persistence, while producers use this boundary to
    declare that they are emitting an audited event.  The boundary centralizes
    taxonomy enforcement and the basic event contract before persistence; it
    deliberately does not mutate payload or invent a second event model.
    """

    if not str(engagement_id or "").strip():
        raise ContractViolation("engagement_id is required for durable event emission")
    if not str(actor or "").strip():
        raise ContractViolation("actor is required for durable event emission")
    if not isinstance(payload, dict):
        raise ContractViolation("durable event payload must be a mapping")
    append_event = getattr(store, "append_event", None)
    if not callable(append_event):
        raise ContractViolation("event emitter requires a control-plane store with append_event")
    assert_event_type_is_classified(event_type)
    kwargs: dict[str, Any] = {
        "event_type": event_type,
        "actor": actor,
        "payload": payload,
        "run_id": run_id,
        "mission_id": mission_id,
        "conversation_id": conversation_id,
        "graph_run_id": graph_run_id,
    }
    if evidence_refs:
        kwargs["evidence_refs"] = evidence_refs
    if str(event_id or "").strip():
        kwargs["event_id"] = str(event_id).strip()
    return append_event(
        engagement_id,
        **kwargs,
    )
