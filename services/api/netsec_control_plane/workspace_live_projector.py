"""Project legacy Host tool-loop turns into workspace events (C-2b bridge).

The legacy fixed-node graph records confirmed proof refs inside
``agent_runtime.tool_loop_turn_recorded`` metadata:

* ``command_primitive_refs`` / ``l4_control_refs`` / ``l5_impact_refs``
* ``l3_candidate_refs`` / ``candidate_finding_refs`` / ``work_order_refs`` /
  ``poc_strategy_refs``

This module turns those refs into the new workspace events without changing
the old graph.  It is feature-gated and produces only additive
``workspace.*`` events, so the legacy report/analytics are unaffected.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from .evidence_signals import collect_signal_findings

# Prefix -> (entity status, validation depth)
_CONFIRMED_PREFIXES: dict[str, tuple[str, str]] = {
    "command_primitive": ("confirmed", "command_primitive"),
    "l4_control": ("confirmed", "l4_control"),
    "l5_impact": ("confirmed", "l5_impact"),
}
_CANDIDATE_PREFIXES: dict[str, str] = {
    "candidate": "evidence_only",
    "l3_candidate": "evidence_only",
    "work_order": "evidence_only",
    "poc_strategy": "evidence_only",
}

PROJECTED_SOURCE_EVENT = "agent_runtime.tool_loop_turn_recorded"


def _payload_field(payload: Mapping[str, Any], *names: str) -> Any:
    for name in names:
        value = payload.get(name)
        if value:
            return value
    return None


def _refs_from_payload(payload: Mapping[str, Any]) -> list[str]:
    metadata = payload.get("metadata")
    if not isinstance(metadata, dict):
        return []
    out: list[str] = []
    for key in (
        "command_primitive_refs",
        "l4_control_refs",
        "l5_impact_refs",
        "l3_candidate_refs",
        "candidate_finding_refs",
        "work_order_refs",
        "poc_strategy_refs",
    ):
        values = metadata.get(key) or ()
        if isinstance(values, (str, bytes)):
            out.append(str(values))
        else:
            out.extend(str(item) for item in values if str(item).strip())
    return out


def _evidence_refs(payload: Mapping[str, Any]) -> list[str]:
    raw = _payload_field(payload, "evidence_ref_ids", "evidence_refs", "observation_evidence_ref_ids")
    return [str(item) for item in (raw or ()) if str(item).strip()]


def _prefix_and_suffix(ref: str) -> tuple[str, str]:
    text = str(ref).strip()
    if ":" not in text:
        return "", text
    prefix, suffix = text.split(":", 1)
    return prefix.strip(), suffix.strip()


def project_event(event: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    """Project one legacy event into zero or more workspace events."""
    if str(event.get("event_type") or "") != PROJECTED_SOURCE_EVENT:
        return ()
    payload = event.get("payload")
    if not isinstance(payload, dict):
        return ()
    events: list[dict[str, Any]] = []
    evidence = _evidence_refs(payload)
    for ref in _refs_from_payload(payload):
        prefix, suffix = _prefix_and_suffix(ref)
        if not suffix or suffix.lower() == "none":
            continue
        if prefix in _CONFIRMED_PREFIXES:
            status, depth = _CONFIRMED_PREFIXES[prefix]
            events.append(
                {
                    "event_type": "workspace.finding_promoted",
                    "payload": {
                        "finding_id": ref,
                        "status": status,
                        "validation_depth": depth,
                        "evidence_refs": evidence,
                        "reason": "",
                    },
                }
            )
            events.append(
                {
                    "event_type": "workspace.channel_updated",
                    "payload": {
                        "channel_id": ref,
                        "status": status,
                        "validation_depth": depth,
                        "evidence_refs": evidence,
                        "reason": "",
                    },
                }
            )
        elif prefix in _CANDIDATE_PREFIXES:
            events.append(
                {
                    "event_type": "workspace.channel_updated",
                    "payload": {
                        "channel_id": ref,
                        "status": "candidate",
                        "validation_depth": _CANDIDATE_PREFIXES[prefix],
                        "evidence_refs": evidence,
                        "reason": "",
                    },
                }
            )
    return tuple(events)


def project_events(events: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    out: list[dict[str, Any]] = []
    for event in events:
        out.extend(project_event(event))
    return tuple(out)


def project_signal_findings(events: Iterable[Any]) -> tuple[dict[str, Any], ...]:
    """Project deterministic evidence-signal findings into workspace events."""
    out: list[dict[str, Any]] = []
    for finding in collect_signal_findings(events):
        finding_id = str(finding.get("finding_id") or "")
        if not finding_id:
            continue
        evidence_refs = [str(item) for item in (finding.get("evidence_ids") or ()) if str(item).strip() and str(item).strip().lower() != "none"]
        payload = {
            "finding_id": finding_id,
            "status": "confirmed",
            "validation_depth": "evidence_only",
            "evidence_refs": evidence_refs,
            "reason": "deterministic signal confirmed",
        }
        out.append({"event_type": "workspace.finding_promoted", "payload": dict(payload)})
        out.append({"event_type": "workspace.channel_updated", "payload": {"channel_id": finding_id, **payload}})
    return tuple(out)
