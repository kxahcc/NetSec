"""Did the model's artifact reads resolve, and if not, why? (F28)

``resource_read`` is how a proof gets its bytes: the envelope keeps raw output
out of the prompt, and the model loads the exact lines back when it needs them.
Nothing measured whether those reads found anything.  A run could ask for twelve
URIs, resolve two, and look exactly like a run whose reads all worked -- the
failures only ever appeared as a ``not_found`` inside one turn.

Sources, and why each is read from the producer (the F38/F42 lesson):

* the audit event is ``agent_runtime.resource_read`` and its payload is
  ``resource_read_audit_payload`` (uri / status / resolved_uri / warnings);
* the *forms* a uri is written in come from the contract module, so the reading
  and the tool schema cannot disagree about the address space.

Counts are facts, not gates: a read that was blocked by the safety roots is a
different fact from one that named a route which does not exist, and the reading
keeps them apart on purpose.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from netsec_v2_contracts import classify_resource_uri

#: ``resource_read`` statuses that mean the bytes were returned.
RESOLVED_STATUSES = frozenset({"ok", "success"})


def _body(event: Any) -> Mapping[str, Any]:
    payload = getattr(event, "payload", None)
    if not isinstance(payload, Mapping):
        return {}
    inner = payload.get("payload")
    return inner if isinstance(inner, Mapping) else payload


def _reason(body: Mapping[str, Any]) -> str:
    status = str(body.get("status") or "unknown").strip().lower()
    warnings = body.get("warnings")
    first = ""
    if isinstance(warnings, (list, tuple)) and warnings:
        first = str(warnings[0])
    return f"{status}: {first[:80]}" if first else status


def summarize_artifact_reads(events: Iterable[Any]) -> dict[str, Any]:
    """How many reads resolved, in which uri form, and why the rest did not."""

    total = resolved = 0
    reasons: dict[str, int] = {}
    forms: dict[str, dict[str, int]] = {}
    unresolved: list[str] = []
    for event in events or ():
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.resource_read":
            continue
        body = _body(event)
        uri = str(body.get("uri") or "").strip()
        form = classify_resource_uri(uri)
        bucket = forms.setdefault(form, {"read": 0, "resolved": 0, "unresolved": 0})
        total += 1
        bucket["read"] += 1
        status = str(body.get("status") or "").strip().lower()
        if status in RESOLVED_STATUSES:
            resolved += 1
            bucket["resolved"] += 1
            continue
        bucket["unresolved"] += 1
        key = _reason(body)
        reasons[key] = reasons.get(key, 0) + 1
        if len(unresolved) < 5:
            unresolved.append(f"{form}:{uri}")

    return {
        "artifact_read_count": total,
        "artifact_read_resolved_count": resolved,
        "artifact_read_unresolved_count": total - resolved,
        "artifact_read_resolvable_ratio": round(resolved / total, 4) if total else 0.0,
        "artifact_read_failure_reasons": {key: value for key, value in sorted(reasons.items())},
        "artifact_read_by_form": {key: dict(value) for key, value in sorted(forms.items())},
        "artifact_read_unresolved_samples": tuple(unresolved),
        "artifact_read_readable": (
            f"reads={total} resolved={resolved} unresolved={total - resolved}"
            if total
            else "no resource reads recorded"
        ),
    }
