"""Evidence promotion primitives for the workspace state machine (C-2c step 2).

Pure functions only.  They store tool-result envelopes as evidence facts and
validate that model-declared evidence references actually exist, without
changing the legacy evidence-signal pipeline.
"""

from __future__ import annotations

import copy
from typing import Any, Mapping, Sequence

from .workspace_state import WorkspaceState


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _evidence_id(envelope: Mapping[str, Any]) -> str:
    for key in ("evidence_id", "envelope_id"):
        value = _as_str(envelope.get(key))
        if value:
            return value
    return ""


def record_tool_envelopes(
    state: WorkspaceState,
    envelopes: Sequence[Mapping[str, Any]],
) -> WorkspaceState:
    new_state = copy.deepcopy(state)
    for envelope in envelopes:
        if not isinstance(envelope, Mapping):
            continue
        evidence_id = _evidence_id(envelope)
        if not evidence_id:
            continue
        new_state.evidence[evidence_id] = {
            "evidence_id": evidence_id,
            "tool_id": _as_str(envelope.get("tool_id")),
            "information_source": _as_str(envelope.get("information_source")),
            "summary": _as_str(envelope.get("summary")),
            "target": _as_str(envelope.get("target") or envelope.get("url")),
        }
    return new_state


def validate_evidence_refs(
    state: WorkspaceState,
    refs: Sequence[str],
) -> tuple[list[str], list[str]]:
    valid: list[str] = []
    missing: list[str] = []
    for ref in refs:
        text = _as_str(ref)
        if not text or text.lower() == "none":
            continue
        if text in state.evidence:
            valid.append(text)
        else:
            missing.append(text)
    return valid, missing
