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


def _first_ref_id(envelope: Mapping[str, Any]) -> str:
    refs = envelope.get("evidence_refs") or ()
    for ref in refs:
        if isinstance(ref, Mapping):
            value = _as_str(ref.get("evidence_id") or ref.get("id"))
            if value:
                return value
        else:
            value = _as_str(ref)
            if value:
                return value
    return ""


def _first_artifact_uri(envelope: Mapping[str, Any], evidence_id: str) -> str:
    refs = envelope.get("evidence_refs") or ()
    for ref in refs:
        if isinstance(ref, Mapping):
            ref_id = _as_str(ref.get("evidence_id") or ref.get("id"))
            if ref_id == evidence_id:
                uri = _as_str(ref.get("artifact_uri"))
                if uri:
                    return uri
    artifacts = envelope.get("artifact_refs") or ()
    for artifact in artifacts:
        if isinstance(artifact, Mapping):
            uri = _as_str(artifact.get("artifact_uri"))
            if uri:
                return uri
    return ""


def record_tool_envelopes(
    state: WorkspaceState,
    envelopes: Sequence[Mapping[str, Any]],
) -> WorkspaceState:
    new_state = copy.deepcopy(state)
    for envelope in envelopes:
        if not isinstance(envelope, Mapping):
            continue
        evidence_id = _evidence_id(envelope) or _first_ref_id(envelope)
        if not evidence_id:
            continue
        args = envelope.get("request_arguments") if isinstance(envelope.get("request_arguments"), Mapping) else {}
        target_binding = envelope.get("target_binding") if isinstance(envelope.get("target_binding"), Mapping) else {}
        observed_at = _as_str(envelope.get("observed_at"))
        new_state.evidence[evidence_id] = {
            "evidence_id": evidence_id,
            "tool_id": _as_str(envelope.get("tool_id")),
            "information_source": _as_str(envelope.get("information_source")),
            "summary": _as_str(envelope.get("summary")),
            "target": _as_str(envelope.get("target") or args.get("url")),
            "target_binding": target_binding,
            "method": _as_str(args.get("method")),
            "url": _as_str(args.get("url")),
            "command": _as_str(envelope.get("command")),
            "key_facts": list(envelope.get("key_facts") or ()),
            "artifact_uri": _as_str(envelope.get("artifact_uri") or envelope.get("resource_uri"))
            or _first_artifact_uri(envelope, evidence_id),
            "observed_at": observed_at,
            "raw_envelope": dict(envelope),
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
