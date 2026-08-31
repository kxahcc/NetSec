"""Evidence promotion primitives for the workspace state machine (C-2c step 2).

Pure functions only.  They store tool-result envelopes as evidence facts and
validate that model-declared evidence references actually exist, without
changing the legacy evidence-signal pipeline.
"""

from __future__ import annotations

import ast
import copy
from typing import Any, Mapping, Sequence

from .workspace_state import WorkspaceState


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _collapse_text(value: Any, limit: int = 600) -> str:
    """Collapse whitespace/newlines into a single human-readable line."""
    return " ".join(str(value or "").split())[:limit].strip()


def _looks_like_raw_output(value: Any) -> bool:
    """Return True when a summary looks like a raw HTTP response or markup dump."""
    text = str(value or "")
    if not text:
        return False
    lowered = text.lower()
    markers = (
        "<!doctype",
        "<html",
        "content-type:",
        "http/1.",
        "http/2",
        "transfer-encoding:",
    )
    if any(marker in lowered for marker in markers):
        return True
    return text.count("\n") > 20


def _facts_to_text(facts: Any) -> str:
    """Flatten tool ``key_facts`` / finding previews into a compact fact line."""
    if not isinstance(facts, (list, tuple)):
        return ""
    chunks: list[str] = []
    for fact in facts:
        if isinstance(fact, Mapping):
            label = _as_str(fact.get("label") or fact.get("key") or fact.get("name"))
            value = _as_str(
                fact.get("value")
                or fact.get("summary")
                or fact.get("finding")
                or fact.get("description")
            )
            if label and value:
                chunks.append(f"{label}: {value}")
            elif value:
                chunks.append(value)
        else:
            value = _as_str(fact)
            if value:
                chunks.append(value)
    return _collapse_text(" · ".join(chunks), 600)


def _command_to_text(value: Any, limit: int = 600) -> str:
    """Normalize a command tuple/list or legacy stringified list into one line."""
    if isinstance(value, (list, tuple)):
        parts = [str(part).strip() for part in value if str(part).strip()]
        return " ".join(parts)[:limit]
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = ast.literal_eval(text)
            if isinstance(parsed, (list, tuple)):
                return _command_to_text(parsed, limit)
        except (SyntaxError, ValueError):
            pass
    return _collapse_text(text, limit)


def _tool_summary(envelope: Mapping[str, Any]) -> str:
    """Prefer compact facts over raw HTTP/stdout for evidence and reports."""
    preview = _collapse_text(envelope.get("result_preview"), 600)
    if preview and not _looks_like_raw_output(preview):
        return preview

    facts = _facts_to_text(envelope.get("key_facts"))
    if facts and not _looks_like_raw_output(facts):
        return facts

    summary = _collapse_text(envelope.get("summary"), 600)
    if summary and not _looks_like_raw_output(summary):
        return summary

    parsed_findings = _facts_to_text(
        envelope.get("parsed_findings_preview") or envelope.get("analyst_findings")
    )
    if parsed_findings and not _looks_like_raw_output(parsed_findings):
        return parsed_findings

    tool_id = _as_str(envelope.get("tool_id")) or "tool"
    status = _as_str(envelope.get("status")) or "completed"
    target = _as_str(
        envelope.get("target")
        or (
            envelope.get("request_arguments").get("url")
            if isinstance(envelope.get("request_arguments"), Mapping)
            else ""
        )
    )
    return f"{tool_id} {status}{(' for ' + target) if target else ''}."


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
        command = _command_to_text(envelope.get("command"))
        new_state.evidence[evidence_id] = {
            "evidence_id": evidence_id,
            "tool_id": _as_str(envelope.get("tool_id")),
            "information_source": _as_str(envelope.get("information_source")),
            "summary": _tool_summary(envelope),
            "target": _as_str(envelope.get("target") or args.get("url")),
            "target_binding": target_binding,
            "method": _as_str(args.get("method")),
            "url": _as_str(args.get("url")),
            "command": command,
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


def tool_envelope_to_evidence_fact(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Project one legacy ToolResultEnvelope into a WorkspaceState fact.

    This is the read-only adapter used by V2-C-3: it does not persist a second
    evidence store, it only gives the old evidence pipeline a compact fact view.
    """
    evidence_id = _evidence_id(envelope) or _first_ref_id(envelope)
    args = envelope.get("request_arguments") if isinstance(envelope.get("request_arguments"), Mapping) else {}
    target_binding = envelope.get("target_binding") if isinstance(envelope.get("target_binding"), Mapping) else {}
    return {
        "evidence_id": evidence_id,
        "tool_id": _as_str(envelope.get("tool_id")),
        "information_source": _as_str(envelope.get("information_source")),
        "summary": _tool_summary(envelope),
        "target": _as_str(envelope.get("target") or args.get("url")),
        "target_binding": target_binding,
        "method": _as_str(args.get("method")),
        "url": _as_str(args.get("url")),
        "command": _command_to_text(envelope.get("command")),
        "key_facts": list(envelope.get("key_facts") or ()),
        "artifact_uri": _as_str(envelope.get("artifact_uri") or envelope.get("resource_uri"))
        or _first_artifact_uri(envelope, evidence_id),
    }


def judgements_to_workspace_effects(judgements: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Map legacy Evidence Judge verdicts into workspace transition effects."""
    effects: list[dict[str, Any]] = []
    for judgement in judgements:
        evidence_id = _as_str(judgement.get("evidence_id") or judgement.get("evidence_ref_id") or judgement.get("ref"))
        if not evidence_id:
            continue
        level = _as_str(judgement.get("level") or judgement.get("evidence_level")).lower()
        status = _as_str(judgement.get("status") or judgement.get("verdict")).lower()
        reason = _as_str(judgement.get("reason") or "")

        depth = {
            "l5": "l5_impact",
            "l5_impact": "l5_impact",
            "impact": "l5_impact",
            "l4": "l4_control",
            "l4_control": "l4_control",
            "control": "l4_control",
            "command": "command_primitive",
            "command_primitive": "command_primitive",
            "evidence": "evidence_only",
            "evidence_only": "evidence_only",
            "info": "evidence_only",
            "information": "evidence_only",
        }.get(level)

        if status in {"accepted", "confirmed", "verified"} and depth:
            effects.append({
                "entity_kind": "channel",
                "entity_id": evidence_id,
                "status": "confirmed",
                "validation_depth": depth,
                "evidence_refs": [evidence_id],
                "reason": reason,
            })
        elif status in {"needs_evidence", "rejected", "refuted", "degraded"}:
            effects.append({
                "entity_kind": "channel",
                "entity_id": evidence_id,
                "status": "degraded",
                "validation_depth": depth or "evidence_only",
                "evidence_refs": [],
                "reason": reason or f"evidence judge verdict: {status}",
            })
    return effects
