"""Adapters from legacy runtime callables to the new runner callbacks.

C-2c step 3 (interface layer only).  These functions do not import the legacy
worker runner; they only define the duck-typed contract so the new runner can
later be wired to the existing provider and tool runtime without duplicating
their internals.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Mapping, Sequence

from .workspace_state import WorkspaceState
from .workspace_state_engine import StateSnapshot

ModelTurnCallback = Callable[[StateSnapshot, WorkspaceState], Mapping[str, Any]]
ToolCallback = Callable[[Sequence[Any], WorkspaceState], Sequence[Mapping[str, Any]]]


def _snapshot_prompt(
    snapshot: StateSnapshot,
    state: WorkspaceState,
    base_context: str = "",
    tool_names: Sequence[str] = (),
    max_turns: int = 0,
) -> str:
    unadjudicated = snapshot.unadjudicated_channels
    lines = [
        "You are the Host deep-test state machine operator.",
        "Drive a concrete penetration test against the approved target, not a document-reading loop.",
        f"Current phase: {snapshot.phase}",
        f"Legal next phases: {', '.join(snapshot.legal_next_phases)}",
        f"Unadjudicated channels: {len(unadjudicated)}",
        f"Recorded evidence facts: {len(state.evidence)}",
        f"Journal entries so far: {len(state.journal)}",
    ]
    if tool_names:
        lines.append("Available tools: " + ", ".join(tool_names[:40]))
    if base_context.strip():
        lines.append("Task context:")
        lines.append(base_context.strip()[:4000])
    if state.evidence:
        lines.append("Recent evidence:")
        for evidence_id, evidence in list(state.evidence.items())[-8:]:
            if not isinstance(evidence, dict):
                continue
            snippet = " ".join(
                str(evidence.get(key) or "") for key in ("tool_id", "target", "url", "summary")
            ).strip()[:240]
            if snippet:
                lines.append(f"- {evidence_id}: {snippet}")
    if state.journal:
        lines.append("Recent journal:")
        for entry in state.journal[-6:]:
            if not isinstance(entry, dict):
                continue
            entity_id = str(entry.get("entity_id") or entry.get("entity_kind") or "")
            status = str(entry.get("status") or "")
            lines.append(f"- {entity_id} {status}".strip())
    lines.append(
        "Respond with one JSON object: actions (OpenAI tool-call objects), channel_updates, finding_updates, decision."
    )
    lines.append(
        "Rules: batch 3-6 target-facing tools per turn; prefer curl_http_probe, "
        "sqlmap_safe_probe, nuclei_safe_templates, browser_verify, kali_bash_exec, "
        "and only use resource_read for a specific unresolved artifact/ref."
    )
    lines.append(
        "Do not read the same artifact twice. As soon as a probe returns a signal, "
        "emit channel_updates/finding_updates with confirmed/refuted and evidence_refs."
    )
    lines.append(
        "Every batch of tool results must be followed by channel_updates and/or "
        "finding_updates for every seeded channel you now have enough evidence to judge."
    )
    lines.append(
        "Example update object: {\"channel_id\":\"candidate:observed-setup\","
        "\"status\":\"confirmed\",\"evidence_refs\":[\"toolenv_...\"],"
        "\"validation_depth\":\"l4_control\",\"target\":\"/setup.php\"}."
    )
    for item in unadjudicated[:20]:
        category = str(item.get("category") or "").lower()
        suggested = _suggested_tool_for_category(category)
        lines.append(
            f"- {item.get('channel_id')} status={item.get('status')} "
            f"depth={item.get('validation_depth')} required={item.get('required_depth')} "
            f"suggested_tool={suggested}"
        )
    if max_turns > 0:
        turn_index = len(state.journal)
        remaining = max(0, max_turns - turn_index)
        lines.append(f"Budget remaining (approximate): {remaining} turns.")
        if remaining <= 3:
            lines.append("Finalize now, or refute remaining channels; do not start new reconnaissance.")
    return chr(10).join(lines)


def _suggested_tool_for_category(category: str) -> str:
    lowered = str(category or "").lower()
    if "sqli" in lowered:
        return "sqlmap_safe_probe"
    if "command" in lowered or "exec" in lowered or "rce" in lowered:
        return "kali_bash_exec or curl_http_probe with a canary/readback"
    if "upload" in lowered:
        return "kali_bash_exec or curl_http_probe (multipart upload + marker retrieval)"
    if "lfi" in lowered or "file" in lowered or "path" in lowered:
        return "curl_http_probe or kali_bash_exec (traversal payload)"
    if "xss" in lowered:
        return "browser_verify or curl_http_probe (reflected payload)"
    if "csrf" in lowered:
        return "browser_verify or curl_http_probe (token replay)"
    if "auth" in lowered or "cred" in lowered or "login" in lowered:
        return "hydra_configured_credential_check or curl_http_probe"
    if "info" in lowered or "config" in lowered or "misconfiguration" in lowered:
        return "nuclei_safe_templates or curl_http_probe"
    return "curl_http_probe"


def _normalize_content(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        return chr(10).join(
            str(item.get("text") or item.get("content") or "")
            for item in value
            if isinstance(item, dict) and (item.get("text") or item.get("content"))
        ).strip()
    return str(value or "").strip()


def _content_from_mapping(raw: Any) -> str:
    if not isinstance(raw, Mapping):
        return ""
    choices = raw.get("choices")
    if isinstance(choices, (list, tuple)) and choices:
        first = choices[0]
        if isinstance(first, Mapping):
            message = first.get("message")
            if isinstance(message, Mapping):
                content = _normalize_content(message.get("content"))
                if content:
                    return content
            content = _normalize_content(first.get("text"))
            if content:
                return content
    message = raw.get("message")
    if isinstance(message, Mapping):
        content = _normalize_content(message.get("content"))
        if content:
            return content
    content = _normalize_content(raw.get("content"))
    if content:
        return content
    return _normalize_content(raw.get("text"))


def _extract_content(response: Any) -> str:
    if isinstance(response, Mapping):
        content = _content_from_mapping(response)
        if content:
            return content
    content = _normalize_content(getattr(response, "content", None))
    if content:
        return content
    message = getattr(response, "message", None)
    if message is not None:
        content = _normalize_content(getattr(message, "content", None))
        if content:
            return content
    choices = getattr(response, "choices", None)
    if choices:
        first = choices[0] if isinstance(choices, (list, tuple)) and choices else None
        if first is not None:
            message = getattr(first, "message", None)
            if message is not None:
                content = _normalize_content(getattr(message, "content", None))
                if content:
                    return content
            content = _normalize_content(getattr(first, "text", None))
            if content:
                return content
    raw = getattr(response, "raw", None)
    if raw is not None:
        content = _content_from_mapping(raw)
        if content:
            return content
        content = _normalize_content(getattr(raw, "content", None))
        if content:
            return content
        if isinstance(raw, Mapping):
            content = _content_from_mapping(raw)
            if content:
                return content
    return _normalize_content(getattr(response, "text", None))


def _extract_reasoning_content(response: Any) -> str:
    message = getattr(response, "message", None)
    if isinstance(message, Mapping):
        value = message.get("reasoning_content")
        if isinstance(value, str) and value.strip():
            return value.strip()
    raw = getattr(response, "raw", None)
    if isinstance(raw, Mapping):
        choices = raw.get("choices")
        if isinstance(choices, (list, tuple)) and choices:
            first = choices[0]
            if isinstance(first, Mapping):
                message = first.get("message")
                if isinstance(message, Mapping):
                    value = message.get("reasoning_content")
                    if isinstance(value, str) and value.strip():
                        return value.strip()
    return ""


def _extract_tool_calls(response: Any) -> list[dict[str, Any]]:
    tool_calls = getattr(response, "tool_calls", None)
    if isinstance(tool_calls, (list, tuple)) and tool_calls:
        return [dict(item) for item in tool_calls if isinstance(item, Mapping)]
    message = getattr(response, "message", None)
    if isinstance(message, Mapping):
        nested = message.get("tool_calls")
        if isinstance(nested, (list, tuple)) and nested:
            return [dict(item) for item in nested if isinstance(item, Mapping)]
    raw = getattr(response, "raw", None)
    if isinstance(raw, Mapping):
        choices = raw.get("choices")
        if isinstance(choices, (list, tuple)) and choices:
            first = choices[0]
            if isinstance(first, Mapping):
                message = first.get("message")
                if isinstance(message, Mapping):
                    nested = message.get("tool_calls")
                    if isinstance(nested, (list, tuple)) and nested:
                        return [dict(item) for item in nested if isinstance(item, Mapping)]
    return []


def _parse_json_object(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    fenced = re.match(r"^```(?:json)?\s*([\s\S]*?)\s*```$", cleaned, flags=re.IGNORECASE)
    if fenced:
        cleaned = fenced.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    try:
        parsed, _ = json.JSONDecoder().raw_decode(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        parsed = json.loads(cleaned[start:end + 1])
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("model response is not a JSON object")


def build_llm_callback(
    provider: Any,
    *,
    provider_meta: Mapping[str, Any] | None = None,
    base_context: str = "",
    tools: Sequence[Mapping[str, Any]] = (),
    max_turns: int = 0,
) -> ModelTurnCallback:
    """Build a callback that calls ``provider`` and parses a JSON turn."""
    meta = dict(provider_meta or {})
    tool_names = tuple(
        str((tool.get("function") or {}).get("name") or "") for tool in tools if str((tool.get("function") or {}).get("name") or "")
    )

    def callback(snapshot: StateSnapshot, state: WorkspaceState) -> Mapping[str, Any]:
        prompt = _snapshot_prompt(
            snapshot,
            state,
            base_context=base_context,
            tool_names=tool_names,
            max_turns=max_turns,
        )
        temperature = float(meta.get("temperature", 0.2))
        response = provider.chat(
            messages=[{"role": "user", "content": prompt}],
            tools=list(tools) if tools else None,
            temperature=temperature,
            tool_choice="auto",
        )
        content = _extract_content(response)
        tool_calls = _extract_tool_calls(response)
        if not content and not tool_calls:
            raise ValueError(f"model response did not contain content: type={type(response).__name__}, repr={str(response)[:600]}")
        parsed: dict[str, Any] = {}
        last_exc: Exception | None = None
        for candidate in dict.fromkeys([content, _extract_reasoning_content(response)]):
            if not candidate:
                continue
            try:
                parsed = _parse_json_object(str(candidate))
                break
            except (json.JSONDecodeError, ValueError) as exc:
                last_exc = exc
        if not parsed and not tool_calls:
            raise ValueError(
                "model response is not valid JSON: "
                f"{last_exc}; type={type(response).__name__}; tool_calls={len(tool_calls)}; "
                f"repr={str(response)[:1200]}"
            )
        if tool_calls:
            parsed.setdefault("actions", tool_calls)
        if not isinstance(parsed, dict):
            raise ValueError("model response JSON must be an object")
        parsed.setdefault("decision", "continue")
        return parsed

    return callback


def build_tool_callback(tool_executor: Any) -> ToolCallback:
    """Build a callback that delegates to a duck-typed tool executor.

    ``tool_executor(actions, state)`` must return a sequence of envelope
    mappings.
    """

    def callback(actions: Sequence[Any], state: WorkspaceState) -> Sequence[Mapping[str, Any]]:
        result = tool_executor(actions, state)
        return tuple(result or ())

    return callback
