"""What skills a run actually searched, loaded or was forced to use.

"We use skills" is only checkable if the run records which skill was searched,
which one was loaded and why — the design's three layers (required /
recommended / on-demand) all end in the same observable act: a skill tool call
with a name.  This read model turns recorded tool calls into that list, so a
dashboard can say "these three skills were loaded, twelve searches found
nothing" instead of showing a counter.

Pure function over recorded events; no target knowledge.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

SKILL_USAGE_SCHEMA_VERSION = "netsec.skill_usage/1"

SKILL_SEARCH_TOOLS = frozenset({"skill_search", "skill_suggest"})
SKILL_LOAD_TOOLS = frozenset({"skill_load"})
SKILL_CHAIN_TOOLS = frozenset({"skill_chain"})
SKILL_UNLOAD_TOOLS = frozenset({"skill_unload"})
_SKILL_TOOLS = SKILL_SEARCH_TOOLS | SKILL_LOAD_TOOLS | SKILL_CHAIN_TOOLS | SKILL_UNLOAD_TOOLS

_NAME_KEYS = (
    "skill_name",
    "skill_names",
    "names",
    "skills",
    "name",
    "skill_id",
    "skill",
    "id",
    "query",
)


def _name_from_arguments(arguments: Any) -> str:
    if isinstance(arguments, Mapping):
        for key in _NAME_KEYS:
            raw = arguments.get(key)
            if isinstance(raw, (list, tuple)):
                raw = ", ".join(str(item).strip() for item in raw if str(item).strip())
            value = str(raw or "").strip()
            if value:
                return value[:120]
        return ""
    if isinstance(arguments, str):
        text = arguments.strip()
        if text.startswith("{"):
            import json

            try:
                return _name_from_arguments(json.loads(text))
            except (TypeError, ValueError):
                return ""
    return ""


def _iter_tool_calls(event: Any) -> Iterable[tuple[str, str]]:
    payload = (
        getattr(event, "payload", None)
        if not isinstance(event, Mapping)
        else event.get("payload")
    )
    if not isinstance(payload, Mapping):
        return ()
    body = payload.get("payload") if isinstance(payload.get("payload"), Mapping) else payload
    calls: list[tuple[str, str]] = []
    for key in ("tool_calls",):
        for item in body.get(key) or ():
            if not isinstance(item, Mapping):
                continue
            tool_id = str(item.get("tool_id") or item.get("name") or "").strip()
            if tool_id:
                calls.append((tool_id, _name_from_arguments(item.get("arguments"))))
    tool_id = str(body.get("tool_id") or "").strip()
    if tool_id:
        calls.append((tool_id, _name_from_arguments(body.get("arguments") or body.get("request_arguments"))))
    return tuple(calls)


def build_skill_usage(events: Sequence[Any]) -> dict[str, Any]:
    """Searched / loaded / chained / unloaded names, from recorded tool calls."""

    searched: list[str] = []
    loaded: list[str] = []
    chained: list[str] = []
    unloaded: list[str] = []
    calls = 0
    for event in events:
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type not in {
            "agent_runtime.tool_call_completed",
            "agent_runtime.tool_loop_turn_recorded",
        }:
            continue
        for tool_id, name in _iter_tool_calls(event):
            if tool_id not in _SKILL_TOOLS:
                continue
            calls += 1
            bucket = (
                searched
                if tool_id in SKILL_SEARCH_TOOLS
                else loaded
                if tool_id in SKILL_LOAD_TOOLS
                else chained
                if tool_id in SKILL_CHAIN_TOOLS
                else unloaded
            )
            bucket.append(name or f"<{tool_id}>")
    return {
        "schema_version": SKILL_USAGE_SCHEMA_VERSION,
        "skill_tool_call_count": calls,
        "searched": list(dict.fromkeys(searched)),
        "loaded": list(dict.fromkeys(loaded)),
        "chained": list(dict.fromkeys(chained)),
        "unloaded": list(dict.fromkeys(unloaded)),
        "searched_count": len(set(searched)),
        "loaded_count": len(set(loaded)),
        "reason": "" if calls else "no_skill_tool_calls",
    }
