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

import json
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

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
    seeded: list[str] = []
    chained: list[str] = []
    unloaded: list[str] = []
    calls = 0
    misses: list[str] = []
    miss_closest: dict[str, list[str]] = {}
    body_tokens_loaded = 0
    unreadable_results = 0
    for event in events:
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type == "host.tool_batch.completed":
            payload = (
                getattr(event, "payload", None)
                if not isinstance(event, Mapping)
                else event.get("payload")
            )
            body = payload if isinstance(payload, Mapping) else {}
            for item in body.get("recent_results") or ():
                if not isinstance(item, Mapping):
                    continue
                tool_id = str(item.get("tool_id") or "").strip()
                if tool_id not in _SKILL_TOOLS:
                    continue
                calls += 1
                name = _name_from_arguments(
                    item.get("request_arguments")
                    or item.get("request_arguments_preview")
                )
                bucket = (
                    searched
                    if tool_id in SKILL_SEARCH_TOOLS
                    else loaded
                    if tool_id in SKILL_LOAD_TOOLS
                    else chained
                    if tool_id in SKILL_CHAIN_TOOLS
                    else unloaded
                )
                loaded_skill = item.get("loaded_skill")
                if isinstance(loaded_skill, Mapping):
                    if tool_id in SKILL_LOAD_TOOLS and not name:
                        name = str(
                            loaded_skill.get("name")
                            or loaded_skill.get("skill_name")
                            or loaded_skill.get("skill_id")
                            or ""
                        ).strip()[:120]
                    body_tokens_loaded += max(
                        0,
                        int(loaded_skill.get("body_tokens_estimate") or 0),
                    )
                # A load without an actual skill name is still an auditable tool
                # call, but it is not a named Skill and must not inflate the
                # capability denominator with a synthetic ``<skill_load>`` row.
                if name or tool_id not in SKILL_LOAD_TOOLS:
                    bucket.append(name or f"<{tool_id}>")
            continue
        if event_type == "host.agent_turn.completed":
            payload = (
                getattr(event, "payload", None)
                if not isinstance(event, Mapping)
                else event.get("payload")
            )
            body = payload if isinstance(payload, Mapping) else {}
            metadata = (
                body.get("metadata")
                if isinstance(body.get("metadata"), Mapping)
                else {}
            )
            for raw_name in metadata.get("seeded_skill_names") or ():
                name = str(raw_name or "").strip()
                if name:
                    loaded.append(name)
                    seeded.append(name)
        if event_type not in {
            "agent_runtime.tool_call_completed",
            "agent_runtime.tool_loop_turn_recorded",
        }:
            continue
        if event_type == "agent_runtime.tool_loop_turn_recorded":
            # The *answer* of a skill tool lives in the turn's tool-result envelopes;
            # the same event also lists the turn's calls, so this branch falls through
            # to the call listing below rather than skipping it.
            payload = (
                getattr(event, "payload", None)
                if not isinstance(event, Mapping)
                else event.get("payload")
            )
            body = payload if isinstance(payload, Mapping) else {}
            for envelope in body.get("tool_result_envelopes") or ():
                if not isinstance(envelope, Mapping):
                    continue
                tool_id = str(envelope.get("tool_id") or "")
                if tool_id not in SKILL_SEARCH_TOOLS and tool_id not in SKILL_LOAD_TOOLS:
                    continue
                parsed = _parsed_result(envelope)
                if parsed is None:
                    unreadable_results += 1
                    continue
                if tool_id in SKILL_SEARCH_TOOLS:
                    results = parsed.get("results")
                    if isinstance(results, list) and not results:
                        query = str(
                            (envelope.get("request_arguments") or {}).get("query")
                            if isinstance(envelope.get("request_arguments"), Mapping)
                            else ""
                        ).strip()
                        label = query or f"<{tool_id}>"
                        if label not in misses:
                            misses.append(label)
                        closest = parsed.get("closest")
                        if isinstance(closest, list) and closest:
                            miss_closest[label] = [str(item) for item in closest][:5]
                    continue
                body_tokens_loaded += _skill_body_tokens(parsed)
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
            if name or tool_id not in SKILL_LOAD_TOOLS:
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
        "context_seeded_skill_count": len(set(seeded)),
        # C14: a search that matched nothing is recorded *with* what the run was told
        # instead -- the closest names -- so "no match" is information rather than an
        # empty list the model has to interpret.
        "skill_miss_count": len(misses),
        "skill_miss_queries": tuple(misses),
        "skill_miss_closest": dict(miss_closest),
        "skill_miss_readable": (
            f"misses={len(misses)} with_closest={len(miss_closest)}"
            if misses
            else "no skill miss recorded"
        ),
        # C12: bodies enter the context only through skill_load, so the loaded body
        # volume is a reading, and the resident block stays an index.
        "skill_body_tokens_loaded": body_tokens_loaded,
        "skill_result_unreadable_count": unreadable_results,
        "reason": "" if calls or loaded else "no_skill_tool_calls",
    }


def _parsed_result(envelope: Mapping[str, Any]) -> dict[str, Any] | None:
    preview = envelope.get("result_preview")
    if not isinstance(preview, str) or not preview.strip():
        return None
    try:
        parsed = json.loads(preview)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _skill_body_tokens(parsed: Mapping[str, Any]) -> int:
    """Rough size of the body a skill_load put in front of the model.

    Four characters per token is the same estimate the budget code uses; the reading is
    about the order of magnitude ("an index, not a corpus"), so the estimate is enough
    and is labelled as one.
    """

    skill = parsed.get("skill")
    if not isinstance(skill, Mapping):
        return 0
    body = skill.get("body") or skill.get("markdown") or skill.get("content") or ""
    text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
    return max(0, len(text) // 4)
