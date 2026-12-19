"""Which claim came from which source, and whether retrieval happened.

The capability layer was countable but not *bound*: the run could show "34 skill
calls, 14 searches" and still be unable to answer "which claim used which source,
and what did that source say?"  Per-claim attribution is the missing link -- it is
what makes the skills/knowledge/MCP intelligence part of the proof instead of part
of the transcript.

Two sources of truth, deliberately kept apart:

* the **model's declaration** (``source_usage`` in its structured output) -- only
  the model knows which of its own claims leaned on which lookup, and a platform
  guess would be exactly the "identity pieced together by hand" failure;
* the **observed tool calls** -- what the run actually invoked, so a declaration
  can be read next to the facts.

Nothing here requires a source.  A claim with no source is perfectly legitimate;
what is *not* legitimate is leaving that unsaid, which is the reading
``claims_without_source_reason``.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: The four places a proof may come from.  One list, so the guidance, the ledger
#: and the report cannot drift into three vocabularies.
#: ``experience`` is cross-run learning this system produced and an operator approved
#: (the learned evidence patterns and payloads).  It is a *source of judgement* like the
#: others, so a claim that leaned on it has to be able to say so -- otherwise "the
#: experience was reused" is unverifiable and the reading cannot tell reuse from display.
SOURCE_KINDS: tuple[str, ...] = (
    "skill",
    "knowledge",
    "online_search",
    "external_mcp",
    "experience",
)

#: tool id prefix -> source kind.  Prefixes, not a table of tool names: any skill
#: or knowledge tool the platform registers later lands in the same bucket.
_TOOL_PREFIXES: tuple[tuple[str, str], ...] = (
    ("skill_", "skill"),
    ("knowledge_", "knowledge"),
    ("online_search", "online_search"),
    ("external_mcp:", "external_mcp"),
)

MAX_SOURCE_USAGE_ENTRIES = 24
MAX_SOURCE_TEXT_CHARS = 240


def source_kind_for_tool(tool_id: str) -> str:
    """The source kind a tool belongs to ("" when it is not a source tool)."""

    text = str(tool_id or "").strip()
    for prefix, kind in _TOOL_PREFIXES:
        if text.startswith(prefix):
            return kind
    return ""


def source_kinds_used_by_tools(tool_ids: Iterable[str]) -> list[str]:
    """Which source kinds this run has actually reached for, in first-use order."""

    used: list[str] = []
    for tool_id in tool_ids or ():
        kind = source_kind_for_tool(str(tool_id))
        if kind and kind not in used:
            used.append(kind)
    return used


def observed_source_tools(events: Iterable[Any]) -> list[str]:
    """Source tool ids observed in recorded tool calls (facts, not declarations)."""

    seen: list[str] = []
    for event in events or ():
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        tool_id = str(payload.get("tool_id") or "").strip()
        if tool_id and source_kind_for_tool(tool_id) and tool_id not in seen:
            seen.append(tool_id)
    return seen


def _text(value: Any, *, limit: int = MAX_SOURCE_TEXT_CHARS) -> str:
    return str(value or "").strip()[:limit]


def _source_list(value: Any) -> tuple[list[str], list[str], list[str]]:
    """(known kinds, unknown tokens, concrete source refs) from model output."""

    raw = value if isinstance(value, (list, tuple, set, frozenset)) else ([value] if value else [])
    known: list[str] = []
    unknown: list[str] = []
    refs: list[str] = []
    for item in raw:
        raw_token = _text(item, limit=40).lower()
        token = raw_token.replace("-", "_").replace(" ", "_")
        if not token:
            continue
        # Models commonly spell "no source" as a sentinel in the sources
        # array. It is a declaration, not an invented provenance kind.
        if token in {"none", "null", "no_source", "not_applicable", "n_a"}:
            continue
        source_kind = token
        if token not in SOURCE_KINDS and ":" in token:
            source_kind = token.split(":", 1)[0]
        if source_kind not in SOURCE_KINDS:
            unknown.append(token)
            continue
        if source_kind not in known:
            known.append(source_kind)
        if raw_token != source_kind and raw_token not in refs:
            refs.append(raw_token)
    return known, unknown, refs


def normalize_source_usage(entries: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate the model's ``source_usage`` declaration.

    Returns the kept rows and the unknown source tokens that were dropped -- an
    invented source name is not silently accepted as a kind, but it is also not
    silently discarded: the caller can see it in the reading.
    """

    rows: list[dict[str, Any]] = []
    unknown_tokens: list[str] = []
    if isinstance(entries, Mapping):
        entries = [entries]
    for entry in list(entries or ())[:MAX_SOURCE_USAGE_ENTRIES]:
        if not isinstance(entry, Mapping):
            continue
        claim_id = _text(entry.get("claim_id") or entry.get("channel_id") or entry.get("finding_id"))
        sources, unknown, source_refs = _source_list(
            entry.get("sources") or entry.get("source")
        )
        unknown_tokens.extend(token for token in unknown if token not in unknown_tokens)
        row = {
            "claim_id": claim_id,
            "claim_class": _text(entry.get("class") or entry.get("category"), limit=80),
            "sources": sources,
            "source_refs": source_refs,
            "query": _text(entry.get("query") or entry.get("lookup")),
            "outcome": _text(entry.get("outcome") or entry.get("result") or entry.get("finding")),
            "no_source_reason": _text(entry.get("no_source_reason")),
        }
        raw_entry_sources = (
            entry.get("sources")
            if isinstance(entry.get("sources"), (list, tuple))
            else [entry.get("source")]
        )
        if (
            not row["sources"]
            and not row["no_source_reason"]
            and any(
                str(item or "").strip().lower().replace("-", "_").replace(" ", "_")
                in {"none", "null", "no_source", "not_applicable", "n_a"}
                for item in raw_entry_sources
                if str(item or "").strip()
            )
        ):
            row["no_source_reason"] = "model_declared_no_source"
        if not (row["claim_id"] or row["sources"] or row["no_source_reason"]):
            continue
        rows.append(row)
    return rows, unknown_tokens


def summarize_source_usage(rows: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The F6 readings, derived from recorded rows only."""

    with_source = 0
    without_source_justified = 0
    without_source_unexplained = 0
    per_kind: dict[str, int] = {kind: 0 for kind in SOURCE_KINDS}
    claims_with_source: list[str] = []
    claims_without_reason: list[str] = []
    for row in rows or ():
        claim_id = str(row.get("claim_id") or "")
        sources = [str(item) for item in (row.get("sources") or ()) if str(item).strip()]
        if sources:
            with_source += 1
            if claim_id:
                claims_with_source.append(claim_id)
            for kind in sources:
                if kind in per_kind:
                    per_kind[kind] += 1
            continue
        if str(row.get("no_source_reason") or "").strip():
            without_source_justified += 1
            continue
        without_source_unexplained += 1
        if claim_id:
            claims_without_reason.append(claim_id)
    return {
        "claim_source_entry_count": with_source + without_source_justified + without_source_unexplained,
        "claims_with_source_count": with_source,
        "claims_without_source_justified_count": without_source_justified,
        "claims_without_source_reason": without_source_unexplained,
        "source_kind_counts": {kind: count for kind, count in per_kind.items() if count},
        "claims_with_source": claims_with_source,
        "claims_without_source_reason_ids": claims_without_reason,
    }
