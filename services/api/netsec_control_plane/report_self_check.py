"""Report self-check loop: a narrative paragraph must cite a fact it came from.

Why (F9, 2026-09-17): the report narrative was generated **once** with "use ONLY
the supplied facts" and no way for the model to check itself.  r21's report
therefore carried text nobody could trace ("ev tool 9674…", "类别/CWE: upload"),
i.e. the platform published claims with no fact behind them.  ReAct/Reflexion
work because the model gets to *see its own output plus the evidence and iterate*;
this module gives the report writer exactly that loop, with a structural gate the
platform can enforce without judging prose:

1. the facts are numbered (F1..Fn) and handed to the model;
2. the model returns paragraphs, each labelled with the fact ids it used;
3. the platform validates *structure only* -- a paragraph must cite at least one
   existing fact id -- and feeds the specific violations back for a bounded
   number of revisions (<= 2 by default);
4. if a paragraph still has no support when the budget is spent, it is **dropped**
   and counted, so the published narrative never contains an unbacked paragraph.

The loop is a pure function of an injected ``call_model`` callable, so it is
testable without a live model.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

#: How many extra passes the writer may take after the first draft.
DEFAULT_MAX_REVISIONS = 2
#: Bounds keep the prompt (and the answer) small enough to stay cacheable.
MAX_FACTS = 60
MAX_FACT_VALUE_CHARS = 300
MAX_PARAGRAPHS = 12
MAX_TOTAL_PARAGRAPH_CHARS = 6000

_FACT_ID = re.compile(r"\bF(\d+)\b")


def number_facts(facts: Mapping[str, Any] | None) -> list[dict[str, str]]:
    """Flatten a report fact bundle into numbered, prompt-sized items."""

    numbered: list[dict[str, str]] = []

    def _add(label: str, value: Any) -> None:
        if len(numbered) >= MAX_FACTS:
            return
        if value is None or value == "" or value == () or value == [] or value == {}:
            return
        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                if isinstance(item, Mapping):
                    detail = "; ".join(
                        f"{key}={str(item[key])[:80]}" for key in item if str(item.get(key) or "")
                    )
                else:
                    detail = str(item)
                _add(f"{label}[{index}]", detail)
            return
        numbered.append(
            {
                "id": f"F{len(numbered) + 1}",
                "label": str(label)[:80],
                "value": str(value)[:MAX_FACT_VALUE_CHARS],
            }
        )

    for key in sorted((facts or {}).keys()):
        if key == "target_label":
            continue
        _add(str(key), (facts or {})[key])
    return numbered


def validate_paragraphs(
    paragraphs: Sequence[Mapping[str, Any]],
    fact_ids: Sequence[str],
) -> list[dict[str, Any]]:
    """Structural violations: a paragraph must cite at least one existing fact."""

    known = {str(item) for item in fact_ids}
    violations: list[dict[str, Any]] = []
    for index, paragraph in enumerate(paragraphs):
        text = str((paragraph or {}).get("text") or "").strip()
        cited = [str(item).strip() for item in ((paragraph or {}).get("fact_ids") or []) if str(item).strip()]
        unknown = [item for item in cited if item not in known]
        if not cited:
            violations.append(
                {
                    "index": index,
                    "kind": "unbacked_paragraph",
                    "text": text[:200],
                    "detail": "this paragraph cites no fact id",
                }
            )
        elif unknown:
            violations.append(
                {
                    "index": index,
                    "kind": "unknown_fact_id",
                    "text": text[:200],
                    "detail": f"unknown fact id(s): {', '.join(unknown)}",
                }
            )
    return violations


def parse_paragraphs(raw: str) -> list[dict[str, Any]]:
    """Read the writer's JSON answer; tolerate prose around the JSON object."""

    text = str(raw or "").strip()
    if not text:
        return []
    candidate = text
    if not candidate.startswith("{"):
        start, end = candidate.find("{"), candidate.rfind("}")
        if start == -1 or end <= start:
            return []
        candidate = candidate[start : end + 1]
    try:
        payload = json.loads(candidate)
    except (json.JSONDecodeError, TypeError, ValueError):
        return []
    rows = payload.get("paragraphs") if isinstance(payload, Mapping) else None
    if not isinstance(rows, list):
        return []
    paragraphs: list[dict[str, Any]] = []
    for row in rows[:MAX_PARAGRAPHS]:
        if not isinstance(row, Mapping):
            continue
        body = str(row.get("text") or "").strip()
        if not body:
            continue
        paragraphs.append(
            {
                "text": body,
                "fact_ids": [str(item).strip() for item in (row.get("fact_ids") or []) if str(item).strip()],
            }
        )
    return paragraphs


def draft_prompt(
    *,
    facts: Sequence[Mapping[str, str]],
    response_language: str,
    report_kind: str,
    violations: Sequence[Mapping[str, Any]] = (),
) -> str:
    """The writer prompt: facts, the contract, and (on a retry) the violations."""

    lines = [
        "Write the executive summary and vulnerability overview of a security assessment report.",
        f"Report kind: {report_kind}. Language: {response_language}.",
        "Use ONLY the numbered facts below. Every paragraph must be supported by the fact ids it cites.",
        'Answer with JSON: {"paragraphs": [{"text": "...", "fact_ids": ["F1", "F2"]}, ...]}.',
        "Never invent vulnerabilities, severities, PoCs, CWEs or results; if a fact is missing, leave it out.",
        "",
        "Facts:",
    ]
    lines.extend(f"  {item['id']} {item['label']}: {item['value']}" for item in facts)
    if violations:
        lines.extend(["", "Your previous answer was rejected for these specific problems:"])
        for row in violations[:8]:
            lines.append(f"  - paragraph {row.get('index')}: {row.get('detail')}")
        lines.append("Rewrite the answer; every paragraph must cite existing fact ids only.")
    return "\n".join(lines)


def revise_narrative(
    *,
    facts: Mapping[str, Any] | None,
    call_model: Callable[[str], str],
    response_language: str,
    report_kind: str,
    max_revisions: int = DEFAULT_MAX_REVISIONS,
) -> tuple[str, dict[str, Any]]:
    """Draft -> structural self-check -> bounded revision -> drop what stays unbacked.

    Returns the publishable narrative (paragraphs joined by blank lines) and a
    trace a caller can log: revisions, violations seen, dropped paragraphs.
    """

    numbered = number_facts(facts)
    fact_ids = [item["id"] for item in numbered]
    trace: dict[str, Any] = {
        "facts": len(numbered),
        "revisions": 0,
        "violations": [],
        "dropped_paragraphs": 0,
    }
    paragraphs: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for attempt in range(max_revisions + 1):
        raw = call_model(
            draft_prompt(
                facts=numbered,
                response_language=response_language,
                report_kind=report_kind,
                violations=violations,
            )
        )
        paragraphs = parse_paragraphs(raw)
        violations = validate_paragraphs(paragraphs, fact_ids)
        trace["violations"] = trace["violations"] + [dict(row) for row in violations]
        if not violations:
            break
        if attempt < max_revisions:
            trace["revisions"] = attempt + 1
    kept: list[str] = []
    total = 0
    bad_indexes = {int(row["index"]) for row in violations}
    for index, paragraph in enumerate(paragraphs):
        if index in bad_indexes:
            trace["dropped_paragraphs"] += 1
            continue
        text = str(paragraph.get("text") or "").strip()
        if not text:
            continue
        if total + len(text) > MAX_TOTAL_PARAGRAPH_CHARS:
            break
        kept.append(text)
        total += len(text)
    trace["paragraphs"] = len(kept)
    return "\n\n".join(kept), trace
