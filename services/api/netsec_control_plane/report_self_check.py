"""Report self-check loop: a narrative paragraph must cite a fact it came from,
and a finding row must be described by the model that was given it.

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

F5 adds the *row* half of the same idea.  The facts bundle names each finding
(``findings[].finding_id``) with the platform's baseline fields, and the writer
answers with ``finding_texts``: one description per finding it was handed --
title, class, CWE, severity, description and reproduction, in its own words.  The
platform only checks structure: the ``finding_id`` must be one it handed over
(otherwise the entry is fed back once and then dropped), and when the model's
class / CWE / severity disagrees with the platform baseline the disagreement is
*shown to the model* for one bounded re-ask -- a conflict is a question, not a
verdict.  If the model still disagrees after seeing the baseline, its value is
published and the disagreement is counted: the model writes the report, the
platform writes the fallback.

The loop is a pure function of an injected ``call_model`` callable, so it is
testable without a live model.
"""

from __future__ import annotations

from dataclasses import dataclass, field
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
#: Rows the writer is asked to describe in its own words, and the size of one.
MAX_FINDINGS = 8
MAX_FINDING_TEXT_CHARS = 600

_FACT_ID = re.compile(r"\bF(\d+)\b")
#: Fields the model may write for a finding; everything else stays platform-owned.
FINDING_TEXT_KEYS: tuple[str, ...] = (
    "title",
    "class",
    "cwe",
    "severity",
    "description",
    "reproduction",
)
_UNKNOWN = {"", "unclassified", "unknown", "n/a", "none", "未分类", "未知"}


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


def _normalized_token(value: Any) -> str:
    """Case/dash-insensitive comparison form for a class, CWE id or severity."""

    return re.sub(r"[^a-z0-9]+", "", str(value or "").strip().lower())


def _is_display_text(value: str) -> bool:
    """True when a class string is prose (a label) rather than a class token.

    The model is expected to write the *displayed* class in the report language
    ("SQL 注入"), while the baseline stores the token the ledger keys on
    (``sqli``).  Comparing those two would call every non-English answer a
    conflict, so a class that carries non-ASCII text is treated as display text:
    it is published as written, and the platform's token stays the internal key.
    CWE ids and severities have one vocabulary on both sides, so they are always
    compared.
    """

    return any(ord(char) > 0x7F for char in value)


def validate_finding_texts(
    finding_texts: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Structural violations for the row half (F5).

    Only two things are checked, and neither of them judges prose:

    * the ``finding_id`` must be one the platform handed over (an id the model
      invented cannot name a row, so it is fed back once and then dropped);
    * a class / CWE / severity that *contradicts the platform baseline* is put
      back to the model together with the baseline, because the model may know
      something the baseline table does not -- the disagreement is the question.
    """

    baseline = {
        str(item.get("finding_id") or "").strip(): item
        for item in findings or ()
        if str(item.get("finding_id") or "").strip()
    }
    violations: list[dict[str, Any]] = []
    for index, row in enumerate(finding_texts or ()):
        finding_id = str((row or {}).get("finding_id") or "").strip()
        if finding_id not in baseline:
            violations.append(
                {
                    "index": index,
                    "kind": "unknown_finding_id",
                    "finding_id": finding_id,
                    "detail": (
                        f"finding_id {finding_id or '<empty>'} is not one of the findings you were "
                        "given; use an exact id from the list, or omit the row"
                    ),
                }
            )
            continue
        facts = baseline[finding_id]
        for key, fact_key in (
            ("class", "class_declared"),
            ("cwe", "cwe_declared"),
            ("severity", "severity_declared"),
        ):
            claimed = str((row or {}).get(key) or "").strip()
            declared = str(facts.get(fact_key) or "").strip()
            if not claimed or declared.lower() in _UNKNOWN:
                continue
            if key == "class" and _is_display_text(claimed):
                continue
            if _normalized_token(claimed) == _normalized_token(declared):
                continue
            violations.append(
                {
                    "index": index,
                    "kind": f"{key}_conflict",
                    "finding_id": finding_id,
                    "detail": (
                        f"{finding_id}: you wrote {key}={claimed}, the platform recorded "
                        f"{declared}. Decide which is right for this target and restate it; "
                        "if the platform's value is right, use it."
                    ),
                }
            )
    return violations


def resolve_finding_texts(
    finding_texts: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, dict[str, str]], int]:
    """Keep the entries that name a real finding; count the ones that do not."""

    known = {
        str(item.get("finding_id") or "").strip()
        for item in findings or ()
        if str(item.get("finding_id") or "").strip()
    }
    kept: dict[str, dict[str, str]] = {}
    dropped = 0
    for row in finding_texts or ():
        finding_id = str((row or {}).get("finding_id") or "").strip()
        if not finding_id or finding_id not in known:
            dropped += 1
            continue
        entry = {
            key: str(value)[:MAX_FINDING_TEXT_CHARS]
            for key, value in (row or {}).items()
            if key in FINDING_TEXT_KEYS and str(value or "").strip()
        }
        if entry:
            kept[finding_id] = {**kept.get(finding_id, {}), **entry}
    return kept, dropped


def parse_paragraphs(raw: str) -> list[dict[str, Any]]:
    """Read the writer's JSON answer; tolerate prose around the JSON object."""

    return parse_answer(raw)["paragraphs"]


def _json_object(raw: str) -> dict[str, Any]:
    """The writer's JSON answer, tolerating prose around the object."""

    text = str(raw or "").strip()
    if not text:
        return {}
    candidate = text
    if not candidate.startswith("{"):
        start, end = candidate.find("{"), candidate.rfind("}")
        if start == -1 or end <= start:
            return {}
        candidate = candidate[start : end + 1]
    try:
        payload = json.loads(candidate)
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    return dict(payload) if isinstance(payload, Mapping) else {}


def parse_finding_texts(raw: str) -> list[dict[str, str]]:
    """The per-finding descriptions in the writer's answer (F5)."""

    payload = _json_object(raw)
    rows = payload.get("finding_texts")
    if not isinstance(rows, list):
        return []
    texts: list[dict[str, str]] = []
    for row in rows[:MAX_FINDINGS]:
        if not isinstance(row, Mapping):
            continue
        finding_id = str(row.get("finding_id") or "").strip()
        if not finding_id:
            continue
        entry = {"finding_id": finding_id}
        for key in FINDING_TEXT_KEYS:
            value = str(row.get(key) or "").strip()
            if value:
                entry[key] = value[:MAX_FINDING_TEXT_CHARS]
        texts.append(entry)
    return texts


def parse_answer(raw: str) -> dict[str, Any]:
    """Both halves of the writer's answer: paragraphs and per-finding text."""

    payload = _json_object(raw)
    rows = payload.get("paragraphs")
    if not isinstance(rows, list):
        rows = []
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
    return {"paragraphs": paragraphs, "finding_texts": parse_finding_texts(raw)}


def draft_prompt(
    *,
    facts: Sequence[Mapping[str, str]],
    response_language: str,
    report_kind: str,
    findings: Sequence[Mapping[str, Any]] = (),
    violations: Sequence[Mapping[str, Any]] = (),
) -> str:
    """The writer prompt: facts, the contract, and (on a retry) the violations."""

    lines = [
        "Write the executive summary and vulnerability overview of a security assessment report.",
        f"Report kind: {report_kind}. Language: {response_language}.",
        "Use ONLY the numbered facts below. Every paragraph must be supported by the fact ids it cites.",
        "Then describe each finding you were given, in your own words, for its report row.",
        'Answer with JSON: {"paragraphs": [{"text": "...", "fact_ids": ["F1", "F2"]}, ...], '
        '"finding_texts": [{"finding_id": "<exact id from the list>", "title": "...", '
        '"class": "...", "cwe": "CWE-xx", "severity": "critical|high|medium|low|info", '
        '"description": "what it is and why it is real", "reproduction": "the exact request/command '
        'that shows it"}]}.',
        "Never invent vulnerabilities, severities, PoCs, CWEs or results; if a fact is missing, leave it out.",
        "Use the finding_id exactly as listed -- it is a join key, never report text.",
        "",
        "Facts:",
    ]
    lines.extend(f"  {item['id']} {item['label']}: {item['value']}" for item in facts)
    if findings:
        lines.extend(["", "Findings you must describe (one finding_texts entry each):"])
        for item in findings[:MAX_FINDINGS]:
            detail = ", ".join(
                f"{key}={item[key]}"
                for key in (
                    "finding_id",
                    "target",
                    "method",
                    "class_declared",
                    "cwe_declared",
                    "severity_declared",
                    "evidence_ids",
                )
                if str(item.get(key) or "").strip()
            )
            lines.append(f"  - {detail}")
    if violations:
        lines.extend(["", "Your previous answer was rejected for these specific problems:"])
        for row in violations[:8]:
            where = "paragraph" if str(row.get("kind") or "").endswith("paragraph") or row.get("kind") == "unknown_fact_id" else "finding_texts"
            lines.append(f"  - {where} {row.get('index')}: {row.get('detail')}")
        lines.append(
            "Rewrite the answer; every paragraph must cite existing fact ids only, and every "
            "finding_texts entry must name a listed finding."
        )
    return "\n".join(lines)


@dataclass
class ReportDraft:
    """What the writer produced: the narrative plus the per-finding row text."""

    narrative: str = ""
    finding_texts: dict[str, dict[str, str]] = field(default_factory=dict)
    trace: dict[str, Any] = field(default_factory=dict)


def revise_report(
    *,
    facts: Mapping[str, Any] | None,
    call_model: Callable[[str], str],
    response_language: str,
    report_kind: str,
    max_revisions: int = DEFAULT_MAX_REVISIONS,
    finding_batch: Sequence[Mapping[str, Any]] | None = None,
) -> ReportDraft:
    """Draft -> structural self-check -> bounded revision -> drop what stays unbacked.

    Returns the publishable narrative, the per-finding row text the model wrote
    (F5), and a trace a caller can log: revisions, violations seen, dropped
    paragraphs, findings the model did not describe, accepted conflicts.

    ``finding_batch`` (F90, 2026-09-17 external review): the row half of the ask
    used to be truncated to the first ``MAX_FINDINGS`` rows, so on a target with
    more findings than that the remaining rows fell back to platform-templated
    text -- the exact "report looks assembled by the platform" shape the writer
    exists to remove.  The caller now asks in batches of ``MAX_FINDINGS`` and
    passes each batch here; the numbered-facts block stays identical across
    batches, so only the (short) "findings you must describe" list changes and
    the prompt prefix stays cacheable.
    """

    numbered = number_facts(facts)
    fact_ids = [item["id"] for item in numbered]
    offered = (
        finding_batch
        if finding_batch is not None
        else ((facts or {}).get("findings") or ())
    )
    findings = tuple(item for item in offered if isinstance(item, Mapping))[:MAX_FINDINGS]
    trace: dict[str, Any] = {
        "facts": len(numbered),
        "findings_offered": len(findings),
        "revisions": 0,
        "violations": [],
        "dropped_paragraphs": 0,
        "dropped_finding_texts": 0,
        "finding_texts": 0,
        "findings_without_model_text": 0,
        "conflicts_accepted": 0,
    }
    paragraphs: list[dict[str, Any]] = []
    finding_texts: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for attempt in range(max_revisions + 1):
        raw = call_model(
            draft_prompt(
                facts=numbered,
                response_language=response_language,
                report_kind=report_kind,
                findings=findings,
                violations=violations,
            )
        )
        answer = parse_answer(raw)
        paragraphs = answer["paragraphs"]
        finding_texts = answer["finding_texts"]
        violations = [
            *validate_paragraphs(paragraphs, fact_ids),
            *validate_finding_texts(finding_texts, findings),
        ]
        trace["violations"] = trace["violations"] + [dict(row) for row in violations]
        if not violations:
            break
        if attempt < max_revisions:
            trace["revisions"] = attempt + 1
    kept: list[str] = []
    total = 0
    # Paragraph violations index the paragraph list; row violations index the
    # finding_texts list.  Keeping them apart is what makes "drop the unbacked one"
    # land on the right element.
    paragraph_violations = [row for row in violations if "finding_id" not in row]
    text_violations = [row for row in violations if "finding_id" in row]
    bad_indexes = {int(row["index"]) for row in paragraph_violations}
    bad_finding_indexes = {
        int(row["index"]) for row in text_violations if str(row.get("kind") or "") == "unknown_finding_id"
    }
    resolved, dropped_texts = resolve_finding_texts(
        [row for index, row in enumerate(finding_texts) if index not in bad_finding_indexes],
        findings,
    )
    trace["dropped_finding_texts"] = dropped_texts + len(bad_finding_indexes)
    trace["finding_texts"] = len(resolved)
    trace["findings_without_model_text"] = max(0, len(findings) - len(resolved))
    # A conflict that survived the bounded re-ask is published *as the model's*:
    # it saw the platform's value and still disagreed, and the disagreement is
    # counted instead of being silently overridden.
    conflicts_accepted = 0
    for row in text_violations:
        kind = str(row.get("kind") or "")
        if not kind.endswith("_conflict"):
            continue
        entry = resolved.get(str(row.get("finding_id") or "")) or {}
        if str(entry.get(kind.split("_conflict", 1)[0]) or "").strip():
            conflicts_accepted += 1
    trace["conflicts_accepted"] = conflicts_accepted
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
    return ReportDraft(narrative="\n\n".join(kept), finding_texts=resolved, trace=trace)


def revise_narrative(
    *,
    facts: Mapping[str, Any] | None,
    call_model: Callable[[str], str],
    response_language: str,
    report_kind: str,
    max_revisions: int = DEFAULT_MAX_REVISIONS,
) -> tuple[str, dict[str, Any]]:
    """Backwards-compatible narrative-only view of :func:`revise_report`."""

    draft = revise_report(
        facts=facts,
        call_model=call_model,
        response_language=response_language,
        report_kind=report_kind,
        max_revisions=max_revisions,
    )
    return draft.narrative, draft.trace
