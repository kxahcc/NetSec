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


#: The fact keys the writer is handed, in the reader's words.  The prompt used to print the
#: platform's own key (``host_run_count: 1``) and the model copied the key into the prose --
#: measured 2026-09-19 (r23), a Chinese report read "共完成 1 个主机运行（host_run_count=1，
#: completed_host_run_count=1）".  A label the writer can use is the fix; the keys stay the
#: join/fact ids, and ``validate_paragraphs`` sends a paragraph that prints one back.
#: A key with no entry here keeps its own name and is still refused in prose.
FACT_KEY_LABELS: dict[str, tuple[str, str]] = {
    # key -> (zh-CN, en-US)
    "confirmed_count": ("已确认发现数", "confirmed findings"),
    "candidate_count": ("候选发现数", "candidate findings"),
    "highest_risk": ("最高风险等级", "highest risk level"),
    "evidence_count": ("目标绑定证据条数", "target-bound evidence records"),
    "host_run_count": ("主机运行总数", "host runs"),
    "completed_host_run_count": ("已完成的主机运行数", "completed host runs"),
    "confirmed_rows_vs_ledger": ("确认行与判定台账的一致性", "report/ledger agreement"),
    "findings": ("需要撰写的发现行", "finding rows to describe"),
}


def fact_label(key: str, *, language: str = "en-US") -> str:
    """The reader-facing name of one fact key (the key itself when nothing is mapped)."""

    entry = FACT_KEY_LABELS.get(str(key))
    if not entry:
        return str(key)
    zh, en = entry
    return zh if str(language or "").lower().startswith("zh") else en


def number_facts(
    facts: Mapping[str, Any] | None,
    *,
    language: str = "en-US",
) -> list[dict[str, str]]:
    """Flatten a report fact bundle into numbered, prompt-sized items.

    ``label`` is the name the writer sees for the fact; ``key`` is kept beside it so the
    self-check can refuse a paragraph that prints the platform's own name.

    Two properties this used to lack, both measured 2026-09-20 (the same "platform said one
    thing, delivered another" family as the report body and the tool-result projection):

    * **scalars are never crowded out by the row list.**  ``findings`` expands to one fact per
      row and can reach ``MAX_FACTS`` on its own, so a target with sixty rows lost the counts,
      the risk level and the report/ledger consistency block entirely -- the very facts the
      narrative has to state.  Scalar facts are numbered first, list-valued ones after.
    * **a bound is named.**  When the block stops expanding, the writer is handed one more fact
      saying how many items were not shown and which keys they belonged to, and a value that
      was cut carries its true length in its label.  Silent bounds are how a report ends up
      confident about a run it only partly saw.
    """

    numbered: list[dict[str, str]] = []
    omitted: list[str] = []

    def _leaf(label: str, value: Any) -> None:
        text = str(value)
        cut_note = ""
        if len(text) > MAX_FACT_VALUE_CHARS:
            cut_note = f" · cut {MAX_FACT_VALUE_CHARS}/{len(text)} chars"
            text = text[:MAX_FACT_VALUE_CHARS]
        base = fact_label(label, language=language)
        room = max(0, 80 - len(cut_note))
        numbered.append(
            {
                "id": f"F{len(numbered) + 1}",
                "label": f"{base[:room]}{cut_note}",
                "key": str(label)[:80],
                "value": text,
            }
        )

    def _add(label: str, value: Any) -> None:
        if len(numbered) >= MAX_FACTS:
            omitted.append(str(label))
            return
        if value is None or value == "" or value == () or value == [] or value == {}:
            return
        if isinstance(value, (list, tuple)):
            for index, item in enumerate(value):
                if len(numbered) >= MAX_FACTS:
                    omitted.append(f"{label}[{index}..{len(value) - 1}]")
                    return
                if isinstance(item, Mapping):
                    detail = "; ".join(
                        f"{key}={str(item[key])[:80]}" for key in item if str(item.get(key) or "")
                    )
                else:
                    detail = str(item)
                _add(f"{label}[{index}]", detail)
            return
        _leaf(label, value)

    keys = [str(key) for key in (facts or {}) if str(key) != "target_label"]
    scalars = [key for key in sorted(keys) if not isinstance((facts or {})[key], (list, tuple))]
    lists = [key for key in sorted(keys) if isinstance((facts or {})[key], (list, tuple))]
    for key in (*scalars, *lists):
        if key == "target_label":
            continue
        _add(str(key), (facts or {})[key])
    if omitted:
        # The disclosure costs one slot: drop the last numbered fact rather than admit a bound
        # that the writer cannot act on.
        if len(numbered) >= MAX_FACTS:
            numbered.pop()
        numbered.append(
            {
                "id": f"F{len(numbered) + 1}",
                "label": "facts the context budget did not show you",
                "key": "facts_omitted",
                "value": (
                    f"{len(omitted)} item(s) were not shown because the facts block is limited "
                    f"to {MAX_FACTS}: " + ", ".join(omitted[:12])
                )[:MAX_FACT_VALUE_CHARS],
            }
        )
    return numbered


def validate_paragraphs(
    paragraphs: Sequence[Mapping[str, Any]],
    fact_ids: Sequence[str],
    *,
    platform_keys: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Structural violations: a paragraph must cite a fact, and must not print the keys.

    The facts travel to the writer as ``<key>: <value>`` lines, and the model copied those
    keys into the prose: measured 2026-09-19 (r23) a Chinese report read "共完成 1 个主机运行
    （host_run_count=1，completed_host_run_count=1）" and "confirmed_rows_vs_ledger 判定为
    consistent=true".  The keys are the platform's names for its own facts; the reader gets
    the meaning.  A paragraph that prints one is put back to the model, and only a repeat is
    dropped (the same bounded-revision path the citation rule already uses).
    """

    known = {str(item) for item in fact_ids}
    keys = tuple(sorted({str(key) for key in platform_keys if str(key).strip()}))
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
        printed = sorted({key for key in keys if re.search(rf"(?<![A-Za-z0-9_]){re.escape(key)}(?![A-Za-z0-9_])", text)})
        key_value = re.search(r"(?<![A-Za-z0-9_])[a-z][a-z0-9_]{3,}\s*=", text)
        if printed or key_value:
            shown = ", ".join(printed) if printed else key_value.group(0).strip()
            violations.append(
                {
                    "index": index,
                    "kind": "platform_key_in_prose",
                    "text": text[:200],
                    "detail": (
                        f"the paragraph prints a platform fact key ({shown}); write what it "
                        "means in the reader's language instead of the key"
                    ),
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
    """Structural violations for the row half.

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
    """The per-finding descriptions in the writer's answer."""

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
        "The facts' names are labels for you to read, not text for the report: never print a "
        "fact key or a `key=value` pair in the narrative -- write what the fact means in the "
        "reader's language.",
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
, and a trace a caller can log: revisions, violations seen, dropped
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

    numbered = number_facts(facts, language=response_language)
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
            *validate_paragraphs(
                paragraphs,
                fact_ids,
                # The keys the writer was handed (its own fact labels), so printing one is
                # caught here instead of by an operator reading the report.
                platform_keys=tuple(
                    str(item.get("key") or item.get("label") or "") for item in numbered
                ),
            ),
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
