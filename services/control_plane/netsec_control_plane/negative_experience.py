"""Negative-experience drafts: what we tried and what was missing.

Design review 06 §4.3: a run that confirms nothing must still leave a learning
artifact.  Otherwise a zero-confirmation run teaches the system nothing, and the
Skills page stays empty exactly when there is the most to learn (which failures
recur, which evidence shapes are hard to obtain).

This module turns the judgement ledger's non-accepted terminal records into a
draft the operator can review.  It is deliberately *descriptive*: the body says
what was attempted, what each attempt lacked, and that the entry must not be
used as proof.  It never claims a vulnerability.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from .claim_registry import is_registration_source

NEGATIVE_EXPERIENCE_KIND = "negative_experience"
MAX_CLAIMS_IN_BODY = 12

#: Terminal states worth learning from.  ``accepted`` is excluded on purpose:
#: terminal success is the distiller's normal input, not negative experience.
_NEGATIVE_STATUSES = ("needs_evidence", "inconclusive", "refuted", "not_attempted")


def is_negative_experience_candidate(record: Any) -> bool:
    """Judgements that were *attempted* and did not reach a confirmation.

    A channel that was merely opened and never touched is not an attempt:
    nothing was tried, so there is no lesson about why it failed.  Those records
    are counted by the coverage readings instead, which is where "opened and
    never reached" belongs.  A projection-written record *does* qualify once it
    says something happened (a bounded refutation, a downgrade with a reason),
    because then "what was missing" is a real answer.
    """

    if is_registration_source(getattr(record, "source", "")) and str(
        getattr(record, "status", "")
    ) == "not_attempted":
        return False
    return (
        getattr(record, "record_type", "judgement") == "judgement"
        and str(getattr(record, "status", "")) in _NEGATIVE_STATUSES
    )


def collect_negative_records(records: Iterable[Any]) -> tuple[Any, ...]:
    """Non-accepted terminal judgements, most-informative first."""

    rows = [record for record in records if is_negative_experience_candidate(record)]
    order = {status: index for index, status in enumerate(_NEGATIVE_STATUSES)}
    rows.sort(
        key=lambda record: (
            order.get(str(getattr(record, "status", "")), len(order)),
            -len(tuple(getattr(record, "missing", ()) or ())),
            str(getattr(record, "claim_id", "")),
        )
    )
    return tuple(rows)


def build_negative_experience_document(
    *,
    engagement_id: str,
    records: Sequence[Any],
    max_claims: int = MAX_CLAIMS_IN_BODY,
) -> dict[str, Any] | None:
    """Markdown body + metadata for a negative-experience draft."""

    rows = collect_negative_records(records)
    if not rows:
        return None
    missing_counter: dict[str, int] = {}
    lines: list[str] = [
        "## 负面经验（本场 run 未产生确认结论）",
        "",
        "以下路径**尝试过但没有达标**。它们不是漏洞，也不能作为证据使用；"
        "它们的价值在于说明『差在哪一步』，供下一次同类目标直接参考。",
        "",
    ]
    for record in rows[:max_claims]:
        status = str(getattr(record, "status", ""))
        claim = str(getattr(record, "claim", "") or getattr(record, "claim_id", ""))[:200]
        missing = [str(item) for item in (getattr(record, "missing", ()) or ())]
        for item in missing:
            missing_counter[item] = missing_counter.get(item, 0) + 1
        reason = str(getattr(record, "reason", "") or "")[:200]
        lines.append(f"- **[{status}]** {claim}")
        if missing:
            lines.append(f"  - 缺：{', '.join(missing)}")
        if reason:
            lines.append(f"  - 原因：{reason}")
    if len(rows) > max_claims:
        lines.append(f"- …另有 {len(rows) - max_claims} 条未列出（见台账）")
    lines.extend(
        [
            "",
            "## 复用规则",
            "",
            "1. 本条目是**负面经验**，不得当作『已确认的漏洞模式』引用；",
            "2. 只有在获得新的证据形状（差分对/回读/回调/跨身份）后才可升级为候选模式；",
            "3. 升级前必须由操作者审核。",
        ]
    )
    return {
        "kind": NEGATIVE_EXPERIENCE_KIND,
        "engagement_id": engagement_id,
        "claim_count": len(rows),
        "listed_claim_count": min(len(rows), max_claims),
        "missing_reasons": dict(sorted(missing_counter.items(), key=lambda item: (-item[1], item[0]))),
        "body": "\n".join(lines),
    }
