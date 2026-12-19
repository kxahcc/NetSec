"""The current-obligation workbench a worker's prompt carries (C18/C20).

The prompt is assembled in four layers, and this module owns the two in the middle:

* the **stable prefix** is the instruction hierarchy -- unchanged, and asserted unchanged
  by the segment contract;
* the **ledger digest** is what the obligation ledger currently holds, as counts;
* the **current obligation workbench** is the one obligation under work: its unit, its
  class, its state, and what is still missing;
* everything else (artifacts, schemas, knowledge chunks) is pulled **on demand** with
  ``resource_read`` / ``tool_detail`` / knowledge tools.

Rendering is *structured folding*, not prose: a terminal obligation is one line, an open
one is one line plus its named gap, and the reader can reconstruct the ledger from the
lines.  A prose summary would be unverifiable -- the failure this replaces is a transcript
digest that grew with the conversation and could not be checked against anything.

Only the ledger is read (the same source the supervisor decides from), so the prompt
cannot disagree with the work the run is doing.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

#: How many open obligations the workbench lists.  The digest carries the totals; a
#: dozen rows is a work queue in a prompt, which is not what this layer is for.
MAX_WORKBENCH_ROWS = 5


def _short(value: Any, *, limit: int = 120) -> str:
    return " ".join(str(value or "").split())[:limit]


def build_obligation_workspace(
    events: Iterable[Any],
    *,
    current_obligation_id: str = "",
    limit: int = MAX_WORKBENCH_ROWS,
) -> dict[str, Any]:
    """The ledger digest plus the obligation being worked, from recorded events only."""

    recorded = tuple(events)
    try:
        from .obligation_runtime import obligation_ledger_from_events

        ledger = obligation_ledger_from_events(recorded)
    except Exception:  # noqa: BLE001 - a context layer must never break the claim
        return {
            "available": False,
            "reason": "obligation_ledger_unavailable",
            "digest": {},
            "open": (),
            "current": {},
        }

    summary = ledger.summarize()
    open_records = tuple(ledger.open_records())
    rows = tuple(
        {
            "obligation_id": record.obligation_id,
            "unit": record.key.unit_id,
            "class": record.key.claim_class,
            "origin": record.origin,
            "missing": tuple(record.missing),
        }
        for record in open_records[: max(1, limit)]
    )
    current: dict[str, Any] = {}
    wanted = str(current_obligation_id or "").strip()
    if wanted and wanted in ledger.records:
        record = ledger.records[wanted]
        current = {
            "obligation_id": record.obligation_id,
            "unit": record.key.unit_id,
            "class": record.key.claim_class,
            "status": record.status,
            "origin": record.origin,
            "evidence_ref_count": len(record.evidence_refs),
            "missing": tuple(record.missing),
            "reason": _short(record.reason, limit=240),
            "present": True,
        }
    return {
        "available": True,
        # The ledger's own names: the prompt reads the same vocabulary the daemon and the
        # console read, so "0 open" here and "0 open" there mean the same set.
        "digest": {
            "total": int(summary.get("obligation_total") or 0),
            "open": int(summary.get("open_obligation_count") or 0),
            "terminal_rate": summary.get("obligation_terminal_rate", 0.0),
            "by_status": dict(summary.get("terminal_by_status") or {}),
            "by_origin": dict(summary.get("by_origin") or {}),
            "by_class": dict(summary.get("by_class") or {}),
            "by_domain": dict(summary.get("by_domain") or {}),
            "gap_count": int(summary.get("gap_count") or 0),
        },
        "open": rows,
        "open_total": len(open_records),
        "current": current,
    }


def render_obligation_workspace(
    workspace: Mapping[str, Any],
    *,
    language: str = "en-US",
) -> str:
    """Fold the workspace into lines a reader can check against the ledger."""

    if not isinstance(workspace, Mapping) or not workspace.get("available"):
        reason = _short((workspace or {}).get("reason") if isinstance(workspace, Mapping) else "")
        return f"- obligation ledger: unavailable ({reason or 'not recorded'})" if reason else ""
    zh = str(language or "").lower().startswith("zh")
    digest = workspace.get("digest") if isinstance(workspace.get("digest"), Mapping) else {}
    by_status = digest.get("by_status") if isinstance(digest.get("by_status"), Mapping) else {}
    by_origin = digest.get("by_origin") if isinstance(digest.get("by_origin"), Mapping) else {}
    lines: list[str] = []
    if zh:
        lines.append(
            f"- 义务台账：共 {digest.get('total', 0)} 条，未闭合 {digest.get('open', 0)} 条，"
            f"终态率 {digest.get('terminal_rate', 0.0)}；终态分布 {dict(by_status)}；来源 {dict(by_origin)}"
        )
    else:
        lines.append(
            f"- Obligation ledger: {digest.get('total', 0)} total, {digest.get('open', 0)} open, "
            f"terminal rate {digest.get('terminal_rate', 0.0)}; by status {dict(by_status)}; "
            f"by origin {dict(by_origin)}"
        )
    current = workspace.get("current") if isinstance(workspace.get("current"), Mapping) else {}
    if current and current.get("present"):
        gap = ", ".join(str(item) for item in (current.get("missing") or ())) or ("none named" if not zh else "未点名")
        if zh:
            lines.append(
                f"- 当前义务：{current.get('unit')} × {current.get('class')} "
                f"[{current.get('status')}]，证据 {current.get('evidence_ref_count', 0)} 条，缺：{gap}"
            )
        else:
            lines.append(
                f"- Current obligation: {current.get('unit')} x {current.get('class')} "
                f"[{current.get('status')}], {current.get('evidence_ref_count', 0)} evidence ref(s), missing: {gap}"
            )
        if current.get("reason"):
            lines.append(f"  - why: {current['reason']}" if not zh else f"  - 原因：{current['reason']}")
    rows = workspace.get("open") or ()
    if rows:
        header = (
            f"- 未闭合义务（前 {len(rows)}/{workspace.get('open_total', len(rows))} 条，一行一条）："
            if zh
            else f"- Open obligations ({len(rows)} of {workspace.get('open_total', len(rows))}, one line each):"
        )
        lines.append(header)
        for row in rows:
            gap = ", ".join(str(item) for item in (row.get("missing") or ())) or "-"
            lines.append(
                f"  - {row.get('unit')} × {row.get('class')} ({row.get('origin')}) missing: {gap}"
                if zh
                else f"  - {row.get('unit')} x {row.get('class')} ({row.get('origin')}) missing: {gap}"
            )
    return "\n".join(lines)
