"""Where the report and the sedimentation sit (C50/C51), as readings.

Both belong to the **outer shell**: the report is written once after the run closes, from
the ledger's terminal facts, and learning is distilled after the run, asynchronously, and
only becomes reusable through the approval gate.  Inside the loop the run writes neither --
it re-reads the ledger and reads approved experience.

The readings exist because the old shape looked fine from the outside: a run that rewrote
its report inside the loop produced 7-22 ``report.draft_created`` events for one document,
and a run that distilled while it worked filled the library with unreviewed rows.  Counting
the drafts and the candidates next to the revisions makes "written once" and "behind the
gate" checkable.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

DRAFT_CREATED_EVENTS = frozenset({"report.draft_created", "report.draft_updated"})
SKILL_DRAFT_PREFIXES = ("agent_runtime.skill_draft", "skill.draft")
DISTILL_EVENT = "agent_runtime.evidence_learning_distilled"


def _event_type(event: Any) -> str:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or "")
    return str(getattr(event, "event_type", "") or "")


def _payload(event: Any) -> Mapping[str, Any]:
    payload = event.get("payload") if isinstance(event, Mapping) else getattr(event, "payload", None)
    if isinstance(payload, Mapping) and isinstance(payload.get("payload"), Mapping):
        return payload["payload"]
    return payload if isinstance(payload, Mapping) else {}


def summarize_report_and_learning_placement(events: Iterable[Any]) -> dict[str, Any]:
    """Drafts, revisions and approval-gated learning, from the recorded events."""

    drafts = 0
    documents: set[str] = set()
    max_revision = 0
    skill_drafts = 0
    distilled_entries = 0
    distilled_candidates = 0
    for event in events or ():
        event_type = _event_type(event)
        body = _payload(event)
        if event_type in DRAFT_CREATED_EVENTS:
            drafts += 1
            document_id = str(body.get("document_id") or (body.get("report") or {}).get("document_id") or "")
            if document_id:
                documents.add(document_id)
            revision = body.get("revision") or (body.get("lifecycle") or {}).get("revision")
            try:
                max_revision = max(max_revision, int(revision or 0))
            except (TypeError, ValueError):
                pass
            continue
        if any(event_type.startswith(prefix) for prefix in SKILL_DRAFT_PREFIXES):
            skill_drafts += 1
            continue
        if event_type == DISTILL_EVENT:
            distilled_entries += int(body.get("added_entries") or 0)
            # Distillation writes *candidates*: the approval gate is what makes them usable.
            distilled_candidates += int(body.get("added_entries") or 0)
    return {
        "report_draft_created_count": drafts,
        "report_document_count": len(documents),
        "report_max_revision": max_revision,
        "skill_draft_created_count": skill_drafts,
        "learning_candidate_entry_count": distilled_candidates,
        "learning_distilled_entry_count": distilled_entries,
        "report_placement_readable": (
            f"report_drafts={drafts} documents={len(documents)} max_revision={max_revision} "
            f"skill_drafts={skill_drafts} learning_candidates={distilled_candidates}"
        ),
    }
