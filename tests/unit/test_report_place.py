"""The report is written once, and learning waits behind the gate (C50/C51).

Measured before: one document produced 7-22 ``report.draft_created`` events because the
report was rewritten inside the loop, and the run distilled while it worked.  Both look
identical to the good shape unless the drafts, documents, revisions and candidates are
counted -- which is what these readings do.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.report_place import (  # noqa: E402
    summarize_report_and_learning_placement,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _draft(document: str, revision: int) -> _Event:
    return _Event(
        "report.draft_created",
        {"document_id": document, "revision": revision},
    )


def test_writing_once_reads_as_one_draft_and_one_revision() -> None:
    readout = summarize_report_and_learning_placement(
        (_draft("doc_1", 1), _Event("report.finalized", {"document_id": "doc_1", "revision": 1}))
    )
    assert readout["report_draft_created_count"] == 1
    assert readout["report_document_count"] == 1
    assert readout["report_max_revision"] == 1


def test_rewriting_inside_the_loop_is_visible() -> None:
    """Non-vacuity: the old shape (many drafts, many revisions) must read differently."""

    readout = summarize_report_and_learning_placement(
        tuple(_draft("doc_1", revision) for revision in range(1, 9))
    )
    assert readout["report_draft_created_count"] == 8
    assert readout["report_max_revision"] == 8
    assert readout["report_document_count"] == 1


def test_distilled_entries_are_counted_as_candidates() -> None:
    readout = summarize_report_and_learning_placement(
        (
            _Event("agent_runtime.evidence_learning_distilled", {"added_entries": 3}),
            _Event("agent_runtime.skill_draft_created", {"name": "d1"}),
        )
    )
    assert readout["learning_candidate_entry_count"] == 3
    assert readout["skill_draft_created_count"] == 1
    assert "learning_candidates=3" in readout["report_placement_readable"]
