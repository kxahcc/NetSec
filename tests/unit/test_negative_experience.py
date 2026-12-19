"""Negative-experience drafts (design review 06 §4.3).

A run that confirms nothing must still leave a learning artifact, and it must be
clear that the artifact is *not* proof.
"""

from __future__ import annotations

from netsec_control_plane.negative_experience import (
    build_negative_experience_document,
    collect_negative_records,
)


class _Record:
    def __init__(
        self,
        *,
        status: str,
        claim: str = "",
        missing: tuple[str, ...] = (),
        reason: str = "",
        record_type: str = "judgement",
        claim_id: str = "c1",
    ) -> None:
        self.status = status
        self.claim = claim
        self.missing = missing
        self.reason = reason
        self.record_type = record_type
        self.claim_id = claim_id


def test_only_non_accepted_terminal_records_are_collected() -> None:
    records = [
        _Record(status="accepted", claim="confirmed thing"),
        _Record(status="needs_evidence", claim="needed more", claim_id="c2"),
        _Record(status="inconclusive", claim="no repro", claim_id="c3"),
        _Record(status="accepted", claim="applicability", record_type="applicability"),
    ]
    collected = collect_negative_records(records)
    assert [record.claim_id for record in collected] == ["c2", "c3"]


def test_document_lists_what_was_missing_and_forbids_proof_use() -> None:
    document = build_negative_experience_document(
        engagement_id="eng-1",
        records=[
            _Record(
                status="needs_evidence",
                claim="parameter may be injectable",
                missing=("baseline_pair", "raw_artifact"),
                reason="only a single response was recorded",
            ),
            _Record(status="not_attempted", claim="write path", missing=("authorization",), claim_id="c9"),
        ],
    )
    assert document is not None
    assert document["kind"] == "negative_experience"
    assert document["claim_count"] == 2
    assert document["missing_reasons"]["baseline_pair"] == 1
    body = document["body"]
    assert "baseline_pair" in body and "authorization" in body
    assert "不得当作" in body
    assert "不是漏洞" in body


def test_no_negative_records_means_no_document() -> None:
    assert (
        build_negative_experience_document(
            engagement_id="eng-1",
            records=[_Record(status="accepted", claim="all good")],
        )
        is None
    )


def test_the_draft_trigger_is_zero_confirmations_not_zero_evidence() -> None:
    """F83 (r22 2026-09-17): r22 had probe evidence and zero accepted findings,
    which satisfied neither the old trigger (no evidence refs) nor the positive
    distillation -- so the run left no learning artifact at all."""

    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))

    from netsec_control_plane.app import _should_write_negative_experience_draft

    # evidence present, nothing confirmed -> the draft must still be written
    assert (
        _should_write_negative_experience_draft(
            evidence_ref_count=12, accepted_finding_count=0
        )
        is True
    )
    # no evidence at all -> also a draft
    assert (
        _should_write_negative_experience_draft(
            evidence_ref_count=0, accepted_finding_count=0
        )
        is True
    )
    # something was confirmed -> the distiller's positive path owns this run
    assert (
        _should_write_negative_experience_draft(
            evidence_ref_count=12, accepted_finding_count=2
        )
        is False
    )
