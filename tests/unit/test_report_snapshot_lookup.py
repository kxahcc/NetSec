"""A metadata-only lifecycle event must not hide a persisted report (F75).

r22 (2026-09-17) logged ``agent_runtime.host_report_persist_failed`` with
``ContractViolation: unknown persisted report reportdoc_…:r1``.  One of the
ways that message could be produced was already visible in the code: the
lookup stopped at the *newest* lifecycle event for a report id and returned
``None`` when that event carried only lifecycle metadata, even though an older
event held the immutable snapshot.  The lookup now walks newest-to-oldest until
it finds the snapshot.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.report_lifecycle import (  # noqa: E402
    lifecycle_report_payload,
    project_report_lifecycle,
    report_revision_id,
)


def _event(event_type: str, payload: dict) -> SimpleNamespace:
    # The lookup only reads ``event_type`` and ``payload``.
    return SimpleNamespace(event_type=event_type, payload=payload)


def test_a_metadata_only_transition_does_not_hide_the_persisted_snapshot() -> None:
    report_id = report_revision_id("reportdoc_test", 1)
    draft = _event(
        "report.draft_created",
        {
            "lifecycle": {"report_id": report_id, "status": "draft"},
            "report": {"report_id": report_id, "title": "Draft", "markdown": "# Draft"},
        },
    )
    superseded = _event(
        "report.superseded",
        {"lifecycle": {"report_id": report_id, "status": "superseded"}},
    )

    payload = lifecycle_report_payload((draft, superseded), report_id)

    assert payload is not None
    assert payload["report_id"] == report_id


def test_an_unknown_report_id_is_still_reported_as_missing() -> None:
    report_id = report_revision_id("reportdoc_test", 2)

    assert lifecycle_report_payload((), report_id) is None


def test_an_empty_in_place_refresh_cannot_hide_model_markdown() -> None:
    report_id = report_revision_id("reportdoc_test", 1)
    lifecycle = {
        "document_id": "reportdoc_test",
        "report_id": report_id,
        "engagement_id": "eng-test",
        "revision": 1,
        "status": "draft",
        "title": "Model report",
        "source_report_id": "rpt-live",
        "source_sha256": "a" * 64,
        "markdown_sha256": "b" * 64,
    }
    model_draft = _event(
        "report.draft_created",
        {
            "lifecycle": lifecycle,
            "report": {
                "report_id": report_id,
                "title": "Model report",
                "markdown": "# Model-authored report",
                "markdown_sha256": "b" * 64,
            },
        },
    )
    empty_refresh = _event(
        "report.draft_created",
        {
            "lifecycle": {
                **lifecycle,
                "markdown_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
            "report": {
                "report_id": report_id,
                "title": "Model report",
                "markdown": "",
                "markdown_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            },
        },
    )

    payload = lifecycle_report_payload((model_draft, empty_refresh), report_id)
    projection = project_report_lifecycle(
        (model_draft, empty_refresh),
        engagement_id="eng-test",
        document_id="reportdoc_test",
    )

    assert payload is not None
    assert payload["markdown"] == "# Model-authored report"
    assert projection.latest is not None
    assert projection.latest.markdown_sha256 == "b" * 64
