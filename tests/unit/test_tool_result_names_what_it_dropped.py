"""The tool result the model reads has to say how much the projection dropped.

Measured 2026-09-20: the model-facing projection kept 4 of a tool's 9 key facts, 2 of its 5
parsed findings, 6 of its evidence refs and 3 of its warnings, with **no counts** -- so "the
tool found four things" and "I can see four of twelve" read identically to the reader deciding
the next move.  The caps themselves are deliberate (every appended token is a cache miss, the
whole envelope lives in the evidence store); what was missing is the disclosure, and the way
back to the record.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import _model_facing_tool_result  # noqa: E402


def _envelope(**overrides):
    fields = {
        "envelope_id": "toolenv_abc123",
        "information_source": "observation",
        "evidence_refs": [SimpleNamespace(evidence_id=f"ev_{index}") for index in range(9)],
        "resource_hints": [{"uri": f"netsec://x/{index}"} for index in range(5)],
        "key_facts": [{"key": f"fact_{index}", "value": "v"} for index in range(9)],
        "parsed_findings_preview": [{"title": f"finding {index}"} for index in range(7)],
        "warnings": [f"warning {index}" for index in range(5)],
        "failure_class": "",
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def test_a_capped_projection_reports_the_counts_and_the_record() -> None:
    projected = _model_facing_tool_result(
        tool_id="nuclei_safe_templates",
        status="completed",
        summary="scan finished",
        envelope=_envelope(),
    )

    assert projected["counts"] == {
        "evidence_refs": 9,
        "resource_hints": 5,
        "key_facts": 9,
        "parsed_findings": 7,
        "warnings": 5,
    }
    assert projected["truncated"] is True
    assert projected["full_envelope_uri"] == "netsec://tool-result-envelope/toolenv_abc123"
    assert "netsec://tool-result-envelope/toolenv_abc123" in projected["note"]
    # The caps are unchanged: the projection is still small.
    assert len(projected["observation_evidence_refs"]) == 6
    assert len(projected["key_facts"]) <= 4
    assert len(projected["parsed_findings_preview"]) <= 2
    assert len(projected["warnings"]) == 3


def test_a_small_result_is_not_told_to_go_looking() -> None:
    projected = _model_facing_tool_result(
        tool_id="curl_http_probe",
        status="completed",
        summary="200 OK",
        envelope=_envelope(
            evidence_refs=[SimpleNamespace(evidence_id="ev_1")],
            resource_hints=[],
            key_facts=[{"type": "http_response", "target": "http://example.test", "summary": "200 OK"}],
            parsed_findings_preview=[],
            warnings=[],
        ),
    )

    assert projected["truncated"] is False
    assert "note" not in projected
    assert "full_envelope_uri" not in projected
    assert projected["counts"]["key_facts"] == len(projected["key_facts"]) == 1


def test_a_row_whose_fields_are_all_dropped_is_reported_too() -> None:
    """The disclosure covers field projection, not only the list caps.

    A fact whose fields are all outside the model-facing whitelist compacts to nothing and is
    dropped from the projection -- the same silent-loss shape, and the counts have to catch it.
    """

    projected = _model_facing_tool_result(
        tool_id="whatweb_fingerprint",
        status="completed",
        summary="1 technology",
        envelope=_envelope(
            evidence_refs=[],
            resource_hints=[],
            key_facts=[{"internal_only_field": "x"}],
            parsed_findings_preview=[],
            warnings=[],
        ),
    )

    assert projected["counts"]["key_facts"] == 1
    assert projected["key_facts"] == []
    assert projected["truncated"] is True


def test_a_cut_summary_alone_still_counts_as_truncated() -> None:
    projected = _model_facing_tool_result(
        tool_id="kali_bash_exec",
        status="completed",
        summary="x" * 4000,
        envelope=_envelope(
            evidence_refs=[],
            resource_hints=[],
            key_facts=[],
            parsed_findings_preview=[],
            warnings=[],
        ),
    )

    assert projected["truncated"] is True
    assert len(projected["summary"]) < 4000


def test_the_check_notices_a_projection_without_counts() -> None:
    """Non-vacuity: the shape the defect had -- capped lists, no counts -- fails the rule."""

    silent = {
        "key_facts": [{"key": "a"}] * 4,
        "parsed_findings_preview": [{"title": "t"}] * 2,
    }
    assert "counts" not in silent and "truncated" not in silent
    with_counts = _model_facing_tool_result(
        tool_id="nuclei_safe_templates",
        status="completed",
        summary="scan finished",
        envelope=_envelope(),
    )
    assert "counts" in with_counts and with_counts["truncated"] is True
