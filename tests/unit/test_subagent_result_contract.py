"""Subagent completion findings must carry real child-namespace evidence."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.app_helpers import _validate_subagent_result_contract  # noqa: E402


def _finding(**overrides: object) -> str:
    row: dict[str, object] = {
        "channel": "file_upload",
        "url": "http://target.test/upload/",
        "method": "POST",
        "param": "uploaded",
        "verdict": "confirmed",
        "evidence_ref_ids": [],
    }
    row.update(overrides)
    return "evidence:" + json.dumps(row, sort_keys=True)


def test_confirmed_subagent_finding_requires_evidence_refs() -> None:
    errors = _validate_subagent_result_contract(
        {"finding_prefix": "evidence:"},
        result_summary="confirmed upload channel",
        findings=(_finding(),),
        final_recommendations=(),
        evidence_refs=("subagent:child:ev_upload",),
    )

    assert "confirmed subagent findings must cite evidence_ref_ids" in errors


def test_candidate_id_is_not_actual_evidence() -> None:
    errors = _validate_subagent_result_contract(
        {"finding_prefix": "evidence:"},
        result_summary="confirmed upload channel",
        findings=(_finding(evidence_ref_ids=["candidate:upload"]),),
        final_recommendations=(),
        evidence_refs=("subagent:child:ev_upload",),
    )

    assert "confirmed subagent findings must cite at least one actual child-namespace evidence ref" in errors


def test_confirmed_subagent_finding_accepts_child_namespace_evidence() -> None:
    errors = _validate_subagent_result_contract(
        {"finding_prefix": "evidence:"},
        result_summary="confirmed upload channel",
        findings=(
            _finding(
                evidence_ref_ids=["ev_tool_subagent:child:ev_upload"]
            ),
        ),
        final_recommendations=(),
        evidence_refs=("subagent:child:ev_upload",),
    )

    assert errors == []


def test_unresolved_subagent_finding_does_not_require_evidence() -> None:
    errors = _validate_subagent_result_contract(
        {"finding_prefix": "evidence:"},
        result_summary="upload channel remains unresolved",
        findings=(_finding(verdict="unresolved"),),
        final_recommendations=("retry with a bounded marker",),
        evidence_refs=(),
    )

    assert errors == []
