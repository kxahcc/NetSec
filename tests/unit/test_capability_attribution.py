"""Retrieval is not attribution (C15/C16).

The capability layer used to look healthy while doing nothing for the proof: a run
could load Skills and read knowledge chunks and no verdict would mention either.  These
tests pin the pairing and the named gap that makes the difference visible -- and the
honest caveat that the ratio is "did use follow loading", not a per-name count.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT / "packages" / "contracts", ROOT / "services" / "control_plane", ROOT):
    sys.path.insert(0, str(_path))

from netsec_control_plane.capability_attribution import (  # noqa: E402
    summarize_capability_attribution,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _turn(*envelopes: dict, calls: tuple[dict, ...] = ()) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {"tool_result_envelopes": list(envelopes), "tool_calls": list(calls)},
    )


def _skill_load(name: str, body: str = "x" * 80) -> _Event:
    return _turn(
        {
            "tool_id": "skill_load",
            "request_arguments": {"name": name},
            "result_preview": json.dumps({"skill": {"name": name, "body": body}}),
        },
        calls=({"tool_id": "skill_load", "arguments": json.dumps({"name": name})},),
    )


def _judged_with_sources(*kinds: str) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "task_id": "task-1",
            "status": "completed",
            "tool_calls": [],
            "metadata": {
                "source_usage": [
                    {"claim_id": "ch-1", "sources": list(kinds), "outcome": "informed the verdict"}
                ]
            },
        },
    )


def test_a_load_with_no_citing_claim_is_a_named_gap() -> None:
    readout = summarize_capability_attribution((_skill_load("file-upload-bypass"),))
    assert readout["skills_loaded_count"] == 1
    assert readout["claims_citing_skill_source_count"] == 0
    assert readout["capability_attribution_gap"] == "loaded_but_never_cited"
    assert "gap=loaded_but_never_cited" in readout["capability_attribution_readable"]


def test_a_claim_that_cites_the_skill_closes_the_gap() -> None:
    readout = summarize_capability_attribution(
        (_skill_load("file-upload-bypass"), _judged_with_sources("skill"))
    )
    assert readout["claims_citing_skill_source_count"] == 1
    assert readout["skills_loaded_and_used_ratio"] == 1.0
    assert readout["capability_attribution_gap"] == ""


def test_the_ratio_is_bounded_and_documented_as_load_relative() -> None:
    """Two Skills loaded, one citing claim: "use followed loading", not "50% used"."""

    readout = summarize_capability_attribution(
        (
            _skill_load("file-upload-bypass"),
            _skill_load("xss-context"),
            _judged_with_sources("skill"),
        )
    )
    assert readout["skills_loaded_count"] == 2
    assert readout["skills_loaded_and_used_ratio"] == 0.5
    assert readout["capability_attribution_gap"] == ""


def test_nothing_loaded_is_not_a_gap_and_not_a_ratio() -> None:
    readout = summarize_capability_attribution(())
    assert readout["skills_loaded_count"] == 0
    assert readout["skills_loaded_and_used_ratio"] == 0.0
    assert readout["capability_attribution_gap"] == ""


def test_cross_run_experience_can_be_cited_and_counted() -> None:
    """C22: "the learned pattern informed this claim" has to be a readable fact."""

    from netsec_control_plane.claim_sources import normalize_source_usage

    rows, unknown = normalize_source_usage(
        [{"claim_id": "ch-1", "sources": ["experience"], "outcome": "sqlmap-pattern-3"}]
    )
    assert unknown == []
    assert rows and rows[0]["sources"] == ["experience"]

    readout = summarize_capability_attribution((_judged_with_sources("experience"),))
    assert readout["claims_citing_experience_source_count"] == 1
    # Citing the experience closes the "we retrieved and nothing cites it" gap.
    assert readout["capability_attribution_gap"] == ""
