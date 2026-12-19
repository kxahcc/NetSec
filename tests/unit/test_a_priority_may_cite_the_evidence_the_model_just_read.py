"""A prioritisation may cite the evidence the agent just produced and read.

The validator asks "is this evidence id real?" and answered that from the events'
``evidence_refs`` plus the web assessment.  Tool-result envelopes carry their own refs, and
those are exactly what the model cites when it says why a target matters: measured
2026-09-21, ``stage1_prioritisation`` was called 8 times, completed 0, and every item (10 of
10) was refused with "evidence refs not found" while citing ids the model had just read -- so
the console fell back to the rule order and the model's judgement never reached the operator.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "packages" / "contracts"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.route_engagements_stage1 import _evidence_ids_anywhere  # noqa: E402
from netsec_control_plane.stage1_prioritisation import evaluate_prioritisation  # noqa: E402


def test_envelope_refs_nested_in_a_payload_are_found() -> None:
    payload = {
        "task_id": "task.1",
        "tool_result_envelopes": [
            {
                "envelope_id": "toolenv_1",
                "evidence_refs": [
                    {"evidence_id": "ev_tool_envelope", "artifact_uri": "a.json"},
                ],
            }
        ],
        "metadata": {"evidence_refs": [{"evidence_id": "ev_tool_metadata"}]},
        "summary": "no ids here",
    }

    found = set(_evidence_ids_anywhere(payload))

    assert "ev_tool_envelope" in found
    assert "ev_tool_metadata" in found
    assert all(value.startswith("ev_") for value in found)


def test_a_payload_without_refs_contributes_nothing() -> None:
    assert _evidence_ids_anywhere({"task_id": "t", "status": "completed"}) == ()
    assert _evidence_ids_anywhere(None) == ()


def test_the_recorder_uses_the_walker() -> None:
    """Source guard: the helper is only useful if the recorder feeds it the payloads."""

    import inspect

    from netsec_control_plane import route_engagements_stage1 as module

    source = inspect.getsource(module.register_engagement_stage1_routes)
    assert "_evidence_ids_anywhere(event.payload)" in source, (
        "the prioritisation validator's known-evidence set must include the ids carried by "
        "tool-result envelopes, not only the events' own evidence_refs"
    )


def test_a_unique_evidence_prefix_resolves_to_the_full_record_id() -> None:
    full_id = "ev_tool_370f7619748ad0c85e2ba54f"
    decision = evaluate_prioritisation(
        (
            {
                "unit": "http://target.test/config.bak",
                "priority": "high",
                "reason": "The backup exposes application configuration source.",
                "evidence_refs": ["ev_tool_370f7619748ad0c85e2b"],
            },
        ),
        known_evidence_ids=(full_id,),
    )

    assert not decision.rejected
    assert decision.accepted[0].evidence_refs == (full_id,)


def test_an_ambiguous_evidence_prefix_is_rejected() -> None:
    decision = evaluate_prioritisation(
        (
            {
                "unit": "http://target.test/config.bak",
                "priority": "high",
                "reason": "The backup exposes application configuration source.",
                "evidence_refs": ["ev_tool_shared"],
            },
        ),
        known_evidence_ids=(
            "ev_tool_shared1111111111111111",
            "ev_tool_shared2222222222222222",
        ),
    )

    assert not decision.accepted
    assert "evidence refs not found" in decision.rejected[0]["reason"]
