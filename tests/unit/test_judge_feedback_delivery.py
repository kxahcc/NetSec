"""F11+F31: a judge rejection must reach the next turn, bound to its channel.

The feedback helper aggregated rejections *by level*
(``l4_control_needs_evidence``) and stored the result in an event/projection key
that no prompt ever read.  So the proof-loop agent was told nothing: not which
channel was refused, not what the judge asked for, and not by whom.  These tests
pin the two halves -- binding, and delivery into the assembled prompt.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app import _host_stage_guidance  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict, *, run_id: str = "run-1") -> None:
        self.event_type = event_type
        self.payload = payload
        self.run_id = run_id
        self.engagement_id = "eng-1"


class _Store:
    """The two reads ``_host_stage_guidance`` makes."""

    def get_web_assessment(self, _engagement_id: str) -> None:
        return None

    def list_host_runs(self, _engagement_id: str) -> list:
        return []


def _judge_turn(
    *,
    channel_id: str = "ch-1",
    klass: str = "sqli",
    status: str = "needs_evidence",
    missing: object = ("boolean pair not reproduced",),
    level: str = "l4_control",
) -> _Event:
    return _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "evidence_judge_feedback": {
                    "decisions": [
                        {
                            "channel_id": channel_id,
                            "class": klass,
                            "status": status,
                            "missing": list(missing) if isinstance(missing, (list, tuple)) else missing,
                            "level": level,
                            "reason": "the pair came back identical",
                            "information_source": "observation",
                        }
                    ]
                }
            }
        },
    )


# --- binding: a decision says which channel it is about ----------------------


def test_the_host_feedback_binds_each_decision_to_its_channel() -> None:
    from netsec_control_plane.app_helpers import _host_stage_evidence_judge_feedback

    feedback = _host_stage_evidence_judge_feedback(
        (
            {
                "channel_id": "ch-1",
                "class": "sqli",
                "status": "needs_evidence",
                "evidence": "ev_1",
                "missing": ["boolean pair not reproduced", "no time delta"],
                "level": "l4_control",
                "information_source": "observation",
                "reason": "the pair came back identical",
            },
        )
    )
    row = feedback["decisions"][0]
    assert row["channel_id"] == "ch-1"
    assert row["class"] == "sqli"
    assert "boolean pair not reproduced" in row["missing"]
    # The level-level blocker stays: graph routing is keyed on it, and turning it
    # into a channel-keyed name would silently break the router.
    assert feedback["blockers"] == ["host_l4_control_needs_evidence"]


def test_the_runner_feedback_binds_too() -> None:
    from netsec_control_plane.runner_helpers import _evidence_judge_feedback

    feedback = _evidence_judge_feedback(
        (
            {
                "channel": "ch-9",
                "category": "command_injection",
                "status": "needs_evidence",
                "evidence_ref": "ev_9",
                "missing": "no canary readback",
                "level": "command_primitive",
                "information_source": "observation",
                "reason": "uploaded marker was not fetched",
            },
        )
    )
    row = feedback["decisions"][0]
    assert row["channel_id"] == "ch-9"
    assert row["class"] == "command_injection"
    assert "canary" in row["missing"]


# --- delivery: the next proof-loop turn is told what was refused -------------


def test_guidance_renders_the_last_judgement_per_channel() -> None:
    guidance = _host_stage_guidance(
        "eng-1",
        "run-1",
        "l4_control_validation",
        None,
        [_judge_turn()],
        active_store=_Store(),
    )
    feedback = str(guidance.get("feedback") or "")
    assert "ch-1" in feedback
    assert "sqli" in feedback
    assert "needs_evidence" in feedback
    assert "boolean pair not reproduced" in feedback


def test_guidance_feedback_names_the_missing_piece_not_just_the_level() -> None:
    guidance = _host_stage_guidance(
        "eng-1",
        "run-1",
        "l4_control_validation",
        None,
        [_judge_turn()],
        active_store=_Store(),
    )
    feedback = str(guidance.get("feedback") or "")
    # The old text said only "the node is missing its proof refs".
    assert "l4_control_needs_evidence" in feedback or "判定" in feedback
    assert "identical" in feedback, "the judge's own reason must travel with the refusal"


def test_guidance_only_shows_the_judge_block_to_the_nodes_that_declare_it() -> None:
    other = _host_stage_guidance(
        "eng-1",
        "run-1",
        "web_existence_validation",
        None,
        [_judge_turn()],
        active_store=_Store(),
    )
    assert "boolean pair not reproduced" not in str(other.get("feedback") or "")


def test_guidance_judge_block_is_bounded() -> None:
    events = [
        _judge_turn(channel_id=f"ch-{index}", klass="sqli", missing=f"gap {index}")
        for index in range(9)
    ]
    guidance = _host_stage_guidance(
        "eng-1",
        "run-1",
        "l4_control_validation",
        None,
        events,
        active_store=_Store(),
    )
    feedback = str(guidance.get("feedback") or "")
    assert feedback.count("ch-") <= 5, feedback


def test_the_judge_block_reaches_the_assembled_prompt() -> None:
    from netsec_control_plane.runner_helpers import _initial_messages_parts

    guidance = _host_stage_guidance(
        "eng-1",
        "run-1",
        "l4_control_validation",
        None,
        [_judge_turn()],
        active_store=_Store(),
    )
    envelope = {
        "objective": "Repair the refused channel.",
        "system_prompt": "You are the host pentest worker.",
        "node_id": "l4_control_validation",
        "risk_mode": "manual_review",
        "target": {"value": "http://h/a"},
        "task_prompt": "l4 task prompt",
    }
    task = {
        "task_id": "task-l4",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "l4_control_validation",
        "metadata": {
            "host_stage_node": "l4_control_validation",
            "host_stage_guidance": guidance,
        },
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)
    assert "boolean pair not reproduced" in rendered
