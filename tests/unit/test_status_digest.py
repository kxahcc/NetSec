"""F21: one six-item situation summary, from one source, in every turn.

The facts a turn needs were scattered across five places (coverage guidance, the
ledger, task metadata, the budget line, an observation packet).  A model that has to
assemble its own situation from five places works from a partial one.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.status_digest import DIGEST_KEYS, build_status_digest  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict, run_id: str = "run-1") -> None:
        self.event_type = event_type
        self.payload = payload
        self.run_id = run_id


def _events() -> list[_Event]:
    return [
        _Event(
            "web_surface.assessed",
            {
                "payload": {
                    "input_points": [
                        {"endpoint": "http://h/a", "method": "GET", "location": "query", "name": "id"}
                    ]
                }
            },
        ),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "task_id": "t1",
                "metadata": {
                    "target_phase": "l4_control_validation",
                    "contract_missing": "evidence_judgements",
                    "contract_retry_correction": "emit one judgement per channel",
                    "evidence_judgements": [
                        {
                            "channel_id": "ch-1",
                            "class": "sqli",
                            "status": "needs_evidence",
                            "evidence": ["ev_tool_1"],
                            "missing": ["readback"],
                        }
                    ],
                },
            },
        ),
        _Event("agent_runtime.tool_call_completed", {"status": "failed", "tool_id": "nuclei", "failure_class": "timeout", "repair_guidance": "shrink the template set"}),
        _Event("agent_runtime.model_call_completed", {"status": "completed"}),
    ]


def test_the_digest_carries_exactly_the_six_items_from_one_source() -> None:
    digest = build_status_digest(_events())
    for key in DIGEST_KEYS:
        assert key in digest, key
    assert digest["source"] == "recorded_events"


def test_each_item_reflects_the_recorded_facts() -> None:
    digest = build_status_digest(_events())
    # 1. coverage: the input point is recorded, but location alone is not a
    # vulnerability obligation.  The digest must not recreate the deleted
    # fixed class floor without a semantic mechanism fact.
    assert digest["coverage"]["input_point_count"] >= 1
    assert digest["coverage"]["untried_class_count"] == 0
    assert digest["coverage"]["work_order_count"] == 0
    # 2. open claims: the judgement we recorded is not closed
    assert digest["open_claims"]["needs_evidence"] == 1
    assert any("readback" in row for row in digest["open_claims"]["top_missing"])
    # 3. the platform's last ask
    assert digest["previous_missing"]["kind"] == "contract"
    assert "evidence_judgements" in digest["previous_missing"]["missing"]
    # 4. what has been spent
    assert digest["consumed"] == {"turns": 1, "tool_calls": 1, "model_calls": 1}
    # 5. the latest failure with its alternative
    assert digest["failures"][0]["tool"] == "nuclei"
    assert "shrink the template set" in digest["failures"][0]["alternative"]
    # 6. how often the platform limited or substituted
    assert digest["limits"]["total"] >= 1
    assert digest["limits"]["counts"].get("contract_retry") == 1


def test_the_digest_is_bounded() -> None:
    events = [
        _Event(
            "agent_runtime.tool_call_completed",
            {"status": "failed", "tool_id": f"tool-{index}", "repair_guidance": "x" * 400},
        )
        for index in range(30)
    ]
    digest = build_status_digest(events)
    assert len(digest["failures"]) <= 4
    assert len(json.dumps(digest, ensure_ascii=False)) < 4000


def test_an_empty_stream_still_produces_the_six_keys() -> None:
    digest = build_status_digest([])
    assert set(DIGEST_KEYS) <= set(digest)
    assert digest["consumed"] == {"turns": 0, "tool_calls": 0, "model_calls": 0}


def test_the_digest_reaches_the_prompt_through_the_shared_reader() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_parts

    envelope = {
        "objective": "Continue the node.",
        "system_prompt": "You are the host pentest worker.",
        "node_id": "l4_control_validation",
        "target": {"value": "http://h/a"},
        "task_prompt": "l4 prompt",
    }
    task = {
        "task_id": "task-l4",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "l4_control_validation",
        "metadata": {
            "stage_guidance": {
                "feedback": "",
                "workbench": {},
                "status_digest": {
                    "coverage": {"untried_class_count": 3},
                    "open_claims": {"needs_evidence": 2},
                    "previous_missing": {"kind": "contract", "missing": "evidence_judgements"},
                    "consumed": {"turns": 7},
                    "failures": [{"tool": "nuclei", "alternative": "shrink the template set"}],
                    "limits": {"total": 2},
                    "source": "recorded_events",
                },
            }
        },
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)
    assert "本轮状态摘要" in rendered
    assert "untried_class_count" in rendered and "previous_missing" in rendered
    assert "shrink the template set" in rendered
