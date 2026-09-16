"""F4: a coverage reading becomes a work order, not a class count.

``coverage_gap_guidance`` reported "sqli: 13 units" and one sample endpoint.  An
agent cannot act on a count: what it needs is *which unit*, *what shape of proof*
would settle it, *where that proof may come from*, and *why it is still open*.

The line this must not cross is the one the design drew: the work order lists what
to prove and where to look, never a path or a payload.  Those belong to the target
(observed facts) and to the model (its own hypotheses), and a platform-written
payload is exactly the target-specific rule the whole design removes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.coverage_guidance import (  # noqa: E402
    EVIDENCE_SHAPE_QUESTIONS,
    EVIDENCE_SHAPE_VOCABULARY,
    MAX_WORK_ORDERS,
    coverage_gap_guidance,
)


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _surface_event(*units: dict) -> _Event:
    return _Event("web_surface.assessed", {"payload": {"input_points": list(units)}})


INPUT_POINTS = (
    {"endpoint": "http://h/a", "method": "GET", "location": "query", "name": "id"},
    {"endpoint": "http://h/b", "method": "POST", "location": "body_form", "name": "q"},
    {"endpoint": "http://h/c", "method": "POST", "location": "upload", "name": "avatar"},
)


def test_a_gap_becomes_a_unit_by_class_work_order() -> None:
    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    orders = guidance["work_orders"]
    assert orders, guidance
    row = orders[0]
    # The unit is echoed verbatim from what the surface recorded.
    assert row["unit"]["endpoint"] in {item["endpoint"] for item in INPUT_POINTS}
    assert row["unit"]["name"] in {item["name"] for item in INPUT_POINTS}
    assert row["class"]
    assert row["class_basis"] in {"floor", "model"}
    assert row["evidence_shape"], "the row must say what shape of proof is expected"
    assert row["sources"], "the row must say where the proof may come from"
    assert row["why_untested"]


def test_the_shape_vocabulary_is_the_generic_protocol_one() -> None:
    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    block = guidance["evidence_shape"]
    assert tuple(block["vocabulary"]) == EVIDENCE_SHAPE_VOCABULARY
    assert tuple(block["questions"]) == EVIDENCE_SHAPE_QUESTIONS
    # Four questions, none of them target-specific.
    assert len(block["questions"]) == 4
    assert not any("http" in str(item) for item in block["questions"])


def test_the_work_order_names_no_path_and_no_payload() -> None:
    """The red line: only "what to prove", never "where and with what"."""

    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    rendered = json.dumps(guidance["work_orders"], ensure_ascii=False)
    for invented in ("'", "--", "<script", "{{", "..%2f", "etc/passwd", "sleep(", "UNION"):
        assert invented not in rendered, invented
    recorded_endpoints = {item["endpoint"] for item in INPUT_POINTS}
    for row in guidance["work_orders"]:
        assert row["unit"]["endpoint"] in recorded_endpoints


def test_the_work_order_is_bounded() -> None:
    units = [
        {"endpoint": f"http://h/p{index}", "method": "GET", "location": "query", "name": f"n{index}"}
        for index in range(40)
    ]
    guidance = coverage_gap_guidance([_surface_event(*units)])
    assert 0 < len(guidance["work_orders"]) <= MAX_WORK_ORDERS


def test_the_sources_say_which_ones_this_run_actually_used() -> None:
    events = [
        _surface_event(*INPUT_POINTS),
        _Event("agent_runtime.tool_call_completed", {"tool_id": "knowledge_search", "status": "completed"}),
    ]
    guidance = coverage_gap_guidance(events)
    assert guidance["sources_used_in_this_run"] == ["knowledge"]
    assert set(guidance["sources_available"]) >= {"skill", "knowledge", "online_search"}


def test_a_model_narrowing_is_respected() -> None:
    """A8's applicability record can narrow a unit; the work order must not undo it."""

    knowledge_less = coverage_gap_guidance([_surface_event(*INPUT_POINTS)])
    assert knowledge_less["work_orders"], "the floor alone produces orders"

    # Applicability records travel in a turn's metadata (judgement_ledger reads
    # ``metadata.applicability_records``), which is where the model's own unit
    # judgement lands.
    narrowing = _Event(
        "agent_runtime.tool_loop_turn_recorded",
        {
            "metadata": {
                "applicability_records": [
                    {
                        "endpoint": "http://h/a",
                        "method": "GET",
                        "location": "query",
                        "name": "id",
                        "classes": ["xss"],
                        "narrowed": ["sqli"],
                        "reason": "no SQL-looking sink observed",
                    }
                ]
            }
        },
    )
    guidance = coverage_gap_guidance([_surface_event(*INPUT_POINTS), narrowing])
    rows = [
        row
        for row in guidance["work_orders"]
        if row["unit"]["endpoint"] == "http://h/a" and row["unit"]["name"] == "id"
    ]
    assert rows, "the unit the model did judge still has an open class"
    assert all(row["class"] != "sqli" for row in rows), "a narrowed-away class must not come back"
