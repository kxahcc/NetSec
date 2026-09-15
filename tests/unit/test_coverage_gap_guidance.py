"""The model sees which classes were never attempted (Wave 3 close-out).

The guidance is derived from recorded facts only, and it is guidance: the model
still decides whether a gap becomes a channel/work order.
"""

from __future__ import annotations

from netsec_control_plane.app import _coverage_gap_guidance


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def _assessed_event(*inputs: dict) -> _Event:
    return _Event("web_surface.assessed", {"input_points": list(inputs)})


def test_untried_classes_and_samples_are_reported() -> None:
    events = [
        _assessed_event(
            {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
            {"endpoint": "http://h/upload", "method": "POST", "location": "upload", "name": "file"},
        )
    ]
    guidance = _coverage_gap_guidance(events)
    classes = {row["class"] for row in guidance["untried_classes"]}
    assert {"file_upload", "sqli"} <= classes
    assert guidance["untried_class_count"] >= 2
    assert guidance["samples"], "the model needs a concrete unit to build a probe from"
    assert guidance["input_point_count"] == 2
    assert "由你决定" in guidance["note"]


def test_guidance_is_empty_without_recorded_input_points() -> None:
    assert _coverage_gap_guidance([]) == {}
    assert _coverage_gap_guidance([_Event("web_surface.assessed", {})]) == {}


def test_claimed_classes_drop_out_of_the_gap_list() -> None:
    events = [
        _assessed_event(
            {"endpoint": "http://h/item", "method": "GET", "location": "query", "name": "id"},
        ),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "task_id": "t1",
                "metadata": {},
                "evidence_judgements": [
                    {
                        "claim": "row read back",
                        "evidence_ref": "ev_a",
                        "status": "confirmed",
                        "evidence_shape": "readback",
                        "category": "sqli",
                    }
                ],
            },
        ),
    ]
    guidance = _coverage_gap_guidance(events)
    classes = {row["class"] for row in guidance.get("untried_classes", [])}
    assert "sqli" not in classes, "a class with a claim is no longer a gap"
