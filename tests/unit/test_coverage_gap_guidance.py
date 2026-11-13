"""The model sees which classes were never attempted (Wave 3 close-out).

The guidance is derived from recorded facts only, and it is guidance: the model
still decides whether a gap becomes a channel/work order.
"""

from __future__ import annotations

from netsec_control_plane.app import _coverage_gap_guidance
from netsec_control_plane.app import _knowledge_evidence_guidance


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
                {
                    "endpoint": "http://h/upload",
                    "method": "POST",
                    "location": "upload",
                    "name": "file",
                    "declared_type": "file",
                },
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


def test_host_tool_discovery_extends_the_same_coverage_reading() -> None:
    guidance = _coverage_gap_guidance(
        [
            _Event(
                "host.tool_batch.completed",
                {
                    "input_points": [
                        {
                            "endpoint": "http://h/vulnerabilities/sqli/",
                            "method": "GET",
                            "location": "query",
                            "name": "id",
                        }
                    ],
                    "discovered_endpoints": [
                        {"endpoint": "http://h/setup.php", "method": "GET"},
                        {"endpoint": "http://h/vulnerabilities/sqli", "method": "GET"},
                    ],
                    "visited_endpoints": ["http://h/vulnerabilities/sqli/"],
                },
            )
        ]
    )

    assert guidance["input_point_count"] == 1
    assert guidance["discovered_endpoint_count"] == 2
    assert guidance["unvisited_endpoint_count"] == 1
    assert guidance["unvisited_endpoints"][0]["endpoint"] == "http://h/setup.php"


def test_risky_discovered_endpoint_can_close_with_a_basis_and_disposition() -> None:
    guidance = _coverage_gap_guidance(
        [
            _Event(
                "host.tool_batch.completed",
                {
                    "discovered_endpoints": [
                        {"endpoint": "http://h/account/delete", "method": "GET"}
                    ],
                    "surface_review_records": [
                        {
                            "endpoint": "http://h/account/delete",
                            "method": "GET",
                            "disposition": "blocked",
                            "basis": ["link text says delete account"],
                            "reason": "would destroy target state",
                        }
                    ],
                },
            )
        ]
    )

    assert guidance["unvisited_endpoint_count"] == 0
    assert guidance["reviewed_endpoint_count"] == 1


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


def test_knowledge_guidance_states_hits_and_misses() -> None:
    """Review 06 §4.2: retrieval results reach the contract, and a search that
    found nothing says so."""

    events = [
        _Event(
            "agent_runtime.tool_call_started",
            {
                "tool_id": "knowledge_search",
                "tool_call_id": "c1",
                "metadata": {"arguments_preview": {"query": "framework x"}},
            },
        ),
        _Event(
            "agent_runtime.tool_call_completed",
            {
                "tool_id": "knowledge_search",
                "tool_call_id": "c1",
                "metadata": {"knowledge_hit_count": 0, "knowledge_source_ids": []},
            },
        ),
    ]
    guidance = _knowledge_evidence_guidance(events)
    assert guidance["misses"] == ["framework x"]
    assert guidance["refs"] == []
    assert guidance["hit_count"] == 0


def test_knowledge_guidance_is_empty_without_calls() -> None:
    assert _knowledge_evidence_guidance([]) == {}
