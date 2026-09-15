"""Knowledge usage read model (Wave 6: knowledge in the contract)."""

from __future__ import annotations

from netsec_control_plane.knowledge_usage import build_knowledge_usage


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def test_hits_misses_and_source_ids_are_separated() -> None:
    events = (
        _Event(
            "agent_runtime.tool_call_completed",
            {
                "tool_id": "knowledge_search",
                "arguments": {"query": "sql injection"},
                "metadata": {"knowledge_hit_count": 2, "knowledge_source_ids": ["kb-1", "kb-2"]},
            },
        ),
        _Event(
            "agent_runtime.tool_call_completed",
            {
                "tool_id": "knowledge_search",
                "arguments": {"query": "unknown-framework-x"},
                "metadata": {"knowledge_hit_count": 0, "knowledge_source_ids": []},
            },
        ),
    )
    usage = build_knowledge_usage(events)
    assert usage["knowledge_tool_call_count"] == 2
    assert usage["matched_count"] == 1
    assert usage["misses"] == ["unknown-framework-x"]
    assert usage["source_ids"] == ["kb-1", "kb-2"]
    assert usage["reason"] == ""


def test_unknown_result_shape_is_not_reported_as_a_miss() -> None:
    usage = build_knowledge_usage(
        (
            _Event(
                "agent_runtime.tool_call_completed",
                {"tool_id": "knowledge_search", "arguments": {"query": "q"}},
            ),
        )
    )
    assert usage["misses"] == []
    assert usage["unknown_result_shape"] == ["q"]


def test_no_knowledge_calls_says_so() -> None:
    usage = build_knowledge_usage(
        (_Event("agent_runtime.tool_call_completed", {"tool_id": "curl_http_probe"}),)
    )
    assert usage["reason"] == "no_knowledge_tool_calls"
    assert usage["query_count"] == 0


def test_query_is_read_from_the_started_event_preview() -> None:
    """Real runs record the query on ``tool_call_started``
    (``metadata.arguments_preview``), not on the completed event."""

    usage = build_knowledge_usage(
        (
            _Event(
                "agent_runtime.tool_call_started",
                {
                    "tool_id": "knowledge_search",
                    "metadata": {"arguments_preview": {"query": "framework coverage guidance"}},
                },
            ),
        )
    )
    assert usage["queries"] == ["framework coverage guidance"]
    assert usage["query_count"] == 1


def test_started_and_completed_events_are_one_call() -> None:
    """The query arrives on ``started`` and the hit count on ``completed``; they
    are the same call and must be classified once."""

    call_id = "call_1"
    usage = build_knowledge_usage(
        (
            _Event(
                "agent_runtime.tool_call_started",
                {
                    "tool_id": "knowledge_search",
                    "tool_call_id": call_id,
                    "metadata": {"arguments_preview": {"query": "q"}},
                },
            ),
            _Event(
                "agent_runtime.tool_call_completed",
                {
                    "tool_id": "knowledge_search",
                    "tool_call_id": call_id,
                    "metadata": {"knowledge_hit_count": 0, "knowledge_source_ids": []},
                },
            ),
        )
    )
    assert usage["knowledge_tool_call_count"] == 1
    assert usage["misses"] == ["q"]
    assert usage["unknown_result_shape"] == []
