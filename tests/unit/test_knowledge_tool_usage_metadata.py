"""Knowledge usage from the Agent Worker tool loop must be journaled.

r8/r9: the model called ``knowledge_search`` but ``knowledge_retrieved`` events
stayed at 0 because only the runtime *dispatch* lane emitted them.  These tests
pin the extraction that travels with the tool-call record.
"""

from __future__ import annotations

from netsec_control_plane.app_models import AgentToolLoopToolCallRecord
from netsec_control_plane.runner_helpers import _knowledge_tool_usage_metadata


def test_search_hits_yield_hit_count_and_source_ids() -> None:
    envelope = {
        "stdout": {
            "result": {
                "hits": [
                    {"chunk_id": "c1", "source": {"source_id": "kb_owasp"}},
                    {"chunk_id": "c2", "source_id": "kb_cve"},
                    {"chunk_id": "c3", "source": {"source_id": "kb_owasp"}},
                ]
            }
        }
    }
    metadata = _knowledge_tool_usage_metadata("knowledge_search", envelope)
    assert metadata["knowledge_tool_id"] == "knowledge_search"
    assert metadata["knowledge_hit_count"] == 3
    assert metadata["knowledge_source_ids"] == ["kb_owasp", "kb_cve"]


def test_single_document_tools_count_one_hit_with_its_citation() -> None:
    envelope = {"stdout": {"result": {"source": {"source_id": "kb_ptes"}}}}
    metadata = _knowledge_tool_usage_metadata("knowledge_get_document_metadata", envelope)
    assert metadata["knowledge_hit_count"] == 1
    assert metadata["knowledge_source_ids"] == ["kb_ptes"]


def test_empty_retrieval_is_recorded_as_zero_and_other_tools_are_ignored() -> None:
    empty = _knowledge_tool_usage_metadata("knowledge_search", {"stdout": {"result": {"hits": []}}})
    assert empty["knowledge_hit_count"] == 0
    assert empty["knowledge_source_ids"] == []
    assert _knowledge_tool_usage_metadata("kali_bash_exec", {"stdout": {}}) == {}


def test_tool_loop_contract_accepts_knowledge_usage_metadata() -> None:
    call = AgentToolLoopToolCallRecord.model_validate(
        {
            "tool_id": "knowledge_search",
            "status": "completed",
            "knowledge_usage": {
                "knowledge_tool_id": "knowledge_search",
                "knowledge_hit_count": 6,
                "knowledge_source_ids": ["doc-1"],
                "knowledge_truncated": False,
            },
        }
    )

    assert call.knowledge_usage["knowledge_hit_count"] == 6


def test_tool_call_route_journals_the_retrieval() -> None:
    from types import SimpleNamespace

    from netsec_control_plane.route_engagements_runtime import _record_knowledge_tool_retrieval

    appended: list[dict] = []

    class _Store:
        def append_event(self, engagement_id, **kwargs):
            appended.append({"engagement_id": engagement_id, **kwargs})
            return SimpleNamespace(event_id="evt_1")

    task = SimpleNamespace(
        task_id="task-1",
        host_run_id="run-1",
        mission_id="mission-1",
        conversation_id="session-1",
        graph_run_id="graph-1",
        agent_role="host_pentest",
        worker_kind="host_pentest",
    )
    request = SimpleNamespace(
        status="completed",
        actor_id="embedded_agent_worker",
        metadata={
            "knowledge_tool_id": "knowledge_search",
            "knowledge_hit_count": 2,
            "knowledge_source_ids": ["kb_a", "kb_b"],
        },
    )
    _record_knowledge_tool_retrieval(
        "eng-1",
        active_store=_Store(),
        task=task,
        request=request,
        tool_call_event=SimpleNamespace(payload={"tool_call_id": "call-1", "turn_index": 3}),
    )
    assert len(appended) == 1
    event = appended[0]
    assert event["event_type"] == "agent_runtime.knowledge_retrieved"
    assert event["payload"]["knowledge_hit_count"] == 2
    assert event["payload"]["knowledge_source_ids"] == ["kb_a", "kb_b"]
    assert event["payload"]["source"] == "agent_worker_tool_loop"

    # A failed call, or a call that recorded no knowledge usage, journals
    # nothing.
    _record_knowledge_tool_retrieval(
        "eng-1",
        active_store=_Store(),
        task=task,
        request=SimpleNamespace(status="failed", actor_id="w", metadata={"knowledge_tool_id": "knowledge_search"}),
        tool_call_event=SimpleNamespace(payload={}),
    )
    _record_knowledge_tool_retrieval(
        "eng-1",
        active_store=_Store(),
        task=task,
        request=SimpleNamespace(status="completed", actor_id="w", metadata={}),
        tool_call_event=SimpleNamespace(payload={}),
    )
    assert len(appended) == 1
