# -*- coding: utf-8 -*-
"""Host recovery / host evidence checkpoint normalization tests.

Regression: event payloads sometimes carry fully-prefixed (or doubly-prefixed)
checkpoint URIs, which previously inflated host evidence with duplicated
langgraph://checkpoint/langgraph://checkpoint/... artifact entries.
"""
from datetime import datetime, timezone

from netsec_v2_contracts import AgentEvent

from netsec_control_plane.recovery import _checkpoint_ids, _event_summary, _normalize_checkpoint_id


def _event(event_type: str, payload: dict) -> AgentEvent:
    return AgentEvent(
        event_id="ev-1",
        engagement_id="eng-test",
        event_type=event_type,
        actor="worker",
        payload=payload,
        created_at=datetime.now(timezone.utc),
    )


def test_normalize_checkpoint_id_strips_repeated_prefixes() -> None:
    assert _normalize_checkpoint_id("1f198daa-bea6-6671-8035-d7dd32bb5e12") == "1f198daa-bea6-6671-8035-d7dd32bb5e12"
    assert (
        _normalize_checkpoint_id("langgraph://checkpoint/1f198daa-bea6-6671-8035-d7dd32bb5e12")
        == "1f198daa-bea6-6671-8035-d7dd32bb5e12"
    )
    assert (
        _normalize_checkpoint_id(
            "langgraph://checkpoint/langgraph://checkpoint/langgraph://checkpoint/1f198daa-bea6-6671-8035-d7dd32bb5e12"
        )
        == "1f198daa-bea6-6671-8035-d7dd32bb5e12"
    )


def test_checkpoint_ids_collects_bare_ids_from_nested_payload() -> None:
    payload = {
        "checkpoint_id": "langgraph://checkpoint/aaa",
        "metadata": {
            "materialized_checkpoint_id": "langgraph://checkpoint/langgraph://checkpoint/bbb",
        },
        "refs": [
            {"resume_from_checkpoint_id": "langgraph://checkpoint/ccc"},
            {"checkpoint_ids": ["langgraph://checkpoint/ddd", "eee"]},
        ],
    }
    ids = set(_checkpoint_ids(payload))
    assert ids == {"aaa", "bbb", "ccc", "ddd", "eee"}


def test_deduped_checkpoint_ids_after_normalization() -> None:
    payload = {
        "checkpoint_id": "langgraph://checkpoint/same-id",
        "metadata": {
            "checkpoint_ids": [
                "langgraph://checkpoint/same-id",
                "langgraph://checkpoint/langgraph://checkpoint/same-id",
            ]
        },
    }
    assert list(dict.fromkeys(_checkpoint_ids(payload))) == ["same-id"]


def test_event_summary_does_not_answer_with_the_event_type() -> None:
    """A payload with nothing readable has no summary; the event type is not one.

    The transcript panel prints the entry's own name above the body, so falling back to the
    event type put the protocol name under its own heading -- measured in a real browser, the
    line under "已装载执行上下文" repeated `agent_runtime.task_execution_envelope_loaded`.
    """

    assert _event_summary(_event("agent_runtime.task_execution_envelope_loaded", {})) == ""
    assert (
        _event_summary(
            _event(
                "agent_runtime.task_execution_envelope_loaded",
                {"status": "loaded", "task_id": "task-1"},
            )
        )
        == "loaded"
    )


def test_event_summary_prefers_the_code_a_producer_published() -> None:
    """A code is phrased by the console; a legacy sentence is kept as it was written."""

    assert (
        _event_summary(
            _event(
                "agent_runtime.context_assembly_completed",
                {
                    "summary_code": "startup_context_reused",
                    "summary": "Startup context reused and the Worker can proceed to the model call.",
                },
            )
        )
        == "startup_context_reused"
    )
    assert (
        _event_summary(
            _event(
                "agent_runtime.worker_reported",
                {"summary": "Fingerprints were produced without a cve_lookup step."},
            )
        )
        == "Fingerprints were produced without a cve_lookup step."
    )
