"""Skill usage read model (Wave 6: "did we use the skills?")."""

from __future__ import annotations

from netsec_control_plane.skill_usage import build_skill_usage


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def test_searches_loads_and_chains_are_listed() -> None:
    events = (
        _Event(
            "agent_runtime.tool_call_completed",
            {"tool_id": "skill_search", "arguments": '{"query": "sql injection"}'},
        ),
        _Event(
            "agent_runtime.tool_call_completed",
            {"tool_id": "skill_load", "arguments": {"skill_name": "sql_injection"}},
        ),
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "tool_calls": [
                    {"tool_id": "skill_chain", "arguments": {"name": "xss"}},
                    {"tool_id": "curl_http_probe", "arguments": {"url": "http://h/"}},
                ]
            },
        ),
    )
    usage = build_skill_usage(events)
    assert usage["searched"] == ["sql injection"]
    assert usage["loaded"] == ["sql_injection"]
    assert usage["chained"] == ["xss"]
    assert usage["skill_tool_call_count"] == 3
    assert usage["reason"] == ""


def test_no_skill_calls_says_so() -> None:
    usage = build_skill_usage(
        (_Event("agent_runtime.tool_call_completed", {"tool_id": "curl_http_probe"}),)
    )
    assert usage["skill_tool_call_count"] == 0
    assert usage["reason"] == "no_skill_tool_calls"
    assert usage["loaded"] == []


def test_load_with_a_list_of_names_is_parsed() -> None:
    """Real runs load skill families by list; an unparsed name would show up as
    a bare tool id in the report."""

    usage = build_skill_usage(
        (
            _Event(
                "agent_runtime.tool_call_completed",
                {"tool_id": "skill_load", "arguments": {"skill_names": ["wstg-injection", "xss"]}},
            ),
        )
    )
    assert usage["loaded"] == ["wstg-injection, xss"]
    assert "<skill_load>" not in usage["loaded"]


def test_persistent_target_tool_batches_are_counted() -> None:
    usage = build_skill_usage(
        (
            _Event(
                "host.tool_batch.completed",
                {
                    "recent_results": [
                        {
                            "tool_id": "skill_search",
                            "request_arguments": {"query": "file upload"},
                        },
                        {
                            "tool_id": "skill_load",
                            "request_arguments": {
                                "skill_name": "file-upload-validation"
                            },
                            "loaded_skill": {
                                "name": "file-upload-validation",
                                "body_chars": 120,
                                "body_tokens_estimate": 30,
                            },
                        },
                    ]
                },
            ),
        )
    )

    assert usage["skill_tool_call_count"] == 2
    assert usage["searched"] == ["file upload"]
    assert usage["loaded"] == ["file-upload-validation"]
    assert usage["skill_body_tokens_loaded"] == 30
    assert usage["reason"] == ""


def test_unnamed_skill_load_is_not_counted_as_a_loaded_skill() -> None:
    usage = build_skill_usage(
        (
            _Event(
                "host.tool_batch.completed",
                {
                    "recent_results": [
                        {
                            "tool_id": "skill_load",
                            "request_arguments": {},
                            "loaded_skill": {"body_tokens_estimate": 12},
                        }
                    ]
                },
            ),
        )
    )

    assert usage["skill_tool_call_count"] == 1
    assert usage["loaded"] == []
    assert usage["loaded_count"] == 0
    assert "<skill_load>" not in usage["loaded"]


def test_target_batch_skill_preview_is_parsed_as_a_named_skill() -> None:
    usage = build_skill_usage(
        (
            _Event(
                "host.tool_batch.completed",
                {
                    "recent_results": [
                        {
                            "tool_id": "skill_load",
                            "request_arguments_preview": '{"name": "wstg-inpv-05"}',
                        }
                    ]
                },
            ),
        )
    )

    assert usage["loaded"] == ["wstg-inpv-05"]
    assert usage["loaded_count"] == 1


def test_context_planner_seeded_skills_are_loaded_without_faking_tool_calls() -> None:
    usage = build_skill_usage(
        (
            _Event(
                "host.agent_turn.completed",
                {
                    "metadata": {
                        "seeded_skill_names": [
                            "wstg-athn-01",
                            "file-upload-validation",
                        ]
                    }
                },
            ),
        )
    )

    assert usage["skill_tool_call_count"] == 0
    assert usage["loaded"] == ["wstg-athn-01", "file-upload-validation"]
    assert usage["loaded_count"] == 2
    assert usage["context_seeded_skill_count"] == 2
    assert usage["reason"] == ""
