from __future__ import annotations

import json
import gzip
import hashlib
import inspect
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "agent"))

from agent.llm.base import LLMResult  # noqa: E402
from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_agent_framework.tool_gateway import ToolGatewayResult  # noqa: E402
from netsec_control_plane import host_target_worker  # noqa: E402
from netsec_control_plane import agent_worker_runner  # noqa: E402
from netsec_control_plane.host_target_session import _host_judgement_rows  # noqa: E402


def test_provider_message_tool_calls_survive_a_one_shot_compatibility_iterator() -> None:
    class _OneShotResult:
        message = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call-finish",
                    "type": "function",
                    "function": {"name": "finish", "arguments": "{}"},
                }
            ],
        }
        raw = {}
        usage = {}

        @property
        def tool_calls(self):
            raise AssertionError("the normalized message list must be authoritative")

    result = _OneShotResult()
    canonical = host_target_worker._canonical_provider_result(result)
    diagnostics = host_target_worker._provider_response_diagnostics(canonical)
    decision = host_target_worker._decision_from_provider_result(canonical)

    assert host_target_worker._canonical_provider_result(canonical) is canonical
    assert canonical.tool_calls[0]["function"]["name"] == "finish"
    assert diagnostics["tool_call_count"] == 1
    assert diagnostics["tool_calls"][0]["name"] == "finish"
    assert diagnostics["tool_calls"][0]["arguments"] == "{}"
    assert decision["decision"] == "finish"


def test_settlement_turn_budget_is_not_raised_to_proof_floor() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-budget",
        host_run_id="run-budget",
        target="http://target.test/",
        budget={
            "settlement_mode": True,
            "max_turns": 16,
            "max_settlement_turns": 16,
            "proof_budget_handoff_turn": 0,
        },
    )

    host_target_worker._apply_host_target_turn_budget(state, fallback=32)

    assert state.budget["max_turns"] == 16
    assert state.budget["effective_turn_limit"] == 16


def test_proof_turn_budget_keeps_host_floor() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-proof-budget",
        host_run_id="run-proof-budget",
        target="http://target.test/",
        budget={"max_turns": 32},
    )

    host_target_worker._apply_host_target_turn_budget(state, fallback=32)

    assert state.budget["max_turns"] >= 96
    assert state.budget["effective_turn_limit"] >= 96


def test_host_target_worker_rejects_cross_run_state_source() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-identity",
        host_run_id="source-run",
        target="http://target.test/",
    )

    with pytest.raises(
        ValueError,
        match="target_state_host_run_identity_mismatch:task=fork-run:state=source-run",
    ):
        host_target_worker._validate_host_target_execution_identity(
            state,
            task={"engagement_id": "eng-identity", "host_run_id": "fork-run"},
        )


def test_host_target_worker_rejects_task_metadata_run_collision() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-identity",
        host_run_id="fork-run",
        target="http://target.test/",
    )

    with pytest.raises(ValueError, match="task_host_run_identity_mismatch"):
        host_target_worker._validate_host_target_execution_identity(
            state,
            task={
                "engagement_id": "eng-identity",
                "host_run_id": "fork-run",
                "metadata": {"host_run_id": "source-run"},
            },
        )


def test_host_target_worker_treats_null_metadata_run_as_absent() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-identity",
        host_run_id="fork-run",
        target="http://target.test/",
    )

    host_target_worker._validate_host_target_execution_identity(
        state,
        task={
            "engagement_id": "eng-identity",
            "host_run_id": "fork-run",
            "metadata": {"host_run_id": None},
        },
    )


def test_canonical_provider_result_consumes_a_result_only_generator_once() -> None:
    call = {
        "id": "call-finish",
        "type": "function",
        "function": {"name": "finish", "arguments": "{}"},
    }
    result = SimpleNamespace(
        raw={},
        message={"role": "assistant", "content": ""},
        tool_calls=iter((call,)),
        usage={},
    )

    canonical = host_target_worker._canonical_provider_result(result)
    decision = host_target_worker._decision_from_provider_result(canonical)

    assert canonical.tool_calls == (call,)
    assert canonical.message["tool_calls"] == [call]
    assert decision["decision"] == "finish"


def test_canonical_provider_result_reports_pep479_iterator_failure() -> None:
    def broken_iterator():
        if False:  # pragma: no cover - makes this a generator
            yield {}
        raise StopIteration("exhausted")

    result = SimpleNamespace(
        raw={},
        message={"role": "assistant", "content": ""},
        tool_calls=broken_iterator(),
        usage={},
    )

    with pytest.raises(ValueError, match="provider_tool_calls_iterator_exhausted"):
        host_target_worker._canonical_provider_result(result)


def test_r178_final_state_native_tool_call_reaches_host_decision_without_stopiteration() -> None:
    from netsec_agent_framework.host_target_loop import validate_agent_decision_turn

    fixture = ROOT / "docs" / "history" / "runs" / "r178-final-state.json.gz"
    with gzip.open(fixture, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    state = HostTargetLoopState.model_validate(payload["state"])
    state.terminal_status = ""
    state.loop_condition = ""

    call = {
        "id": "call-r178-finish",
        "type": "function",
        "function": {
            "name": "finish",
            "arguments": json.dumps(
                {"reason": "Explicitly finish after the settlement frontier was reviewed."}
            ),
        },
    }
    result = SimpleNamespace(
        raw={},
        message={"role": "assistant", "content": "", "tool_calls": [call]},
        tool_calls=iter((call,)),
        usage={},
    )

    canonical = host_target_worker._canonical_provider_result(result)
    diagnostics = host_target_worker._provider_response_diagnostics(canonical)
    decision = host_target_worker._decision_from_provider_result(canonical)
    updated, condition = validate_agent_decision_turn(state, decision)

    assert diagnostics["tool_calls"][0]["name"] == "finish"
    assert decision["decision"] == "finish"
    assert condition in {"", "finish"}
    assert updated.terminal_status in {"", "finished", "budget_exhausted"}


def test_native_control_schemas_expose_explicit_coverage_deferral() -> None:
    schemas = {
        tool["function"]["name"]: tool["function"]["parameters"]
        for tool in host_target_worker._HOST_TARGET_CONTROL_TOOLS
    }

    for control in ("record_state", "finish"):
        records = schemas[control]["properties"]["deferred_coverage_records"]
        item = records["items"]
        assert item["required"] == [
            "debt_id",
            "basis",
            "evidence_refs",
            "reason",
            "unresolved_effect",
            "risk_rationale",
        ]
        assert item["properties"]["debt_id"]["minLength"] == 1
    assert "deferred_coverage_records" in host_target_worker._HOST_TARGET_PROVIDER_STATE_FIELDS


def test_text_protocol_tool_calls_become_executable_actions() -> None:
    result = SimpleNamespace(
        message={
            "content": json.dumps(
                {
                    "decision": "execute_tools",
                    "reason": "read the current target state",
                    "tool_calls": [
                        {
                            "tool_id": "curl_http_probe",
                            "arguments": {
                                "url": "http://target.test/",
                                "method": "GET",
                            },
                        }
                    ],
                }
            )
        },
        tool_calls=(),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["tool_calls"][0]["tool_id"] == "curl_http_probe"
    assert decision["tool_calls"][0]["arguments"]["url"] == "http://target.test/"
    assert decision["tool_calls"][0]["call_id"].startswith("host-call-")


def test_explicit_control_json_beats_a_stale_native_tool_call() -> None:
    result = SimpleNamespace(
        message={
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision": "submit_claims",
                    "reason": "The upload claim is ready.",
                    "claim_submissions": [
                        {
                            "obligation_id": "obligation:upload",
                            "evidence_refs": ["ev-upload"],
                        }
                    ],
                }
            ),
        },
        tool_calls=(
            {
                "id": "stale-call",
                "function": {
                    "name": "http_state_change_workflow",
                    "arguments": json.dumps(
                        {"url": "http://target.test/upload"}
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "submit_claims"
    assert decision["claim_submissions"][0]["obligation_id"] == "obligation:upload"
    assert "tool_calls" not in decision


def test_empty_control_json_does_not_mask_an_actionable_native_tool_call() -> None:
    result = SimpleNamespace(
        message={
            "role": "assistant",
            "content": json.dumps(
                {
                    "decision": "submit_claims",
                    "reason": "Claim submission is not actually populated.",
                    "claim_submissions": [],
                }
            ),
        },
        tool_calls=(
            {
                "id": "call-probe",
                "function": {
                    "name": "curl_http_probe",
                    "arguments": json.dumps(
                        {"url": "http://target.test/upload", "method": "POST"}
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert [row["tool_id"] for row in decision["tool_calls"]] == ["curl_http_probe"]


def test_mixed_control_and_target_calls_execute_target_action_first() -> None:
    result = SimpleNamespace(
        message={"role": "assistant", "content": "observe then decide"},
        tool_calls=(
            {
                "id": "call-finish",
                "function": {
                    "name": "finish",
                    "arguments": json.dumps({"reason": "ready to close"}),
                },
            },
            {
                "id": "call-probe",
                "function": {
                    "name": "curl_http_probe",
                    "arguments": json.dumps(
                        {
                            "url": "http://target.test/hackable/users",
                            "method": "GET",
                        }
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert [row["tool_id"] for row in decision["tool_calls"]] == ["curl_http_probe"]
    assert decision["_provider_deferred_control_calls"][0]["decision"] == "finish"


def test_text_protocol_function_call_alias_is_executable() -> None:
    result = SimpleNamespace(
        message={
            "content": json.dumps(
                {
                    "actions": [
                        {
                            "function": {
                                "name": "tool_search",
                                "arguments": "{\"query\":\"command injection\"}",
                            }
                        }
                    ]
                }
            )
        },
        tool_calls=(),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["tool_calls"][0]["tool_id"] == "tool_search"
    assert decision["tool_calls"][0]["arguments"] == {
        "query": "command injection"
    }


def test_double_nested_dynamic_tool_wrapper_is_fully_unwrapped() -> None:
    result = SimpleNamespace(
        message={"content": "probe"},
        tool_calls=(
            {
                "id": "call-double-wrapper",
                "function": {
                    "name": "http_intruder",
                    "arguments": json.dumps(
                        {
                            "arguments": {
                                "tool_id": "http_intruder",
                                "arguments": {
                                    "url": "http://target.test/login.php",
                                    "insertion_point": "form:password",
                                    "payloads": ["bad-1", "known-valid"],
                                },
                            },
                            "tool_id": "http_intruder",
                        }
                    ),
                },
            },
        ),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["tool_calls"][0]["arguments"] == {
        "url": "http://target.test/login.php",
        "insertion_point": "form:password",
        "payloads": ["bad-1", "known-valid"],
    }


def test_json_decision_can_be_recovered_from_reasoning_content() -> None:
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "stop"}]},
        message={
            "content": "",
            "reasoning_content": json.dumps(
                {"decision": "finish", "reason": "coverage is closed"}
            ),
        },
        tool_calls=(),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "finish"
    assert decision["reason"] == "coverage is closed"


def test_reasoning_json_recovers_when_content_is_non_json_prose() -> None:
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "stop"}]},
        message={
            "content": "I will now close the session.",
            "reasoning_content": json.dumps(
                {"decision": "finish", "reason": "all obligations are terminal"}
            ),
        },
        tool_calls=(),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "finish"
    assert decision["reason"] == "all obligations are terminal"


def test_truncated_json_decision_recovers_when_only_outer_brace_is_missing() -> None:
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "stop"}]},
        message={
            "content": (
                '{"decision":"execute_tools","reason":"probe",'
                '"tool_calls":[{"tool_id":"tool_search",'
                '"arguments":{"query":"web"}}]'
            ),
            "reasoning_content": "",
        },
        tool_calls=(),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["tool_calls"][0]["tool_id"] == "tool_search"


def test_leading_decision_object_recovers_with_trailing_provider_noise() -> None:
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "stop"}]},
        message={
            "content": (
                '{"decision":"execute_tools","reason":"probe",'
                '"tool_calls":[{"tool_id":"tool_search",'
                '"arguments":{"query":"web"}}]}\n'
                '{"compat":"trailing object must not replace the decision"}'
            ),
            "reasoning_content": "",
        },
        tool_calls=(),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["reason"] == "probe"
    assert decision["tool_calls"][0]["tool_id"] == "tool_search"


def test_leading_object_recovery_does_not_mine_json_from_prose() -> None:
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "stop"}]},
        message={
            "content": (
                'Example only: {"decision":"finish","reason":"not an instruction"}'
            ),
            "reasoning_content": "",
        },
        tool_calls=(),
        usage={},
    )

    with pytest.raises(ValueError, match="did not return a JSON decision"):
        host_target_worker._decision_from_provider_result(result)


def test_reasoning_fallback_does_not_extract_json_from_thinking_prose() -> None:
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "length"}]},
        message={
            "content": "",
            "reasoning_content": (
                'I should decide later. {"decision": "finish", '
                '"reason": "example only"} but first inspect more.'
            ),
        },
        tool_calls=(),
        usage={},
    )

    with pytest.raises(ValueError, match="did not return a JSON decision"):
        host_target_worker._decision_from_provider_result(result)


def test_tool_free_repair_sends_only_native_control_tool_schemas() -> None:
    tools = (
        {
            "type": "function",
            "function": {
                "name": "curl_http_probe",
                "description": "HTTP request",
                "parameters": {"type": "object", "properties": {}},
            },
        },
    )

    control_tools = host_target_worker._provider_tools_for_mode(
        tools,
        tool_free_output=True,
    )
    assert {tool["function"]["name"] for tool in control_tools} == {
        "submit_claims",
        "record_state",
        "finish",
    }
    submit = next(
        tool for tool in control_tools
        if tool["function"]["name"] == "submit_claims"
    )
    claims_schema = submit["function"]["parameters"]["properties"][
        "claim_submissions"
    ]
    assert claims_schema["minItems"] == 1
    assert submit["function"]["parameters"]["properties"]["reason"][
        "maxLength"
    ] == 800
    assert claims_schema["items"]["properties"]["claim"]["maxLength"] == 1800
    assert claims_schema["items"]["properties"]["evidence_refs"][
        "maxItems"
    ] == 16
    assert claims_schema["items"]["properties"]["auth_scope"]["enum"] == [
        "anonymous",
        "session_attached",
        "credentialed_request",
        "unknown",
    ]
    assert "never assume anonymity" in submit["function"]["description"]
    assert "claim_ready_opportunity_ids is non-empty" in submit[
        "function"
    ]["description"]
    record_state = next(
        tool for tool in control_tools
        if tool["function"]["name"] == "record_state"
    )
    assert "at least one actual typed record" in record_state["function"]["description"]
    record_props = record_state["function"]["parameters"]["properties"]
    assert record_props["applicability_records"]["items"]["required"] == [
        "endpoint",
        "name",
        "basis",
        "reason",
    ]
    assert record_props["applicability_records"]["items"][
        "additionalProperties"
    ] is False
    assert record_props["surface_review_records"]["items"][
        "additionalProperties"
    ] is False
    assert record_props["surface_review_records"]["items"]["properties"][
        "basis"
    ]["minItems"] == 1
    review_item = record_props["surface_review_records"]["items"]
    assert review_item["properties"]["disposition"]["enum"] == [
        "tested",
        "not_applicable",
        "blocked",
        "out_of_scope",
        "duplicate",
    ]
    assert record_props["source_usage"]["minItems"] == 1
    assert record_props["source_usage"]["items"]["required"] == ["claim_id"]
    assert "claim_id=session" in record_state["function"]["description"]
    finish = next(
        tool for tool in control_tools
        if tool["function"]["name"] == "finish"
    )
    assert "partial finish is valid" in finish["function"]["description"]
    settlement_tools = host_target_worker._provider_tools_for_mode(
        [],
        tool_free_output=True,
        context_mode="settlement",
    )
    settlement_tool_names = {tool["function"]["name"] for tool in settlement_tools}
    assert settlement_tool_names == {"submit_claims", "finish"}
    settlement_claim_tool = next(
        tool
        for tool in settlement_tools
        if tool["function"]["name"] == "submit_claims"
    )
    assert settlement_claim_tool["function"]["parameters"]["properties"][
        "claim_submissions"
    ]["maxItems"] == 2
    claim_repair_tools = host_target_worker._provider_tools_for_mode(
        [],
        tool_free_output=True,
        context_mode="claim_submit_repair",
    )
    assert [tool["function"]["name"] for tool in claim_repair_tools] == [
        "submit_claims"
    ]
    assert claim_repair_tools[0]["function"]["parameters"]["properties"][
        "claim_submissions"
    ]["maxItems"] == 2
    report_schema = claims_schema["items"]["properties"]["report_fields"]
    assert set(report_schema["required"]) == {
        "title",
        "description",
        "risk_level",
        "cvss",
        "impact",
        "poc",
        "remediation",
    }
    assert report_schema["properties"]["description"]["maxLength"] == 1200
    assert report_schema["properties"]["poc"]["maxLength"] == 1800
    assert host_target_worker._provider_tools_for_mode(
        tools,
        tool_free_output=False,
    ) == list(tools)


def test_claim_array_aliases_are_recovered_without_inventing_claims() -> None:
    claim = {"obligation_id": "obligation:test", "claim": "proof"}
    normalized = host_target_worker._normalize_decision_claim_aliases(
        {"decision": "submit_claims", "claims": [claim]}
    )

    assert normalized["claim_submissions"] == [claim]
    assert host_target_worker._normalize_decision_claim_aliases(
        {"decision": "submit_claims"}
    ).get("claim_submissions") is None


def test_nested_and_singular_claim_envelopes_are_recovered() -> None:
    claim = {"obligation_id": "obligation:test", "claim": "proof"}

    for decision in (
        {"claim_submissions": {"claims": [claim]}},
        {"claim_submission": claim},
        {"claim_submissions": '{"claims":[{"obligation_id":"obligation:test","claim":"proof"}]}'},
    ):
        normalized = host_target_worker._normalize_decision_claim_aliases(decision)
        assert normalized["claim_submissions"] == [claim]


def test_control_repair_forces_native_tool_choice() -> None:
    tools = [{"type": "function", "function": {"name": "submit_claims"}}]

    assert host_target_worker._provider_tool_choice(
        "contract_repair_no_tools", tools
    ) == "required"
    assert host_target_worker._provider_tool_choice("settlement", tools) == "required"
    assert host_target_worker._provider_tool_choice("normal", tools) == "required"
    assert host_target_worker._provider_tool_choice("settlement", []) == "auto"


def test_provider_response_diagnostics_redacts_persisted_heads() -> None:
    secret = "sk-live-should-never-be-persisted"
    result = SimpleNamespace(
        raw={"choices": [{"finish_reason": "stop"}]},
        message={
            "content": f"Authorization: Bearer {secret}",
            "reasoning_content": f"api_key={secret}",
        },
        tool_calls=(),
    )

    diagnostics = host_target_worker._provider_response_diagnostics(result)

    assert diagnostics["finish_reason"] == "stop"
    assert diagnostics["content_chars"] > 0
    assert diagnostics["reasoning_chars"] > 0
    assert secret not in diagnostics["content_head"]
    assert secret not in diagnostics["reasoning_head"]


def test_text_protocol_tool_calls_work_in_provider_content_blocks() -> None:
    result = SimpleNamespace(
        message={
            "content": [
                {"type": "text", "text": "thinking omitted"},
                {
                    "type": "text",
                    "text": json.dumps(
                        {
                            "decision": "execute_tools",
                            "tool_calls": [
                                {
                                    "tool_id": "tool_search",
                                    "arguments": {"query": "browser verification"},
                                }
                            ],
                        }
                    ),
                },
            ]
        },
        tool_calls=(),
        usage={},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["tool_calls"][0]["tool_id"] == "tool_search"
    assert decision["tool_calls"][0]["arguments"] == {
        "query": "browser verification"
    }


def test_recorded_session_is_attached_to_nested_http_workflow_requests() -> None:
    arguments = {
        "change": {
            "url": "http://target.test/exec",
            "method": "POST",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        },
        "rollback": {
            "url": "http://target.test/exec",
            "method": "GET",
            "cookie": "explicit=1",
        },
    }

    updated = host_target_worker._attach_cookie_header(
        arguments,
        "PHPSESSID=recorded; security=low",
    )

    assert updated["change"]["headers"]["Cookie"] == (
        "PHPSESSID=recorded; security=low"
    )
    assert updated["rollback"]["cookie"] == "explicit=1"
    assert "headers" not in updated["rollback"]
    assert host_target_worker._tool_target_from_arguments(arguments) == (
        "http://target.test/exec"
    )


def test_recorded_session_is_attached_to_every_workflow_phase_and_effect_probe(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.chdir(tmp_path)
    cookie_header = "PHPSESSID=recorded; security=low"
    arguments = {
        "baseline": {"url": "http://target.test/xss_s"},
        "change": {"url": "http://target.test/xss_s", "method": "POST"},
        "post_change_readback": {"url": "http://target.test/xss_s"},
        "effect_probe": {
            "tool_id": "browser_verify",
            "arguments": {
                "url": "http://target.test/xss_s",
                "script": {"kind": "expect", "script": "document.title"},
            },
        },
        "rollback": {"url": "http://target.test/xss_s"},
        "readback": {"url": "http://target.test/xss_s"},
    }

    updated = host_target_worker._attach_cookie_header(arguments, cookie_header)
    updated = host_target_worker._attach_browser_effect_probe_cookie_jar(
        updated,
        cookie_header=cookie_header,
        session_id="session-1",
        host_run_id="host-1",
    )

    for phase in (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    ):
        assert updated[phase]["headers"]["Cookie"] == cookie_header
    jar_path = Path(updated["effect_probe"]["arguments"]["load_cookie_jar_path"])
    assert jar_path.is_absolute()
    assert json.loads(jar_path.read_text(encoding="utf-8"))["map"] == {
        "PHPSESSID": "recorded",
        "security": "low",
    }


def test_host_judgement_rows_use_canonical_observation_source() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-source",
        host_run_id="host-source",
        target="http://target.test/",
        obligations={
            "obligation:source": {
                "id": "obligation:source",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "target": "http://target.test/item?id=1",
                "method": "GET",
                "parameter": "id",
                "status": "pending",
            }
        },
        last_judge_feedback=[
            {
                "obligation_id": "obligation:source",
                "status": "accepted",
                "evidence_refs": ["ev_source"],
                "reason": "Target-bound differential readback.",
            }
        ],
    )

    rows = _host_judgement_rows(state)

    assert rows[0]["information_source"] == "observation"


def test_objective_coverage_obligation_cannot_be_relabelled_as_a_finding() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-objective-kind",
        host_run_id="host-objective-kind",
        target="http://target.test/",
        obligations={
            "obligation:objective:target_review": {
                "id": "obligation:objective:target_review",
                "claim_class": "target_review",
                "claim_kind": "coverage",
                "claim": "Review the target context.",
                "target": "http://target.test/",
                "status": "accepted",
            }
        },
        last_judge_feedback=[
            {
                "obligation_id": "obligation:objective:target_review",
                "status": "accepted",
                "claim_class": "info_disclosure",
                "claim_kind": "finding",
                "evidence_refs": ["ev-review"],
                "reason": "review complete",
            }
        ],
    )

    row = _host_judgement_rows(state)[0]

    assert row["class"] == "target_review"
    assert row["claim_kind"] == "coverage"


def test_planner_skill_and_knowledge_context_reaches_the_host_state() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-context-seed",
        host_run_id="host-context-seed",
        target="http://target.test/",
    )
    envelope = {
        "forced_skill_contents": [
            {
                "name": "file-upload-validation",
                "resource_uri": "netsec://skills/file-upload-validation",
                "description": "Validate upload handling.",
                "body": "Use a benign marker and verify readback." * 100,
            }
        ],
        "knowledge_hits": [
            {
                "title": "Default credentials",
                "source_id": "default.credentials",
                "chunk_id": "default.credentials:1:abc",
                "trust_level": "builtin_reviewed",
                "uri": "cas://raw/sha256/abc",
                "text": "Try documented defaults before broad guessing." * 100,
            }
        ],
    }

    host_target_worker._seed_host_target_context(state, envelope)
    host_target_worker._seed_host_target_context(state, envelope)

    assert state.loaded_skills["file-upload-validation"]["loaded_by"] == "context_planner"
    assert len(state.loaded_skills["file-upload-validation"]["guidance"]) == 1_800
    assert state.target_state["knowledge_hints"][0]["source_id"] == "default.credentials"
    assert len(state.target_state["knowledge_hints"][0]["excerpt"]) == 700
    assert state.budget["context_guidance_skill_count"] == 1
    assert state.budget["context_guidance_knowledge_count"] == 1

    host_target_worker._seed_host_target_context(
        state,
        {
            "forced_skill_contents": [
                {
                    "name": "sql-injection-validation",
                    "resource_uri": "netsec://skills/sql-injection-validation",
                    "description": "Validate SQL injection.",
                    "body": "Use paired requests and response differentials.",
                }
            ],
            "knowledge_hits": [
                {
                    "title": "Boolean SQLi",
                    "source_id": "knowledge.sqli",
                    "chunk_id": "knowledge.sqli:1:def",
                    "trust_level": "reviewed",
                    "uri": "cas://raw/sha256/def",
                    "text": "Compare true and false predicates in one session.",
                }
            ],
        },
    )

    assert "sql-injection-validation" in state.loaded_skills
    assert state.target_state["knowledge_hints"][0]["source_id"] == "knowledge.sqli"
    assert state.budget["context_guidance_seed_fingerprint"].startswith("sha256:")


def test_host_provider_payload_keeps_only_the_resident_starting_kit() -> None:
    tools = (
        {"function": {"name": "tool_search", "parameters": {}}},
        {"function": {"name": "curl_http_probe", "parameters": {}}},
            {"function": {"name": "cve_lookup", "parameters": {}}},
        {"function": {"name": "skill_search", "parameters": {}}},
        {"function": {"name": "sqlmap_safe_probe", "parameters": {}}},
        {"function": {"name": "external_mcp:cve:get_cve", "parameters": {}}},
        {"function": {"name": "unrelated_long_tail_tool", "parameters": {}}},
    )

    selected = host_target_worker._host_target_model_tools(tools)

    assert [row["function"]["name"] for row in selected] == [
        "tool_search",
        "curl_http_probe",
        "skill_search",
        "sqlmap_safe_probe",
        "external_mcp:cve:get_cve",
    ]
    curl_schema = next(
        row for row in selected if row["function"]["name"] == "curl_http_probe"
    )
    assert "must use http_state_change_workflow" in (
        curl_schema["function"]["description"]
    )
    # The direct curl capability is carried so the Host policy can name the
    # session-aware HTTP fallback it expects without relying on dynamic dispatch.
    assert len(host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS) <= 13
    assert {"tool_detail", "tool_call", "resource_read"} <= (
        host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    )
    assert {
        "skill_load",
        "skill_search",
        "knowledge_search",
        "http_state_change_workflow",
    } <= host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    assert "curl_http_probe" in host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    assert "browser_verify" in host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    assert "sqlmap_safe_probe" in host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    assert "cve_lookup" not in host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS
    assert "kali_bash_exec" not in host_target_worker._HOST_TARGET_RESIDENT_TOOL_IDS


def test_host_proof_turn_budget_keeps_the_acceptance_floor() -> None:
    assert host_target_worker._host_target_turn_budget(24, fallback=24) == 96
    assert host_target_worker._host_target_turn_budget(40, fallback=24) == 96
    assert host_target_worker._host_target_turn_budget(60, fallback=24) == 96
    assert host_target_worker._host_target_turn_budget(120, fallback=24) == 120


def test_decision_shaped_tool_call_is_not_executed_as_an_unknown_tool() -> None:
    result = SimpleNamespace(
        message={"role": "assistant", "content": ""},
        tool_calls=(
            {
                "id": "call-submit",
                "function": {
                    "name": "submit_claims",
                    "arguments": json.dumps(
                        {
                            "reason": "The evidence is ready.",
                            "claim_submissions": [
                                {
                                    "obligation_id": "obligation:hyp-1",
                                    "evidence_refs": ["ev-1"],
                                }
                            ],
                        }
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "submit_claims"
    assert decision["claim_submissions"][0]["obligation_id"] == "obligation:hyp-1"
    assert "tool_calls" not in decision


def test_provider_applicability_tool_call_is_a_record_state_decision() -> None:
    result = SimpleNamespace(
        message={"role": "assistant", "content": ""},
        tool_calls=(
            {
                "id": "call-applicability",
                "function": {
                    "name": "applicability_records",
                    "arguments": json.dumps(
                        {
                            "records": [
                                {
                                    "endpoint": "http://target.test/item",
                                    "method": "GET",
                                    "location": "query",
                                    "name": "id",
                                    "classes": [],
                                    "narrowed": ["sqli"],
                                    "basis": ["ev-static"],
                                    "reason": "static response",
                                }
                            ]
                        }
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "record_state"
    assert decision["applicability_records"][0]["narrowed"] == ["sqli"]
    assert "tool_calls" not in decision


def test_provider_record_state_can_persist_standalone_source_usage() -> None:
    result = SimpleNamespace(
        message={"role": "assistant", "content": ""},
        tool_calls=(
            {
                "id": "call-source-usage",
                "function": {
                    "name": "record_state",
                    "arguments": json.dumps(
                        {
                            "reason": "The loaded skill selected a proof shape.",
                            "phase_label": "validate",
                            "source_usage": [
                                {
                                    "claim_id": "session",
                                    "scope": "session",
                                    "sources": ["skill"],
                                    "source_refs": ["wstg-athn-05"],
                                    "query": "authentication testing guidance",
                                    "outcome": "selected a session-aware control/payload check",
                                }
                            ],
                        }
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "record_state"
    assert decision["source_usage"][0]["claim_id"] == "session"
    assert decision["source_usage"][0]["sources"] == ["skill"]
    assert "tool_calls" not in decision


def test_provider_hypothesis_tool_call_is_a_state_update_not_a_tool() -> None:
    result = SimpleNamespace(
        message={"role": "assistant", "content": ""},
        tool_calls=(
            {
                "id": "call-hypothesis",
                "function": {
                    "name": "hypothesis_updates",
                    "arguments": json.dumps(
                        {"items": [{"id": "hyp-1", "status": "testing"}]}
                    ),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "record_state"
    assert decision["hypothesis_updates"] == [{"id": "hyp-1", "status": "testing"}]
    assert decision["_provider_control_hypothesis_updates"] is True
    assert "tool_calls" not in decision


def test_provider_hypothesis_and_real_tool_in_one_batch_keeps_only_real_tool() -> None:
    result = SimpleNamespace(
        message={"role": "assistant", "content": "Open a proof obligation and test it."},
        tool_calls=(
            {
                "id": "call-hypothesis",
                "function": {
                    "name": "hypothesis_updates",
                    "arguments": json.dumps(
                        {
                            "items": [
                                {
                                    "id": "hyp-blind-sqli",
                                    "claim": "Boolean SQL injection is reproducible.",
                                    "claim_class": "sqli_blind",
                                    "target": "http://target.test/item?id=1",
                                }
                            ]
                        }
                    ),
                },
            },
            {
                "id": "call-probe",
                "function": {
                    "name": "curl_http_probe",
                    "arguments": json.dumps({"url": "http://target.test/item?id=1"})
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    decision = host_target_worker._decision_from_provider_result(result)

    assert decision["decision"] == "execute_tools"
    assert decision["hypothesis_updates"][0]["id"] == "hyp-blind-sqli"
    assert [row["tool_id"] for row in decision["tool_calls"]] == ["curl_http_probe"]
    assert all(
        row["tool_id"] not in host_target_worker._HOST_TARGET_PROVIDER_STATE_FIELDS
        for row in decision["tool_calls"]
    )


class _Client:
    def __init__(self, state: HostTargetLoopState) -> None:
        self.state = state
        self.checkpoints: list[tuple[str, dict]] = []
        self.model_calls: list[dict] = []

    def get_json(self, path: str) -> dict:
        return {"state": self.state.model_dump(mode="json")}

    def post_json(self, path: str, payload: dict) -> dict:
        if not isinstance(payload.get("state"), dict):
            self.model_calls.append(dict(payload))
            return {"event_id": f"evt-model-{len(self.model_calls)}"}
        self.checkpoints.append((str(payload.get("node_id") or ""), payload["state"]))
        self.state = HostTargetLoopState.model_validate(payload["state"])
        return {"event_id": f"evt-{len(self.checkpoints)}"}


class _Provider:
    supports_json_object = True

    def __init__(self) -> None:
        self.calls = 0
        self.kwargs_history: list[dict] = []

    def chat(self, **kwargs):
        self.kwargs_history.append(dict(kwargs))
        self.calls += 1
        if self.calls == 1:
            return LLMResult(
                raw={},
                message={"role": "assistant", "content": "Probe the target."},
                tool_calls=(
                    {
                        "id": "call-1",
                        "function": {
                            "name": "curl_http_probe",
                            "arguments": json.dumps({"url": "http://target.test/"}),
                        },
                    },
                ),
                usage={"prompt_tokens": 100, "cached_prompt_tokens": 80},
            )
        if self.calls == 2:
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision": "submit_claims",
                            "claim_submissions": [
                                {
                                    "obligation_id": "obligation:hyp-1",
                                    "evidence_ref": "ev-1",
                                }
                            ],
                        }
                    ),
                },
                tool_calls=(),
                usage={"prompt_tokens": 80, "cached_prompt_tokens": 70},
            )
        if self.calls == 3:
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdicts": [
                                {
                                    "obligation_id": "obligation:hyp-1",
                                    "status": "accepted",
                                    "claim_kind": "finding",
                                    "evidence_shape": "readback",
                                    "evidence_ref": "ev-1",
                                    "evidence_refs": ["ev-1"],
                                    "reason": "target response proves the claim",
                                    "self_review": {
                                        "counter_hypothesis": "A generic response explains the bytes.",
                                        "ruled_out": True,
                                    },
                                }
                            ]
                        }
                    ),
                },
                tool_calls=(),
                usage={"prompt_tokens": 60, "cached_prompt_tokens": 50},
            )
        return LLMResult(
            raw={},
            message={"role": "assistant", "content": json.dumps({"decision": "finish"})},
            tool_calls=(),
            usage={"prompt_tokens": 40, "cached_prompt_tokens": 35},
        )


class _Gateway:
    def __init__(
        self,
        *args,
        artifact_uri: str,
        artifact_hash: str,
        **kwargs,
    ) -> None:
        self.calls = []
        self.artifact_uri = artifact_uri
        self.artifact_hash = artifact_hash

    def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
        self.calls.append((tool_id, arguments))
        return ToolGatewayResult(
            tool_id=tool_id,
            status="completed",
            payload={"status": 200},
            evidence_refs=("ev-1",),
            request_arguments=arguments,
            envelope={"envelope_id": "env-1"},
            evidence_records=(
                {
                    "evidence_id": "ev-1",
                    "artifact_uri": self.artifact_uri,
                    "artifact_hash": self.artifact_hash,
                    "agent_read": True,
                },
            ),
        )


class _Registry:
    def resolve(self, value: str) -> str:
        return value

    def has(self, value: str) -> bool:
        return True

    def get(self, value: str):
        return SimpleNamespace(repeatable=True, mutates_target_state=False)

    def parameters_schema(self, value: str) -> dict:
        return {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "cookie": {"type": "string"},
            },
        }


def test_target_session_budget_wins_over_the_generic_claim_turn_cap() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-1",
        target="http://target.test/",
        turn_index=18,
        budget={"max_turns": 32},
    )

    assert host_target_worker._session_turn_limit(state, fallback=8) == 32


def test_host_transcript_budget_tracks_the_configured_provider_window() -> None:
    assert host_target_worker._host_transcript_token_limit(117_964) == 48_000
    assert host_target_worker._host_transcript_token_limit(450_000) == 158_400
    assert host_target_worker._host_transcript_token_limit(900_000) == 316_800
    assert host_target_worker._host_transcript_token_limit(1_000_000) == 320_000
    assert host_target_worker._host_transcript_token_limit(None) == 320_000
    assert (
        host_target_worker._effective_host_transcript_limit(900_000, 32_000)
        == 316_800
    )
    assert (
        host_target_worker._effective_host_transcript_limit(450_000, 850_000)
        == 158_400
    )
    assert (
        host_target_worker._effective_host_transcript_limit(None, 500_000)
        == 500_000
    )


def test_target_session_tool_budget_cannot_be_cut_to_a_node_claim_cap() -> None:
    assert host_target_worker._target_session_tool_limit(8, 8) == 256
    assert host_target_worker._target_session_tool_limit(512, 8) == 512


def test_envelope_budget_cannot_shrink_an_explicit_resume_tool_allowance() -> None:
    merged = host_target_worker._merge_host_target_envelope_budget(
        {
            "max_tool_calls": 608,
            "context_budget_tokens": 900_000,
        },
        {
            "max_tool_calls": 256,
            "context_budget_tokens": 450_000,
            "runtime_only": "ignored",
        },
    )

    assert merged["max_tool_calls"] == 608
    assert merged["context_budget_tokens"] == 450_000
    assert "runtime_only" not in merged


def test_host_usage_cost_is_recorded_as_a_live_session_reading() -> None:
    usage = host_target_worker._usage_with_estimated_cost(
        {
            "prompt_tokens": 1_000_000,
            "cached_prompt_tokens": 800_000,
            "completion_tokens": 100_000,
        },
        {"provider": "deepseek_official", "model": "deepseek-flash"},
    )

    assert usage["cost_usd"] > 0
    explicit = host_target_worker._usage_with_estimated_cost(
        {"prompt_tokens": 1, "cost_usd": 0.123},
        {"provider": "deepseek_official", "model": "deepseek-flash"},
    )
    assert explicit["cost_usd"] == 0.123


def test_host_coverage_guidance_is_hydrated_from_recorded_surface_events() -> None:
    class CoverageClient:
        def get_json(self, path: str) -> dict:
            assert path.endswith('/events?limit=2000')
            return {
                'events': [
                    {
                        'event_type': 'web_surface.assessed',
                        'payload': {
                            'payload': {
                                'input_points': [
                                    {
                                        'endpoint': 'http://target.test/search',
                                        'method': 'GET',
                                        'location': 'query',
                                        'name': 'q',
                                    }
                                ]
                            }
                        },
                    }
                ]
            }

    guidance = host_target_worker._load_host_coverage_gaps(
        CoverageClient(),
        engagement_id='eng-1',
    )

    assert guidance['unreviewed_unit_count'] == 1
    assert guidance['coverage_requirements'] == []
    assert {row['class'] for row in guidance['work_orders']} == {'xss'}


def test_worker_failure_terminalizes_the_persistent_host_run() -> None:
    class FailureClient:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def get_json(self, path: str) -> dict:
            assert path.endswith('/target-loop/state')
            return {
                'state': {
                    'engagement_id': 'eng-failure',
                    'host_run_id': 'host-failure',
                    'target': 'http://target.test/',
                }
            }

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {}

    client = FailureClient()
    agent_worker_runner._finalize_host_target_after_worker_failure(
        client,
        SimpleNamespace(engagement_id='eng-failure'),
        task={
            'host_run_id': 'host-failure',
            'metadata': {'host_target_loop': True},
        },
        reason='context assembly failed',
    )

    assert client.posts[0][0].endswith('/target-loop:complete')
    assert client.posts[0][1]['status'] == 'failed'
    assert client.posts[0][1]['state']['terminal_status'] == 'failed'


def test_recovered_failed_host_turn_terminalizes_the_host_run(monkeypatch) -> None:
    finalized: list[tuple[str, str]] = []

    class _RecoveredFailureClient:
        def get_json(self, path: str) -> dict:
            assert path.endswith('/tool-loop?limit=50')
            return {
                'turns': [
                    {
                        'turn_index': 5,
                        'status': 'failed',
                        'summary': 'Persistent Host target loop failed: invariant violation',
                        'metadata': {'worker_lease_id': 'lease-current'},
                    }
                ]
            }

    monkeypatch.setattr(
        agent_worker_runner,
        '_finalize_host_target_after_worker_failure',
        lambda _client, _config, *, task, reason: finalized.append(
            (str(task.get('host_run_id') or ''), reason)
        ),
    )
    summary = agent_worker_runner._recover_committed_task_result(
        _RecoveredFailureClient(),
        SimpleNamespace(
            actor_id='worker',
            engagement_id='eng-failure',
            execute_tools=True,
            dry_run_llm=False,
            recorded_llm_path='',
        ),
        task={
            'task_id': 'run-agent',
            'host_run_id': 'host-failure',
            'metadata': {'host_target_loop': True},
            'lease': {'lease_id': 'lease-current'},
        },
        exc=RuntimeError('HTTP response was lost after the failed turn commit'),
    )

    assert summary is not None
    assert summary.status == 'failed'
    assert finalized == [
        (
            'host-failure',
            'Persistent Host target loop failed: invariant violation',
        )
    ]


def test_host_auth_context_exposes_handles_without_secret_bytes() -> None:
    class _AuthClient:
        def get_json(self, path: str) -> dict:
            if path.endswith("/test-identities"):
                return {
                    "identities": [
                        {
                            "identity_id": "identity-1",
                            "label": "lab-admin",
                            "username": "admin",
                            "target": "http://target.test/login.php",
                            "kind": "login",
                            "status": "active",
                            "has_secret": True,
                            "secret": "do-not-copy",
                        }
                    ]
                }
            if path.endswith("/browser-sessions"):
                return {
                    "sessions": [
                        {
                            "session_id": "browser-1",
                            "target": "http://target.test",
                            "source": "browser_verify",
                            "challenge_kind": "none",
                            "challenge_solved": False,
                            "cookies": {"PHPSESSID": "do-not-copy"},
                            "created_by": "web_surface_auth_bootstrap",
                        }
                    ]
                }
            raise AssertionError(path)

    context = host_target_worker._load_host_auth_context(
        _AuthClient(),
        engagement_id="eng-1",
        target="http://target.test/login.php",
    )

    assert context["auto_attached_to_web_tools"] is True
    assert context["identities"][0]["has_secret"] is True
    assert context["sessions"][0]["usable"] is True
    assert context["sessions"][0]["cookie_names"] == ["PHPSESSID"]
    assert "do-not-copy" not in json.dumps(context)


def test_target_http_tools_attach_the_newest_matching_browser_session() -> None:
    sessions = (
        {
            "session_id": "browser-old",
            "target": "http://target.test",
            "created_at": "2026-01-01T00:00:00Z",
            "challenge_kind": "none",
            "challenge_solved": False,
            "cookies": {"PHPSESSID": "old"},
        },
        {
            "session_id": "browser-new",
            "target": "http://target.test/login.php",
            "created_at": "2026-01-01T00:01:00Z",
            "challenge_kind": "none",
            "challenge_solved": False,
            "authenticated": True,
            "cookies": {"PHPSESSID": "new", "security": "low"},
        },
        {
            "session_id": "other-origin",
            "target": "http://other.test/",
            "created_at": "2026-01-01T00:02:00Z",
            "cookies": {"PHPSESSID": "wrong"},
        },
    )

    cookie, session_id = host_target_worker._browser_session_cookie_for_target(
        sessions,
        "http://target.test/private",
    )
    context = host_target_worker._auth_context_with_sessions(
        {"identities": [{"identity_id": "identity-1"}]},
        sessions,
        "http://target.test/",
    )

    assert cookie == "PHPSESSID=new; security=low"
    assert session_id == "browser-new"
    assert context["sessions"][1]["cookie_names"] == ["PHPSESSID", "security"]
    assert context["sessions"][1]["authenticated"] is True
    assert context["authenticated_session_count"] == 1
    serialized = json.dumps(context["sessions"])
    assert "PHPSESSID=new" not in serialized
    assert "security=low" not in serialized


def test_failed_target_loop_also_closes_the_host_run() -> None:
    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {}

    client = _Client()
    result = host_target_worker.HostTargetLoopResult(
        status="failed",
        state=HostTargetLoopState(
            engagement_id="eng-1",
            host_run_id="run-1",
            target="http://target.test/",
        ),
        reason="model_contract_repair_exhausted",
    )

    host_target_worker.complete_host_target_session(
        client=client,
        task={"engagement_id": "eng-1", "host_run_id": "run-1"},
        result=result,
    )

    assert client.posts[0][0].endswith("/target-loop:complete")
    assert client.posts[0][1]["status"] == "failed"


def test_contract_repair_exhaustion_is_reported_as_its_own_terminal_status() -> None:
    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {}

    client = _Client()
    result = host_target_worker.HostTargetLoopResult(
        status="contract_repair_exhausted",
        state=HostTargetLoopState(
            engagement_id="eng-1",
            host_run_id="run-1",
            target="http://target.test/",
            terminal_status="contract_repair_exhausted",
            budget={"terminal_reason": "coverage_contract_repair_exhausted"},
        ),
        reason="coverage_contract_repair_exhausted",
    )

    host_target_worker.complete_host_target_session(
        client=client,
        task={"engagement_id": "eng-1", "host_run_id": "run-1"},
        result=result,
    )

    assert client.posts[0][0].endswith("/target-loop:complete")
    assert client.posts[0][1]["status"] == "contract_repair_exhausted"
    assert client.posts[0][1]["state"]["terminal_status"] == (
        "contract_repair_exhausted"
    )


def test_completion_rejects_a_control_plane_status_mismatch() -> None:
    class _Client:
        def post_json(self, path: str, payload: dict) -> dict:
            return {"status": "running"}

    result = host_target_worker.HostTargetLoopResult(
        status="budget_exhausted",
        state=HostTargetLoopState(
            engagement_id="eng-1",
            host_run_id="run-1",
            target="http://target.test/",
            terminal_status="budget_exhausted",
            budget={"coverage_disposition": "partial_after_settlement_budget"},
        ),
        reason="unresolved_work_at_settlement_end",
    )

    with pytest.raises(RuntimeError, match="completion status mismatch"):
        host_target_worker.complete_host_target_session(
            client=_Client(),
            task={"engagement_id": "eng-1", "host_run_id": "run-1"},
            result=result,
        )


def test_superseded_duplicate_never_terminalizes_the_host_run() -> None:
    class _Client:
        def __init__(self) -> None:
            self.posts: list[tuple[str, dict]] = []

        def post_json(self, path: str, payload: dict) -> dict:
            self.posts.append((path, payload))
            return {}

    client = _Client()
    result = host_target_worker.HostTargetLoopResult(
        status="superseded_duplicate",
        state=HostTargetLoopState(
            engagement_id="eng-1",
            host_run_id="run-1",
            target="http://target.test/",
        ),
        reason="host_run_already_has_active_runner",
    )

    host_target_worker.complete_host_target_session(
        client=client,
        task={"engagement_id": "eng-1", "host_run_id": "run-1"},
        result=result,
    )

    assert client.posts == []


def test_budget_exhausted_is_an_operator_decision_not_a_runtime_failure() -> None:
    assert (
        agent_worker_runner._host_target_loop_task_status(
            "budget_exhausted",
            risk_mode="open_mode",
        )
        == "completed"
    )
    assert (
        agent_worker_runner._host_target_loop_task_status(
            "budget_exhausted",
            risk_mode="safe_mode",
        )
        == "waiting_user"
    )
    assert agent_worker_runner._host_target_loop_task_status("failed") == "failed"
    assert (
        agent_worker_runner._host_target_loop_task_status(
            "contract_repair_exhausted",
            risk_mode="open_mode",
        )
        == "failed"
    )
    assert agent_worker_runner._host_target_loop_task_status("finished") == "completed"


def test_host_lease_heartbeat_runs_while_target_work_blocks(monkeypatch) -> None:
    heartbeat_seen = threading.Event()

    class _Client:
        def __init__(self) -> None:
            self.heartbeats: list[dict] = []

        def post_json(self, path: str, payload: dict) -> dict:
            assert path.endswith(":heartbeat")
            self.heartbeats.append(dict(payload))
            heartbeat_seen.set()
            return {}

    client = _Client()
    monkeypatch.setattr(
        host_target_worker,
        "_HOST_TARGET_HEARTBEAT_INTERVAL_SECONDS",
        0.01,
    )
    with host_target_worker._host_target_lease_heartbeat(
        client,
        "/tasks/run-agent",
        lease_id="lease-1",
        holder_id="holder-1",
        ttl_seconds=30,
        actor_id="worker",
        turn_index=4,
        activity="tools",
    ):
        deadline = time.monotonic() + 1.0
        while not heartbeat_seen.is_set() and time.monotonic() < deadline:
            time.sleep(0.005)

    assert heartbeat_seen.is_set()
    assert client.heartbeats[0]["lease_id"] == "lease-1"
    assert client.heartbeats[0]["ttl_seconds"] == 30
    assert "tools turn 4" in client.heartbeats[0]["message"]


def test_late_worker_failure_cannot_finalize_a_completed_host_run(monkeypatch) -> None:
    finalized: list[str] = []

    class _Client:
        def get_json(self, path: str) -> dict:
            assert path.endswith("/tool-loop?limit=50")
            return {"turns": []}

    monkeypatch.setattr(
        agent_worker_runner,
        "_post_tool_loop_turn",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            RuntimeError(
                "task_completed: worker writes are closed for this runtime task"
            )
        ),
    )
    monkeypatch.setattr(
        agent_worker_runner,
        "_finalize_host_target_after_worker_failure",
        lambda _client, _config, *, task, reason: finalized.append(
            str(task.get("host_run_id") or reason)
        ),
    )
    monkeypatch.setattr(
        agent_worker_runner,
        "_effective_dry_run_llm",
        lambda _config: False,
    )

    result = agent_worker_runner._report_task_failure(
        _Client(),
        SimpleNamespace(
            actor_id="worker",
            engagement_id="eng-1",
            execute_tools=True,
        ),
        task={
            "task_id": "run-agent",
            "host_run_id": "run-1",
            "lease": {"lease_id": "lease-old"},
        },
        runner_id="runner-2",
        exc=RuntimeError("late callback"),
    )

    assert result.status == "superseded_duplicate"
    assert result.next_action == "discard_late_worker_write"
    assert finalized == []


def test_final_host_target_audit_turn_precedes_terminal_closure() -> None:
    source = inspect.getsource(agent_worker_runner._run_claimed_task_impl)
    final_turn = source.index("Persist the final audit turn")
    turn_write = source.index("_post_tool_loop_turn(", final_turn)
    complete = source.index("complete_host_target_session(", turn_write)

    assert turn_write < complete
    assert "update_task=True" in source[turn_write:complete]
    assert "release_lease=True" in source[turn_write:complete]


def test_target_judge_contract_names_canonical_shapes_and_corrects_prose() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-1",
        target="http://target.test/",
        obligations={
            "obligation:hyp-1": {
                "id": "obligation:hyp-1",
                "status": "testing",
                "claim_class": "sqli",
                "claim": "id is injectable",
            }
        },
    )
    messages = host_target_worker._judge_messages((), state)
    system = messages[0]["content"]
    assert "readback" in system
    assert "differential" in system
    assert "other:<name it>" in system
    assert "sensitivity_basis" in system

    issues = host_target_worker._judge_contract_issues(
        [
            {
                "obligation_id": "obligation:hyp-1",
                "status": "accepted",
                "evidence_shape": (
                    "a sentence describing the response instead of the enum"
                ),
            }
        ],
        (
            {
                "obligation_id": "obligation:hyp-1",
                "evidence_refs": ["ev-1"],
            },
        ),
    )
    assert any(
        issue.startswith("judge_row_invalid_evidence_shape:")
        for issue in issues
    )


def test_host_judge_receives_the_class_specific_accepted_shapes() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-shapes",
        host_run_id="run-shapes",
        target="http://target.test/",
        obligations={
            "obligation:lfi": {
                "id": "obligation:lfi",
                "status": "testing",
                "claim_class": "path_traversal",
                "target": "http://target.test/fi/",
                "method": "GET",
                "parameter": "page",
            }
        },
    )

    rows = host_target_worker._judge_obligations(
        (
            {
                "obligation_id": "obligation:lfi",
                "evidence_refs": ["ev-1"],
            },
        ),
        state,
    )

    assert rows[0]["accepted_evidence_shapes"] == ["readback"]


def test_judge_evidence_catalog_is_bounded_and_append_stable() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-judge-catalog",
        host_run_id="run-judge-catalog",
        target="http://target.test/",
        evidence_facts=[
            {
                "fact_id": f"fact-{index}",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": "x" * 1_000,
                "evidence_refs": [f"ev-{index}"],
            }
            for index in range(120)
        ],
    )

    first_messages = host_target_worker._judge_messages((), state)
    first_catalog = [
        row
        for message in first_messages
        for row in (
            json.loads(message["content"]).get("evidence_catalog", [])
            if "evidence_catalog" in message["content"]
            else []
        )
    ]
    state.evidence_facts.append(
        {
            "fact_id": "fact-new",
            "kind": "http_response",
            "target": "http://target.test/new",
            "summary": "new fact",
            "evidence_refs": ["ev-new"],
        }
    )
    second_messages = host_target_worker._judge_messages((), state)

    assert len(first_catalog) == 64
    assert first_catalog[0]["fact_id"] == "fact-0"
    # New facts belong to the dynamic request. The provider cache anchor is the
    # system message plus immutable chunks and must not move.
    assert first_messages[:2] == second_messages[:2]
    assert first_messages[:-1] == second_messages[:-1]


def test_judge_target_prefix_is_reused_across_claim_specific_requests() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-judge-prefix",
        host_run_id="run-judge-prefix",
        target="http://target.test/",
        evidence_facts=[
            {
                "fact_id": "fact-1",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": "control and payload differ",
                "evidence_refs": ["ev-1"],
            }
        ],
        obligations={
            "obligation:one": {
                "id": "obligation:one",
                "claim_class": "custom_one",
                "claim": "first claim",
                "target": "http://target.test/item",
            },
            "obligation:two": {
                "id": "obligation:two",
                "claim_class": "custom_two",
                "claim": "second claim",
                "target": "http://target.test/other",
            },
        },
    )

    first = host_target_worker._judge_messages(
        ({"obligation_id": "obligation:one", "evidence_refs": ["ev-1"]},),
        state,
    )
    second = host_target_worker._judge_messages(
        ({"obligation_id": "obligation:two", "evidence_refs": ["ev-1"]},),
        state,
    )

    assert first[:2] == second[:2]
    assert first[2] != second[2]
    assert json.loads(first[1]["content"])["message_kind"] == (
        "stable_target_context"
    )
    assert json.loads(first[2]["content"])["message_kind"] == (
        "claim_specific_request"
    )
    assert "Exposure evidence is complete for an exposure-scoped claim" in (
        first[0]["content"]
    )


def test_judge_conversation_makes_each_successful_call_an_append_only_extension() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-judge-conversation",
        host_run_id="run-judge-conversation",
        target="http://target.test/",
    )
    first = host_target_worker._judge_messages(
        ({"obligation_id": "obligation:one", "evidence_refs": ["ev-1"]},),
        state,
    )
    first_hashes = host_target_worker._judge_message_hashes(first)
    host_target_worker._record_judge_conversation_turn(
        state,
        first,
        json.dumps(
            {
                "verdicts": [
                    {
                        "obligation_id": "obligation:one",
                        "status": "accepted",
                    }
                ]
            }
        ),
        completed_request_hashes=first_hashes,
    )

    second = host_target_worker._judge_messages(
        ({"obligation_id": "obligation:two", "evidence_refs": ["ev-2"]},),
        state,
    )

    assert second[: len(first)] == first
    assert second[len(first)]["role"] == "assistant"
    assert state.budget["judge_last_request_message_hashes"] == first_hashes


def test_judge_evidence_checkpoints_are_append_only_cache_prefixes() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-judge-chunks",
        host_run_id="run-judge-chunks",
        target="http://target.test/",
        evidence_facts=[
            {
                "fact_id": f"fact-{index}",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": f"fact {index}",
                "evidence_refs": [f"ev-{index}"],
            }
            for index in range(16)
        ],
    )
    first = host_target_worker._judge_messages((), state)
    state.evidence_facts.append(
        {
            "fact_id": "fact-16",
            "kind": "http_response",
            "target": "http://target.test/item",
            "summary": "unsealed tail",
            "evidence_refs": ["ev-16"],
        }
    )
    second = host_target_worker._judge_messages((), state)
    state.evidence_facts.extend(
        {
            "fact_id": f"fact-{index}",
            "kind": "http_response",
            "target": "http://target.test/item",
            "summary": f"fact {index}",
            "evidence_refs": [f"ev-{index}"],
        }
        for index in range(17, 32)
    )
    third = host_target_worker._judge_messages((), state)

    assert len(first) == 4
    assert first[:-1] == second[:-1]
    assert third[: len(first) - 1] == first[:-1]
    assert json.loads(third[-2]["content"])["message_kind"] == (
        "evidence_catalog_checkpoint"
    )


def test_persisted_judge_checkpoint_survives_typed_fact_pruning() -> None:
    checkpoint = [
        {
            "fact_id": f"sealed-{index}",
            "kind": "http_response",
            "target": "http://target.test/item",
            "summary": f"sealed {index}",
            "evidence_refs": [f"ev-sealed-{index}"],
        }
        for index in range(16)
    ]
    state = HostTargetLoopState(
        engagement_id="eng-judge-sealed",
        host_run_id="run-judge-sealed",
        target="http://target.test/",
        budget={"judge_catalog_checkpoints": [checkpoint]},
        evidence_facts=[
            {
                "fact_id": f"mutable-{index}",
                "kind": "http_response",
                "target": "http://target.test/item",
                "summary": f"mutable {index}",
                "evidence_refs": [f"ev-mutable-{index}"],
            }
            for index in range(4)
        ],
    )
    first = host_target_worker._judge_messages((), state)
    state.evidence_facts = state.evidence_facts[2:]
    second = host_target_worker._judge_messages((), state)

    assert first[:-1] == second[:-1]
    assert json.loads(first[2]["content"])["evidence_catalog"] == checkpoint


def test_provider_tool_call_without_an_id_gets_a_local_pairing_id() -> None:
    call = host_target_worker._tool_call_from_provider(
        {
            "function": {
                "name": "curl_http_probe",
                "arguments": json.dumps({"url": "http://target.test/"}),
            }
        }
    )

    assert call["tool_id"] == "curl_http_probe"
    assert call["call_id"].startswith("host-call-")
    assert call["arguments"] == {"url": "http://target.test/"}


def test_provider_self_wrapped_tool_arguments_are_unwrapped() -> None:
    call = host_target_worker._tool_call_from_provider(
        {
            "function": {
                "name": "kali_bash_exec",
                "arguments": json.dumps(
                    {
                        "tool_id": "kali_bash_exec",
                        "arguments": {
                            "asset_id": "asset_1",
                            "command": "pwd",
                        },
                    }
                ),
            }
        }
    )

    assert call["tool_id"] == "kali_bash_exec"
    assert call["arguments"] == {
        "asset_id": "asset_1",
        "command": "pwd",
    }


def test_tool_call_turn_keeps_model_state_updates_from_structured_content() -> None:
    result = LLMResult(
        raw={},
        message={
            "role": "assistant",
            "content": json.dumps(
                {
                    "phase_label": "validate",
                    "hypothesis_updates": [
                        {"id": "hyp-1", "status": "testing"}
                    ],
                    "input_unit_updates": [
                        {
                            "endpoint": "http://target.test/api/graphql",
                            "method": "POST",
                            "location": "body_json",
                            "name": "operationName",
                        }
                    ],
                    "surface_review_records": [
                        {
                            "endpoint": "http://target.test/account/delete",
                            "method": "GET",
                            "disposition": "blocked",
                            "basis": ["destructive account action"],
                            "reason": "avoid changing target state",
                        }
                    ],
                }
            ),
        },
        tool_calls=(
            {
                "id": "call-1",
                "function": {
                    "name": "curl_http_probe",
                    "arguments": json.dumps({"url": "http://target.test/"}),
                },
            },
        ),
        usage={"prompt_tokens": 10},
    )

    turn = host_target_worker._decision_from_provider_result(result)

    assert turn["decision"] == "execute_tools"
    assert turn["phase_label"] == "validate"
    assert turn["hypothesis_updates"] == [{"id": "hyp-1", "status": "testing"}]
    assert turn["input_unit_updates"][0]["name"] == "operationName"
    assert turn["surface_review_records"][0]["disposition"] == "blocked"
    assert turn["tool_calls"][0]["tool_id"] == "curl_http_probe"


def test_dynamic_tool_wrapper_uses_the_nested_capability_for_parallel_safety() -> None:
    class _NestedRegistry:
        def resolve(self, value: str) -> str:
            return value

        def has(self, value: str) -> bool:
            return value in {"tool_call", "write_target"}

        def get(self, value: str):
            if value == "tool_call":
                return SimpleNamespace(
                    repeatable=True,
                    mutates_target_state=False,
                    auth_requirement="none",
                )
            return SimpleNamespace(
                repeatable=True,
                mutates_target_state=True,
                auth_requirement="none",
            )

    assert not host_target_worker._parallel_safe_tool(
        _NestedRegistry(),
        {
            "tool_id": "tool_call",
            "arguments": {
                "tool_id": "write_target",
                "arguments": {"value": "changed"},
            },
        },
    )


def test_first_party_discovery_tools_are_parallel_safe_without_registry_entries() -> None:
    class _Registry:
        def resolve(self, value: str) -> str:
            return value

        def has(self, value: str) -> bool:
            return False

    assert host_target_worker._parallel_safe_tool(
        _Registry(),
        {"tool_id": "tool_search", "arguments": {"query": "cookie jar csrf"}},
    )
    assert host_target_worker._parallel_safe_tool(
        _Registry(),
        {
            "tool_id": "tool_call",
            "arguments": {
                "tool_id": "resource_read",
                "arguments": {"uri": "netsec://tool-result-envelope/env-1"},
            },
        },
    )
    assert not host_target_worker._parallel_safe_tool(
        _Registry(),
        {"tool_id": "tool_not_in_registry", "arguments": {}},
    )


def test_judge_prompt_prioritizes_and_includes_the_cited_evidence_content() -> None:
    evidence_index = {
        f"ev-{index}": {
            "evidence_id": f"ev-{index}",
            "artifact_uri": f"/tmp/ev-{index}.json",
            "artifact_hash": f"sha256:{index}",
            "agent_read": True,
        }
        for index in range(120)
    }
    evidence_index["ev-119"]["agent_read"] = True
    state = HostTargetLoopState(
        engagement_id="eng-1",
        host_run_id="run-1",
        target="http://target.test/",
        evidence_index=evidence_index,
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "claim_class": "custom_mechanism",
                "claim": "Target-specific effect",
                "target": "http://target.test/item",
                "evidence_criteria": ["paired_response"],
            }
        },
    )

    messages = host_target_worker._judge_messages(
        (
            {
                "obligation_id": "obligation:custom",
                "evidence_refs": ["ev-119"],
            },
        ),
        state,
        read_bytes=lambda uri: b"proof marker\n" if uri.endswith("ev-119.json") else None,
    )
    stable_context = json.loads(messages[1]["content"])
    payload = json.loads(messages[2]["content"])

    assert '"counterexample"' in messages[0]["content"]
    assert "Judge the exact obligation text" in messages[0]["content"]
    assert stable_context["message_kind"] == "stable_target_context"
    assert payload["cited_evidence_ids"] == ["ev-119"]
    assert list(payload["evidence"]) == ["ev-119"]
    assert "ev-119" in payload["evidence"]
    assert payload["evidence"]["ev-119"]["content_preview"] == "proof marker\n"
    assert payload["claim_obligations"][0]["claim_class"] == "custom_mechanism"
    assert payload["claim_obligations"][0]["evidence_criteria"] == [
        "paired_response"
    ]


def test_worker_runs_tool_claim_judge_finish_through_one_target_session(
    monkeypatch,
    tmp_path,
) -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        mission_id="mission-1",
        host_run_id="run-1",
        target="http://target.test/",
        obligations={
            "obligation:hyp-1": {
                "id": "obligation:hyp-1",
                "status": "pending",
            }
        },
    )
    client = _Client(state)
    provider = _Provider()
    artifact = tmp_path / "ev-1.json"
    artifact.write_bytes(b'{"status":200}')
    artifact_hash = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
    monkeypatch.setattr(
        host_target_worker,
        "ToolRuntimeCallableGateway",
        lambda *args, **kwargs: _Gateway(
            *args,
            artifact_uri=str(artifact),
            artifact_hash=artifact_hash,
            **kwargs,
        ),
    )
    runtime = SimpleNamespace(
        registry=_Registry(),
        _call_tool_runtime=lambda tool_id, arguments: None,
        _native_tool_cancellation=None,
    )

    result = host_target_worker.run_host_target_session(
        client=client,
        config=SimpleNamespace(engagement_id="eng-1", actor_id="unit-test"),
        task={"engagement_id": "eng-1", "host_run_id": "run-1"},
        envelope={},
        runtime=runtime,
        provider=provider,
        provider_meta={"temperature": 0.2},
        tools=(
                {
                    "type": "function",
                    "function": {
                        "name": "tool_search",
                        "description": "Discover a target capability.",
                        "parameters": {"type": "object", "properties": {}},
                    },
                },
            {
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "description": "Issue an HTTP request.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
        ),
        max_turns=8,
    )

    assert result.status == "finished", (
        f"{result.reason}: {result.state.judge_feedback}: "
        f"{result.state.evidence_index}"
    )
    assert result.state.obligations["obligation:hyp-1"]["status"] == "accepted"
    assert result.state.evidence_refs == ["ev-1"]
    assert result.state.budget["runtime_build"]["schema_version"] == (
        "netsec.control_plane_build/1"
    )
    assert result.state.budget["runtime_build"]["commit"]
    assert "runtime_model" in result.state.budget
    assert provider.kwargs_history[0]["tools"]
    assert provider.kwargs_history[0]["tool_choice"] == "required"
    assert "response_format" not in provider.kwargs_history[0]
    assert provider.calls == 4
    assert client.checkpoints[-1][0] == "finish"
    assert result.state.model_usage["calls"] == 4
    assert result.state.model_usage["prompt_tokens"] == 280
    completed_model_calls = [
        row for row in client.model_calls if row["status"] == "completed"
    ]
    assert len(completed_model_calls) == 4
    assert [row["metadata"]["purpose"] for row in completed_model_calls].count(
        "claim_judge"
    ) == 1
    judge_call = next(
        row
        for row in completed_model_calls
        if row["metadata"]["purpose"] == "claim_judge"
    )
    assert judge_call["metadata"]["claim_batch_size"] == 1
    assert len(judge_call["metadata"]["judge_stable_prefix_sha"]) == 64
    assert result.state.budget["judge_conversation"][-1]["role"] == "assistant"
    assert [
        row for row in client.model_calls
        if row["status"] == "started" and row["metadata"]["purpose"] == "agent_turn"
    ]
    agent_calls = [
        row
        for row in completed_model_calls
        if row["metadata"]["purpose"] == "agent_turn"
    ]
    prefixes = [row["metadata"]["prompt_prefix"] for row in agent_calls]
    assert len(prefixes) == 3
    assert prefixes[0]["divergence"] == "first_call"
    assert prefixes[1]["divergence"] == "appended"
    # The JSON list envelope replaces its final ']' with ',' when the next
    # message is appended, so a byte-prefix ratio is just below 1.0 even when
    # every prior provider message is identical.
    assert prefixes[1]["prefix_ratio"] > 0.999
    assert all(row["head"]["tool_count"] == 2 for row in prefixes)
    assert len({row["head"]["tools_sha"] for row in prefixes}) == 1
    assert prefixes[-1]["head"]["segments"]["stable_prefix"]["chars"] > 0
    assert prefixes[-1]["head"]["segments"]["durable_transcript"]["chars"] > 0


def test_settlement_native_submit_claims_reaches_the_independent_judge(
    tmp_path,
) -> None:
    artifact = tmp_path / "settlement-evidence.json"
    artifact.write_text('{"status":200,"marker":"settled"}\n', encoding="utf-8")
    evidence_id = "ev-settlement"
    state = HostTargetLoopState(
        engagement_id="eng-settlement-worker",
        mission_id="mission-settlement-worker",
        host_run_id="run-settlement-worker",
        target="http://target.test/",
        evidence_refs=[evidence_id],
        evidence_index={
            evidence_id: {
                "evidence_id": evidence_id,
                "artifact_uri": str(artifact),
                "artifact_hash": (
                    "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
                ),
                "agent_read": True,
            }
        },
        obligations={
            "obligation:settlement-proof": {
                "id": "obligation:settlement-proof",
                "status": "pending",
                "claim_kind": "finding",
                "claim_class": "custom_mechanism",
                "claim": "The settled evidence proves a target effect.",
                "target": "http://target.test/effect",
                "method": "GET",
                "parameter": "marker",
            }
        },
        budget={"settlement_mode": True},
    )
    client = _Client(state)

    class AgentProvider:
        def __init__(self) -> None:
            self.kwargs_history: list[dict] = []

        def chat(self, **kwargs):
            self.kwargs_history.append(dict(kwargs))
            if len(self.kwargs_history) == 1:
                return LLMResult(
                    raw={},
                    message={"role": "assistant", "content": ""},
                    tool_calls=(
                        {
                            "id": "call-submit-settlement",
                            "function": {
                                "name": "submit_claims",
                                "arguments": json.dumps(
                                    {
                                        "reason": "The cited evidence is ready for judgement.",
                                        "phase_label": "close",
                                        "claim_submissions": [
                                            {
                                                "obligation_id": (
                                                    "obligation:settlement-proof"
                                                ),
                                                "target": "http://target.test/effect",
                                                "method": "GET",
                                                "parameter": "marker",
                                                "claim_class": "custom_mechanism",
                                                "claim": (
                                                    "The settled evidence proves a "
                                                    "target effect."
                                                ),
                                                "evidence_refs": [evidence_id],
                                                "report_fields": {
                                                    "title": "Settled target effect",
                                                    "description": (
                                                        "The cited artifact contains "
                                                        "the target marker."
                                                    ),
                                                    "risk_level": "low",
                                                    "impact": "A target effect is observable.",
                                                    "poc": "GET /effect HTTP/1.1",
                                                    "remediation": "Remove the effect.",
                                                },
                                            }
                                        ],
                                    }
                                ),
                            },
                        },
                    ),
                    usage={"prompt_tokens": 100, "cached_prompt_tokens": 90},
                )
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision": "finish",
                            "reason": "The settlement claim was judged.",
                        }
                    ),
                },
                tool_calls=(),
                usage={"prompt_tokens": 80, "cached_prompt_tokens": 70},
            )

    class JudgeProvider:
        def __init__(self) -> None:
            self.calls = 0
            self.kwargs_history: list[dict[str, Any]] = []
            self.supports_json_object = True

        def chat(self, **kwargs):
            self.calls += 1
            self.kwargs_history.append(dict(kwargs))
            payload = json.loads(kwargs["messages"][-1]["content"])
            claim = payload["claims"][0]
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdicts": [
                                {
                                    "obligation_id": claim["obligation_id"],
                                    "status": "accepted",
                                    "claim_kind": "finding",
                                    "evidence_shape": "readback",
                                    "evidence_refs": [evidence_id],
                                    "reason": "The cited artifact contains the marker.",
                                    "self_review": {
                                        "counter_hypothesis": (
                                            "An unrelated static artifact explains it."
                                        ),
                                        "ruled_out": True,
                                    },
                                }
                            ]
                        }
                    ),
                },
                tool_calls=(),
                usage={"prompt_tokens": 50, "cached_prompt_tokens": 40},
            )

    agent_provider = AgentProvider()
    judge_provider = JudgeProvider()
    result = host_target_worker.run_host_target_session(
        client=client,
        config=SimpleNamespace(
            engagement_id="eng-settlement-worker",
            actor_id="unit-test",
        ),
        task={
            "engagement_id": "eng-settlement-worker",
            "host_run_id": "run-settlement-worker",
        },
        envelope={},
        runtime=SimpleNamespace(
            registry=_Registry(),
            _call_tool_runtime=lambda _tool_id, _arguments: None,
            _native_tool_cancellation=None,
        ),
        provider=agent_provider,
        provider_meta={"temperature": 0.2},
        judge_provider=judge_provider,
        judge_provider_meta={"temperature": 0.0},
        tools=(),
        max_turns=4,
    )

    assert result.status == "finished", result.reason
    assert judge_provider.calls == 1
    assert judge_provider.kwargs_history[0]["response_format"] == {
        "type": "json_object"
    }
    assert (
        result.state.obligations["obligation:settlement-proof"]["status"]
        == "accepted"
    )
    first_provider_tools = agent_provider.kwargs_history[0]["tools"]
    assert {tool["function"]["name"] for tool in first_provider_tools} == {
        "submit_claims",
        "record_state",
        "finish",
    }
    assert agent_provider.kwargs_history[0]["tool_choice"] == "required"
    assert "response_format" not in agent_provider.kwargs_history[0]


def test_claim_judge_repairs_malformed_output_before_accepting(
    monkeypatch,
    tmp_path,
) -> None:
    state = HostTargetLoopState(
        engagement_id="eng-retry",
        mission_id="mission-retry",
        host_run_id="run-retry",
        target="http://target.test/",
        obligations={
            "obligation:hyp-1": {
                "id": "obligation:hyp-1",
                "status": "pending",
            }
        },
    )
    client = _Client(state)
    artifact = tmp_path / "ev-retry.json"
    artifact.write_bytes(b'{"status":200}')
    artifact_hash = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
    monkeypatch.setattr(
        host_target_worker,
        "ToolRuntimeCallableGateway",
        lambda *args, **kwargs: _Gateway(
            *args,
            artifact_uri=str(artifact),
            artifact_hash=artifact_hash,
            **kwargs,
        ),
    )
    runtime = SimpleNamespace(
        registry=_Registry(),
        _call_tool_runtime=lambda tool_id, arguments: None,
        _native_tool_cancellation=None,
    )

    class RetryModelProvider:
        calls = 0

        def chat(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResult(
                    raw={},
                    message={"role": "assistant", "content": "probe"},
                    tool_calls=(
                        {
                            "id": "call-1",
                            "function": {
                                "name": "curl_http_probe",
                                "arguments": json.dumps({"url": "http://target.test/"}),
                            },
                        },
                    ),
                    usage={"prompt_tokens": 10},
                )
            if self.calls == 2:
                return LLMResult(
                    raw={},
                    message={
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "decision": "submit_claims",
                                "claim_submissions": [
                                    {
                                        "obligation_id": "obligation:hyp-1",
                                        "evidence_refs": ["ev-1"],
                                    }
                                ],
                            }
                        ),
                    },
                    tool_calls=(),
                    usage={"prompt_tokens": 10},
                )
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps({"decision": "finish"}),
                },
                tool_calls=(),
                usage={"prompt_tokens": 10},
            )

    class RetryJudgeProvider:
        calls = 0

        def chat(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                content = "I could not decide."
            else:
                content = json.dumps(
                    {
                        "verdicts": [
                            {
                                "obligation_id": "obligation:hyp-1",
                                "status": "accepted",
                                "claim_kind": "finding",
                                "evidence_shape": "readback",
                                "evidence_refs": ["ev-1"],
                                "reason": "target response proves the claim",
                                "self_review": {
                                    "counter_hypothesis": "the response is generic",
                                    "ruled_out": True,
                                },
                            }
                        ]
                    }
                )
            return LLMResult(
                raw={},
                message={"role": "assistant", "content": content},
                tool_calls=(),
                usage={"prompt_tokens": 5},
            )

    judge_provider = RetryJudgeProvider()
    result = host_target_worker.run_host_target_session(
        client=client,
        config=SimpleNamespace(engagement_id="eng-retry", actor_id="unit-test"),
        task={"engagement_id": "eng-retry", "host_run_id": "run-retry"},
        envelope={},
        runtime=runtime,
        provider=RetryModelProvider(),
        provider_meta={"temperature": 0.2},
        judge_provider=judge_provider,
        judge_provider_meta={"temperature": 0.0},
        tools=(
            {
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "description": "Issue an HTTP request.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
        ),
        max_turns=8,
    )

    assert result.status == "finished", result.reason
    assert judge_provider.calls == 2
    assert result.state.obligations["obligation:hyp-1"]["status"] == "accepted"


def test_claim_judge_malformed_fallback_stays_retryable() -> None:
    claim = {
        "obligation_id": "obligation:hyp-1",
        "evidence_refs": ["ev-1"],
    }

    rows, issues = host_target_worker._claim_judge_rows_from_content(
        "not-json",
        claim,
    )
    verdict = host_target_worker._claim_judge_fallback_verdict(claim, issues)

    assert rows == []
    assert issues == ("judge_output_not_verdict_list",)
    assert verdict["status"] == "needs_evidence"
    assert verdict["evidence_refs"] == ["ev-1"]
    assert verdict["missing"] == ["independent_judge_contract_invalid"]


def test_claim_judge_contract_supports_a_bounded_two_claim_batch() -> None:
    claims = (
        {"obligation_id": "obligation:one", "claim_class": "sqli"},
        {"obligation_id": "obligation:two", "claim_class": "xss"},
    )
    content = json.dumps(
        {
            "verdicts": [
                {
                    "obligation_id": "obligation:one",
                    "status": "inconclusive",
                    "reason": "control was missing",
                },
                {
                    "obligation_id": "obligation:two",
                    "status": "inconclusive",
                    "reason": "browser execution was missing",
                },
            ]
        }
    )

    rows, issues = host_target_worker._claim_judge_rows_from_content(
        content,
        claims,
    )

    assert len(rows) == 2
    assert issues == ()
    assert host_target_worker._CLAIM_JUDGE_BATCH_SIZE == 2


def test_judge_batch_is_adaptive_to_claim_size() -> None:
    compact = [
        {"obligation_id": "one", "claim": "small"},
        {"obligation_id": "two", "claim": "small"},
    ]
    verbose = [
        {"obligation_id": "three", "claim": "x" * 4_000},
        {"obligation_id": "four", "claim": "y" * 4_000},
    ]

    assert [len(batch) for batch in host_target_worker._claim_judge_batches(compact)] == [2]
    assert [len(batch) for batch in host_target_worker._claim_judge_batches(verbose)] == [1, 1]


def test_malformed_batch_preserves_an_independently_valid_verdict() -> None:
    claims = (
        {"obligation_id": "obligation:one", "claim_class": "sqli"},
        {"obligation_id": "obligation:two", "claim_class": "xss"},
    )
    rows = [
        {
            "obligation_id": "obligation:one",
            "status": "inconclusive",
            "reason": "control was not stable",
        },
        {
            "obligation_id": "obligation:two",
            "status": "accepted",
            "reason": "accepted without an evidence shape",
        },
    ]

    recovered = host_target_worker._recover_independent_claim_judge_rows(
        rows,
        claims,
        ("judge_row_invalid_evidence_shape:obligation:two",),
    )

    assert recovered[0]["status"] == "inconclusive"
    assert recovered[1]["status"] == "needs_evidence"
    assert recovered[1]["missing"] == ["independent_judge_contract_invalid"]


def test_target_session_tool_batch_receives_the_newly_recorded_cookie(
    monkeypatch,
    tmp_path,
) -> None:
    state = HostTargetLoopState(
        engagement_id="eng-session",
        host_run_id="run-session",
        target="http://target.test/",
        obligations={
            "obligation:hyp-1": {
                "id": "obligation:hyp-1",
                "status": "pending",
            }
        },
    )

    class SessionClient(_Client):
        def get_json(self, path: str) -> dict:
            if path.endswith("/browser-sessions"):
                return {
                    "sessions": [
                        {
                            "session_id": "browser-session",
                            "target": "http://target.test/",
                            "created_at": "2026-01-01T00:00:00Z",
                            "challenge_kind": "none",
                            "challenge_solved": False,
                            "cookies": {
                                "PHPSESSID": "fresh-session",
                                "security": "low",
                            },
                        }
                    ]
                }
            if path.endswith("/test-identities"):
                return {"identities": []}
            return super().get_json(path)

    client = SessionClient(state)
    provider = _Provider()
    artifact = tmp_path / "session-evidence.json"
    artifact.write_text('{"status":200}', encoding="utf-8")
    artifact_hash = (
        "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
    )
    created_gateways: list[_Gateway] = []

    def gateway_factory(*args, **kwargs):
        gateway = _Gateway(
            *args,
            artifact_uri=str(artifact),
            artifact_hash=artifact_hash,
            **kwargs,
        )
        created_gateways.append(gateway)
        return gateway

    monkeypatch.setattr(
        host_target_worker,
        "ToolRuntimeCallableGateway",
        gateway_factory,
    )
    runtime = SimpleNamespace(
        registry=_Registry(),
        _call_tool_runtime=lambda _tool_id, _arguments: None,
        _native_tool_cancellation=None,
    )

    result = host_target_worker.run_host_target_session(
        client=client,
        config=SimpleNamespace(
            engagement_id="eng-session",
            actor_id="unit-test",
        ),
        task={
            "engagement_id": "eng-session",
            "host_run_id": "run-session",
        },
        envelope={},
        runtime=runtime,
        provider=provider,
        provider_meta={"temperature": 0.2},
        tools=(
            {
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "description": "Issue an HTTP request.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "cookie": {"type": "string"},
                        },
                    },
                },
            },
        ),
        max_turns=8,
    )

    assert result.status == "finished", result.reason
    assert created_gateways
    _tool_id, arguments = created_gateways[0].calls[0]
    assert arguments["cookie"] == "PHPSESSID=fresh-session; security=low"
    assert result.state.target_state["auth_context"]["sessions"][0]["usable"] is True


def test_browser_verify_receives_recorded_session_as_an_agent_owned_cookie_jar(
    monkeypatch,
    tmp_path,
) -> None:
    monkeypatch.chdir(tmp_path)
    state = HostTargetLoopState(
        engagement_id="eng-browser-session",
        host_run_id="run-browser-session",
        target="http://target.test/",
        discovered_endpoints=[
            {"endpoint": "http://target.test/xss.php", "method": "GET"}
        ],
        surface_review_records=[
            {
                "endpoint": "http://target.test/xss.php",
                "method": "GET",
                "disposition": "tested",
                "basis": ["browser verification supplied the page title"],
                "evidence_refs": ["ev-browser-verify"],
                "reason": "The browser capability evaluated the target page.",
            }
        ],
    )

    class SessionClient(_Client):
        def get_json(self, path: str) -> dict:
            if path.endswith("/browser-sessions"):
                return {
                    "sessions": [
                        {
                            "session_id": "browser-session",
                            "target": "http://target.test/",
                            "created_at": "2026-01-01T00:00:00Z",
                            "challenge_kind": "none",
                            "challenge_solved": False,
                            "cookies": {
                                "PHPSESSID": "fresh-session",
                                "security": "low",
                            },
                        }
                    ]
                }
            if path.endswith("/test-identities"):
                return {"identities": []}
            return super().get_json(path)

    class BrowserProvider:
        calls = 0
        supports_json_object = True

        def chat(self, **_kwargs):
            self.last_kwargs = dict(_kwargs)
            self.calls += 1
            if self.calls == 1:
                return LLMResult(
                    raw={},
                    message={"role": "assistant", "content": "Verify the rendered page."},
                    tool_calls=(
                        {
                            "id": "call-browser",
                            "function": {
                                "name": "browser_verify",
                                "arguments": json.dumps(
                                    {
                                        "url": "http://target.test/xss.php",
                                        "script": {"evaluations": ["document.title"]},
                                    }
                                ),
                            },
                        },
                    ),
                    usage={"prompt_tokens": 100, "cached_prompt_tokens": 80},
                )
            return LLMResult(
                raw={},
                message={"role": "assistant", "content": json.dumps({"decision": "finish"})},
                tool_calls=(),
                usage={"prompt_tokens": 40, "cached_prompt_tokens": 35},
            )

    class BrowserRegistry:
        def resolve(self, value: str) -> str:
            return value

        def has(self, value: str) -> bool:
            return True

        def get(self, value: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=False)

        def parameters_schema(self, value: str) -> dict:
            return {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "load_cookie_jar_path": {"type": "string"},
                },
            }

    artifact = tmp_path / "browser-evidence.json"
    artifact.write_text('{"title":"DVWA"}', encoding="utf-8")
    artifact_hash = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
    captured: list[_Gateway] = []

    def gateway_factory(*args, **kwargs):
        gateway = _Gateway(
            *args,
            artifact_uri=str(artifact),
            artifact_hash=artifact_hash,
            **kwargs,
        )
        captured.append(gateway)
        return gateway

    monkeypatch.setattr(
        host_target_worker,
        "ToolRuntimeCallableGateway",
        gateway_factory,
    )
    provider = BrowserProvider()
    result = host_target_worker.run_host_target_session(
        client=SessionClient(state),
        config=SimpleNamespace(
            engagement_id="eng-browser-session",
            actor_id="unit-test",
        ),
        task={
            "engagement_id": "eng-browser-session",
            "host_run_id": "run-browser-session",
        },
        envelope={},
        runtime=SimpleNamespace(
            registry=BrowserRegistry(),
            _call_tool_runtime=lambda _tool_id, _arguments: None,
            _native_tool_cancellation=None,
        ),
        provider=provider,
        provider_meta={"temperature": 0.2},
        tools=(
            {
                "type": "function",
                "function": {
                    "name": "resource_read",
                    "description": "Read a bounded evidence artifact.",
                    "parameters": {
                        "type": "object",
                        "properties": {"uri": {"type": "string"}},
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "browser_verify",
                    "description": "Verify rendered browser behavior.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "load_cookie_jar_path": {"type": "string"},
                        },
                    },
                },
            },
        ),
        max_turns=4,
    )

    assert result.status == "finished", result.reason
    assert provider.last_kwargs["tools"]
    assert provider.last_kwargs["tool_choice"] == "required"
    assert "response_format" not in provider.last_kwargs
    assert captured and captured[0].calls
    _tool_id, arguments = captured[0].calls[0]
    jar_path = Path(arguments["load_cookie_jar_path"])
    assert jar_path.is_absolute()
    assert "artifacts" in jar_path.parts
    assert json.loads(jar_path.read_text(encoding="utf-8"))["map"] == {
        "PHPSESSID": "fresh-session",
        "security": "low",
    }
    assert "fresh-session" not in json.dumps(result.state.model_dump(mode="json"))


def test_browser_tool_does_not_replace_an_explicit_cookie_jar(
    monkeypatch,
    tmp_path,
) -> None:
    state = HostTargetLoopState(
        engagement_id="eng-browser-explicit",
        host_run_id="run-browser-explicit",
        target="http://target.test/",
    )

    class SessionClient(_Client):
        def get_json(self, path: str) -> dict:
            if path.endswith("/browser-sessions"):
                return {
                    "sessions": [
                        {
                            "session_id": "browser-session",
                            "target": "http://target.test/",
                            "created_at": "2026-01-01T00:00:00Z",
                            "cookies": {"PHPSESSID": "recorded"},
                        }
                    ]
                }
            if path.endswith("/test-identities"):
                return {"identities": []}
            return super().get_json(path)

    explicit_jar = "artifacts/operator-selected.json"

    class BrowserProvider:
        calls = 0

        def chat(self, **_kwargs):
            self.calls += 1
            if self.calls == 1:
                return LLMResult(
                    raw={},
                    message={"role": "assistant", "content": "Use the selected session."},
                    tool_calls=(
                        {
                            "id": "call-browser-explicit",
                            "function": {
                                "name": "browser_verify",
                                "arguments": json.dumps(
                                    {
                                        "url": "http://target.test/",
                                        "load_cookie_jar_path": explicit_jar,
                                    }
                                ),
                            },
                        },
                    ),
                    usage={"prompt_tokens": 100, "cached_prompt_tokens": 80},
                )
            return LLMResult(
                raw={},
                message={"role": "assistant", "content": json.dumps({"decision": "finish"})},
                tool_calls=(),
                usage={"prompt_tokens": 40, "cached_prompt_tokens": 35},
            )

    artifact = tmp_path / "browser-evidence.json"
    artifact.write_text('{"title":"DVWA"}', encoding="utf-8")
    artifact_hash = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
    captured: list[_Gateway] = []

    def gateway_factory(*args, **kwargs):
        gateway = _Gateway(
            *args,
            artifact_uri=str(artifact),
            artifact_hash=artifact_hash,
            **kwargs,
        )
        captured.append(gateway)
        return gateway

    monkeypatch.setattr(
        host_target_worker,
        "ToolRuntimeCallableGateway",
        gateway_factory,
    )
    result = host_target_worker.run_host_target_session(
        client=SessionClient(state),
        config=SimpleNamespace(
            engagement_id="eng-browser-explicit",
            actor_id="unit-test",
        ),
        task={
            "engagement_id": "eng-browser-explicit",
            "host_run_id": "run-browser-explicit",
        },
        envelope={},
        runtime=SimpleNamespace(
            registry=_Registry(),
            _call_tool_runtime=lambda _tool_id, _arguments: None,
            _native_tool_cancellation=None,
        ),
        provider=BrowserProvider(),
        provider_meta={"temperature": 0.2},
        tools=(
            {
                "type": "function",
                "function": {
                    "name": "browser_verify",
                    "description": "Verify rendered browser behavior.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "url": {"type": "string"},
                            "load_cookie_jar_path": {"type": "string"},
                        },
                    },
                },
            },
        ),
        max_turns=4,
    )

    assert result.status == "finished", result.reason
    assert captured and captured[0].calls
    _tool_id, arguments = captured[0].calls[0]
    assert arguments["load_cookie_jar_path"] == explicit_jar


def test_coverage_claim_cannot_be_accepted_while_the_live_ledger_is_dirty() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-coverage-truth",
        host_run_id="run-coverage-truth",
        target="http://target.test/",
        input_points=[
            {
                "endpoint": "http://target.test/upload",
                "method": "POST",
                "location": "upload",
                "name": "file",
            }
        ],
        discovered_endpoints=[{"endpoint": "http://target.test/upload"}],
        visited_endpoints=["http://target.test/upload"],
    )
    claims = (
        {
            "obligation_id": "obligation:objective:target_review",
            "claim_kind": "coverage",
            "claim_class": "target_review",
        },
    )
    verdicts = (
        {
            "obligation_id": "obligation:objective:target_review",
            "status": "accepted",
            "claim_kind": "coverage",
            "claim_class": "target_review",
            "reason": "All visible surfaces were reviewed.",
        },
    )

    enforced = host_target_worker._enforce_coverage_claim_truth(
        verdicts,
        claims,
        state,
    )

    assert enforced[0]["status"] == "needs_evidence"
    assert "unreviewed_input_units:1" in enforced[0]["missing"]
    assert enforced[0]["coverage_reading"]["resolved"] is False


def test_coverage_claim_gate_ignores_stale_derived_cache() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-coverage-cache",
        host_run_id="run-coverage-cache",
        target="http://target.test/",
        coverage_gaps={
            "unresolved_coverage_requirements": [{"class": "stale"}],
            "unreviewed_units": [{"name": "stale"}],
            "unvisited_endpoints": [{"endpoint": "http://target.test/stale"}],
        },
    )

    missing, snapshot = host_target_worker._coverage_claim_gate(state)

    assert missing == ()
    assert snapshot["resolved"] is True
    assert snapshot["missing"] == []


def test_multiple_claims_share_one_bounded_judge_call(
    tmp_path,
) -> None:
    evidence = {}
    for evidence_id in ("ev-one", "ev-two"):
        artifact = tmp_path / f"{evidence_id}.txt"
        artifact.write_text(f"{evidence_id} proof\n", encoding="utf-8")
        evidence[evidence_id] = {
            "evidence_id": evidence_id,
            "artifact_uri": str(artifact),
            "artifact_hash": (
                "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
            ),
            "agent_read": True,
        }
    state = HostTargetLoopState(
        engagement_id="eng-multi-judge",
        host_run_id="run-multi-judge",
        target="http://target.test/",
        evidence_refs=["ev-one", "ev-two"],
        evidence_index=evidence,
            evidence_facts=[
                {
                    "kind": "sql_injection_signal",
                    "target": "http://target.test/two",
                    "evidence_refs": ["ev-two"],
                }
            ],
        obligations={
            "obligation:one": {
                "id": "obligation:one",
                "claim_class": "security_misconfiguration",
                "claim_kind": "finding",
                "claim": "first effect",
                "target": "http://target.test/one",
                "status": "pending",
            },
            "obligation:two": {
                "id": "obligation:two",
                "claim_class": "sqli",
                "claim_kind": "finding",
                "claim": "second effect",
                "target": "http://target.test/two",
                "status": "pending",
            },
        },
    )
    client = _Client(state)
    agent_calls = 0
    judge_calls = 0

    class Provider:
        def chat(self, **kwargs):
            nonlocal agent_calls, judge_calls
            if kwargs.get("tools") is None:
                judge_calls += 1
                payload = next(
                    json.loads(message["content"])
                    for message in reversed(kwargs["messages"])
                    if message.get("role") == "user"
                    and '"claims"' in str(message.get("content") or "")
                )
                verdicts = [
                    {
                        "obligation_id": claim["obligation_id"],
                        "status": "accepted",
                        "claim_kind": "finding",
                        "evidence_shape": "readback",
                        "evidence_refs": [claim["evidence_refs"][0]],
                        "reason": "the cited artifact proves the claim",
                        "self_review": {
                            "counter_hypothesis": "a cached fixed response",
                            "ruled_out": True,
                        },
                    }
                    for claim in payload["claims"]
                ]
                return LLMResult(
                    raw={},
                    message={
                        "role": "assistant",
                        "content": json.dumps(
                            {
                            "verdicts": verdicts
                            }
                        ),
                    },
                    tool_calls=(),
                    usage={
                        "prompt_tokens": 50,
                        "cached_prompt_tokens": 20,
                        "completion_tokens": 10,
                    },
                )
            agent_calls += 1
            if agent_calls == 1:
                decision = {
                    "decision": "submit_claims",
                    "claim_submissions": [
                        {
                            "obligation_id": "obligation:one",
                            "evidence_refs": ["ev-one"],
                            "report_fields": {
                                "title": "First confirmed effect",
                                    "description": "The first target operation changes server state.",
                                "risk_level": "medium",
                                "impact": "The first target state can be changed.",
                                "poc": "GET /one HTTP/1.1",
                                "remediation": "Constrain the first operation.",
                            },
                        },
                        {
                            "obligation_id": "obligation:two",
                            "evidence_refs": ["ev-two"],
                            "report_fields": {
                                "title": "Second confirmed effect",
                                    "description": "The second target operation changes server state.",
                                "risk_level": "high",
                                "impact": "The second target state can be changed.",
                                "poc": "POST /two HTTP/1.1",
                                "remediation": "Constrain the second operation.",
                            },
                        },
                    ],
                }
            else:
                decision = {"decision": "finish"}
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(decision),
                },
                tool_calls=(),
                usage={
                    "prompt_tokens": 40,
                    "cached_prompt_tokens": 10,
                    "completion_tokens": 5,
                },
            )

    result = host_target_worker.run_host_target_session(
        client=client,
        config=SimpleNamespace(
            engagement_id="eng-multi-judge",
            actor_id="unit-test",
        ),
        task={
            "engagement_id": "eng-multi-judge",
            "host_run_id": "run-multi-judge",
        },
        envelope={},
        runtime=SimpleNamespace(
            registry=_Registry(),
            _call_tool_runtime=lambda _tool_id, _arguments: None,
            _native_tool_cancellation=None,
        ),
        provider=Provider(),
        provider_meta={"temperature": 0.2},
        tools=(),
        max_turns=8,
    )

    assert result.status == "finished", result.reason
    assert judge_calls == 1
    assert result.state.obligations["obligation:one"]["status"] == "accepted"
    assert result.state.obligations["obligation:two"]["status"] == "accepted"
    assert (
        result.state.obligations["obligation:one"]["report_fields"]["remediation"]
        == "Constrain the first operation."
    )


def test_explicit_host_resume_reopens_a_failed_target_state_before_the_model_turn() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-resume",
        host_run_id="run-resume",
        target="http://target.test/",
        obligations={},
        terminal_status="failed",
        transcript=[
            {
                "role": "user",
                "content": (
                    '{"kind":"host_target_contract_repair",'
                    '"error":"record_state_no_progress"}'
                ),
            }
        ],
        budget={
            "failure_reason": "model_contract_repair_exhausted",
            "contract_repair_without_tools": True,
            "model_contract_failure_signature": "record_state_no_progress",
        },
    )
    calls = 0

    class Provider:
        kwargs_history = []

        def chat(self, **_kwargs):
            nonlocal calls
            calls += 1
            self.kwargs_history.append(dict(_kwargs))
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps({"decision": "finish"}),
                },
                tool_calls=(),
                usage={
                    "prompt_tokens": 10,
                    "cached_prompt_tokens": 0,
                    "completion_tokens": 2,
                },
            )

    result = host_target_worker.run_host_target_session(
        client=_Client(state),
        config=SimpleNamespace(
            engagement_id="eng-resume",
            actor_id="unit-test",
        ),
        task={
            "engagement_id": "eng-resume",
            "host_run_id": "run-resume",
        },
        envelope={},
        runtime=SimpleNamespace(
            registry=_Registry(),
            _call_tool_runtime=lambda _tool_id, _arguments: None,
            _native_tool_cancellation=None,
        ),
        provider=Provider(),
        provider_meta={"temperature": 0.2},
        tools=(
            {
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "description": "HTTP request",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
        ),
        max_turns=4,
    )

    assert calls == 1
    assert result.status == "finished"
    assert result.state.budget["resume_count"] == 1
