from __future__ import annotations

from dataclasses import dataclass
import json
import pytest
import yaml
import urllib.error
from pathlib import Path
from typing import Any

from agent.core.models import Scope, ToolOutput
from agent.core.context import prompt_delta_from_runtime
from agent.core.flow_judge import FlowJudgeAnalyst
from agent.core.observer import apply_control_payload, refresh_state_derived_fields
from agent.core.orchestrator import (
    RunOrchestrator,
    _assistant_message_with_tool_calls,
    _attack_surface_branch_candidates,
    _flow_judge_preflight_candidate_defer,
    _latest_proof_loop_observation as _orchestrator_latest_proof_loop_observation,
    _mode_target_phase,
    _select_attack_surface_from_choice,
)
from agent.core.run_state import AttackPathRecord, ControlProofAttempt, FlowJudgement, RunIntent, RunState, ServiceFinding, ToolObservation, VulnerabilityHypothesis
from agent.reports.writer import write_run_reports
from agent.storage.session import SessionStore


@dataclass
class FakeLLMResult:
    raw: dict[str, Any]
    message: dict[str, Any]
    tool_calls: tuple[dict[str, Any], ...]


class FakeProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        if len(self.calls) == 1:
            return FakeLLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "nmap_service_scan",
                                "arguments": (
                                    '{"target":"192.168.78.130","ports":["80"],'
                                    '"service_detection":true,"reason":"LLM selected initial service scan"}'
                                ),
                            },
                        }
                    ],
                },
                tool_calls=(
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "nmap_service_scan",
                            "arguments": (
                                '{"target":"192.168.78.130","ports":["80"],'
                                '"service_detection":true,"reason":"LLM selected initial service scan"}'
                            ),
                        },
                    },
                ),
            )
        return FakeLLMResult(
            raw={},
            message={
                "role": "assistant",
                "content": "{\"action\":\"continue\",\"reason\":\"Need more evidence\"}",
                "tool_calls": [],
            },
            tool_calls=(),
        )


class FindingsReportProvider:
    def __init__(self, content: str | None = None, *, fail: bool = False) -> None:
        self.calls: list[dict[str, Any]] = []
        self.content = content or (
            "# Security Findings Report\n\n"
            "## Executive Summary\n\n"
            "The authorized assessment identified reportable findings on the target.\n\n"
            "## Findings Overview\n\n"
            "| Severity | Finding | Evidence |\n"
            "| --- | --- | --- |\n"
            "| Critical | CVE-2021-44228 Log4Shell candidate | L3 evidence was provided. |\n\n"
            "## Remediation\n\n"
            "Upgrade affected components and retest the vulnerable input sinks.\n"
        )
        self.fail = fail

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        if self.fail:
            raise RuntimeError("report model unavailable")
        return FakeLLMResult(
            raw={},
            message={"role": "assistant", "content": self.content, "tool_calls": []},
            tool_calls=(),
        )


class FlowJudgeProvider:
    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        return FakeLLMResult(
            raw={},
            message={"role": "assistant", "content": json.dumps(self.payload), "tool_calls": []},
            tool_calls=(),
        )


class FlakyConnectionProvider(FakeProvider):
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        if not self.calls:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice, "failed": True})
            raise ConnectionResetError(104, "Connection reset by peer")
        return super().chat(messages, tools=tools, temperature=temperature, tool_choice=tool_choice)


def test_bounded_discovery_falls_back_when_fast_sweep_finds_no_candidates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    calls: list[dict[str, Any]] = []

    def fake_execute_tool_safely(state: RunState, scope: Scope, tool_id: str, arguments: dict[str, Any]) -> ToolOutput:
        calls.append({"tool_id": tool_id, "arguments": dict(arguments)})
        if len(calls) == 1:
            return ToolOutput(
                tool_id=tool_id,
                command=("nmap", "fast"),
                status="success",
                returncode=0,
                stdout="Starting Nmap 7.98\n",
                stderr="",
                started_at="",
                ended_at="",
                parsed_findings=(),
                summary="no hosts parsed",
                request_arguments=dict(arguments),
            )
        return ToolOutput(
            tool_id=tool_id,
            command=("nmap", "fallback"),
            status="success",
            returncode=0,
            stdout="Nmap scan report for 10.134.87.142\nHost is up (0.00041s latency).\n",
            stderr="",
            started_at="",
            ended_at="",
            parsed_findings=(
                {
                    "type": "target_candidate",
                    "host": "10.134.87.142",
                    "score": 10,
                    "reasons": ["Host is up"],
                    "open_ports": [],
                    "services": [],
                    "confirmed": False,
                },
            ),
            summary="fallback found host",
            request_arguments=dict(arguments),
        )

    monkeypatch.setattr(orchestrator, "_execute_tool_safely", fake_execute_tool_safely)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="safe_recon", target_input_type="bounded_discovery", authorized_scope="10.134.87.0/24"),
    )
    scope = Scope(
        allowed_hosts=("192.168.78.130", "10.134.87.0/24"),
        denied_hosts=("192.168.78.2",),
        allow_subnet_targets=True,
    )

    orchestrator._discover_candidates(state, scope)

    assert [call["tool_id"] for call in calls] == ["nmap_host_discovery", "nmap_scan"]
    assert calls[1]["arguments"]["scan_profile"] == "host_discovery"
    assert calls[1]["arguments"]["timing"] == "T3"
    assert calls[1]["arguments"]["max_retries"] == 2
    assert calls[1]["arguments"]["host_timeout"] == "45s"
    assert state.candidates[0].host == "10.134.87.142"


def test_assistant_history_strips_reasoning_and_compacts_large_tool_arguments() -> None:
    long_command = "python3 - <<'PY'\n" + ("print('x')\n" * 500) + "PY"
    tool_call = {
        "id": "call_big",
        "type": "function",
        "function": {
            "name": "tool_call",
            "arguments": json.dumps(
                {
                    "tool_id": "kali_bash_exec",
                    "arguments": {"command": long_command},
                    "reason": "large script should not stay verbatim in append-only assistant history",
                }
            ),
        },
    }

    message = _assistant_message_with_tool_calls(
        {
            "role": "assistant",
            "content": "running helper",
            "reasoning_content": "private reasoning " * 1000,
        },
        (tool_call,),
    )

    assert "reasoning_content" not in message
    arguments = message["tool_calls"][0]["function"]["arguments"]
    assert len(arguments) < 2200
    assert "command_chars" in arguments
    assert arguments.count("print('x')") < 50


class FlakyHTTP503Provider(FakeProvider):
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        if not self.calls:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice, "failed": True})
            raise RuntimeError('LLM API HTTP 503: {"error":"temporary overload"}')
        return super().chat(messages, tools=tools, temperature=temperature, tool_choice=tool_choice)


class FlakyDNSProvider(FakeProvider):
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        if not self.calls:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice, "failed": True})
            raise urllib.error.URLError("[Errno -3] Temporary failure in name resolution")
        return super().chat(messages, tools=tools, temperature=temperature, tool_choice=tool_choice)


class ControlToolCallProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        return FakeLLMResult(
            raw={},
            message={
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_gate",
                        "type": "function",
                        "function": {
                            "name": "request_human_gate",
                            "arguments": (
                                '{"tool_id":"metasploit_check","target":"192.168.78.130",'
                                '"risk_level":"high","reason":"Need explicit approval before validation"}'
                            ),
                        },
                    }
                ],
            },
            tool_calls=(
                {
                    "id": "call_gate",
                    "type": "function",
                    "function": {
                        "name": "request_human_gate",
                        "arguments": (
                            '{"tool_id":"metasploit_check","target":"192.168.78.130",'
                            '"risk_level":"high","reason":"Need explicit approval before validation"}'
                        ),
                    },
                },
            ),
        )


class ControlActionNameProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        return FakeLLMResult(
            raw={},
            message={
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_report",
                        "type": "function",
                        "function": {
                            "name": '{"action":"report"}',
                            "arguments": '{"reason":"wrapped control action"}',
                        },
                    }
                ],
            },
            tool_calls=(
                {
                    "id": "call_report",
                    "type": "function",
                    "function": {
                        "name": '{"action":"report"}',
                        "arguments": '{"reason":"wrapped control action"}',
                    },
                },
            ),
        )


class GateFallbackProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        return FakeLLMResult(
            raw={},
            message={
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_gate",
                        "type": "function",
                        "function": {
                            "name": "request_human_gate",
                            "arguments": (
                                '{"tool_id":"metasploit_check","target":"192.168.78.130",'
                                '"risk_level":"high","reason":"Need explicit approval before validation"}'
                            ),
                        },
                    }
                ],
            },
            tool_calls=(
                {
                    "id": "call_gate",
                    "type": "function",
                    "function": {
                        "name": "request_human_gate",
                        "arguments": (
                            '{"tool_id":"metasploit_check","target":"192.168.78.130",'
                            '"risk_level":"high","reason":"Need explicit approval before validation"}'
                        ),
                    },
                },
            ),
        )


class RegistrationProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        if len(self.calls) == 1:
            return FakeLLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_register",
                            "type": "function",
                            "function": {
                                "name": "tool_registration_enable",
                                "arguments": '{"binary":"feroxbuster","reason":"Need alternate content discovery"}',
                            },
                        }
                    ],
                },
                tool_calls=(
                    {
                        "id": "call_register",
                        "type": "function",
                        "function": {
                            "name": "tool_registration_enable",
                            "arguments": '{"binary":"feroxbuster","reason":"Need alternate content discovery"}',
                        },
                    },
                ),
            )
        return FakeLLMResult(
            raw={},
            message={
                "role": "assistant",
                "content": '{"action":"phase_change","next_phase":"web_enumeration","reason":"registered"}',
                "tool_calls": [],
            },
            tool_calls=(),
        )


class MultiToolCallProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        if tools is None:
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"continue","reason":"critic ok"}', "tool_calls": []},
                tool_calls=(),
            )
        if len(self.calls) > 1:
            _assert_last_assistant_tool_calls_are_answered(messages)
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"protocol ok"}', "tool_calls": []},
                tool_calls=(),
            )
        tool_calls = (
            {
                "id": "call_scan",
                "type": "function",
                "function": {
                    "name": "nmap_service_scan",
                    "arguments": '{"target":"192.168.78.130","ports":["80"],"reason":"first call"}',
                },
            },
            {
                "id": "call_web",
                "type": "function",
                "function": {
                    "name": "gobuster_content_discovery",
                    "arguments": '{"base_url":"http://192.168.78.130/","reason":"second call"}',
                },
            },
        )
        return FakeLLMResult(
            raw={},
            message={"role": "assistant", "content": None, "tool_calls": list(tool_calls)},
            tool_calls=tool_calls,
        )


class DetachedToolCallsProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        if tools is None:
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"continue","reason":"critic ok"}'},
                tool_calls=(),
            )
        if len(self.calls) > 1:
            _assert_last_assistant_tool_calls_are_answered(messages)
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"protocol ok"}'},
                tool_calls=(),
            )
        tool_calls = (
            {
                "type": "function",
                "function": {
                    "name": "nmap_service_scan",
                    "arguments": {"target": "192.168.78.130", "ports": ["80"], "reason": "detached call"},
                },
            },
        )
        return FakeLLMResult(
            raw={},
            message={"role": "assistant", "content": None},
            tool_calls=tool_calls,
        )


class ControlPlusToolCallProvider:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ) -> FakeLLMResult:
        self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
        if tools is None:
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"continue","reason":"critic ok"}', "tool_calls": []},
                tool_calls=(),
            )
        if len(self.calls) > 1:
            _assert_last_assistant_tool_calls_are_answered(messages)
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"control protocol ok"}', "tool_calls": []},
                tool_calls=(),
            )
        tool_calls = (
            {
                "id": "call_control",
                "type": "function",
                "function": {
                    "name": "phase_change",
                    "arguments": '{"next_phase":"service_enumeration","reason":"move phase"}',
                },
            },
            {
                "id": "call_deferred",
                "type": "function",
                "function": {
                    "name": "nmap_service_scan",
                    "arguments": '{"target":"192.168.78.130","reason":"deferred scan"}',
                },
            },
        )
        return FakeLLMResult(
            raw={},
            message={"role": "assistant", "content": None, "tool_calls": list(tool_calls)},
            tool_calls=tool_calls,
        )


def _assert_last_assistant_tool_calls_are_answered(messages: list[dict[str, Any]]) -> None:
    assistant_index = None
    expected: list[str] = []
    for index in range(len(messages) - 1, -1, -1):
        message = messages[index]
        if message.get("role") != "assistant":
            continue
        tool_calls = message.get("tool_calls") if isinstance(message.get("tool_calls"), list) else []
        if tool_calls:
            assistant_index = index
            expected = [str(call.get("id") or "") for call in tool_calls]
            break
    assert assistant_index is not None
    following = messages[assistant_index + 1 :]
    actual = [str(message.get("tool_call_id") or "") for message in following if message.get("role") == "tool"]
    missing = [call_id for call_id in expected if call_id not in actual]
    assert not missing, f"Missing tool responses for {missing}; got {actual}"


def test_llm_loop_uses_cacheable_prefix_and_slim_prompt_context(tmp_path: Path) -> None:
    class CacheProbeProvider(FakeProvider):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.2,
            tool_choice: str = "auto",
        ) -> FakeLLMResult:
            self.calls.append(
                {
                    "messages": json.loads(json.dumps(messages)),
                    "tools": json.loads(json.dumps(tools or [])),
                    "tool_choice": tool_choice,
                }
            )
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": "{\"action\":\"report\",\"reason\":\"probe\"}", "tool_calls": []},
                tool_calls=(),
            )

    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = CacheProbeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    orchestrator.run(target="192.168.78.130", max_steps=1)

    first_call = provider.calls[0]
    messages = first_call["messages"]
    assert messages[0]["role"] == "system"
    assert messages[1]["role"] == "system"
    assert "netsec_cacheable_prefix_v1" in messages[1]["content"]
    cache_prefix = json.loads(messages[1]["content"])
    shell_digest = next(
        item["usage_digest"]
        for item in cache_prefix["tool_index"]
        if item["id"] == "local_shell_command"
    )
    assert "command" in shell_digest["arguments"]
    assert "Controlled Kali-local shell capability" in shell_digest["notes_preview"]
    assert all(len(strategy) <= 90 for strategy in shell_digest["retry_preview"])
    assert all(
        "notes_preview" not in tool["function"]["description"]
        for tool in first_call["tools"]
    )
    assert max(len(tool["function"]["description"]) for tool in first_call["tools"]) < 120
    tool_names = {tool["function"]["name"] for tool in first_call["tools"]}
    assert tool_names == {"tool_search", "tool_detail", "resource_read", "prompt_get", "tool_call"}
    prefix_tool_ids = {item["id"] for item in cache_prefix["tool_index"]}
    assert "metasploit_exploit" in prefix_tool_ids
    assert "target_shell_command" in prefix_tool_ids
    payload = json.loads(messages[-1]["content"])
    assert payload["kind"] == "agent_turn_delta_v1"
    assert "runtime_delta" in payload
    assert "decision_context" not in payload
    runtime_delta = payload["runtime_delta"]
    assert runtime_delta["kind"] == "append_only_runtime_delta_v1"
    assert runtime_delta["state_pointer"]["resource_uri"] == "netsec://current-context"
    assert "stable_prefix" not in runtime_delta
    assert "working_window" not in runtime_delta
    assert runtime_delta["tool_policy"]["tool_index_sample"]
    transcript = orchestrator.session.load_transcript()
    assert any(entry["event_type"] == "prompt_profile" for entry in transcript)
    profile = next(entry["payload"] for entry in transcript if entry["event_type"] == "prompt_profile")
    assert profile["kind"] == "prompt_profile_v2_append_only"
    assert profile["tool_schema_strategy"] == "mcp_dynamic"
    assert "stable_prefix_total" in profile["components"]
    assert "append_only_history" in profile["components"]


def test_transcript_compaction_keeps_tool_call_blocks_intact(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
  context_token_budget: 60000
  transcript_compaction_high_watermark_tokens: 32000
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    scope = orchestrator._scope_for_intent(state.intent)
    messages = orchestrator._initial_messages(state, scope)
    while len(messages) < 45:
        messages.append(
            {
                "role": "user" if len(messages) % 2 else "assistant",
                "content": f"seed-{len(messages)}",
                "tool_calls": [] if len(messages) % 2 == 0 else None,
            }
        )
    while len(messages) <= 54:
        messages.append(
            {
                "role": "user" if len(messages) % 2 else "assistant",
                "content": f"tail-{len(messages)}",
                "tool_calls": [] if len(messages) % 2 == 0 else None,
            }
        )
    messages.append(
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call_boundary",
                    "type": "function",
                    "function": {
                        "name": "nmap_service_scan",
                        "arguments": '{"target":"192.168.78.130","reason":"boundary scan"}',
                    },
                }
            ],
        }
    )
    messages.append(
        {
            "role": "tool",
            "tool_call_id": "call_boundary",
            "content": json.dumps({"status": "success", "tool_id": "nmap_service_scan"}, ensure_ascii=False),
        }
    )

    messages.append({"role": "user", "content": "x" * 150000})

    orchestrator._compact_messages_if_needed(messages, state, scope, tools=[])

    assert messages[0]["role"] == "system"
    assert messages[1]["role"] == "system"
    assert messages[2]["role"] == "user"
    assert messages[3]["role"] == "user"
    assert messages[4]["role"] != "tool"
    _assert_last_assistant_tool_calls_are_answered(messages)
    assert any(entry["event_type"] == "transcript_compaction" for entry in orchestrator.session.load_transcript())


def test_transcript_compaction_does_not_rewrite_history_before_high_watermark(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  transcript_compaction_message_threshold: 8
  transcript_compaction_high_watermark_tokens: 120000
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    scope = orchestrator._scope_for_intent(state.intent)
    messages = orchestrator._initial_messages(state, scope)
    while len(messages) < 30:
        messages.append(
            {
                "role": "user" if len(messages) % 2 else "assistant",
                "content": f"append-only-seed-{len(messages)}",
                "tool_calls": [] if len(messages) % 2 == 0 else None,
            }
        )
    before = json.dumps(messages, ensure_ascii=False, sort_keys=True)

    orchestrator._compact_messages_if_needed(messages, state, scope, tools=[])

    after = json.dumps(messages, ensure_ascii=False, sort_keys=True)
    assert after == before
    assert not any(entry["event_type"] == "transcript_compaction" for entry in orchestrator.session.load_transcript())


def test_full_lab_report_redirect_requires_attack_surface_focus_before_terminal_control(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="hyp-activemq",
            target="192.168.78.130",
            service="activemq",
            title="ActiveMQ RCE",
            cve="CVE-2023-46604",
            severity="high",
            status="validated",
        )
    )

    redirected = orchestrator._redirect_premature_report(state, max_steps=16, remaining_steps=8)

    assert redirected == "validation"
    assert state.phase == "validation"
    assert state.last_control_action == "continue"
    assert "no operator focus is selected" in state.last_control_reason
    assert "attack-surface branch" in state.last_control_reason
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "premature_report_deferred_for_attack_surface_selection" in transcript_events


def test_full_lab_same_rce_phase_report_redirects_when_focus_is_missing(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http", product="Microsoft HTTPAPI"))
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-winrm",
            target="192.168.78.130",
            service="winrm",
            title="WinRM attack surface",
            severity="medium",
            status="validation_evidence_seen",
        )
    )

    redirected = orchestrator._redirect_premature_report(state, max_steps=24, remaining_steps=10)
    transcript = orchestrator.session.load_transcript()

    assert redirected == "validation"
    assert state.phase == "validation"
    assert state.last_control_action == "continue"
    assert "no operator focus is selected" in state.last_control_reason
    assert any(event["event_type"] == "premature_report_deferred_for_attack_surface_selection" for event in transcript)


def test_full_lab_final_budget_records_active_paths_without_all_exhausted(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="tcp"))
    state.services.append(ServiceFinding(host="192.168.78.130", port=80, state="open", service="http"))
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-control",
            target="192.168.78.130",
            service="tcp:61616",
            title="Validated exploit surface still needs L4 proof",
            severity="high",
            status="validation_evidence_seen",
        )
    )
    state.attack_paths.append(
        AttackPathRecord(
            id="web-surface",
            family="web_surface",
            target="192.168.78.130",
            service="tcp:80/http",
            status="active",
            attempts=1,
        )
    )

    redirected = orchestrator._redirect_premature_report(state, max_steps=64, remaining_steps=1)
    transcript = orchestrator.session.load_transcript()

    assert redirected is None
    assert "budget exhausted" in state.last_control_reason.lower()
    assert any(event["event_type"] == "budget_exhausted_report_with_active_paths" for event in transcript)


def test_full_lab_same_rce_phase_report_returns_to_validation_for_l2_only_candidates(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-web",
            target="192.168.78.130",
            service="http",
            title="Web admin surface",
            severity="medium",
            status="hypothesis",
        )
    )
    state.services.append(ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http", product="Microsoft HTTPAPI"))

    redirected = orchestrator._redirect_premature_report(state, max_steps=24, remaining_steps=10)
    transcript = orchestrator.session.load_transcript()

    assert redirected == "validation"
    assert state.phase == "validation"
    assert state.last_control_action == "phase_change"
    assert "plausible attack surfaces" in state.last_control_reason
    assert any(event["event_type"] == "premature_report_redirected" for event in transcript)
    assert not any(event["event_type"] == "premature_report_deferred_for_attack_surface_selection" for event in transcript)


def test_full_lab_rce_report_not_deferred_for_stale_l3_without_active_work(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.append(ServiceFinding(host="192.168.78.130", port=80, state="open", service="http"))
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="H-old",
            target="192.168.78.130",
            service="tcp:61616",
            title="Old negative validation should not keep burning RCE turns",
            severity="high",
            status="validated_negative",
        )
    )
    state.attack_paths.append(
        AttackPathRecord(
            id="web-surface",
            family="web_surface",
            target="192.168.78.130",
            service="tcp:80/http",
            status="active",
            attempts=1,
        )
    )

    redirected = orchestrator._redirect_premature_report(state, max_steps=32, remaining_steps=8)
    transcript = orchestrator.session.load_transcript()

    assert redirected is None
    assert not any(event["event_type"] == "premature_report_deferred" for event in transcript)


def test_full_lab_l4_report_requires_post_primitive_direction(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.summary.l4_control = True
    state.summary.l5_impact = False

    redirected = orchestrator._redirect_premature_report(state, max_steps=48, remaining_steps=12)
    transcript = orchestrator.session.load_transcript()

    assert redirected == "rce_confirmation"
    assert state.phase == "rce_confirmation"
    assert state.last_control_action == "continue"
    assert "post-primitive operator direction" in state.last_control_reason
    assert not any(event["event_type"] == "premature_report_redirected" for event in transcript)
    assert any(event["event_type"] == "premature_report_deferred" for event in transcript)


def test_full_lab_feedback_l4_report_can_complete_without_l5_redirect(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.step_index = 5
    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "judge-l4-session",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "Meterpreter session returned target-side command output through the selected Log4Shell path.",
                    "evidence": ["Meterpreter session 2 returned ipconfig from 192.168.78.130"],
                    "evidence_source": "metasploit_session",
                    "target_side_evidence": True,
                }
            ]
        },
    )
    state.operator_control_strategy = {"id": "feedback_session_first", "label": "Pursue feedback L4"}
    state.operator_control_strategy_confirmed = True
    refresh_state_derived_fields(state)

    redirected = orchestrator._redirect_premature_report(state, max_steps=48, remaining_steps=12)
    transcript = orchestrator.session.load_transcript()

    assert redirected is None
    assert state.summary.l5_impact is True
    assert not any(event["event_type"] == "premature_report_deferred" for event in transcript)


def test_orchestrator_answers_every_tool_call_id_before_next_llm_turn(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = MultiToolCallProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    planner_calls = [call for call in provider.calls if call.get("tools") is not None]
    assert len(planner_calls) == 2
    assert any(observation.tool_id == "nmap_service_scan" for observation in state.observations)
    assert any(observation.tool_id == "gobuster_content_discovery" for observation in state.observations)


def test_orchestrator_rehydrates_detached_tool_calls_into_assistant_message(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = DetachedToolCallsProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    planner_calls = [call for call in provider.calls if call.get("tools") is not None]
    assert len(planner_calls) == 2
    assert any(observation.tool_id == "nmap_service_scan" for observation in state.observations)
    second_messages = planner_calls[1]["messages"]
    assistant_messages = [message for message in second_messages if message.get("role") == "assistant"]
    assert any(message.get("tool_calls") for message in assistant_messages)
    _assert_last_assistant_tool_calls_are_answered(second_messages)


def test_orchestrator_skips_unexecuted_tool_call_ids_after_control_tool_call(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = ControlPlusToolCallProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    planner_calls = [call for call in provider.calls if call.get("tools") is not None]
    assert len(planner_calls) == 2
    assert state.phase in {"service_enumeration", "report"}
    transcript = orchestrator.session.load_transcript()
    assert any(entry["event_type"] == "tool_call_skipped" for entry in transcript)


def test_default_orchestrator_uses_llm_first_tool_call(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert provider.calls, "LLM provider should be called before any default scan"
    assert state.intent.planner == "deepseek"
    assert [observation.tool_id for observation in state.observations] == ["nmap_service_scan"]
    assert state.observations[0].status == "dry_run"
    assert state.llm_turn_count == 2
    assert state.step_index >= 1
    assert state.tool_exec_count >= 1
    assert (orchestrator.store.run_dir / "run-state.json").exists()
    timeline = orchestrator.store.timeline_path.read_text(encoding="utf-8")
    assert "LLM selected initial service scan" in timeline
    assert state.last_control_action == "continue"
    assert state.last_control_reason == "Need more evidence"
    session_path = orchestrator.store.run_dir / "session" / "session.json"
    transcript_path = orchestrator.store.run_dir / "session" / "transcript.jsonl"
    checkpoint_path = orchestrator.store.run_dir / "session" / "checkpoints" / "latest.json"
    assert session_path.exists()
    assert transcript_path.exists()
    assert checkpoint_path.exists()
    transcript = transcript_path.read_text(encoding="utf-8")
    assert "session_start" in transcript
    assert "tool_feedback" in transcript
    assert "checkpoint" in transcript


def test_dynamic_tool_call_expands_to_registered_tool_observation(tmp_path: Path) -> None:
    class DynamicToolCallProvider(FakeProvider):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.2,
            tool_choice: str = "auto",
        ) -> FakeLLMResult:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
            if len(self.calls) == 1:
                return FakeLLMResult(
                    raw={},
                    message={
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_dynamic",
                                "type": "function",
                                "function": {
                                    "name": "tool_call",
                                    "arguments": json.dumps(
                                        {
                                            "tool_id": "nmap_service_scan",
                                            "arguments": {"target": "192.168.78.130", "ports": ["80"]},
                                            "reason": "run a registered tool through dynamic MCP",
                                        }
                                    ),
                                },
                            }
                        ],
                    },
                    tool_calls=(
                        {
                            "id": "call_dynamic",
                            "type": "function",
                            "function": {
                                "name": "tool_call",
                                "arguments": json.dumps(
                                    {
                                        "tool_id": "nmap_service_scan",
                                        "arguments": {"target": "192.168.78.130", "ports": ["80"]},
                                        "reason": "run a registered tool through dynamic MCP",
                                    }
                                ),
                            },
                        },
                    ),
                )
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"done"}', "tool_calls": []},
                tool_calls=(),
            )

    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = DynamicToolCallProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert [observation.tool_id for observation in state.observations] == ["nmap_service_scan"]
    assert state.observations[0].status == "dry_run"
    transcript = orchestrator.session.load_transcript()
    assert any(entry["event_type"] == "mcp_dynamic_tool_call_expanded" for entry in transcript)


def test_dynamic_tool_call_accepts_name_and_json_argument_string(tmp_path: Path) -> None:
    class VariantDynamicToolCallProvider(FakeProvider):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.2,
            tool_choice: str = "auto",
        ) -> FakeLLMResult:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
            if len(self.calls) == 1:
                return FakeLLMResult(
                    raw={},
                    message={
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_dynamic_variant",
                                "type": "function",
                                "function": {
                                    "name": "tool_call",
                                    "arguments": json.dumps(
                                        {
                                            "name": "nmap_service_scan",
                                            "args": '{"target":"192.168.78.130","ports":["80"]}',
                                            "reason": "variant wrapper shape",
                                        }
                                    ),
                                },
                            }
                        ],
                    },
                    tool_calls=(
                        {
                            "id": "call_dynamic_variant",
                            "type": "function",
                            "function": {
                                "name": "tool_call",
                                "arguments": json.dumps(
                                    {
                                        "name": "nmap_service_scan",
                                        "args": '{"target":"192.168.78.130","ports":["80"]}',
                                        "reason": "variant wrapper shape",
                                    }
                                ),
                            },
                        },
                    ),
                )
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"done"}', "tool_calls": []},
                tool_calls=(),
            )

    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=VariantDynamicToolCallProvider(),
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert [observation.tool_id for observation in state.observations] == ["nmap_service_scan"]


def test_dynamic_tool_call_repairs_shell_regex_backslash_arguments(tmp_path: Path) -> None:
    class ShellRegexProvider(FakeProvider):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.2,
            tool_choice: str = "auto",
        ) -> FakeLLMResult:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
            if len(self.calls) == 1:
                raw_arguments = (
                    '{"arguments": {"command":"ip -4 addr show | grep -oP \'inet \\K[0-9.]+\' | '
                    'grep -v 127.0.0.1","session_id":"kali-info"}, '
                    '"reason": "Need Kali IP for callback listener.", "tool_id": "kali_bash_exec"}'
                )
                return FakeLLMResult(
                    raw={},
                    message={
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_shell_regex",
                                "type": "function",
                                "function": {"name": "tool_call", "arguments": raw_arguments},
                            }
                        ],
                    },
                    tool_calls=(
                        {
                            "id": "call_shell_regex",
                            "type": "function",
                            "function": {"name": "tool_call", "arguments": raw_arguments},
                        },
                    ),
                )
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"done"}', "tool_calls": []},
                tool_calls=(),
            )

    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = ShellRegexProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert [observation.tool_id for observation in state.observations] == ["kali_bash_exec"]
    assert state.observations[0].status == "dry_run"
    assert "\\K[0-9.]+" in state.observations[0].request_arguments["command"]


def test_unknown_context_concept_tool_call_returns_feedback_without_abort(tmp_path: Path) -> None:
    class UnknownConceptProvider(FakeProvider):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.2,
            tool_choice: str = "auto",
        ) -> FakeLLMResult:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
            if len(self.calls) == 1:
                return FakeLLMResult(
                    raw={},
                    message={
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_context_name",
                                "type": "function",
                                "function": {
                                    "name": "attack_path_manager",
                                    "arguments": json.dumps({"reason": "inspect active paths"}),
                                },
                            }
                        ],
                    },
                    tool_calls=(
                        {
                            "id": "call_context_name",
                            "type": "function",
                            "function": {
                                "name": "attack_path_manager",
                                "arguments": json.dumps({"reason": "inspect active paths"}),
                            },
                        },
                    ),
                )
            return FakeLLMResult(
                raw={},
                message={"role": "assistant", "content": '{"action":"report","reason":"recovered"}', "tool_calls": []},
                tool_calls=(),
            )

    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = UnknownConceptProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert len(provider.calls) == 2
    assert [observation.tool_id for observation in state.observations] == ["attack_path_manager"]
    assert state.observations[0].status == "invalid_arguments"
    finding = state.observations[0].parsed_findings[0]
    assert finding["type"] == "unknown_tool_call"
    assert finding["conceptual_context_id"] is True
    assert "not a callable tool" in finding["error"]
    tool_messages = [
        message for message in provider.calls[1]["messages"]
        if message.get("role") == "tool" and message.get("tool_call_id") == "call_context_name"
    ]
    assert tool_messages
    assert "unknown_tool_call" in tool_messages[0]["content"]


def test_dynamic_tool_call_unknown_nested_tool_returns_feedback_without_abort(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )

    output = orchestrator._execute_tool(
        None,
        orchestrator._scope_for_intent(RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130")),
        "tool_call",
        {
            "tool_id": "attack_path_manager",
            "arguments": {},
            "reason": "inspect active paths",
        },
    )

    assert output.tool_id == "attack_path_manager"
    assert output.status == "invalid_arguments"
    assert output.parsed_findings[0]["type"] == "unknown_tool_call"
    assert output.parsed_findings[0]["conceptual_context_id"] is True


def test_tool_channel_exception_returns_feedback_without_abort(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    intent = RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130")
    scope = orchestrator._scope_for_intent(intent)

    class ExplodingMCPClient:
        def __init__(self) -> None:
            self.scope = scope

        def call_tool(self, **_: Any) -> Any:
            raise RuntimeError("simulated stdio MCP channel failure")

    orchestrator.mcp_client = ExplodingMCPClient()

    output = orchestrator._execute_tool(
        None,
        scope,
        "nmap_service_scan",
        {"target": "192.168.78.130", "ports": ["80"], "reason": "scan"},
    )

    assert output.tool_id == "nmap_service_scan"
    assert output.status == "failed"
    assert output.parsed_findings[0]["type"] == "tool_execution_exception"
    assert output.parsed_findings[0]["exception_type"] == "RuntimeError"
    assert "simulated stdio MCP channel failure" in output.stderr
    transcript = orchestrator.session.load_transcript()
    assert any(entry["event_type"] == "tool_execution_exception" for entry in transcript)


def test_rce_phase_report_artifact_is_not_statically_deferred_until_l4_control(tmp_path: Path) -> None:
    class PrematureReportProvider(FakeProvider):
        def chat(
            self,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            temperature: float = 0.2,
            tool_choice: str = "auto",
        ) -> FakeLLMResult:
            self.calls.append({"messages": messages, "tools": tools, "tool_choice": tool_choice})
            return FakeLLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_report",
                            "type": "function",
                            "function": {
                                "name": "tool_call",
                                "arguments": json.dumps(
                                    {
                                        "tool_id": "local_file_write_artifact",
                                        "arguments": {"path": "report.md", "content": "premature"},
                                        "reason": "write report too early",
                                    }
                                ),
                            },
                        }
                    ],
                },
                tool_calls=(
                    {
                        "id": "call_report",
                        "type": "function",
                        "function": {
                            "name": "tool_call",
                            "arguments": json.dumps(
                                {
                                    "tool_id": "local_file_write_artifact",
                                    "arguments": {"path": "report.md", "content": "premature"},
                                    "reason": "write report too early",
                                }
                            ),
                        },
                    },
                ),
            )

    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": "local_file_write_artifact",
            "arguments": {"path": "report.md", "content": "premature"},
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "premature_report_artifact_deferred" for item in output.parsed_findings)
    assert not (orchestrator.store.run_dir / "artifacts" / "report.md").exists()


@pytest.mark.parametrize(
    "artifact_path",
    [
        "assessment_summary.md",
        "evidence_summary.md",
        "artifacts/final_report.md",
        "control-assessment.txt",
    ],
)
def test_report_artifact_paths_are_not_statically_deferred(tmp_path: Path, artifact_path: str) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": "local_file_write_artifact",
            "arguments": {"path": artifact_path, "content": "premature success claim"},
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "premature_report_artifact_deferred" for item in output.parsed_findings)


def test_shell_report_write_is_not_statically_deferred(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "kali_bash_exec",
        {"command": "cat > evidence_summary.txt <<'EOF'\nL5: service stopped\nEOF"},
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "premature_report_artifact_deferred" for item in output.parsed_findings)


def test_budget_guard_defers_low_priority_action_after_positive_l3(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    setattr(state, "_remaining_steps_current_turn", 4)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "gobuster_content_discovery",
        {"url": "http://192.168.78.130/", "wordlist": "/tmp/words.txt"},
    )

    assert output.status == "deferred"
    assert output.parsed_findings[0]["type"] == "control_budget_guard_deferred"
    assert output.parsed_findings[0]["missing_level"] == "L4_control"


def test_active_control_proof_attempt_does_not_statically_defer_unrelated_enumeration(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="control-proof-test",
            target="192.168.78.130",
            service="tcp:61616",
            module="exploit/multi/misc/example",
            status="active",
            required_next_steps=["Inspect session list", "Read target-readable proof file", "Inspect callback log"],
        )
    )

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": "searchsploit_lookup",
            "arguments": {"query": "unrelated web enum"},
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "control_proof_attempt_deferred" for item in output.parsed_findings)


def test_primary_proof_loop_required_after_validated_exploit_no_session_defers_broad_pivots(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_paths.append(
        AttackPathRecord(
            id="exploit_framework:test",
            family="exploit_framework",
            target="192.168.78.130",
            service="tcp:61616",
            status="exhausted",
            attempts=3,
            no_progress_attempts=3,
            last_tool_id="metasploit_exploit",
            failure_reasons=["no_session", "callback_or_listener_failed"],
            candidate_next_paths=["llm_built_poc_artifact", "listener_trigger_observer_loop"],
            last_updated_step=8,
        )
    )
    setattr(state, "_remaining_steps_current_turn", 20)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": "gobuster_content_discovery",
            "arguments": {"url": "http://192.168.78.130/", "wordlist": "/tmp/words.txt"},
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "primary_proof_loop_required" for item in output.parsed_findings)


def test_orchestrator_latest_proof_loop_observation_keeps_highest_stage() -> None:
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.observations.extend(
        [
            ToolObservation(
                tool_id="kali_bash_status",
                status="success",
                summary="class fetched",
                parsed_findings=[
                    {
                        "type": "proof_loop_observation",
                        "status": "blocked",
                        "stage_flags": {"payload_fetch_seen": True},
                        "failure_reasons": ["payload_fetch_without_command_callback"],
                        "required_next_steps": ["replace payload with target callback"],
                    }
                ],
            ),
            ToolObservation(
                tool_id="python_probe_runner",
                status="success",
                summary="listener ready but no incoming connections",
                parsed_findings=[
                    {
                        "type": "proof_loop_observation",
                        "status": "blocked",
                        "stage_flags": {"listener_ready": True, "trigger_sent": True},
                        "failure_reasons": ["no_payload_fetch_or_callback"],
                        "required_next_steps": ["retry selected sink"],
                    }
                ],
            ),
        ]
    )

    latest = _orchestrator_latest_proof_loop_observation(state)

    assert latest["status"] == "payload_fetch_seen"
    assert latest["latest_status"] == "blocked"
    assert latest["stage_flags"]["payload_fetch_seen"] is True
    assert latest["stage_flags"]["listener_ready"] is True
    assert "payload_fetch_without_command_callback" in latest["failure_reasons"]


@pytest.mark.parametrize(
    ("tool_id", "arguments"),
    [
        ("local_file_write_artifact", {"path": "poc/proof.py", "content": "print('proof')"}),
        ("python_probe_runner", {"script_ref": "poc/proof.py", "argv": ["192.168.78.130"]}),
        (
            "local_file_read",
            {"path": "/usr/share/metasploit-framework/modules/exploits/example.rb", "reason": "inspect module source"},
        ),
        ("kali_bash_exec", {"command": "python3 artifacts/runs/run/artifacts/poc/proof.py --proof"}),
        ("kali_bash_status", {"session_id": "proof-listener"}),
        ("metasploit_session_list", {}),
        (
            "metasploit_exploit",
            {
                "module": "exploit/multi/misc/example",
                "target": "192.168.78.130",
                "payload": "cmd/windows/generic",
                "options": {"CMD": "whoami"},
            },
        ),
        (
            "curl_http_probe",
            {
                "url": "http://192.168.78.130/proof",
                "headers": {"X-Lab-Input": "proof"},
            },
        ),
        (
            "metasploit_module_run",
            {
                "module": "exploit/multi/misc/example",
                "target": "192.168.78.130",
                "payload": "cmd/windows/generic",
                "options": {"CMD": "whoami"},
            },
        ),
    ],
)
def test_primary_proof_loop_allows_generic_proof_actions_after_no_session(
    tmp_path: Path, tool_id: str, arguments: dict[str, Any]
) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_paths.append(
        AttackPathRecord(
            id="exploit_framework:test",
            family="exploit_framework",
            target="192.168.78.130",
            service="tcp:61616",
            status="exhausted",
            attempts=3,
            no_progress_attempts=3,
            last_tool_id="metasploit_exploit",
            failure_reasons=["no_session", "callback_or_listener_failed"],
            candidate_next_paths=["llm_built_poc_artifact", "listener_trigger_observer_loop"],
            last_updated_step=8,
        )
    )
    setattr(state, "_remaining_steps_current_turn", 20)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": tool_id,
            "arguments": arguments,
        },
    )

    assert not any(item.get("type") == "primary_proof_loop_required" for item in output.parsed_findings)
    assert output.status != "deferred"


def test_primary_proof_loop_uses_latest_generic_stage_feedback(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_paths.append(
        AttackPathRecord(
            id="proof_loop:test",
            family="proof_loop",
            target="192.168.78.130",
            service="tcp:61616",
            status="active",
            attempts=1,
            last_tool_id="python_probe_runner",
            failure_reasons=["no_payload_fetch_or_callback"],
            candidate_next_paths=["debug_trigger_and_payload_url"],
            last_updated_step=12,
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="python_probe_runner",
            status="success",
            parsed_findings=[
                {
                    "type": "proof_loop_observation",
                    "status": "blocked",
                    "stage_flags": {"listener_ready": True, "trigger_sent": True},
                    "failure_reasons": ["no_payload_fetch_or_callback"],
                    "required_next_steps": ["Debug trigger packet and payload URL before pivoting."],
                }
            ],
        )
    )
    setattr(state, "_remaining_steps_current_turn", 20)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": "credential_candidate_query",
            "arguments": {"target": "192.168.78.130", "service": "smb"},
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "primary_proof_loop_required" for item in output.parsed_findings)


@pytest.mark.parametrize(
    ("tool_id", "arguments"),
    [
        ("local_file_write_artifact", {"path": "proof/fix.py", "content": "print('fixed')"}),
        ("local_file_read", {"path": "artifacts/runs/run/artifacts/proof/fix.py"}),
        ("python_probe_runner", {"script_ref": "proof/fix.py", "argv": ["192.168.78.130"]}),
        ("kali_bash_exec", {"command": "python3 artifacts/proof/fix.py --debug-trigger"}),
        ("kali_bash_status", {"session_id": "proof", "job_id": "job-1"}),
        ("tool_detail", {"tool_id": "python_probe_runner"}),
        ("resource_read", {"uri": "netsec://current-context"}),
    ],
)
def test_primary_proof_loop_allows_stage_repair_tools(tmp_path: Path, tool_id: str, arguments: dict[str, Any]) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.attack_paths.append(
        AttackPathRecord(
            id="proof_loop:test",
            family="proof_loop",
            target="192.168.78.130",
            service="tcp:61616",
            status="active",
            attempts=1,
            last_tool_id="python_probe_runner",
            failure_reasons=["no_payload_fetch_or_callback"],
            last_updated_step=12,
        )
    )
    setattr(state, "_remaining_steps_current_turn", 20)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": tool_id,
            "arguments": arguments,
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "primary_proof_loop_required" for item in output.parsed_findings)


@pytest.mark.parametrize(
    ("tool_id", "arguments"),
    [
        (
            "python_probe_runner",
            {
                "script_ref": "artifacts/runs/run/scripts/proof_writer.py",
                "argv": ["192.168.78.130", "61616", "whoami"],
            },
        ),
        (
            "local_file_write_artifact",
            {
                "path": "scripts/proof_writer.py",
                "content": "print('proof helper')",
            },
        ),
        (
            "local_file_read",
            {
                "path": "artifacts/runs/run/scripts/proof_writer.py",
            },
        ),
        (
            "metasploit_console_rpc",
            {
                "commands": "sessions -l\nworkspace\n",
            },
        ),
        (
            "tool_inventory_query",
            {
                "query": "registered tools for command proof and PoC execution",
            },
        ),
    ],
)
def test_active_control_proof_attempt_allows_proof_followups_and_alternate_paths(
    tmp_path: Path, tool_id: str, arguments: dict[str, Any]
) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="control-proof-test",
            target="192.168.78.130",
            service="tcp:61616",
            module="exploit/multi/misc/example",
            status="active",
            required_next_steps=["Inspect session list", "Read target-readable proof file", "Inspect callback log"],
        )
    )

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": tool_id,
            "arguments": arguments,
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "control_proof_attempt_deferred" for item in output.parsed_findings)


@pytest.mark.parametrize(
    ("tool_id", "arguments"),
    [
        ("credential_candidate_query", {"target": "192.168.78.130", "service": "smb"}),
        (
            "smbclient_enum",
            {
                "target": "192.168.78.130",
                "auth_mode": "configured_credential",
                "username": "admin",
                "password_ref": "admin",
            },
        ),
        ("xfreerdp_connect_check", {"target": "192.168.78.130", "username": "admin", "password_ref": "admin"}),
    ],
)
def test_active_control_proof_attempt_does_not_statically_defer_credential_drift(
    tmp_path: Path, tool_id: str, arguments: dict[str, Any]
) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="control-proof-test",
            target="192.168.78.130",
            service="tcp:61616",
            module="exploit/multi/misc/example",
            status="active",
            required_next_steps=["Inspect session list", "Read target-readable proof file", "Inspect callback log"],
        )
    )

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": tool_id,
            "arguments": arguments,
        },
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "control_proof_attempt_deferred" for item in output.parsed_findings)


def test_active_control_proof_attempt_stale_attempt_does_not_static_block_alternate_actions(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    state.step_index = 40
    state.control_proof_attempts.append(
        ControlProofAttempt(
            id="control-proof-stale",
            target="192.168.78.130",
            service="tcp:61616",
            module="exploit/multi/misc/example",
            status="active",
            created_step=1,
            updated_step=1,
            required_next_steps=["Inspect session list", "Read target-readable proof file", "Inspect callback log"],
        )
    )

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "tool_call",
        {
            "tool_id": "searchsploit_lookup",
            "arguments": {"query": "alternate path after stale proof"},
        },
    )

    assert output.status != "deferred"
    assert state.control_proof_attempts[0].status == "active"
    assert not state.control_proof_attempts[0].failure_reason


def test_budget_guard_allows_l4_proof_observation_inside_reserved_budget(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    setattr(state, "_remaining_steps_current_turn", 4)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "curl_http_probe",
        {"url": "http://192.168.78.130/proof_whoami.txt", "reason": "read proof file for L4 control"},
    )

    assert output.status == "dry_run"
    assert output.tool_id == "curl_http_probe"
    assert not output.parsed_findings or output.parsed_findings[0].get("type") != "control_budget_guard_deferred"


def test_budget_guard_allows_session_and_listener_state_checks_inside_reserved_budget(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    setattr(state, "_remaining_steps_current_turn", 4)

    listener = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "kali_bash_status",
        {"session_id": "proof-listener", "job_id": "srv-1"},
    )
    sessions = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "metasploit_session_list",
        {},
    )

    assert listener.status == "dry_run"
    assert sessions.status == "dry_run"


def test_budget_guard_allows_listener_log_read_inside_reserved_budget(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True
    setattr(state, "_remaining_steps_current_turn", 4)

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "local_file_read",
        {
            "path": "artifacts/runs/run/shell-jobs/kali_httpd-123.log",
            "reason": "Read listener proof callback log after exploit trigger",
        },
    )

    assert output.status == "dry_run"
    assert output.tool_id == "local_file_read"
    assert not any(item.get("type") == "control_budget_guard_deferred" for item in output.parsed_findings)


def test_control_noop_shell_is_not_statically_deferred_after_l3(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
    )
    state.summary.l3_validation = True

    output = orchestrator._execute_tool(
        state,
        orchestrator._scope_for_intent(state.intent),
        "kali_bash_exec",
        {"command": "echo 'turn 62 - waiting for budget exhaustion'"},
    )

    assert output.status != "deferred"
    assert not any(item.get("type") == "control_noop_deferred" for item in output.parsed_findings)


def test_dynamic_tool_call_error_guides_artifact_for_multiline_code(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )

    output = orchestrator._execute_tool(
        None,
        orchestrator._scope_for_intent(RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130")),
        "tool_call",
        {
            "tool_id": "kali_bash_exec",
            "arguments": '{"command":"python3 -c "import socket\\nprint(1)""}',
        },
    )

    assert output.status == "invalid_arguments"
    assert output.parsed_findings[0]["type"] == "tool_call_argument_repair_needed"
    assert output.parsed_findings[0]["failure_class"] == "invalid_dynamic_tool_call_json"
    assert "common_causes" in output.parsed_findings[0]
    assert "local_file_write_artifact" in output.summary or "local_file_write_artifact" in output.stderr
    assert "multiline" in output.stderr.lower()


def test_orchestrator_treats_control_tool_call_as_control_gate(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = ControlToolCallProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert state.last_control_action == "request_human_gate"
    assert state.gates
    assert state.gates[0].tool_id == "metasploit_check"
    assert state.gates[0].confirmed is False
    assert not state.observations
    timeline = orchestrator.store.timeline_path.read_text(encoding="utf-8")
    assert "llm_control_tool_call" in timeline
    assert "Unknown tool_id" not in timeline


def test_llm_connection_reset_is_retried_and_recorded(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr("agent.core.orchestrator.time.sleep", lambda _: None)
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FlakyConnectionProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)
    timeline = orchestrator.store.timeline_path.read_text(encoding="utf-8")

    assert state.llm_turn_count == 1
    assert len(provider.calls) >= 2
    assert "llm_api_retry" in timeline
    assert any(event["event_type"] == "llm_api_retry" for event in orchestrator.session.load_transcript())


def test_llm_http_503_is_retried_and_recorded(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr("agent.core.orchestrator.time.sleep", lambda _: None)
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FlakyHTTP503Provider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    orchestrator.run(target="192.168.78.130", max_steps=1)
    transcript = orchestrator.session.load_transcript()

    assert len(provider.calls) >= 2
    assert any(event["event_type"] == "llm_api_retry" and event["payload"]["category"] == "http_503" for event in transcript)


def test_llm_temporary_dns_failure_is_retried_and_recorded(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr("agent.core.orchestrator.time.sleep", lambda _: None)
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FlakyDNSProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    orchestrator.run(target="192.168.78.130", max_steps=1)
    transcript = orchestrator.session.load_transcript()

    assert len(provider.calls) >= 2
    assert any(event["event_type"] == "llm_api_retry" and event["payload"]["category"] == "urlopen_transient" for event in transcript)


def test_orchestrator_routes_request_human_gate_tool_call_through_control_path(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = GateFallbackProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert state.last_control_action == "request_human_gate"
    assert state.gates
    assert state.gates[0].tool_id == "metasploit_check"
    timeline = orchestrator.store.timeline_path.read_text(encoding="utf-8")
    assert "llm_control_tool_call" in timeline
    assert "Unknown tool_id" not in timeline


def test_orchestrator_recovers_control_action_from_json_function_name(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: full_lab
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = ControlActionNameProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    timeline = orchestrator.store.timeline_path.read_text(encoding="utf-8")
    assert state.last_control_action == "report"
    assert "Unknown tool_id" not in timeline
    assert "llm_control_tool_call_recovered" in timeline or "llm_control_tool_call" in timeline


def test_control_gate_tool_call_uses_interactive_confirmation_callback(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: rce_confirm
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    gates: list[dict[str, object]] = []

    def confirm(payload: dict[str, object]) -> bool:
        gates.append(payload)
        return True

    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        confirmed=False,
        planner="deepseek",
        provider=ControlToolCallProvider(),
        confirmation_callback=confirm,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert gates
    assert gates[0]["tool_id"] == "metasploit_check"
    assert gates[0]["via"] == "control"
    assert state.gates
    assert any(gate.confirmed for gate in state.gates)
    transcript = "\n".join(json.dumps(item, ensure_ascii=False) for item in orchestrator.session.load_transcript())
    assert "human_gate_confirmed" in transcript


def test_orchestrator_persists_context_snapshot_during_run(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    session = orchestrator.session
    context = session.load_context_snapshot()
    assert context is not None
    assert context["run_id"] == state.run_id
    assert context["decision_context"]["kind"] == "three_layer_runtime_context_v1"
    assert session.load_session_index()["latest_context_phase"] in {"initialized", "port_discovery", "report"}


def test_orchestrator_auto_skill_recommendations_are_persisted(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
  auto_skill_search: true
  max_auto_skills: 2
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    skills_root = tmp_path / "skills" / "activemq-safe-recon"
    skills_root.mkdir(parents=True)
    (skills_root / "skill.json").write_text(
        """
{
  "name": "activemq-safe-recon",
  "mode": "safe_recon",
  "planner": "deepseek",
  "source_run_id": "prior-run",
  "success_levels": {"l1_discovery": true},
  "tool_sequence": [{"tool_id": "nmap_service_scan"}],
  "requires": {},
  "safety": []
}
""",
        encoding="utf-8",
    )
    (skills_root / "SKILL.md").write_text("# ActiveMQ Safe Recon\n\nUse service enumeration first.\n", encoding="utf-8")
    provider = FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)
    replay = orchestrator.session.build_replay_summary(limit=10)

    assert state.recommended_skills
    assert state.recommended_skills[0]["name"] == "activemq-safe-recon"
    assert replay["skills"]["recommendation_count"] >= 1
    assert replay["skills"]["latest_recommendation"]["top_skill"] == "activemq-safe-recon"


def test_heuristic_planner_remains_explicit_fallback(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="heuristic",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert provider.calls == []
    assert state.intent.planner == "heuristic"
    assert state.observations[0].tool_id == "nmap_service_scan"


def test_orchestrator_resume_continues_existing_run_from_checkpoint(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    first_provider = FakeProvider()
    first = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=first_provider,
    )
    first_state = first.run(target="192.168.78.130", max_steps=1)

    second_provider = FakeProvider()
    resumed = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=second_provider,
        run_id=first.store.run_id,
    )
    resumed_state = resumed.resume(max_steps=1)

    assert resumed.store.run_id == first.store.run_id
    assert resumed_state.run_id == first_state.run_id
    assert resumed_state.llm_turn_count > first_state.llm_turn_count
    assert resumed_state.step_index > first_state.step_index
    assert second_provider.calls, "resume should continue through the model-driven loop"
    session_index = resumed.session.load_session_index()
    assert session_index["resume_ready"] is True
    transcript = resumed.session.load_transcript()
    assert any(entry["event_type"] == "resume" for entry in transcript)
    checkpoint = resumed.session.load_latest_checkpoint()
    assert checkpoint is not None
    assert checkpoint["total_llm_turn_count"] == resumed_state.llm_turn_count
    assert checkpoint["budget_turn_count"] <= resumed_state.step_budget
    assert checkpoint["budget_turn_count"] != resumed_state.llm_turn_count


def test_orchestrator_resume_from_non_latest_checkpoint_forks_new_run(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    first = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    first.run(target="192.168.78.130", max_steps=1)
    source_session = SessionStore.open_existing(first.store.run_dir, first.store.run_id)
    summaries = source_session.list_checkpoint_summaries()
    source_checkpoint = next(item for item in summaries if item["event"] == "target_selected")
    latest_before = source_session.load_latest_checkpoint()
    source_count_before = len(source_session.list_checkpoints())

    resumed = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        run_id=first.store.run_id,
    )
    resumed_state = resumed.resume(checkpoint=source_checkpoint["checkpoint_id"], max_steps=1)

    assert resumed.store.run_id != first.store.run_id
    assert resumed_state.run_id == resumed.store.run_id
    assert f"Forked resume from run {first.store.run_id}" in "\n".join(resumed_state.summary.notes)
    source_session_after = SessionStore.open_existing(first.store.run_dir, first.store.run_id)
    latest_after = source_session_after.load_latest_checkpoint()
    assert latest_before is not None
    assert latest_after is not None
    assert latest_after["checkpoint_id"] == latest_before["checkpoint_id"]
    assert len(source_session_after.list_checkpoints()) == source_count_before

    fork_index = resumed.session.load_session_index()
    assert fork_index["source_run_id"] == first.store.run_id
    assert fork_index["source_checkpoint_id"] == source_checkpoint["checkpoint_id"]
    fork_transcript = resumed.session.load_transcript()
    assert any(entry["event_type"] == "resume_fork" for entry in fork_transcript)
    assert any(
        entry["event_type"] == "checkpoint"
        and entry.get("payload", {}).get("event") == "resume_fork_started"
        for entry in fork_transcript
    )
    fork_latest = resumed.session.load_latest_checkpoint()
    assert fork_latest is not None
    assert fork_latest["run_id"] == resumed.store.run_id
    assert fork_latest["checkpoint_path"].startswith(str(resumed.store.run_dir))


def test_orchestrator_resume_can_override_mode_from_checkpoint(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    first = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    first.run(target="192.168.78.130", max_steps=1)

    from agent.core.models import RunConfig

    resumed = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        run_id=first.store.run_id,
        run_config=RunConfig(
            mode="full_lab",
            output_dir=tmp_path / "runs",
            require_human_gate_for=("rce", "crash"),
        ),
    )
    resumed_state = resumed.resume(max_steps=1)

    assert resumed_state.intent.mode == "full_lab"
    checkpoint = resumed.session.load_latest_checkpoint()
    assert checkpoint is not None
    assert checkpoint["run_state"]["intent"]["mode"] == "full_lab"
    transcript = "\n".join(str(item) for item in resumed.session.load_transcript())
    assert "resume_mode_override" in transcript


def test_orchestrator_runtime_tool_registration_updates_next_turn_tools(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    tools_path = tmp_path / "tools.yaml"
    tools_payload = yaml.safe_load(Path("configs/tools.example.yaml").read_text(encoding="utf-8"))
    tools_payload["tools"] = [
        item for item in tools_payload["tools"] if item.get("id") != "feroxbuster_content_discovery"
    ]
    tools_path.write_text(yaml.safe_dump(tools_payload, sort_keys=False, allow_unicode=True), encoding="utf-8")
    provider = RegistrationProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path=str(tools_path),
        execute=True,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=2)

    assert orchestrator.registry.has("feroxbuster_content_discovery")
    planner_tool_lists = [call["tools"] for call in provider.calls[1:] if call.get("tools")]
    assert any(
        item["function"]["name"] == "tool_call"
        for tools in planner_tool_lists
        for item in tools
    )
    later_runtime_deltas = []
    for call in provider.calls[1:]:
        messages = call.get("messages")
        if not isinstance(messages, list) or not messages:
            continue
        for message in messages:
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, str):
                continue
            try:
                payload = json.loads(content)
            except json.JSONDecodeError:
                continue
            if payload.get("kind") in {"agent_turn_delta_v1", "agent_state_delta_v1", "agent_run_bootstrap_v1"}:
                later_runtime_deltas.append(payload.get("runtime_delta", {}))
    assert later_runtime_deltas
    assert any(
        item.get("id") == "feroxbuster_content_discovery"
        for delta in later_runtime_deltas
        for item in delta.get("tool_policy", {}).get("tool_index_sample", [])
    )
    assert any(observation.tool_id == "tool_registration_enable" for observation in state.observations)
    checkpoint = orchestrator.session.load_latest_checkpoint()
    assert checkpoint is not None
    assert any(item["id"] == "feroxbuster_content_discovery" for item in checkpoint["tool_registry"])
    assert checkpoint["mcp_client"]["kind"] == "in_process_mcp_tool_client"


def test_orchestrator_main_loop_uses_mcp_tool_service(tmp_path: Path) -> None:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: safe_recon
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    provider = FakeProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )

    state = orchestrator.run(target="192.168.78.130", max_steps=1)

    assert state.observations
    assert provider.calls[0]["tools"]
    transcript = orchestrator.session.load_transcript()
    assert any(entry["event_type"] == "mcp_tools_list" for entry in transcript)
    assert any(entry["event_type"] == "mcp_tools_call" for entry in transcript)
    checkpoint = orchestrator.session.load_latest_checkpoint()
    assert checkpoint is not None
    assert checkpoint["mcp_client"]["kind"] == "in_process_mcp_tool_client"


def test_attack_surface_focus_guidance_does_not_block_control_tool(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="unknown"),
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="Jetty"),
        ]
    )

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )
    assert branch_message is not None

    feedback = orchestrator._attack_surface_focus_feedback(
        state,
        orchestrator.app_config.scope,
        tool_id="metasploit_check",
        arguments={"target": "192.168.78.130", "rport": 61616},
    )

    assert feedback is None
    assert state.attack_surface_selection_confirmed is True
    assert state.attack_surface_focus
    assert state.attack_surface_focus["cve"] == "CVE-2021-44228"


def test_attack_surface_focus_allows_log4j_http_metasploit_module(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="Jetty"),
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq"),
        ]
    )

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )
    assert branch_message is not None

    for tool_id, arguments in (
        (
            "metasploit_module_run",
            {
                "module": "exploit/multi/http/log4shell_header_injection",
                "options": {"RHOSTS": "192.168.78.130", "RPORT": 8080},
            },
        ),
        (
            "metasploit_exploit",
            {
                "module": "multi/http/log4shell_header_injection",
                "target": "192.168.78.130",
                "rport": 8080,
            },
        ),
    ):
        feedback = orchestrator._attack_surface_focus_feedback(
            state,
            orchestrator.app_config.scope,
            tool_id=tool_id,
            arguments=arguments,
        )

        assert feedback is None


def test_attack_surface_focus_allows_neutral_schema_lookup(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)

    feedback = orchestrator._attack_surface_focus_feedback(
        state,
        orchestrator.app_config.scope,
        tool_id="tool_detail",
        arguments={"tool_id": "metasploit_check"},
    )

    assert feedback is None
    assert state.attack_surface_focus is None


def test_attack_surface_focus_can_be_selected_by_cli_query(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_focus="CVE-2021-44228",
    )
    state = _focus_test_state(orchestrator.store.run_id)

    feedback = orchestrator._attack_surface_focus_feedback(
        state,
        orchestrator.app_config.scope,
        tool_id="metasploit_check",
        arguments={"target": "192.168.78.130", "rport": 61616},
    )

    assert feedback is None
    assert state.attack_surface_focus
    assert state.attack_surface_focus["selected_by"] == "cli_or_config"
    assert state.attack_surface_focus["selection_query"] == "CVE-2021-44228"


def test_attack_surface_runtime_branch_writes_checkpoint_and_llm_event(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    seen_events: list[tuple[str, dict[str, Any]]] = []
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        event_sink=lambda event_type, payload: seen_events.append((event_type, payload)),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="unknown"),
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="Jetty"),
        ]
    )

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_attack_surface_selected"
    assert payload["payload"]["selected_attack_surface"]["cve"] == "CVE-2021-44228"
    assert state.attack_surface_focus
    assert state.attack_surface_focus["selected_by"] == "operator"
    assert state.phase == "rce_confirmation"
    summaries = orchestrator.session.list_checkpoint_summaries()
    events = [item["event"] for item in summaries]
    assert "attack_surface_selection_branch" in events
    assert "attack_surface_focus_selected" in events
    assert events.index("attack_surface_selection_branch") < events.index("attack_surface_focus_selected")
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "attack_surface_selection_branch" in transcript_events
    assert "attack_surface_selection_required" in transcript_events
    assert "attack_surface_focus_selected" in transcript_events
    emitted = [event_type for event_type, _payload in seen_events]
    assert "attack_surface_selection_branch" in emitted
    assert "attack_surface_selection_required" in emitted
    assert "attack_surface_focus_selected" in emitted


def test_attack_surface_runtime_branch_confirms_single_l3_surface(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    seen_choices: list[list[dict[str, Any]]] = []
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: seen_choices.append(candidates) or "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "rce_confirmation"
    state.hypotheses = [item for item in state.hypotheses if item.cve == "CVE-2023-46604"]
    _mark_full_tcp_discovery(state)
    state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq"))

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=60,
        remaining_steps=49,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_attack_surface_selected"
    assert payload["payload"]["selected_attack_surface"]["cve"] == "CVE-2023-46604"
    assert seen_choices and len(seen_choices[0]) == 1
    assert state.attack_surface_selection_confirmed is True


def test_attack_surface_waiting_phase_alias_still_prompts_focus(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "2",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "attack_surface_confirmation_waiting"
    _mark_full_tcp_discovery(state)
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="JBoss"),
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq", product="ActiveMQ"),
        ]
    )

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=60,
        remaining_steps=49,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_attack_surface_selected"
    assert state.attack_surface_selection_confirmed is True
    assert state.attack_surface_focus


def test_control_tool_deferred_until_attack_surface_focus_selected(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "attack_surface_confirmation_waiting"
    _mark_full_tcp_discovery(state)

    output = orchestrator._execute_tool(
        state,
        orchestrator.app_config.scope,
        "metasploit_exploit",
        {
            "target": "192.168.78.130",
            "rport": 61616,
            "module": "exploit/multi/misc/apache_activemq_rce_cve_2023_46604",
        },
    )

    assert output.status == "deferred"
    assert output.parsed_findings[0]["type"] == "attack_surface_selection_required"
    assert state.attack_surface_focus is None


def test_attack_surface_runtime_branch_rejects_single_character_fuzzy_choice(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "n",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "rce_confirmation"
    state.hypotheses = [item for item in state.hypotheses if item.cve == "CVE-2023-46604"]
    _mark_full_tcp_discovery(state)
    state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq"))

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=60,
        remaining_steps=49,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_attack_surface_selection_declined"
    assert state.attack_surface_focus is None
    assert state.attack_surface_selection_confirmed is False


def test_attack_surface_runtime_branch_allows_meaningful_fuzzy_choice(tmp_path: Path) -> None:
    for choice in ("activemq", "61616", "CVE-2023-46604", "please choose activemq cve-2023-46604"):
        config = _write_focus_test_config(tmp_path, mode="full_lab")
        orchestrator = RunOrchestrator(
            config_path=str(config),
            tools_path="configs/tools.example.yaml",
            execute=False,
            planner="deepseek",
            provider=FakeProvider(),
            attack_surface_selector=lambda candidates, selected=choice: selected,
        )
        state = _focus_test_state(orchestrator.store.run_id)
        state.phase = "rce_confirmation"
        state.hypotheses = [item for item in state.hypotheses if item.cve == "CVE-2023-46604"]
        _mark_full_tcp_discovery(state)
        state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq"))

        branch_message = orchestrator._maybe_operator_decision_branch(
            state,
            orchestrator.app_config.scope,
            max_steps=60,
            remaining_steps=49,
        )

        assert branch_message is not None
        payload = json.loads(str(branch_message["content"]))
        assert payload["event"] == "operator_attack_surface_selected"
        assert payload["payload"]["selected_attack_surface"]["cve"] == "CVE-2023-46604"


def test_attack_surface_runtime_branch_normalizes_contaminated_number_choice(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="JBoss"),
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq"),
        ]
    )
    candidates = _attack_surface_branch_candidates(state)

    selected = _select_attack_surface_from_choice(candidates, "\x1b[200~2\x1b[201~\r\n")

    assert selected is not None
    assert selected["choice_index"] == 2


def test_mode_target_phase_stays_validation_until_attack_surface_focus_selected(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)
    state.phase = "service_enumeration"

    assert _mode_target_phase(state) == "validation"

    state.attack_surface_focus = {
        "id": "log4shell",
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True

    assert _mode_target_phase(state) == "rce_confirmation"


def test_attack_surface_runtime_branch_rejects_decline_words(tmp_path: Path) -> None:
    for choice in ("no", "skip", "q"):
        config = _write_focus_test_config(tmp_path, mode="full_lab")
        orchestrator = RunOrchestrator(
            config_path=str(config),
            tools_path="configs/tools.example.yaml",
            execute=False,
            planner="deepseek",
            provider=FakeProvider(),
            attack_surface_selector=lambda candidates, selected=choice: selected,
        )
        state = _focus_test_state(orchestrator.store.run_id)
        state.phase = "rce_confirmation"
        state.hypotheses = [item for item in state.hypotheses if item.cve == "CVE-2023-46604"]
        _mark_full_tcp_discovery(state)
        state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="apachemq"))

        branch_message = orchestrator._maybe_operator_decision_branch(
            state,
            orchestrator.app_config.scope,
            max_steps=60,
            remaining_steps=49,
        )

        assert branch_message is not None
        payload = json.loads(str(branch_message["content"]))
        assert payload["event"] == "operator_attack_surface_selection_declined"
        assert state.attack_surface_focus is None
        assert state.attack_surface_selection_confirmed is False


def test_attack_surface_branch_defers_until_broad_discovery(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    seen_events: list[tuple[str, dict[str, Any]]] = []
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        event_sink=lambda event_type, payload: seen_events.append((event_type, payload)),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "attack_surface_selection_deferred_for_discovery"
    assert "nmap_scan" in payload["payload"]["allowed_fast_path_tools"]
    assert any("rustscan_fast_ports" in item for item in payload["payload"]["required_next_steps"])
    assert state.attack_surface_focus is None
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "attack_surface_selection_deferred_for_discovery" in transcript_events
    emitted = [event_type for event_type, _payload in seen_events]
    assert "attack_surface_selection_required" not in emitted


def test_attack_surface_branch_menu_only_lists_strong_l3_surfaces(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = RunState(
        run_id=orchestrator.store.run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=80, state="open", service="http", product="Microsoft IIS"),
            ServiceFinding(host="192.168.78.130", port=5985, state="open", service="http", product="Microsoft HTTPAPI"),
            ServiceFinding(host="192.168.78.130", port=135, state="open", service="msrpc", product="Microsoft Windows RPC"),
        ]
    )
    state.attack_paths.append(
        AttackPathRecord(
            id="tool-path",
            family="proof_loop",
            target="192.168.78.130",
            service="kali_bash_exec",
            status="active",
        )
    )
    state.hypotheses.extend(
        [
            VulnerabilityHypothesis(
                id="mqtt-attempt",
                target="192.168.78.130",
                service="mqtt",
                title="MQTT anonymous access attempt",
                status="attempted",
                evidence=["mosquitto_sub missing locally"],
            ),
            VulnerabilityHypothesis(
                id="activemq-rce",
                target="192.168.78.130",
                service="tcp:61616",
                title="Apache ActiveMQ OpenWire RCE",
                cve="CVE-2023-46604",
                status="validated",
                evidence=["nuclei high severity CVE match"],
            ),
            VulnerabilityHypothesis(
                id="log4shell",
                target="192.168.78.130",
                service="tcp:8080",
                title="Apache Log4j2 JNDI RCE test application",
                cve="CVE-2021-44228",
                status="validated",
                evidence=["nuclei high severity CVE match"],
            ),
        ]
    )
    _mark_full_tcp_discovery(state)

    candidates = _attack_surface_branch_candidates(state)

    services = [str(item.get("service") or "") for item in candidates]
    assert services == ["tcp:8080", "tcp:61616"]
    assert "mqtt" not in services
    assert "tcp:80/http" not in services
    assert "kali_bash_exec" not in services
    assert all(str(item.get("evidence_level") or "") == "positive_or_confirmed" for item in candidates)


def test_attack_surface_branch_requires_structured_open_services_for_broad_discovery(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "attack_surface_selection_deferred_for_discovery"
    assert state.attack_surface_focus is None


def test_attack_surface_branch_defers_after_fast_scan_targeted_followup_only(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.hypotheses = [item for item in state.hypotheses if item.cve != "CVE-2021-44228"]
    state.services.append(ServiceFinding(host="192.168.78.130", port=61616, state="open", service="unknown"))
    state.services.append(ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http-proxy", source="rustscan_nmap_summary"))
    state.observations.extend(
        [
            ToolObservation(
                tool_id="rustscan_fast_ports",
                status="success",
                summary="Open 192.168.78.130:61616\nOpen 192.168.78.130:8080",
                request_arguments={"target": "192.168.78.130"},
            ),
            ToolObservation(
                tool_id="nmap_service_scan",
                status="success",
                summary="61616/tcp open unknown",
                request_arguments={"target": "192.168.78.130", "ports": [61616]},
            ),
        ]
    )

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "attack_surface_selection_deferred_for_discovery"
    coverage = payload["payload"]["coverage"]
    assert "per_open_port_service_fingerprint" in coverage["missing"]


def test_attack_surface_branch_requires_per_http_port_fingerprint(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        attack_surface_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _mark_full_tcp_discovery(state)
    state.observations = [
        observation
        for observation in state.observations
        if observation.tool_id != "curl_http_probe"
    ]
    state.services.extend(
        [
            ServiceFinding(host="192.168.78.130", port=61616, state="open", service="unknown"),
            ServiceFinding(host="192.168.78.130", port=8080, state="open", service="http", product="JBoss"),
        ]
    )

    branch_message = orchestrator._maybe_select_attack_surface_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=47,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "attack_surface_selection_deferred_for_discovery"
    gap = payload["payload"]["coverage"]["http_fingerprint_gap"]
    assert gap and gap[0]["port"] == 8080


def test_control_strategy_runtime_branch_writes_checkpoint_and_llm_event(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        control_strategy_selector=lambda candidates: "2",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.summary.command_primitive = True
    state.phase = "rce_confirmation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=40,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_control_strategy_selected"
    assert payload["payload"]["selected_control_strategy"]["id"] == "command_primitive_then_impact"
    assert state.operator_control_strategy
    assert state.operator_control_strategy["selected_by"] == "operator"
    summaries = orchestrator.session.list_checkpoint_summaries()
    events = [item["event"] for item in summaries]
    assert "control_strategy_selection_branch" in events
    assert "control_strategy_selected" in events
    assert events.index("control_strategy_selection_branch") < events.index("control_strategy_selected")
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "control_strategy_selection_branch" in transcript_events
    assert "control_strategy_selection_required" in transcript_events
    assert "control_strategy_selected" in transcript_events


def test_control_strategy_runtime_branch_failure_does_not_confirm(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")

    def fail_selector(_candidates: list[dict[str, Any]]) -> str:
        raise ValueError("operator input unavailable")

    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        control_strategy_selector=fail_selector,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.summary.command_primitive = True
    state.phase = "rce_confirmation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=40,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_control_strategy_selection_failed"
    assert state.operator_control_strategy is None
    assert state.operator_control_strategy_confirmed is False


def test_impact_goal_runtime_branch_writes_checkpoint_and_llm_event(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        impact_goal_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "command_primitive_then_impact",
        "label": "Command primitive then L5",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.phase = "impact_validation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_impact_goal_selected"
    assert payload["payload"]["selected_impact_goal"]["id"] == "stop_selected_service"
    assert state.operator_impact_goal
    assert state.operator_impact_goal["selected_by"] == "operator"
    summaries = orchestrator.session.list_checkpoint_summaries()
    events = [item["event"] for item in summaries]
    assert "impact_goal_selection_branch" in events
    assert "impact_goal_selected" in events
    assert events.index("impact_goal_selection_branch") < events.index("impact_goal_selected")
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "impact_goal_selection_branch" in transcript_events
    assert "impact_goal_selection_required" in transcript_events
    assert "impact_goal_selected" in transcript_events


def test_l4_command_branch_after_feedback_strategy_and_l4_control(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        l4_command_selector=lambda candidates: "whoami /all",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "feedback_session_first",
        "label": "Pursue feedback L4",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = True
    state.phase = "rce_confirmation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    selected = payload["payload"]["selected_l4_command"]
    assert payload["event"] == "operator_l4_command_selected"
    assert selected["id"] == "operator_l4_command"
    assert selected["command"] == "whoami /all"
    assert selected["output_feedback_required"] is True
    assert state.operator_l4_command
    assert state.operator_l4_command["selected_by"] == "operator"
    summaries = orchestrator.session.list_checkpoint_summaries()
    events = [item["event"] for item in summaries]
    assert "l4_command_selection_branch" in events
    assert "l4_command_selected" in events
    assert events.index("l4_command_selection_branch") < events.index("l4_command_selected")
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "l4_command_selection_branch" in transcript_events
    assert "l4_command_selection_required" in transcript_events
    assert "l4_command_selected" in transcript_events


def test_l4_command_branch_waits_for_l4_control_even_after_feedback_strategy(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        l4_command_selector=lambda candidates: "whoami",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "feedback_session_first",
        "label": "Pursue feedback L4",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = False
    state.phase = "impact_validation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is None
    assert state.operator_l4_command is None
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "l4_command_selection_branch" not in transcript_events


def test_direct_l5_direction_skips_l4_command_and_asks_impact_goal(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        l4_command_selector=lambda candidates: "whoami",
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "command_primitive_then_impact",
        "label": "Go directly to L5",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = True
    state.phase = "impact_validation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_impact_goal_selected"
    assert state.operator_l4_command is None
    assert state.operator_impact_goal
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "l4_command_selection_branch" not in transcript_events
    assert "impact_goal_selection_branch" in transcript_events


def test_parallel_direction_asks_l4_command_before_l5_when_l4_available(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        l4_command_selector=lambda candidates: "ipconfig",
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "parallel-l4-capability",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "The selected Log4j path already opened a feedback-capable session.",
                    "evidence": ["session command output is available from the target"],
                    "evidence_source": "test_flow_judge",
                    "target_side_evidence": True,
                }
            ]
        },
    )
    state.operator_control_strategy = {
        "id": "parallel_minimal_proof",
        "label": "L4 then L5",
    }
    state.operator_control_strategy_confirmed = True
    refresh_state_derived_fields(state)
    state.step_index = 10
    state.phase = "rce_confirmation"

    first_branch = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert first_branch is not None
    first_payload = json.loads(str(first_branch["content"]))
    assert first_payload["event"] == "operator_l4_command_selected"
    assert state.operator_l4_command
    assert state.operator_impact_goal is None

    second_branch = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=29,
    )

    assert second_branch is None
    assert state.operator_impact_goal is None

    state.step_index = 11
    apply_control_payload(
        state,
        {
            "evidence_judgements": [
                {
                    "id": "parallel-l4-command-output",
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "The operator-selected ipconfig command returned target-side output.",
                    "evidence": ["ipconfig output returned through the selected L4 channel"],
                    "evidence_source": "test_flow_judge",
                    "target_side_evidence": True,
                }
            ]
        },
    )

    third_branch = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=28,
    )

    assert third_branch is not None
    third_payload = json.loads(str(third_branch["content"]))
    assert third_payload["event"] == "operator_impact_goal_selected"
    assert state.operator_impact_goal
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert transcript_events.index("l4_command_selection_branch") < transcript_events.index("impact_goal_selection_branch")


def test_parallel_direction_does_not_ask_l5_before_l4_attempt_or_release(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        l4_command_selector=lambda candidates: "ipconfig",
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "parallel_minimal_proof",
        "label": "L4 then L5",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = False
    state.phase = "rce_confirmation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is None
    assert state.operator_l4_command is None
    assert state.operator_impact_goal is None
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "l4_command_selection_branch" not in transcript_events
    assert "impact_goal_selection_branch" not in transcript_events


def test_parallel_direction_flow_judge_release_allows_l5_after_l4_unavailable(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "parallel_minimal_proof",
        "label": "L4 then L5",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = False
    state.phase = "impact_validation"
    state.flow_judgements.append(
        FlowJudgement(
            id="flow-release-parallel-l5",
            decision_kind="observation_transition",
            decision="advance",
            status="supported",
            phase="impact_validation",
            next_phase="impact_validation",
            target="192.168.78.130",
            service="tcp:8080",
            cve="CVE-2021-44228",
            focus_alignment="on_focus",
            reason="The bounded L4-first attempt is unavailable; proceed to the operator-selected L5 impact objective.",
        )
    )

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    assert payload["event"] == "operator_impact_goal_selected"
    assert state.operator_impact_goal


def test_impact_goal_waits_for_post_primitive_direction_after_blind_primitive(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = False
    state.phase = "impact_validation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is None
    assert state.operator_impact_goal is None
    assert "impact_goal_selection_branch" not in [
        entry["event_type"] for entry in orchestrator.session.load_transcript()
    ]


def test_feedback_first_strategy_defers_l5_impact_goal_after_blind_primitive(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        impact_goal_selector=lambda candidates: "1",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "feedback_session_first",
        "label": "Pursue feedback L4",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = False
    state.phase = "impact_validation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is None
    assert state.operator_impact_goal is None


def test_custom_impact_goal_can_be_recorded_after_command_primitive(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.operator_control_strategy = {
        "id": "command_primitive_then_impact",
        "label": "Command primitive then L5",
    }
    state.operator_control_strategy_confirmed = True
    state.summary.command_primitive = True
    state.summary.l4_control = False
    state.phase = "impact_validation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is not None
    payload = json.loads(str(branch_message["content"]))
    selected = payload["payload"]["selected_impact_goal"]
    assert payload["event"] == "operator_impact_goal_selected"
    assert selected["id"] == "custom_operator_objective"
    assert selected["objective"] == "open calc.exe on target desktop"
    assert "visual" in selected["verification_hint"].lower()
    assert state.operator_impact_goal
    assert state.operator_impact_goal["selected_by"] == "operator"
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "impact_goal_selection_branch" in transcript_events
    assert "impact_goal_selected" in transcript_events


def test_custom_impact_goal_waits_for_command_primitive_or_l4(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
        impact_goal_selector=lambda candidates: "custom: open calc.exe on target desktop",
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.attack_surface_focus = {
        "service": "tcp:8080",
        "cve": "CVE-2021-44228",
        "title": "Apache Log4j2 JNDI RCE test application",
    }
    state.attack_surface_selection_confirmed = True
    state.summary.command_primitive = False
    state.summary.l4_control = False
    state.phase = "rce_confirmation"

    branch_message = orchestrator._maybe_operator_decision_branch(
        state,
        orchestrator.app_config.scope,
        max_steps=48,
        remaining_steps=30,
    )

    assert branch_message is None
    assert state.operator_impact_goal is None


def test_llm_findings_report_overwrites_fallback_at_final_report_stage(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FindingsReportProvider()
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "report"
    write_run_reports(orchestrator.store.run_dir, state)

    orchestrator._write_llm_findings_report(state)

    findings_report = (orchestrator.store.run_dir / "findings-report.md").read_text(encoding="utf-8")
    assert "CVE-2021-44228 Log4Shell candidate" in findings_report
    assert "Upgrade affected components" in findings_report
    assert provider.calls
    assert provider.calls[0]["tools"] is None
    prompt_payload = provider.calls[0]["messages"][1]["content"]
    assert "findings_report_input" in prompt_payload
    assert "CVE-2023-46604" in prompt_payload
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "llm_findings_report_written" in transcript_events
    assert "llm_findings_report_failed" not in transcript_events


def test_llm_findings_report_preserves_fallback_on_bad_output(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FindingsReportProvider(content="ok")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "report"
    write_run_reports(orchestrator.store.run_dir, state)
    before = (orchestrator.store.run_dir / "findings-report.md").read_text(encoding="utf-8")

    orchestrator._write_llm_findings_report(state)

    after = (orchestrator.store.run_dir / "findings-report.md").read_text(encoding="utf-8")
    assert after == before
    assert "Security Findings Report" in after
    assert "CVE-2021-44228" in after
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "llm_findings_report_failed" in transcript_events
    assert "llm_findings_report_written" not in transcript_events


def test_llm_findings_report_preserves_fallback_on_provider_error(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FindingsReportProvider(fail=True)
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "report"
    write_run_reports(orchestrator.store.run_dir, state)
    before = (orchestrator.store.run_dir / "findings-report.md").read_text(encoding="utf-8")

    orchestrator._write_llm_findings_report(state)

    after = (orchestrator.store.run_dir / "findings-report.md").read_text(encoding="utf-8")
    assert after == before
    transcript_events = [entry["event_type"] for entry in orchestrator.session.load_transcript()]
    assert "llm_findings_report_failed" in transcript_events


def _write_focus_test_config(tmp_path: Path, *, mode: str) -> Path:
    config = tmp_path / "lab.yaml"
    config.write_text(
        f"""
lab:
  name: test-lab
  manifest: lab/target-manifest.yaml
run:
  mode: {mode}
  output_dir: {tmp_path.as_posix()}/runs
  require_human_gate_for: [rce, crash]
scope:
  allowed_hosts: [192.168.78.130]
  denied_hosts: [192.168.78.2]
  allow_subnet_targets: false
  max_hosts_per_run: 1
llm:
  provider: deepseek_official
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY
""",
        encoding="utf-8",
    )
    return config


def _mark_full_tcp_discovery(state: RunState) -> None:
    state.observations.append(
        ToolObservation(
            tool_id="nmap_scan",
            status="success",
            summary="full tcp service discovery completed",
            request_arguments={"target": "192.168.78.130", "scan_profile": "full_tcp"},
        )
    )
    state.observations.append(
        ToolObservation(
            tool_id="curl_http_probe",
            status="success",
            summary="HTTP/1.1 200 OK\nServer: Jetty\nContent-Type: text/plain\n\nlog4shell lab ok",
            request_arguments={"url": "http://192.168.78.130:8080/"},
            parsed_findings=(
                {
                    "type": "http_response",
                    "host": "192.168.78.130",
                    "port": 8080,
                    "status": "HTTP/1.1 200 OK",
                    "headers": {"server": "Jetty", "content-type": "text/plain"},
                    "body_preview": "log4shell lab ok",
                },
            ),
        )
    )


def _focus_test_state(run_id: str) -> RunState:
    state = RunState(
        run_id=run_id,
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="validation",
    )
    state.summary.l1_discovery = True
    state.summary.l2_hypothesis = True
    state.summary.l3_validation = True
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="activemq-rce",
            target="192.168.78.130",
            service="tcp:61616",
            title="Apache ActiveMQ OpenWire RCE",
            cve="CVE-2023-46604",
            status="validated",
            evidence=["ActiveMQ 5.18.2 check returned vulnerable"],
        )
    )
    state.hypotheses.append(
        VulnerabilityHypothesis(
            id="log4shell",
            target="192.168.78.130",
            service="tcp:8080",
            title="Apache Log4j2 JNDI RCE test application",
            cve="CVE-2021-44228",
            status="validated",
            evidence=["Log4j 2.14.1 endpoint logs user-controlled headers"],
        )
    )
    return state


def _select_log4j_focus(state: RunState) -> None:
    state.phase = "rce_confirmation"
    state.attack_surface_focus = {
        "id": "log4shell",
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "title": "Apache Log4j2 JNDI RCE test application",
        "cve": "CVE-2021-44228",
        "status": "validated",
        "stage": "l3_attack_surface",
        "source": "hypothesis",
        "selected_by": "operator",
        "selection_query": "log4j",
    }
    state.attack_surface_selection_confirmed = True


def test_flow_judge_preflight_defers_only_when_subagent_says_defer(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FlowJudgeProvider(
        {
            "flow_judgements": [
                {
                    "decision_kind": "tool_preflight",
                    "decision": "defer",
                    "status": "blocked",
                    "phase": "rce_confirmation",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "focus_alignment": "off_focus",
                    "reason": "The proposed call targets a different service without a setup/readback reason.",
                    "required_next_step": "Use the selected Log4j 8080 focus or explain the cross-service proof relation.",
                }
            ]
        }
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _select_log4j_focus(state)
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=("192.168.78.2",))

    output = orchestrator._flow_judge_preflight(
        state,
        scope,
        tool_id="metasploit_exploit",
        arguments={"target": "192.168.78.130", "rport": 61616},
        candidate_defer=_flow_judge_preflight_candidate_defer(
            state,
            tool_id="metasploit_exploit",
            arguments={"target": "192.168.78.130", "rport": 61616},
        ),
    )

    assert output is not None
    assert output.status == "deferred"
    assert output.parsed_findings[0]["type"] == "flow_judge_deferred"
    assert state.flow_judgements[-1].decision == "defer"


def test_flow_judge_preflight_skips_focus_aligned_tool_calls(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FlowJudgeProvider(
        {
            "flow_judgements": [
                {
                    "decision_kind": "tool_preflight",
                    "decision": "defer",
                    "status": "blocked",
                    "phase": "rce_confirmation",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "focus_alignment": "off_focus",
                    "reason": "This should not be called for aligned tools.",
                }
            ]
        }
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _select_log4j_focus(state)
    scope = Scope(allowed_hosts=("192.168.78.130",), denied_hosts=("192.168.78.2",))
    arguments = {
        "target": "192.168.78.130",
        "module": "exploit/multi/http/log4shell_header_injection",
        "options": {"RHOSTS": "192.168.78.130", "RPORT": 8080},
    }
    candidate_defer = _flow_judge_preflight_candidate_defer(
        state,
        tool_id="metasploit_exploit",
        arguments=arguments,
    )

    output = orchestrator._flow_judge_preflight(
        state,
        scope,
        tool_id="metasploit_exploit",
        arguments=arguments,
        candidate_defer=candidate_defer,
    )

    assert candidate_defer is None
    assert output is None
    assert provider.calls == []


def test_tool_output_does_not_invoke_flow_judge_on_plain_feedback(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FlowJudgeProvider(
        {
            "flow_judgements": [
                {
                    "decision_kind": "observation_transition",
                    "decision": "advance",
                    "status": "supported",
                    "phase": "impact_validation",
                    "target": "192.168.78.130",
                    "level": "l5_impact",
                    "reason": "This should not be called for plain tool feedback.",
                }
            ]
        }
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _select_log4j_focus(state)
    state.phase = "impact_validation"
    output = ToolOutput(
        tool_id="kali_bash_status",
        command=("kali_bash_status",),
        status="success",
        returncode=0,
        stdout="still running",
        stderr="",
        started_at="",
        ended_at="",
        parsed_findings=(),
        summary="still running",
        request_arguments={"session_id": "log4j-ldap"},
    )

    enriched = orchestrator._maybe_analyze_tool_output(state, orchestrator.app_config.scope, output)

    assert enriched is output
    assert provider.calls == []


def test_flow_judge_analyzes_continue_payload_when_evidence_judgements_exist() -> None:
    provider = FlowJudgeProvider(
        {
            "evidence_judgements": [
                {
                    "level": "l4_control",
                    "status": "achieved",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "cve": "CVE-2021-44228",
                    "summary": "Meterpreter session returned target-side command output for the selected focus.",
                    "evidence": ["meterpreter session 1 returned whoami output from WIN-TARGET-01"],
                    "evidence_source": "metasploit_session",
                    "target_side_evidence": True,
                }
            ]
        }
    )
    analyst = FlowJudgeAnalyst(provider, enabled=True)
    state = RunState(
        run_id="run",
        intent=RunIntent(mode="full_lab", target_input_type="direct_target", target="192.168.78.130"),
        selected_target="192.168.78.130",
        phase="rce_confirmation",
        attack_surface_focus={"target": "192.168.78.130", "service": "tcp:8080", "cve": "CVE-2021-44228"},
        attack_surface_selection_confirmed=True,
    )

    analysis = analyst.analyze(
        state,
        Scope(("192.168.78.130",)),
        decision_kind="control_transition",
        control_payload={
            "action": "continue",
            "reason": "Latest output proves an active session.",
            "evidence_judgements": [
                {
                    "level": "l4_control",
                    "status": "achieved",
                    "summary": "model-supplied evidence should not be skipped",
                }
            ],
        },
    )

    assert provider.calls
    assert analysis.skipped_reason == ""
    assert any(item["type"] == "evidence_judgement" for item in analysis.findings)


def test_flow_judge_control_transition_can_defer_report(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    provider = FlowJudgeProvider(
        {
            "flow_judgements": [
                {
                    "decision_kind": "control_transition",
                    "decision": "defer",
                    "status": "insufficient",
                    "phase": "rce_confirmation",
                    "target": "192.168.78.130",
                    "service": "tcp:8080",
                    "focus_alignment": "on_focus",
                    "reason": "Command primitive proof exists but the operator post-primitive branch is still missing.",
                    "required_next_step": "Ask the operator whether to pursue feedback-capable L4 or direct L5.",
                }
            ]
        }
    )
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=True,
        planner="deepseek",
        provider=provider,
    )
    state = _focus_test_state(orchestrator.store.run_id)
    _select_log4j_focus(state)

    action = orchestrator._handle_control_message(
        state,
        {"role": "assistant", "content": '{"action":"report","reason":"ready to report"}'},
    )

    assert action == "continue"
    assert state.phase == "rce_confirmation"
    assert state.flow_judgements[-1].decision == "defer"
    assert "post-primitive" in state.last_control_reason


def test_prompt_delta_keeps_selected_focus_as_only_active_surface(tmp_path: Path) -> None:
    config = _write_focus_test_config(tmp_path, mode="full_lab")
    orchestrator = RunOrchestrator(
        config_path=str(config),
        tools_path="configs/tools.example.yaml",
        execute=False,
        planner="deepseek",
        provider=FakeProvider(),
    )
    state = _focus_test_state(orchestrator.store.run_id)
    state.phase = "rce_confirmation"
    state.attack_surface_focus = {
        "id": "log4shell",
        "target": "192.168.78.130",
        "service": "tcp:8080",
        "title": "Apache Log4j2 JNDI RCE test application",
        "cve": "CVE-2021-44228",
        "status": "validated",
        "stage": "l3_attack_surface",
        "source": "hypothesis",
        "selected_by": "operator",
        "selection_query": "log4j",
    }
    state.attack_surface_selection_confirmed = True
    state.services.append(
        ServiceFinding(
            host="192.168.78.130",
            port=61616,
            state="open",
            service="apachemq",
            product="ActiveMQ",
            version="5.18.2",
        )
    )
    state.attack_paths.extend(
        [
            AttackPathRecord(
                id="activemq-path",
                family="exploit_framework",
                target="192.168.78.130",
                service="tcp:61616",
                status="active",
                last_updated_step=12,
            ),
            AttackPathRecord(
                id="log4j-path",
                family="proof_loop",
                target="192.168.78.130",
                service="tcp:8080",
                status="active",
                last_updated_step=13,
            ),
        ]
    )

    delta = prompt_delta_from_runtime(
        orchestrator._build_context_pack(
            state,
            orchestrator.app_config.scope,
            max_steps=48,
            remaining_steps=24,
        )
    )

    assert delta["active_attack_surface"]["service"] == "tcp:8080"
    assert delta["active_attack_surface"]["cve"] == "CVE-2021-44228"
    assert [row["service"] for row in delta["attack_surface_queue"]] == ["tcp:8080"]
    assert all(row["service"] != "tcp:61616" for row in delta["hypotheses"])
    assert all(row["service"] != "tcp:61616" for row in delta["attack_paths"])
    assert delta["out_of_focus_attack_surface_count"] >= 1
