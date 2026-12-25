from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent.providers.llm.base import LLMResult, LLMStreamChunk


@dataclass(frozen=True)
class RecordedReplayConfig:
    path: Path
    context: dict[str, Any] = field(default_factory=dict)
    strict: bool = True


class RecordedReplayProvider:
    """Deterministic OpenAI-style chat replay provider for Agent worker calibration.

    This provider is intentionally shaped like a normal LLM provider.  The
    Agent worker runner still performs the same message assembly, function-call
    execution, ToolResultEnvelope generation and final response normalization;
    only the model response source is replaced by a versioned replay fixture.
    That makes Windows/offline validation useful before a Kali runner is wired
    to DeepSeek or another real provider.
    """

    def __init__(self, config: RecordedReplayConfig | str | Path) -> None:
        if isinstance(config, RecordedReplayConfig):
            self.config = config
        else:
            self.config = RecordedReplayConfig(path=Path(config))
        self.fixture = _load_fixture(self.config.path)
        self.turns = tuple(_turns_from_fixture(self.fixture))
        if not self.turns:
            raise ValueError(f"recorded replay fixture contains no turns: {self.config.path}")
        self.turn_index = 0

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        context: dict[str, Any] | None = None,
        strict: bool = True,
    ) -> "RecordedReplayProvider":
        return cls(RecordedReplayConfig(path=Path(path), context=dict(context or {}), strict=strict))

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
        response_format: dict[str, Any] | None = None,
        max_tokens: int | None = None,
    ) -> LLMResult:
        turn = self._next_matching_turn()
        available_tools = _available_tool_names(tools or [])
        # Replay fixtures can follow the same tool-loop contract as a live
        # model: resolve the latest ToolResultEnvelope evidence id instead of
        # hard-coding a fictional ``ev:recorded-*`` reference.  This keeps
        # offline/browser acceptance deterministic while exercising the real
        # EvidenceReference validation path.
        render_context = {
            **self.config.context,
            **_dynamic_tool_context(messages),
        }
        message, tool_calls = _message_and_calls_from_turn(
            turn,
            context=render_context,
            turn_index=self.turn_index,
            available_tools=available_tools,
            strict=self.config.strict,
        )
        usage = _usage_from_turn(turn, messages=messages, message=message)
        raw = {
            "recorded_replay": True,
            "schema_version": str(self.fixture.get("schema_version") or "netsec.recorded_llm_replay/1"),
            "fixture_name": str(self.fixture.get("name") or self.config.path.stem),
            "fixture_path": str(self.config.path),
            "turn_index": self.turn_index,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "tool_choice": tool_choice,
            "usage": usage,
            "_netsec_llm_route": {
                "label": "recorded_replay",
                "provider": "recorded_replay",
                "model": str(self.fixture.get("name") or self.config.path.stem),
                "source": str(self.config.path),
                "route_index": 0,
                "route_count": 1,
                "fallback_used": False,
                "failures": [],
            },
        }
        return LLMResult(raw=raw, message=message, tool_calls=tool_calls, usage=usage)

    def chat_stream(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.2,
        tool_choice: str = "auto",
    ):
        # Replays are deterministic; yielding the exact chat() result keeps the
        # streaming observer path honest without re-assembling structured turns.
        yield LLMStreamChunk(
            done=True,
            result=self.chat(messages=messages, tools=tools, temperature=temperature, tool_choice=tool_choice),
        )

    def _next_matching_turn(self) -> dict[str, Any]:
        while self.turn_index < len(self.turns):
            candidate = self.turns[self.turn_index]
            self.turn_index += 1
            if _turn_matches(candidate, self.config.context):
                return candidate
            if self.config.strict:
                match = candidate.get("match") if isinstance(candidate.get("match"), dict) else {}
                raise RuntimeError(
                    "recorded replay turn did not match the current Agent task context: "
                    f"turn={self.turn_index} match={match} context={_compact_context(self.config.context)}"
                )
        if self.config.strict:
            raise RuntimeError(f"recorded replay fixture exhausted after {self.turn_index} turn(s): {self.config.path}")
        return {
            "content": {
                "status": "deferred",
                "summary": "Recorded replay fixture was exhausted before a final response.",
                "next_action": "Add another recorded replay turn or reduce max_turns_per_task.",
                "failure_attribution": {"category": "recorded_replay_exhausted", "blockers": ["recorded_replay_exhausted"]},
                "repair_actions": ["extend_recorded_replay_fixture"],
                "evidence_judgements": [],
            }
        }


def _load_fixture(path: Path) -> dict[str, Any]:
    resolved = path.expanduser()
    if not resolved.exists():
        raise FileNotFoundError(f"recorded replay fixture was not found: {path}")
    raw = json.loads(resolved.read_text(encoding="utf-8"))
    if isinstance(raw, list):
        return {"schema_version": "netsec.recorded_llm_replay/1", "turns": raw}
    if not isinstance(raw, dict):
        raise ValueError("recorded replay fixture must be a JSON object or list of turns")
    include_values = raw.get("include_fixtures") or raw.get("includes")
    if isinstance(include_values, list):
        merged_turns: list[dict[str, Any]] = []
        for include_value in include_values:
            include_path = Path(str(include_value))
            if not include_path.is_absolute():
                include_path = resolved.parent / include_path
            merged_turns.extend(_turns_from_fixture(_load_fixture(include_path)))
        local_turns = _turns_from_fixture(
            {
                "schema_version": raw.get("schema_version"),
                "turns": raw.get("turns") or raw.get("responses") or [],
            }
        )
        return {
            **raw,
            "turns": [*merged_turns, *local_turns],
        }
    return raw


def _turns_from_fixture(fixture: dict[str, Any]) -> list[dict[str, Any]]:
    raw_turns = fixture.get("turns") or fixture.get("responses")
    if isinstance(raw_turns, list):
        turns: list[dict[str, Any]] = []
        inherited_match: dict[str, Any] = {}
        for raw in raw_turns:
            if not isinstance(raw, dict):
                continue
            item = dict(raw)
            if "match" in item:
                explicit_match = item.get("match")
                inherited_match = dict(explicit_match) if isinstance(explicit_match, dict) else {}
            elif inherited_match:
                # Multi-turn fixtures normally put the task selector on the
                # first tool-calling turn only. Preserve that lane for its
                # follow-up response so another Agent task cannot consume an
                # unscoped final answer from the preceding lane.
                item["match"] = dict(inherited_match)
            turns.append(item)
        return turns
    if any(key in fixture for key in ("message", "content", "tool_calls")):
        return [fixture]
    return []


def _turn_matches(turn: dict[str, Any], context: dict[str, Any]) -> bool:
    match = turn.get("match")
    if not isinstance(match, dict) or not match:
        return True
    for key, expected in match.items():
        actual = context.get(str(key))
        if isinstance(expected, list):
            if str(actual) not in {str(item) for item in expected}:
                return False
        elif str(actual) != str(expected):
            return False
    return True


def _message_and_calls_from_turn(
    turn: dict[str, Any],
    *,
    context: dict[str, Any],
    turn_index: int,
    available_tools: set[str],
    strict: bool,
) -> tuple[dict[str, Any], tuple[dict[str, Any], ...]]:
    raw_message = turn.get("message") if isinstance(turn.get("message"), dict) else {}
    message = dict(raw_message)
    if "role" not in message:
        message["role"] = str(turn.get("role") or "assistant")
    if "content" not in message:
        message["content"] = turn.get("content", "")
    message["content"] = _render_content(message.get("content"), context=context)

    raw_tool_calls = turn.get("tool_calls")
    if raw_tool_calls is None:
        raw_tool_calls = message.get("tool_calls")
    tool_calls = tuple(
        _normalize_tool_call(item, index=index, context=context, turn_index=turn_index)
        for index, item in enumerate(raw_tool_calls or (), start=1)
        if isinstance(item, dict)
    )
    if strict and available_tools:
        unavailable = tuple(
            _tool_call_name(call) for call in tool_calls if _tool_call_name(call) not in available_tools
        )
        if unavailable:
            raise RuntimeError(
                "recorded replay requested tool(s) that are not available in the model tool catalog: "
                + ", ".join(unavailable)
            )
    if tool_calls:
        message["tool_calls"] = list(tool_calls)
    else:
        message.pop("tool_calls", None)
    return message, tool_calls


def _normalize_tool_call(
    raw: dict[str, Any],
    *,
    index: int,
    context: dict[str, Any],
    turn_index: int,
) -> dict[str, Any]:
    function = raw.get("function") if isinstance(raw.get("function"), dict) else {}
    name = str(raw.get("tool_id") or raw.get("tool") or raw.get("name") or function.get("name") or "").strip()
    arguments = raw.get("arguments")
    if arguments is None:
        arguments = function.get("arguments", {})
    rendered_arguments = _render_arguments(arguments, context=context)
    return {
        "id": str(raw.get("id") or raw.get("call_id") or f"recorded-call-{turn_index}-{index}"),
        "type": str(raw.get("type") or "function"),
        "function": {
            "name": name,
            "arguments": rendered_arguments,
        },
    }


def _render_arguments(arguments: Any, *, context: dict[str, Any]) -> str:
    if isinstance(arguments, str):
        return _render_string(arguments, context=context)
    if isinstance(arguments, dict):
        rendered = _render_value(arguments, context=context)
        return json.dumps(rendered, ensure_ascii=False, default=str)
    if arguments is None:
        return "{}"
    return json.dumps(_render_value(arguments, context=context), ensure_ascii=False, default=str)


def _render_content(content: Any, *, context: dict[str, Any]) -> str:
    if isinstance(content, str):
        return _render_string(content, context=context)
    if isinstance(content, (dict, list, tuple)):
        return json.dumps(_render_value(content, context=context), ensure_ascii=False, default=str)
    return _render_string(str(content or ""), context=context)


def _render_value(value: Any, *, context: dict[str, Any]) -> Any:
    if isinstance(value, str):
        return _render_string(value, context=context)
    if isinstance(value, dict):
        return {key: _render_value(item, context=context) for key, item in value.items()}
    if isinstance(value, list):
        return [_render_value(item, context=context) for item in value]
    if isinstance(value, tuple):
        return tuple(_render_value(item, context=context) for item in value)
    return value


def _render_string(value: str, *, context: dict[str, Any]) -> str:
    text = value
    for key, raw in context.items():
        if isinstance(raw, (dict, list, tuple)):
            rendered = json.dumps(raw, ensure_ascii=False, default=str)
        else:
            rendered = str(raw)
        text = text.replace("{" + str(key) + "}", rendered)
    return text


def _available_tool_names(tools: list[dict[str, Any]]) -> set[str]:
    names: set[str] = set()
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        function = tool.get("function") if isinstance(tool.get("function"), dict) else {}
        name = str(function.get("name") or tool.get("name") or "").strip()
        if name:
            names.add(name)
    return names


def _dynamic_tool_context(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract bounded values a replay may reference from prior tool output."""

    refs: list[str] = []
    envelope_ids: list[str] = []
    for message in reversed(messages):
        if not isinstance(message, dict) or str(message.get("role") or "") != "tool":
            continue
        raw = message.get("content")
        try:
            payload = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            payload = None
        if not isinstance(payload, dict):
            continue
        for value in payload.get("observation_evidence_refs") or ():
            if str(value).strip() and str(value) not in refs:
                refs.append(str(value))
        envelope_id = str(payload.get("envelope_id") or "").strip()
        if envelope_id and envelope_id not in envelope_ids:
            envelope_ids.append(envelope_id)
        if refs:
            break
    return {
        "last_observation_evidence_id": refs[0] if refs else "",
        "observation_evidence_ids": refs[:8],
        "last_tool_result_envelope_id": envelope_ids[0] if envelope_ids else "",
    }


def _tool_call_name(call: dict[str, Any]) -> str:
    function = call.get("function") if isinstance(call.get("function"), dict) else {}
    return str(function.get("name") or "").strip()


def _usage_from_turn(
    turn: dict[str, Any],
    *,
    messages: list[dict[str, Any]],
    message: dict[str, Any],
) -> dict[str, int]:
    usage = turn.get("usage") if isinstance(turn.get("usage"), dict) else {}
    if usage:
        return {str(key): int(value) for key, value in usage.items() if isinstance(value, int)}
    prompt_chars = sum(len(json.dumps(item, ensure_ascii=False, default=str)) for item in messages)
    completion_chars = len(json.dumps(message, ensure_ascii=False, default=str))
    return {
        "prompt_tokens": max(1, prompt_chars // 4),
        "completion_tokens": max(1, completion_chars // 4),
    }


def _compact_context(context: dict[str, Any]) -> dict[str, str]:
    return {str(key): str(value)[:160] for key, value in context.items() if value not in (None, "")}
