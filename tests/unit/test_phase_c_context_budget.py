from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.runner_helpers import (  # noqa: E402
    _compact_message_history_for_budget,
    _compact_message_history_preserving_durable_prefix,
)
from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _direct_model_tools,
    _estimate_llm_input_tokens,
    _estimate_llm_request_tokens,
    _estimate_tokens,
)


def _long_history(turns: int = 6) -> list[dict[str, object]]:
    messages: list[dict[str, object]] = [
        {"role": "system", "content": "system" * 200},
        {"role": "user", "content": "objective" * 200},
    ]
    for index in range(turns):
        messages.append(
            {
                "role": "assistant",
                "content": f"assistant reasoning {index} " + "x" * 1500,
            }
        )
        messages.append(
            {
                "role": "tool",
                "tool_call_id": f"call-{index}",
                "content": f"tool observation {index} " + "y" * 1500,
            }
        )
    return messages


def test_g21_cjk_text_is_not_undercounted() -> None:
    assert _estimate_tokens("你好世界") >= 3
    assert _estimate_tokens("hello world") >= 1


def test_g2_compaction_folds_old_turns_and_fits_budget() -> None:
    messages = _long_history()
    tools: list[dict[str, object]] = []
    full = _estimate_llm_request_tokens(messages, tools, max_output_tokens=128)
    compacted, estimate, did_compact = _compact_message_history_for_budget(
        messages,
        tools,
        used_tokens=0,
        budget_tokens=full - 1,
        max_output_tokens=128,
    )
    assert did_compact is True
    assert compacted is not None
    assert len(compacted) < len(messages)
    assert compacted[2]["role"] == "user"
    assert "Compressed earlier turns" in str(compacted[2]["content"])
    assert "revise the plan explicitly" in str(compacted[2]["content"])
    assert estimate <= full - 1
    retained_tail = [
        message
        for message in compacted[3:]
        if message["role"] in {"assistant", "tool"}
    ]
    assert len(retained_tail) <= 2


def test_compaction_preserves_claim_prefix_when_preamble_is_explicit() -> None:
    history = _long_history()
    messages = [
        {"role": "system", "content": history[0]["content"]},
        {"role": "user", "content": "stable policy"},
        {"role": "user", "content": "scope"},
        {"role": "user", "content": "task"},
        *history[2:],
    ]
    tools: list[dict[str, object]] = []
    full = _estimate_llm_request_tokens(messages, tools, max_output_tokens=128)
    compacted, estimate, did_compact = _compact_message_history_for_budget(
        messages,
        tools,
        used_tokens=0,
        budget_tokens=full - 1,
        max_output_tokens=128,
        preamble=4,
    )
    assert did_compact is True
    assert compacted is not None
    assert compacted[:4] == messages[:4]
    assert compacted[4]["role"] == "user"
    assert "Compressed earlier turns" in str(compacted[4]["content"])
    assert estimate <= full - 1


def test_compaction_prefers_the_durable_transcript_boundary() -> None:
    history = _long_history(turns=5)
    messages = [
        {"role": "system", "content": history[0]["content"]},
        {"role": "user", "content": "stable policy"},
        {"role": "user", "content": "scope"},
        {"role": "user", "content": "task"},
        {"role": "user", "content": "durable transcript turn 1"},
        {"role": "user", "content": "durable transcript turn 2"},
        *history[2:],
    ]
    tools: list[dict[str, object]] = []
    full = _estimate_llm_request_tokens(messages, tools, max_output_tokens=128)

    compacted, estimate, did_compact = _compact_message_history_preserving_durable_prefix(
        messages,
        tools,
        budget_tokens=full - 1,
        max_output_tokens=128,
        preferred_preamble=6,
        fallback_preamble=4,
    )

    assert did_compact is True
    assert compacted is not None
    assert compacted[:6] == messages[:6]
    assert "Compressed earlier turns" in str(compacted[6]["content"])
    assert estimate <= full - 1


def test_g20_compaction_returns_none_when_budget_is_impossible() -> None:
    messages = _long_history()
    result, _estimate, did_compact = _compact_message_history_for_budget(
        messages,
        [],
        used_tokens=0,
        budget_tokens=60,
        max_output_tokens=128,
    )
    assert result is None
    assert did_compact is False


def test_g2_compaction_is_noop_when_budget_allows() -> None:
    messages = _long_history()
    result, _estimate, did_compact = _compact_message_history_for_budget(
        messages,
        [],
        used_tokens=0,
        budget_tokens=1_000_000,
        max_output_tokens=128,
    )
    assert result is messages
    assert did_compact is False


def test_node_input_budget_excludes_output_reserve() -> None:
    """A node input budget must not compact because max_output is large."""

    messages = [{"role": "user", "content": "stable prompt " + "x" * 2000}]
    tools: list[dict[str, object]] = []
    input_tokens = _estimate_llm_input_tokens(messages, tools)
    request_tokens = _estimate_llm_request_tokens(
        messages, tools, max_output_tokens=10_000
    )
    assert request_tokens > input_tokens

    result, estimate, did_compact = _compact_message_history_for_budget(
        messages,
        tools,
        used_tokens=0,
        budget_tokens=input_tokens + 100,
        max_output_tokens=10_000,
        input_only=True,
    )
    assert result is messages
    assert estimate == input_tokens
    assert did_compact is False


def test_compaction_is_context_window_bounded_not_cumulative_budget() -> None:
    """Compaction must key off the context window, not cumulative spend.

    The old call site passed the per-run cumulative token total as ``used_tokens``
    and the role's per-run budget as ``budget_tokens``.  That forced the runner
    to fold old turns into a fresh summary block once cumulative usage crossed
    the per-run budget, even while the live transcript still fit comfortably in
    the model context window.  Each fold rewrote the transcript prefix and
    collapsed the provider cache-hit rate.

    The fixed call site passes ``used_tokens=0`` and the model context window as
    the budget, so a transcript that fits the window is never compacted.
    """
    messages = _long_history(turns=3)
    tools: list[dict[str, object]] = []
    full = _estimate_llm_request_tokens(messages, tools, max_output_tokens=128)
    result, _estimate, did_compact = _compact_message_history_for_budget(
        messages,
        tools,
        used_tokens=0,
        budget_tokens=full + 10,
        max_output_tokens=128,
    )
    assert result is messages
    assert did_compact is False


def test_multi_turn_transcript_stays_append_only_with_stable_prefix() -> None:
    """A multi-turn run-agent transcript must never rewrite its stable prefix.

    The provider prefix cache hit rate depends on two properties: (1) the
    system + stable-policy prefix is byte-identical across every turn, and
    (2) a transcript that still fits the context window is only appended to,
    never folded into a new summary block. This test replays the runner's
    per-turn append + compaction call and asserts both invariants hold for the
    whole loop, so the H20 ~82% cache-hit regression cannot silently return.
    """
    import json as _json

    system = "S" * 200
    stable_policy = {"execution_policy": "P" * 300}
    messages: list[dict[str, object]] = [
        {"role": "system", "content": system},
        {"role": "user", "content": _json.dumps(stable_policy)},
        {"role": "user", "content": _json.dumps({"task": "T" * 200})},
    ]
    tools: list[dict[str, object]] = []
    for turn in range(12):
        messages.append(
            {
                "role": "assistant",
                "content": f"reasoning {turn} " + "a" * 400,
                "tool_calls": [
                    {"id": f"call-{turn}", "function": {"name": "curl_http_probe", "arguments": "{}"}}
                ],
            }
        )
        messages.append({"role": "tool", "tool_call_id": f"call-{turn}", "content": "obs " + "b" * 400})
        result, _estimate, did_compact = _compact_message_history_for_budget(
            messages,
            tools,
            used_tokens=0,
            budget_tokens=131_072,
            max_output_tokens=128,
        )
        assert result is messages
        assert did_compact is False
        assert result[0]["content"] == system
        assert result[1]["content"] == _json.dumps(stable_policy)


def test_g12_direct_tool_catalog_is_deterministic() -> None:
    envelope = {
        "agent_role": "host_pentest",
        "node_phase": "l3_safe_validation",
        "tool_catalog": {
            "callable_tools": [
                {
                    "tool_id": "nmap_scan",
                    "title": "nmap_scan",
                    "source": "native_registry",
                    "callable": True,
                    "visible_to_llm": True,
                    "availability": "available",
                    "input_schema": {"type": "object", "properties": {"target": {"type": "string"}}},
                    "phases": ("all",),
                    "risk_level": "low",
                    "notes": "port scanner",
                }
            ],
            "gated_tools": [],
            "external_mcp_tools": [],
        },
    }
    first = json.dumps(_direct_model_tools(envelope=envelope, cap=64), ensure_ascii=False, sort_keys=True)
    second = json.dumps(_direct_model_tools(envelope=envelope, cap=64), ensure_ascii=False, sort_keys=True)
    assert first == second
    assert "nmap_scan" in first


def test_g21_token_estimate_within_15_percent_for_ascii() -> None:
    from netsec_legacy_v2_runtime.agent_worker_runner import _estimate_llm_request_tokens

    sample = [{"role": "user", "content": "Repeat this exact message: " + "word " * 500}]
    estimate = _estimate_llm_request_tokens(sample, [], max_output_tokens=2000)
    try:
        import tiktoken

        encoding = tiktoken.get_encoding("cl100k_base")
        actual = len(encoding.encode(" ".join(str(item["content"]) for item in sample))) + 2000
    except Exception:  # noqa: BLE001 - tiktoken may be unavailable in minimal environments.
        return
    assert actual > 0
    assert abs(estimate - actual) / actual < 0.15
