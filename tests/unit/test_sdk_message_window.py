from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.sdk_message_window import (  # noqa: E402
    message_token_count,
    trim_message_window,
)


def test_langchain_window_preserves_ai_tool_pairs() -> None:
    messages = [
        {"role": "user", "content": "old context " + ("x" * 600)},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call-1",
                    "type": "function",
                    "function": {
                        "name": "curl_http_probe",
                        "arguments": json.dumps({"url": "http://target.test/"}),
                    },
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "call-1",
            "content": json.dumps({"summary": "HTTP 200"}),
        },
        {"role": "assistant", "content": json.dumps({"decision": "finish"})},
    ]

    trimmed = trim_message_window(messages, max_tokens=80)

    assert trimmed
    assistant_calls = [
        row for row in trimmed if row.get("role") == "assistant" and row.get("tool_calls")
    ]
    tool_rows = [row for row in trimmed if row.get("role") == "tool"]
    assert len(assistant_calls) == len(tool_rows)
    if assistant_calls:
        assert assistant_calls[0]["tool_calls"][0]["id"] == tool_rows[0]["tool_call_id"]
    assert message_token_count(trimmed) <= message_token_count(messages)
