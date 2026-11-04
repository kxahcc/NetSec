from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from cache_prefix_replay import collect_calls  # noqa: E402


def _event(event_type: str, *, turn: int = 1) -> dict:
    return {
        "event_type": event_type,
        "payload": {
            "task_id": "task-1",
            "turn_index": turn,
            "metadata": {
                "prompt_prefix": {
                    "prompt_chars": 1000,
                    "prefix_chars": 800,
                    "prefix_ratio": 0.8,
                    "prev_prompt_chars": 900,
                    "divergence": "appended",
                }
            },
            "usage": {"prompt_tokens": 100},
        },
    }


def test_started_and_completed_are_one_cache_call() -> None:
    calls = collect_calls(
        [
            _event("agent_runtime.model_call_started"),
            _event("agent_runtime.model_call_completed"),
        ]
    )

    assert len(calls) == 1
    assert calls[0]["status"] == "completed"
    assert calls[0]["prompt_chars"] == 1000


def test_failed_terminal_calls_remain_visible() -> None:
    calls = collect_calls([_event("agent_runtime.model_call_failed")])

    assert len(calls) == 1
    assert calls[0]["status"] == "failed"
