from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages/contracts"))
sys.path.insert(0, str(ROOT / "services/control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import _model_output_budget_exhausted  # noqa: E402


def test_empty_response_at_output_cap_is_a_budget_failure() -> None:
    assert _model_output_budget_exhausted(
        message={"role": "assistant", "content": ""},
        usage={"completion_tokens": 2048},
        max_output_tokens=2048,
        tool_call_count=0,
    )


def test_content_or_tool_calls_mean_the_response_is_usable() -> None:
    base = {
        "message": {"role": "assistant", "content": ""},
        "usage": {"completion_tokens": 2048},
        "max_output_tokens": 2048,
    }
    assert not _model_output_budget_exhausted(**base, tool_call_count=1)
    assert not _model_output_budget_exhausted(
        message={"role": "assistant", "content": "{\"status\":\"completed\"}"},
        usage={"completion_tokens": 2048},
        max_output_tokens=2048,
        tool_call_count=0,
    )
    assert not _model_output_budget_exhausted(
        message={"role": "assistant", "content": ""},
        usage={"completion_tokens": 128},
        max_output_tokens=2048,
        tool_call_count=0,
    )
