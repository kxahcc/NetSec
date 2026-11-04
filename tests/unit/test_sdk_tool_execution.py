from __future__ import annotations

import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.sdk_tool_execution import execute_call_batch_with_tool_node  # noqa: E402


def test_tool_node_runs_independent_callbacks_concurrently_and_pairs_messages() -> None:
    barrier = threading.Barrier(3)

    def callback(value: int):
        def _run() -> int:
            barrier.wait(timeout=3)
            return value

        return _run

    outcomes, paired_ids = execute_call_batch_with_tool_node(
        [callback(1), callback(2), callback(3)],
        max_concurrency=3,
    )

    assert outcomes == (1, 2, 3)
    assert paired_ids == tuple(f"netsec-batch-call-{index}" for index in range(3))


def test_tool_node_preserves_per_call_failure_order() -> None:
    def fail() -> int:
        raise ValueError("expected")

    outcomes, paired_ids = execute_call_batch_with_tool_node(
        [lambda: 7, fail],
        max_concurrency=2,
    )

    assert outcomes[0] == 7
    assert isinstance(outcomes[1], ValueError)
    assert paired_ids == ("netsec-batch-call-0", "netsec-batch-call-1")
