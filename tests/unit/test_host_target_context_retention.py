from __future__ import annotations

import json

from netsec_agent_framework.host_target_loop import (
    _MAX_CONTEXT_METRICS,
    HostTargetLoopState,
    _record_context_metric,
)
from netsec_agent_framework.host_target_context import HostTargetPromptAssembler


def test_context_metrics_are_bounded_inside_the_durable_target_state() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-context-retention-1",
        host_run_id="host-run-context-retention-1",
        target="http://target.test",
    )

    for index in range(_MAX_CONTEXT_METRICS + 25):
        _record_context_metric(state, {"kind": "prompt", "turn": index})

    assert len(state.context_metrics) == _MAX_CONTEXT_METRICS
    assert state.context_metrics[0]["turn"] == 25
    assert state.context_metrics[-1]["turn"] == _MAX_CONTEXT_METRICS + 24


def test_short_history_stays_append_only_instead_of_rewriting_chunks() -> None:
    def state_with_messages(count: int) -> HostTargetLoopState:
        return HostTargetLoopState(
            engagement_id="eng-context-prefix",
            host_run_id="host-context-prefix",
            target="http://target.test/",
            turn_index=count,
            budget={"max_context_tokens": 900_000},
            transcript=[
                {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision": "record_state",
                            "phase_label": "validate",
                            "reason": f"append-only observation {index}",
                        }
                    ),
                }
                for index in range(count)
            ],
        )

    assembler = HostTargetPromptAssembler()
    before = assembler(state_with_messages(56))
    after = assembler(state_with_messages(57))

    assert before.segment_metrics["history_projection_chunk_count"] == 0
    assert after.segment_metrics["history_projection_chunk_count"] == 0
    # The new turn may append a message and replace only the final volatile
    # context message; no previously sent history row may be rewritten.
    assert after.messages[:-1][: len(before.messages) - 1] == before.messages[:-1]
