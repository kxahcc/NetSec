from __future__ import annotations

from netsec_agent_framework.host_target_loop import (
    _MAX_CONTEXT_METRICS,
    HostTargetLoopState,
    _record_context_metric,
)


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
