from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_legacy_v2_runtime.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    validate_agent_decision_turn,
)


def test_r171_duplicate_successes_are_suppressed_by_the_counterfactual_guard() -> None:
    with gzip.open(
        ROOT / "docs" / "history" / "runs" / "r171-behavior-trace.json.gz",
        "rt",
        encoding="utf-8",
    ) as handle:
        behavior = json.load(handle)
    replay = json.loads(
        (ROOT / "docs" / "history" / "runs" / "r171-contract-replay.json").read_text(encoding="utf-8")
    )
    batches = {
        int(event.get("payload", {}).get("turn_index") or 0): event["payload"]
        for event in behavior["events"]
        if event.get("event_type") == "host.tool_batch.completed"
    }

    for failure in replay["behavior"]["failures"]:
        if failure.get("kind") != "duplicate_successful_tool_action":
            continue
        turn = int(failure["turn"])
        prior = next(
            row
            for row in batches[turn]["recent_results"]
            if row.get("argument_fingerprint")
            == failure["argument_fingerprint"]
        )
        arguments = json.loads(prior["request_arguments_preview"])
        state = HostTargetLoopState(
            engagement_id="eng-r171-counterfactual",
            host_run_id="run-r171-counterfactual",
            target="http://127.0.0.1:9100/",
            recent_results=[
                {
                    "tool_id": prior["tool_id"],
                    "status": "success",
                    "turn_index": failure["first_turn"],
                    "request_arguments": arguments,
                    "argument_fingerprint": failure["argument_fingerprint"],
                }
            ],
        )

        updated, condition = validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "call_id": f"counterfactual-{turn}",
                        "tool_id": prior["tool_id"],
                        "arguments": arguments,
                    }
                ],
            },
        )

        assert condition == ""
        assert updated.pending_tool_calls == []
        assert updated.budget["cross_turn_duplicate_action_suppressed_count"] == 1
