from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_control_plane.subagent_parallel import (  # noqa: E402
    SubagentFanoutPolicy,
    build_subagent_fanout_requests,
)


def _events():
    return [
        {
            "event_type": "agent_runtime.tool_loop_turn_recorded",
            "payload": {
                "metadata": {
                    "applicability_records": [
                        {
                            "endpoint": "http://target.test/item",
                            "method": "GET",
                            "location": "query",
                            "name": "id",
                            "classes": ["sqli"],
                            "basis": ["ev-1"],
                            "reason": "db",
                        },
                        {
                            "endpoint": "http://target.test/search",
                            "method": "GET",
                            "location": "query",
                            "name": "q",
                            "classes": ["xss"],
                            "basis": ["ev-2"],
                            "reason": "reflection",
                        },
                    ]
                }
            },
        }
    ]


def test_fanout_uses_obligation_ledger():
    requests = build_subagent_fanout_requests(
        "eng", _events(), policy=SubagentFanoutPolicy(min_channels=2)
    )
    assert {r["metadata"]["subagent_parallel_category"] for r in requests} == {
        "sqli",
        "xss",
    }


def test_fanout_respects_minimum():
    assert (
        build_subagent_fanout_requests(
            "eng", _events(), policy=SubagentFanoutPolicy(min_channels=3)
        )
        == ()
    )
