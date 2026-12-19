"""The reading that says whether the long tail was actually reached (C11).

The payload is a starting kit, so the interesting question is not "how many tools were
available" but "did the run use a tool it had to *find*".  These tests pin the pairing
rules, including the two ways the number could lie:

* a tool that is always in the payload (``resource_read``, the knowledge readers) is not
  "found by search" -- counting it made r19 read 31 search-sourced calls that were all
  ``resource_read``;
* a search answer the platform cannot read is a named gap, not a zero.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT))

from netsec_control_plane.tool_discovery_usage import (  # noqa: E402
    summarize_tool_discovery_usage,
)


def _turn(*envelopes: dict) -> SimpleNamespace:
    return SimpleNamespace(
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={"tool_result_envelopes": list(envelopes)},
    )


def _call(tool_id: str, status: str = "completed") -> SimpleNamespace:
    return SimpleNamespace(
        event_type=f"agent_runtime.tool_call_{status}",
        payload={"tool_id": tool_id, "status": status},
    )


def _search_envelope(*tool_ids: str) -> dict:
    return {
        "tool_id": "tool_search",
        "result_preview": json.dumps(
            {"results": [{"tool_id": tool_id} for tool_id in tool_ids]}
        ),
    }


def test_a_tool_that_is_always_in_the_payload_is_not_found_by_search() -> None:
    events = (
        _call("tool_search"),
        _turn(_search_envelope("resource_read", "sqlmap_safe_probe")),
        _call("resource_read"),
        _call("sqlmap_safe_probe"),
    )
    readout = summarize_tool_discovery_usage(events)
    assert readout["tools_used_from_search"] == ("sqlmap_safe_probe",)
    assert readout["tools_used_from_search_count"] == 1
    assert readout["tool_discovery_surfaced_distinct_count"] == 1
    assert readout["tool_discovery_conversion_ratio"] == 1.0
    assert readout["tool_discovery_search_yield_ratio"] == 1.0


def test_a_detail_request_counts_as_reaching_for_that_tool() -> None:
    events = (
        _turn({"tool_id": "tool_detail", "request_arguments": {"tool_id": "dalfox_xss_scan"}}),
        _call("dalfox_xss_scan"),
    )
    readout = summarize_tool_discovery_usage(events)
    assert readout["tools_used_from_search"] == ("dalfox_xss_scan",)
    assert readout["tool_discovery_unreadable_result_count"] == 0


def test_a_search_answer_nobody_recorded_readably_is_a_gap_not_a_zero() -> None:
    events = (
        _turn({"tool_id": "tool_search", "result_preview": "…[preview truncated]"}),
        _call("ffuf_content_discovery"),
    )
    readout = summarize_tool_discovery_usage(events)
    assert readout["tool_discovery_unreadable_result_count"] == 1
    assert readout["tools_used_from_search_count"] == 0
    assert "unreadable=1" in readout["tool_discovery_readable"]


def test_the_search_count_travels_with_the_usage_count() -> None:
    """"Never searched" and "searched and used nothing" are different readings."""

    never = summarize_tool_discovery_usage((_call("curl_http_probe"),))
    searched = summarize_tool_discovery_usage(
        (_call("tool_search"), _turn(_search_envelope("nmap_scan")), _call("curl_http_probe"))
    )
    assert never["tool_discovery_search_count"] == 0
    assert searched["tool_discovery_search_count"] == 1
    assert searched["tools_used_from_search_count"] == 0
    assert searched["tools_used_from_search_ratio"] == 0.0
    assert searched["tool_discovery_surfaced_distinct_count"] == 1
    assert searched["tool_discovery_conversion_ratio"] == 0.0
    assert searched["tool_discovery_search_yield_ratio"] == 0.0


def test_host_shortlist_keeps_search_usage_readable_after_compaction() -> None:
    event = SimpleNamespace(
        event_type="host.tool_batch.completed",
        payload={
            "recent_results": [
                {"tool_id": "tool_search", "status": "success"},
                {"tool_id": "arjun_parameter_discovery", "status": "success"},
            ],
            "tool_shortlist": [
                {
                    "tool_id": "arjun_parameter_discovery",
                    "discovered_turn": 4,
                    "used_count": 2,
                },
                {
                    "tool_id": "ffuf_content_discovery",
                    "discovered_turn": 4,
                    "used_count": 0,
                },
            ],
        },
    )

    readout = summarize_tool_discovery_usage((event,))

    assert readout["tool_discovery_search_count"] == 1
    assert readout["tool_call_count"] == 1
    assert readout["tools_used_from_search"] == ("arjun_parameter_discovery",)
    assert readout["tools_used_from_search_count"] == 2
    assert readout["tool_discovery_surfaced_distinct_count"] == 2
    assert readout["tool_discovery_conversion_ratio"] == 0.5
    assert readout["tool_discovery_search_yield_ratio"] == 1.0


def test_search_yield_counts_executed_searches_not_every_returned_row() -> None:
    events = (
        _call("tool_search"),
        _turn(_search_envelope("sqlmap_safe_probe", "curl_http_probe", "browser_verify")),
        _call("tool_search"),
        _turn(_search_envelope("ffuf_content_discovery", "dalfox_xss_scan")),
        _call("tool_search"),
        _turn(_search_envelope("nuclei_safe_templates", "arjun_parameter_discovery")),
        _call("browser_verify"),
    )

    readout = summarize_tool_discovery_usage(events)

    assert readout["tool_discovery_search_count"] == 3
    assert readout["tools_used_from_search_distinct_count"] == 1
    assert readout["tool_discovery_conversion_ratio"] == 0.1429
    assert readout["tool_discovery_search_yield_ratio"] == 0.3333
