"""F6+F13: which claim leaned on which source, and did the run look things up?

The capability layer was countable, not bound: a run could show "34 skill calls,
14 searches" and still be unable to answer "which claim used which source, and
what did it say?".  These tests pin the three things that make the link real:

* one canonical source vocabulary, shared by the guidance, the ledger and the
  report (so the three cannot drift);
* the model's own attribution, recorded per claim, with "no source" allowed only
  when it says why;
* the nodes that make claims are asked for it (and the ones that do not make
  claims are not, so the ask is not noise).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_control_plane.claim_sources import (  # noqa: E402
    SOURCE_KINDS,
    normalize_source_usage,
    observed_source_tools,
    source_kind_for_tool,
    source_kinds_used_by_tools,
    summarize_source_usage,
)
from netsec_control_plane.judgement_ledger import ledger_from_events, summarize  # noqa: E402


class _Event:
    def __init__(self, event_type: str, payload: dict) -> None:
        self.event_type = event_type
        self.payload = payload


def test_the_source_vocabulary_has_one_home() -> None:
    from netsec_control_plane.coverage_guidance import SOURCE_KINDS as guidance_kinds

    assert guidance_kinds == SOURCE_KINDS


def test_tools_map_to_source_kinds_by_prefix() -> None:
    assert source_kind_for_tool("skill_search") == "skill"
    assert source_kind_for_tool("skill_load") == "skill"
    assert source_kind_for_tool("knowledge_search") == "knowledge"
    assert source_kind_for_tool("online_search") == "online_search"
    assert source_kind_for_tool("external_mcp:some_server/tool") == "external_mcp"
    assert source_kind_for_tool("curl_http_probe") == ""


def test_source_kinds_used_keeps_first_use_order() -> None:
    used = source_kinds_used_by_tools(["curl_http_probe", "knowledge_search", "skill_load", "knowledge_search"])
    assert used == ["knowledge", "skill"]


def test_observed_source_tools_reads_recorded_calls() -> None:
    events = [
        _Event("agent_runtime.tool_call_completed", {"tool_id": "knowledge_search"}),
        _Event("agent_runtime.tool_call_completed", {"tool_id": "curl_http_probe"}),
        _Event("agent_runtime.tool_call_completed", {"tool_id": "skill_load"}),
    ]
    assert observed_source_tools(events) == ["knowledge_search", "skill_load"]


def test_an_invented_source_kind_is_dropped_and_reported() -> None:
    rows, unknown = normalize_source_usage(
        [{"claim_id": "c1", "class": "sqli", "sources": ["knowledge", "my_private_db"], "outcome": "x"}]
    )
    assert rows[0]["sources"] == ["knowledge"]
    assert unknown == ["my_private_db"]


def test_namespaced_skill_source_keeps_the_kind_and_the_concrete_name() -> None:
    rows, unknown = normalize_source_usage(
        [{"claim_id": "c1", "sources": ["skill:wstg-injection"], "outcome": "SQLi payload"}]
    )

    assert rows[0]["sources"] == ["skill"]
    assert rows[0]["source_refs"] == ["skill:wstg-injection"]
    assert unknown == []


def test_no_source_sentinel_is_not_reported_as_an_invented_source_kind() -> None:
    rows, unknown = normalize_source_usage(
        [{"claim_id": "session", "sources": ["none"]}]
    )

    assert unknown == []
    assert rows[0]["sources"] == []
    assert rows[0]["no_source_reason"] == "model_declared_no_source"


def test_a_claim_without_a_source_must_say_why() -> None:
    rows, _unknown = normalize_source_usage(
        [
            {"claim_id": "c1", "sources": ["knowledge"], "outcome": "readback pattern"},
            {"claim_id": "c2", "sources": [], "no_source_reason": "direct observation of the response"},
            {"claim_id": "c3"},
        ]
    )
    readings = summarize_source_usage(rows)
    assert readings["claims_with_source_count"] == 1
    assert readings["claims_without_source_justified_count"] == 1
    assert readings["claims_without_source_reason"] == 1
    assert readings["claims_without_source_reason_ids"] == ["c3"]
    assert readings["source_kind_counts"] == {"knowledge": 1}


def test_the_ledger_records_the_attribution_and_derives_the_readings() -> None:
    events = (
        _Event(
            "agent_runtime.tool_loop_turn_recorded",
            {
                "metadata": {
                    "source_usage": [
                        {
                            "claim_id": "ch-1",
                            "class": "sqli",
                            "sources": ["knowledge", "online_search"],
                            "query": "boolean-based blind sqlmap readback",
                            "outcome": "confirmed the difference is payload-driven",
                        },
                        {"claim_id": "ch-2", "class": "xss", "no_source_reason": "reflection seen directly"},
                    ]
                }
            },
        ),
    )
    summary = summarize(ledger_from_events(events))
    assert summary["claim_source_record_count"] == 1
    assert summary["claims_with_source_count"] == 1
    assert summary["claims_without_source_justified_count"] == 1
    assert summary["claims_without_source_reason"] == 0
    assert summary["source_kind_counts"] == {"knowledge": 1, "online_search": 1}


def test_claim_nodes_are_asked_for_the_attribution_and_others_are_not() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import SOURCE_USAGE_NODES, _node_output_contract

    def _contract(node_id: str, worker_kind: str = "host_pentest") -> dict:
        return _node_output_contract(
            envelope={"agent_role": worker_kind, "node_id": node_id},
            task={"task_id": "t", "worker_kind": worker_kind, "metadata": {"target_phase": node_id}},
        )

    for node_id in ("l3_safe_validation", "l4_control_validation", "host_evidence_judge"):
        assert node_id in SOURCE_USAGE_NODES
        contract = _contract(node_id)
        assert contract.get("source_usage"), node_id
        assert "no_source_reason" in str(contract.get("source_usage_boundary") or "")

    # The stage-1 judge too (it is a worker variant, not a host node).
    stage1 = _contract("evidence_judge", worker_kind="evidence_judge")
    assert stage1.get("source_usage")

    # A node that only observes has nothing to attribute and is not asked.
    observer = _contract("l1_service_recheck")
    assert "source_usage" not in observer


def test_the_prompt_asks_for_on_demand_retrieval() -> None:
    from netsec_legacy_v2_runtime.runner_helpers import _initial_messages_parts

    envelope = {
        "objective": "Prove the work order.",
        "system_prompt": "You are the host pentest worker.",
        "node_id": "l4_control_validation",
        "target": {"value": "http://h/a"},
        "task_prompt": "l4 prompt",
    }
    task = {
        "task_id": "task-l4",
        "agent_role": "host_pentest",
        "worker_kind": "host_pentest",
        "phase": "l4_control_validation",
        "metadata": {"target_phase": "l4_control_validation"},
    }
    messages, dynamic = _initial_messages_parts(envelope=envelope, task=task)
    rendered = json.dumps([*messages, *dynamic], ensure_ascii=False)
    assert "source_usage" in rendered
    assert "on demand" in rendered or "按需" in rendered
    assert "no_source_reason" in rendered
