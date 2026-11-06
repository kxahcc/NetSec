from __future__ import annotations

import json
import sys
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from scripts.agent_acceptance_scorecard import (  # noqa: E402
    _keyed_int_metric,
    _risk_relevant_input_resolution,
    _runtime_model_usage,
    evaluate_scorecard,
    render_markdown,
)
from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    unresolved_coverage_requirements,
)


def _finding(index: int, **updates) -> dict:
    row = {
        "finding_id": f"finding-{index}",
        "verified": True,
        "title": f"Confirmed issue {index}",
        "category": f"class_{index}",
        "category_label": f"Class {index}",
        "risk_level": "high",
        "description": "A target-bound response demonstrates the claimed effect.",
        "impact": "An authorized attacker can change target state.",
        "poc": f"curl --data payload_{index} http://target.test/item",
        "remediation": "Validate and encode the input before use.",
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    }
    row.update(updates)
    return row


def _report(findings: list[dict] | None = None) -> dict:
    rows = findings if findings is not None else [_finding(index) for index in range(21)]
    return {
        "engagement_id": "eng-scorecard",
        "report_id": "report:r1",
        "generated_at": "2026-11-04T00:00:00Z",
        "is_partial": False,
        "is_source_current": True,
        "lifecycle_status": "final",
        "metrics": {
            "approved_unassessed_asset_count": 0,
            "input_discovered_count": 10,
            "input_tested_count": 10,
            "endpoint_discovered_count": 10,
            "endpoint_probed_count": 10,
            "hypotheses_closed_ratio": 0.9,
            "hypotheses_never_tested_count": 0,
            "tool_discovery_search_count": 2,
            "tools_used_from_search_ratio": 0.5,
            "tool_discovery_conversion_ratio": 0.5,
            "tool_discovery_search_yield_ratio": 0.5,
            "skill_loaded_count": 1,
            "skills_loaded_and_used_ratio": 1.0,
            "knowledge_tool_call_count": 2,
            "knowledge_retrieved_and_used_ratio": 1.0,
            "tool_failure_count": 1,
            "tool_failure_repaired_ratio": 1.0,
            "artifact_read_resolvable_ratio": 1.0,
            "dialect_rows_illegal": 0,
            "judgement_ledger_accepted_finding_dropped_count": 0,
            "judgement_ledger_finding_class_unstated_count": 0,
            "judgement_ledger_missing_reasons": "",
            "report_ledger_consistent": True,
            "export_consistent": True,
            "model_route_decision_points": json.dumps(
                {"decide": {"model": 1, "platform": 0}}
            ),
            "cached_prompt_tokens": 900,
            "prompt_tokens": 1000,
            "uncached_llm_tokens": 2_100_000,
            "context_prompt_tokens_median": 12_000,
            "context_last_over_first": 2.0,
            "host_target_turn_count": 30,
            "host_target_model_call_count": 35,
            "workspace_completion_ready": True,
            "workspace_completion_blocker_count": 0,
        },
        "sections": [
            {"section_id": "summary", "items": [{"stage1_asm_completed": True, "stage2_host_started": True}]},
            {"section_id": "vulnerability_findings", "items": rows},
        ],
    }


def _host_state() -> dict:
    return {
        "state": {
            "scope_snapshot_id": "scope-1",
            "terminal_status": "finished",
            "applicability_records": [
                {
                    "endpoint": "http://target.test/item",
                    "method": "POST",
                    "location": "body_form",
                    "name": "search",
                    "classes": ["sqli"],
                    "narrowed": ["xss"],
                    "basis": ["response is JSON and the parameter is not reflected"],
                    "reason": "The observed response has no HTML sink.",
                    "decided_by": "model",
                }
            ],
            "obligations": {
                "o1": {
                    "status": "accepted",
                    "target": "http://target.test/item",
                    "method": "POST",
                    "parameter": "search",
                    "claim_class": "sqli",
                }
            },
            "coverage_gaps": {
                "unreviewed_unit_count": 0,
                "unvisited_endpoint_count": 0,
            },
            "context_metrics": [{"kind": "host_target_prompt"}],
        }
    }


def _events() -> list[dict]:
    return [
        {
            "event_type": "host.tool_batch.completed",
            "payload": {
                "recent_results": [
                    {
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments": {"url": "http://target.test/a"},
                    },
                    {
                        "tool_id": "curl_http_probe",
                        "status": "success",
                        "request_arguments": {"url": "http://target.test/b"},
                    },
                ]
            },
        }
    ]


def _evaluate(report: dict | None = None, state: dict | None = None) -> dict:
    return evaluate_scorecard(
        report or _report(),
        host_runs=[{"run_id": "host-1", "status": "succeeded", "updated_at": "2026-11-04"}],
        host_state=state or _host_state(),
        events=_events(),
        runtime={"metrics": {"active_task_count": 0, "active_lease_count": 0}},
        profile="dvwa",
        latencies_ms={"report": 100, "events": 200, "runtime": 50},
    )


def test_complete_scorecard_passes_every_blocking_check() -> None:
    scorecard = _evaluate()
    assert scorecard["overall"] == "PASS", scorecard["blocking_failures"]
    assert scorecard["score"] == 1.0
    assert all(row["status"] == "PASS" for row in scorecard["checks"])


def test_runtime_cache_reading_excludes_post_run_report_generation() -> None:
    events = [
        {
            "event_type": "agent_runtime.model_call_completed",
            "payload": {
                "worker_kind": "host_pentest",
                "route": "primary",
                "usage": {"prompt_tokens": 1_000, "cached_prompt_tokens": 800},
            },
        },
        {
            "event_type": "agent_runtime.model_call_completed",
            "payload": {
                "worker_kind": "report_writer",
                "route": "control_plane_hook",
                "usage": {"prompt_tokens": 2_000, "cached_prompt_tokens": 0},
            },
        },
    ]

    assert _runtime_model_usage(events) == (1_000, 800)


def test_scorecard_names_the_business_failures_instead_of_only_counting_tokens() -> None:
    report = _report()
    report["metrics"].update(
        {
            "cached_prompt_tokens": 600,
            "prompt_tokens": 1000,
            "context_prompt_tokens_median": 36_000,
            "context_last_over_first": 3.7,
            "host_target_turn_count": 64,
            "host_target_model_call_count": 65,
            "tools_used_from_search_ratio": 0.0,
            "tool_discovery_conversion_ratio": 0.0,
            "tool_discovery_search_yield_ratio": 0.0,
            "knowledge_retrieved_and_used_ratio": 0.0,
            "judgement_ledger_finding_class_unstated_count": 4,
            "judgement_ledger_missing_reasons": "class_unstated=4",
            "endpoint_discovered_count": 10,
            "endpoint_probed_count": 6,
        }
    )
    report["sections"][1]["items"] = [
        _finding(1, impact="", risk_level="unstated"),
        _finding(2),
        _finding(3),
        _finding(4),
    ]
    state = deepcopy(_host_state())
    state["state"]["coverage_gaps"] = {
        "unreviewed_unit_count": 2,
        "unvisited_endpoint_count": 4,
    }
    state["state"]["input_points"] = [
        {
            "endpoint": f"http://target.test/input-{index}",
            "method": "GET",
            "location": "query",
            "name": "q",
        }
        for index in range(2)
    ]
    state["state"]["discovered_endpoints"] = [
        {"endpoint": f"http://target.test/route-{index}", "method": "GET"}
        for index in range(4)
    ]
    state["state"]["applicability_records"].append(
        {
            "endpoint": "http://target.test/next",
            "method": "GET",
            "location": "query",
            "name": "next",
            "classes": ["open_redirect"],
            "narrowed": [],
            "basis": [],
            "reason": "",
            "decided_by": "model",
        }
    )
    state["state"]["context_metrics"].extend(
        {"kind": "transcript_compaction"} for _ in range(20)
    )

    scorecard = _evaluate(report, state)

    assert scorecard["overall"] == "FAIL"
    failed = set(scorecard["blocking_failures"])
    assert {"E01", "E03", "H02", "H03", "H04", "H05", "H07", "I01", "J01", "J02", "J03", "J04", "J05"} <= failed
    assert "G03" in scorecard["warnings"]


def test_low_raw_payload_coverage_is_visible_but_risk_relevant_resolution_is_the_gate() -> None:
    report = _report()
    report["metrics"].update(
        {
            "input_discovered_count": 48,
            "input_tested_count": 13,
        }
    )

    scorecard = _evaluate(report)

    checks = {row["id"]: row for row in scorecard["checks"]}
    assert checks["H01"]["status"] == "WARN"
    assert checks["H01"]["blocking"] is False
    assert checks["H07"]["status"] == "PASS"
    assert "H01" in scorecard["warnings"]
    assert "H01" not in scorecard["blocking_failures"]


def test_tool_search_is_graded_by_executed_search_yield_not_every_returned_row() -> None:
    report = _report()
    report["metrics"].update(
        {
            "tool_discovery_search_count": 3,
            "tool_discovery_surfaced_distinct_count": 11,
            "tools_used_from_search_distinct_count": 1,
            "tool_discovery_conversion_ratio": 0.0909,
            "tool_discovery_search_yield_ratio": 0.3333,
        }
    )

    scorecard = _evaluate(report)
    checks = {row["id"]: row for row in scorecard["checks"]}

    assert checks["E01"]["status"] == "PASS"
    assert checks["E06"]["status"] == "WARN"
    assert checks["E06"]["blocking"] is False


def test_uncached_tokens_are_graded_per_confirmed_finding() -> None:
    report = _report()
    report["metrics"]["uncached_llm_tokens"] = 5_460_000

    scorecard = _evaluate(report)
    checks = {row["id"]: row for row in scorecard["checks"]}

    assert checks["J08"]["status"] == "FAIL"
    assert checks["J08"]["actual"] == 260_000
    assert "J08" in scorecard["blocking_failures"]


def test_scorecard_h07_and_host_finish_gate_name_the_same_unresolved_units() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-h07",
        host_run_id="host-h07",
        target="http://target.test/",
        applicability_records=[
            {
                "endpoint": "http://target.test/item",
                "method": "POST",
                "location": "body_form",
                "name": "search",
                "classes": ["sqli", "xss"],
                "narrowed": ["ssti"],
                "basis": ["JSON response has no template sink"],
                "reason": "Observed response renders no HTML or template output.",
                "decided_by": "model",
            }
        ],
        obligations={
            "obligation:test:sqli": {
                "status": "accepted",
                "target": "http://target.test/item",
                "method": "POST",
                "parameter": "search",
                "claim_class": "sqli",
            }
        },
    )

    scorecard_resolution = _risk_relevant_input_resolution(state.model_dump(mode="json"))
    finish_gate_unresolved = unresolved_coverage_requirements(state)

    assert scorecard_resolution["unresolved_count"] == len(finish_gate_unresolved) == 1
    assert scorecard_resolution["unresolved"][0]["class"] == "xss"
    assert finish_gate_unresolved[0]["class"] == "xss"


def test_scorecard_and_finish_gate_treat_class_aliases_as_one_identity() -> None:
    state = HostTargetLoopState(
        engagement_id="eng-alias",
        host_run_id="host-alias",
        target="http://target.test/",
        applicability_records=[
            {
                "endpoint": "http://target.test/file",
                "method": "GET",
                "location": "query",
                "name": "page",
                "classes": ["lfi"],
                "narrowed": [],
                "basis": ["file wrapper reached the requested path"],
                "reason": "Local file inclusion applies.",
                "decided_by": "model",
            }
        ],
        obligations={
            "obligation:test:lfi": {
                "status": "accepted",
                "target": "http://target.test/file",
                "method": "GET",
                "parameter": "page",
                "claim_class": "path_traversal",
            }
        },
    )

    resolution = _risk_relevant_input_resolution(state.model_dump(mode="json"))

    assert resolution["unresolved_count"] == 0
    assert unresolved_coverage_requirements(state) == []


def test_scorecard_and_finish_gate_deduplicate_requirement_and_applicability_rows() -> None:
    unit = {
        "endpoint": "http://target.test/search",
        "method": "GET",
        "location": "query",
        "name": "q",
    }
    state = HostTargetLoopState(
        engagement_id="eng-dedupe",
        host_run_id="host-dedupe",
        target="http://target.test/",
        coverage_gaps={
            "coverage_requirements": [
                {
                    "class": "xss",
                    "class_basis": "model",
                    "unit": unit,
                }
            ]
        },
        applicability_records=[
            {
                **unit,
                "classes": ["xss"],
                "narrowed": [],
                "basis": ["response reflects the q parameter"],
                "reason": "The reflected sink requires browser execution proof.",
                "decided_by": "model",
            }
        ],
    )

    resolution = _risk_relevant_input_resolution(state.model_dump(mode="json"))
    finish_gate_unresolved = unresolved_coverage_requirements(state)

    assert resolution["total_count"] == 1
    assert resolution["unresolved_count"] == 1
    assert len(finish_gate_unresolved) == 1
    assert resolution["unresolved"][0]["class"] == finish_gate_unresolved[0]["class"]


def test_scorecard_reads_unvisited_endpoints_from_the_host_state_not_stale_counts() -> None:
    state = deepcopy(_host_state())
    state["state"]["discovered_endpoints"] = [
        {"endpoint": "http://target.test/next", "method": "GET"}
    ]
    state["state"]["coverage_gaps"]["unvisited_endpoint_count"] = 0

    stale_count = _evaluate(state=state)
    stale_checks = {row["id"]: row for row in stale_count["checks"]}
    assert stale_checks["H04"]["actual"] == 1

    state["state"]["visited_endpoints"] = ["http://target.test/next"]
    canonical = _evaluate(state=state)
    canonical_checks = {row["id"]: row for row in canonical["checks"]}
    assert canonical_checks["H04"]["actual"] == 0


def test_scorecard_rejects_succeeded_host_with_incomplete_workspace() -> None:
    report = _report()
    report["metrics"].update(
        {
            "workspace_completion_ready": False,
            "workspace_completion_blocker_count": 3,
        }
    )

    scorecard = _evaluate(report)

    assert scorecard["overall"] == "FAIL"
    assert "C06" in scorecard["blocking_failures"]


def test_scorecard_counts_compact_key_value_metrics_and_renders_markdown() -> None:
    assert _keyed_int_metric("counterexample=2, class_unstated=3") == {
        "counterexample": 2,
        "class_unstated": 3,
    }
    markdown = render_markdown(_evaluate())
    assert "Agent 验收评分卡" in markdown
    assert "| H05 | H |" in markdown
