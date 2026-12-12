from __future__ import annotations

import importlib.util
import gzip
import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "host_contract_replay",
    ROOT / "scripts" / "host_contract_replay.py",
)
assert SPEC and SPEC.loader
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)

sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_legacy_v2_runtime.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    validate_agent_decision_turn,
)
from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger  # noqa: E402


def _turn(index: int, **payload):
    return {
        "event_type": "host.agent_turn.completed",
        "payload": {
            "turn_index": index,
            "last_decision": {
                "decision": "execute_tools",
                "decided_by": "model",
            },
            **payload,
        },
    }


def test_replay_passes_a_consistent_evidence_bound_session() -> None:
    events = [
        _turn(1, hypotheses=[{"id": "h1", "status": "testing"}]),
        _turn(
            2,
            hypotheses=[
                {
                    "id": "h1",
                    "status": "accepted",
                    "evidence_refs": ["ev1"],
                }
            ],
            obligations={
                "o1": {
                    "id": "o1",
                    "status": "accepted",
                    "evidence_refs": ["ev1"],
                }
            },
            domain_ledger={
                "findings": [
                    {
                        "finding_id": "f1",
                        "claim_class": "sqli",
                        "target": "http://target.test/item",
                        "parameter": "id",
                        "evidence_refs": ["ev1"],
                    }
                ],
                "verdicts": [
                    {
                        "verdict_id": "v1",
                        "status": "accepted",
                        "evidence_refs": ["ev1"],
                    }
                ],
                "coverage_debt": [],
            },
            model_usage={"calls": 2, "cache_hit_rate": 0.91},
            tool_usage={
                "browser_verify": {
                    "tool_id": "browser_verify",
                    "calls": 2,
                    "successful_calls": 2,
                    "failed_calls": 0,
                }
            },
            budget={"model_contract_failures": 0},
        ),
        {
            "event_type": "agent_runtime.model_call_completed",
            "payload": {
                "worker_kind": "host_pentest",
                    "summary": "Host target Agent turn completed.",
                "usage": {"prompt_tokens": 4000},
            },
        },
        {
            "event_type": "agent_runtime.model_call_completed",
            "payload": {
                "worker_kind": "host_pentest",
                    "summary": "Host target Agent turn completed.",
                "usage": {"prompt_tokens": 6000},
            },
        },
            {
                "event_type": "agent_runtime.model_call_completed",
                "payload": {
                    "worker_kind": "host_pentest",
                    "summary": "Independent claim Judge call completed.",
                    "metadata": {
                        "claim_batch_size": 2,
                        "judge_stable_prefix_sha": "prefix-a",
                    },
                    "usage": {"prompt_tokens": 1000},
                },
            },
        {"event_type": "host_run.completed", "payload": {"status": "succeeded"}},
    ]

    result = replay.audit_events(events)

    assert result["invariants_pass"] is True
    assert result["violations"] == []
    assert result["findings"] == 1
    # The report projection uses statistics.median for even-length call sets.
    # Replay must use the same source or the maturity gate rejects one run as
    # an artificial metric-source mismatch.
    assert result["prompt_token_median"] == 4000
    assert result["host_prompt_token_median"] == 5000
    assert result["component_usage"]["host_pentest"]["calls"] == 2
    assert result["component_usage"]["evidence_judge"]["calls"] == 1
    assert result["judge_batch_sizes"] == [2]
    assert result["tool_usage"][0]["tool_id"] == "browser_verify"


def test_replay_detects_resurrection_duplicate_and_missing_evidence() -> None:
    events = [
        _turn(1, hypotheses=[{"id": "h1", "status": "accepted"}]),
        _turn(
            2,
            last_decision={"decision": "record_state", "decided_by": "platform"},
            hypotheses=[{"id": "h1", "status": "testing"}],
            domain_ledger={
                "findings": [
                    {
                        "finding_id": "f1",
                        "claim_class": "xss",
                        "target": "http://target.test/a",
                        "parameter": "q",
                        "evidence_refs": ["ev1"],
                    },
                    {
                        "finding_id": "f2",
                        "claim_class": "xss",
                        "target": "http://target.test/a",
                        "parameter": "q",
                        "evidence_refs": [],
                    },
                ],
                "verdicts": [
                    {
                        "verdict_id": "v1",
                        "status": "accepted",
                        "evidence_refs": [],
                    }
                ],
            },
        ),
    ]

    kinds = {row["kind"] for row in replay.audit_events(events)["violations"]}

    assert "terminal_hypothesis_resurrected" in kinds
    assert "non_model_decision" in kinds
    assert "duplicate_finding" in kinds
    assert "finding_without_evidence" in kinds
    assert "accepted_verdict_without_evidence" in kinds


def test_replay_deduplicates_identical_snapshots_and_allows_same_turn_advance() -> None:
    first = _turn(
        7,
        obligations={"o1": {"id": "o1", "status": "pending"}},
    )
    advanced = _turn(
        7,
        obligations={"o1": {"id": "o1", "status": "accepted"}},
    )

    result = replay.audit_events(
        [
            first,
            dict(first),
            advanced,
            {"event_type": "host_run.completed", "payload": {"status": "succeeded"}},
        ]
    )

    assert result["invariants_pass"] is True
    assert result["turns"] == 1
    assert result["state_snapshots"] == 2


def test_replay_fails_when_turn_index_moves_backwards() -> None:
    result = replay.audit_events([_turn(2), _turn(1)])

    assert any(
        row["kind"] == "turn_order_regression"
        for row in result["violations"]
    )


def test_replay_flags_empty_claim_queue_judge_failure() -> None:
    events = [
        _turn(
            49,
            last_decision={
                "decision": "submit_claims",
                "decided_by": "model",
                "claim_obligation_ids": [],
            },
        ),
        {
            "event_type": "agent_runtime.tool_loop_turn_recorded",
            "payload": {
                "turn_index": 49,
                "status": "failed",
                "failure_attribution": {
                    "category": "claim_judge_returned_no_verdict"
                },
            },
        },
        {"event_type": "host_run.completed", "payload": {"status": "failed"}},
    ]

    result = replay.audit_events(events)
    kinds = {row["kind"] for row in result["violations"]}

    assert "claim_judge_no_verdict_failure" in kinds
    assert "empty_claim_submit_reached_verify" in kinds
    assert result["invariants_pass"] is False


def test_replay_counts_unique_contract_repairs_beyond_budget_snapshot() -> None:
    first = {
        "kind": "model_contract_repair",
        "turn_index": 4,
        "attempt": 1,
        "failure_signature": "repair_a",
    }
    second = {
        "kind": "model_contract_repair",
        "turn_index": 5,
        "attempt": 1,
        "failure_signature": "repair_b",
    }
    events = [
        _turn(1, context_metrics=[first], budget={"model_contract_failures": 0}),
        _turn(2, context_metrics=[first, second], budget={"model_contract_failures": 0}),
        _turn(3, context_metrics=[second], budget={"model_contract_failures": 0}),
        {"event_type": "host_run.completed", "payload": {"status": "succeeded"}},
    ]

    result = replay.audit_events(events)

    assert result["contract_failures"] == 2


def test_replay_flags_accepted_finding_without_domain_finding() -> None:
    events = [
        _turn(
            9,
            domain_ledger={
                "verdicts": [
                    {
                        "verdict_id": "v1",
                        "claim_kind": "finding",
                        "claim_class": "path_traversal",
                        "target": "http://target.test/fi",
                        "status": "accepted",
                        "evidence_refs": ["ev1"],
                    }
                ],
                "findings": [],
                "coverage_debt": [],
            },
        ),
        {"event_type": "host_run.completed", "payload": {"status": "failed"}},
    ]

    result = replay.audit_events(events)
    kinds = {row["kind"] for row in result["violations"]}

    assert "accepted_verdict_without_finding" in kinds
    assert result["invariants_pass"] is False


def test_baseline_compares_quality_and_efficiency_as_a_ratchet() -> None:
    failures = replay.compare_baseline(
        {
            "findings": 13,
            "turns": 108,
            "model_calls": 120,
            "cache_hit_rate": 0.82,
            "prompt_token_median": 62000,
            "coverage_debt": 40,
            "contract_failures": 22,
        },
        {
            "min_findings": 14,
            "max_turns": 100,
            "max_model_calls": 110,
            "min_cache_hit": 0.83,
            "max_prompt_token_median": 60000,
            "max_coverage_debt": 38,
            "max_contract_failures": 21,
        },
    )

    assert any(item.startswith("findings_regressed") for item in failures)
    assert any(item.startswith("turns_regressed") for item in failures)
    assert any(item.startswith("cache_hit_rate_regressed") for item in failures)
    assert any(item.startswith("contract_failures_regressed") for item in failures)


def test_compact_trace_is_self_contained_and_omits_raw_payloads() -> None:
    payload = {
        "events": [
            _turn(
                1,
                hypotheses=[{"id": "h1", "status": "testing"}],
                evidence_facts=[
                    {
                        "kind": "http_differential",
                        "target": "http://target.test/item",
                        "summary": "paired response delta",
                        "evidence_refs": ["ev1"],
                    }
                ],
                raw_http_body="must not be persisted",
            )
        ],
        "host_state": {
            "engagement_id": "eng-replay",
            "turn_index": 1,
            "terminal_status": "finished",
            "evidence_facts": [
                {
                    "kind": "http_differential",
                    "target": "http://target.test/item",
                    "summary": "paired response delta",
                    "evidence_refs": ["ev1"],
                }
            ],
            "domain_ledger": {"findings": [], "verdicts": []},
        },
    }

    trace = replay.compact_trace_payload(payload)
    result = replay.audit_events(trace)

    assert trace["schema_version"] == "netsec.host_contract_trace/1"
    assert trace["events"][0]["payload"]["evidence_fact_count"] == 1
    assert trace["host_state"]["evidence_facts"][0]["kind"] == "http_differential"
    assert "raw_http_body" not in json.dumps(trace)
    assert result["invariants_pass"] is True


def test_compact_trace_preserves_claim_judge_failure_evidence() -> None:
    payload = {
        "events": [
            _turn(
                49,
                last_decision={
                    "decision": "submit_claims",
                    "decided_by": "model",
                    "claim_obligation_ids": [],
                },
            ),
            {
                "event_type": "agent_runtime.tool_loop_turn_recorded",
                "payload": {
                    "turn_index": 49,
                    "status": "failed",
                    "failure_attribution": {
                        "category": "claim_judge_returned_no_verdict"
                    },
                },
            },
        ],
        "host_state": {"terminal_status": "failed"},
    }

    trace = replay.compact_trace_payload(payload)
    result = replay.audit_events(trace)
    kinds = {row["kind"] for row in result["violations"]}

    assert "claim_judge_no_verdict_failure" in kinds
    assert "empty_claim_submit_reached_verify" in kinds


def test_compressed_trace_is_deterministic_and_loadable(tmp_path: Path) -> None:
    payload = {
        "events": [_turn(1, hypotheses=[{"id": "h1", "status": "testing"}])],
        "host_state": {
            "engagement_id": "eng-compressed",
            "turn_index": 1,
            "terminal_status": "finished",
        },
    }
    rendered = (
        json.dumps(
            replay.compact_trace_payload(payload),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    )
    first = tmp_path / "trace-1.json.gz"
    second = tmp_path / "trace-2.json.gz"
    for path in (first, second):
        with path.open("wb") as raw:
            with gzip.GzipFile(
                filename="",
                fileobj=raw,
                mode="wb",
                mtime=0,
            ) as handle:
                handle.write(rendered.encode("utf-8"))

    assert first.read_bytes() == second.read_bytes()
    with gzip.open(first, "rt", encoding="utf-8") as handle:
        loaded = json.load(handle)
    assert loaded["schema_version"] == "netsec.host_contract_trace/1"


def test_behavior_trace_keeps_receipts_without_raw_response_bodies() -> None:
    payload = {
        "engagement_id": "eng-behavior",
        "events": [
            {
                "event_id": "evt-tool",
                "event_type": "host.tool_batch.completed",
                "payload": {
                    "turn_index": 1,
                    "last_decision": {"decision": "execute_tools"},
                    "budget": {"settlement_mode": False},
                    "settlement": {"debt_count": 1},
                    "recent_results": [
                        {
                            "call_id": "call-1",
                            "tool_id": "curl_http_probe",
                            "status": "success",
                            "summary": "HTTP/1.1 200 OK\nRAW_RESPONSE_BODY",
                            "request_arguments_preview": '{"url":"http://target.test"}',
                            "argument_fingerprint": "fingerprint-1",
                            "evidence_refs": ["ev-1"],
                        }
                    ],
                    "decision_journal": [
                        {
                            "turn_index": 1,
                            "effective_decision": "execute_tools",
                            "tool_calls": [{"call_id": "call-1"}],
                        }
                    ],
                    "raw_response_body": "RAW_RESPONSE_BODY",
                },
            },
            {
                "event_id": "evt-judge",
                "event_type": "host.evidence.judged",
                "payload": {
                    "turn_index": 2,
                    "last_decision": {"decision": "submit_claims"},
                    "domain_verdicts": [
                        {
                            "verdict_id": "v1",
                            "status": "accepted",
                            "evidence_refs": ["ev-1"],
                        }
                    ],
                },
            },
            {
                "event_id": "evt-report",
                "event_type": "agent_runtime.report_writer_completed",
                "payload": {"content_watermark": "evt-tool"},
            },
        ],
    }

    trace = replay.compact_behavior_trace(payload)

    assert trace["schema_version"] == "netsec.host_behavior_trace/1"
    assert [row["event_type"] for row in trace["events"]] == [
        "host.tool_batch.completed",
        "host.evidence.judged",
        "agent_runtime.report_writer_completed",
    ]
    assert "raw_response_body" not in json.dumps(trace)
    assert trace["events"][0]["payload"]["recent_results"][0]["call_id"] == "call-1"
    assert trace["events"][0]["payload"]["decision_journal"][0][
        "effective_decision"
    ] == "execute_tools"
    assert trace["events"][1]["payload"]["verdicts"][0]["verdict_id"] == "v1"


def test_behavior_replay_detects_r135_failure_shapes() -> None:
    payload = {
        "events": [
            {
                "event_type": "host.tool_batch.completed",
                "payload": {
                    "turn_index": 1,
                    "budget": {"settlement_mode": False},
                    "recent_results": [
                        {
                            "tool_id": "http_intruder",
                            "status": "success",
                            "summary": "Intruder completed: 6 payload(s), 6 matched.",
                            "argument_fingerprint": "same-action",
                        },
                        {
                            "tool_id": "http_intruder",
                            "status": "success",
                            "summary": "second receipt",
                            "argument_fingerprint": "same-action",
                        },
                    ],
                },
            },
            {
                "event_type": "host.agent_turn.completed",
                "payload": {"turn_index": 2, "budget": {"settlement_mode": True}},
            },
            {
                "event_type": "host.agent_turn.completed",
                "payload": {"turn_index": 3, "budget": {"settlement_mode": False}},
            },
            {
                "event_type": "host.agent_turn.completed",
                "payload": {"turn_index": 4, "budget": {"settlement_mode": True}},
            },
            {
                "event_type": "agent_runtime.report_writer_completed",
                "payload": {"content_watermark": "evt-1"},
            },
            {
                "event_type": "agent_framework.graph_run",
                "payload": {},
            },
            {
                "event_type": "agent_runtime.report_writer_completed",
                "payload": {"content_watermark": "evt-2"},
            },
        ]
    }

    result = replay.audit_behavior_trace(payload)
    kinds = {row["kind"] for row in result["failures"]}

    assert result["passed"] is False
    assert kinds == {
        "all_payloads_matched",
        "duplicate_successful_tool_action",
        "settlement_reopened",
        "report_writer_reopened_by_plumbing",
    }


def test_behavior_replay_accepts_one_discriminating_proof_and_one_report() -> None:
    payload = {
        "events": [
            {
                "event_type": "host.tool_batch.completed",
                "payload": {
                    "turn_index": 1,
                    "budget": {"settlement_mode": False},
                    "recent_results": [
                        {
                            "tool_id": "http_intruder",
                            "status": "success",
                            "summary": "Intruder completed: 6 payload(s), 1 matched.",
                            "argument_fingerprint": "credential-differential",
                        }
                    ],
                },
            },
            {
                "event_type": "host.agent_turn.completed",
                "payload": {"turn_index": 2, "budget": {"settlement_mode": True}},
            },
            {
                "event_type": "agent_framework.graph_run",
                "payload": {},
            },
            {
                "event_type": "agent_runtime.report_writer_completed",
                "payload": {"content_watermark": "evt-1"},
            },
        ]
    }

    result = replay.audit_behavior_trace(payload)

    assert result["passed"] is True
    assert result["settlement_window_count"] == 1
    assert result["report_writer_completion_count"] == 1


def test_all_payloads_matched_is_not_a_success_signature() -> None:
    payload = {
        "events": [
            {
                "event_type": "host.tool_batch.completed",
                "payload": {
                    "turn_index": 1,
                    "budget": {"settlement_mode": False},
                    "recent_results": [
                        {
                            "tool_id": "http_intruder",
                            "status": "failed",
                            "summary": (
                                "Intruder completed: 6 payload(s), 6 matched. "
                                "Every payload matched, so this is not a "
                                "credential-validity oracle."
                            ),
                            "argument_fingerprint": "ambiguous-intruder",
                        }
                    ],
                },
            },
            {
                "event_type": "host.agent_turn.completed",
                "payload": {"turn_index": 2, "budget": {"settlement_mode": True}},
            },
            {
                "event_type": "agent_runtime.report_writer_completed",
                "payload": {"content_watermark": "evt-1"},
            },
        ]
    }

    result = replay.audit_behavior_trace(payload)

    assert result["passed"] is True
    assert result["failures"] == []


def test_resource_retargeted_finding_is_matched_by_verdict_identity() -> None:
    payload = {
        "events": [],
        "host_state": {
            "domain_ledger": {
                "findings": [
                    {
                        "finding_id": "finding-upload-index",
                        "verdict_id": "verdict-upload-index",
                        "claim_class": "info_disclosure",
                        "target": "http://target.test/hackable/uploads",
                        "parameter": "",
                        "evidence_refs": ["ev-index"],
                    }
                ],
                "verdicts": [
                    {
                        "verdict_id": "verdict-upload-index",
                        "claim_kind": "finding",
                        "status": "accepted",
                        "claim_class": "info_disclosure",
                        "target": "http://target.test/hackable/uploads/marker.php",
                        "parameter": "",
                        "evidence_refs": ["ev-index"],
                        "report_fields": {"title": "Directory listing"},
                    }
                ],
                "coverage_debt": [],
            }
        },
    }

    result = replay.audit_events(payload)
    kinds = {row["kind"] for row in result["violations"]}

    assert "accepted_verdict_without_finding" not in kinds


def test_r133_golden_trace_replays_without_invariant_violations() -> None:
    trace_path = ROOT / "docs" / "history" / "runs" / "r133-host-contract-trace.json.gz"
    with gzip.open(trace_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    result = replay.audit_events(trace)

    assert result["invariants_pass"] is True
    assert result["violations"] == []
    assert result["findings"] == 14


def test_r141_unknown_terminal_evidence_is_deferred_before_judge() -> None:
    trace_path = ROOT / "docs" / "history" / "runs" / "r141-host-contract-trace.json.gz"
    with gzip.open(trace_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    host_state = trace["host_state"]
    target_review = next(
        row
        for row in host_state["obligations"]
        if row.get("id") == "obligation:objective:target_review"
    )
    unknown_ref = (
        "ev_tool_host_asset_url_798054e338c75cb22395_"
        "handoff_713b8e39f79d71a7:4a2cdf1e2296129eb9b0"
    )
    target = str(target_review["target"])
    state = HostTargetLoopState(
        engagement_id=trace["engagement_id"],
        host_run_id="host_asset_url_798054e338c75cb22395_handoff_713b8e39f79d71a7",
        target=target,
        turn_index=107,
        phase_label="close",
        evidence_refs=list(host_state.get("evidence_refs") or ()),
        evidence_facts=list(host_state.get("evidence_facts") or ()),
        obligations={
            "obligation:objective:target_review": {
                **target_review,
                "status": "ready_for_claim",
            }
        },
    )

    with pytest.raises(ValueError, match="claim_evidence_ref_unknown"):
        validate_agent_decision_turn(
            state,
            {
                "decision": "submit_claims",
                "phase_label": "validate",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:objective:target_review",
                        "claim_class": "target_review",
                        "claim_kind": "coverage",
                        "claim_goal": "refute",
                        "target": target,
                        "method": "GET",
                        "evidence_refs": list(target_review.get("evidence_refs") or ()),
                        "reason": "The recorded target review cannot cite absent evidence.",
                    }
                ],
            },
        )

    assert unknown_ref in json.dumps(target_review)


def test_r143_golden_trace_freezes_lifecycle_and_capability_regression() -> None:
    contract_path = ROOT / "docs" / "history" / "runs" / "r143-host-contract-trace.json.gz"
    behavior_path = ROOT / "docs" / "history" / "runs" / "r143-behavior-trace.json.gz"
    with gzip.open(contract_path, "rt", encoding="utf-8") as handle:
        contract_trace = json.load(handle)
    with gzip.open(behavior_path, "rt", encoding="utf-8") as handle:
        behavior_trace = json.load(handle)

    contract = replay.audit_events(contract_trace)
    behavior = replay.audit_behavior_trace(behavior_trace)

    assert contract["invariants_pass"] is True
    assert contract["violations"] == []
    assert contract["terminal_status"] == "finished"
    assert contract["findings"] == 8
    assert contract["coverage_debt"] == 25
    assert {
        row["kind"] for row in behavior["failures"]
    } == {"duplicate_successful_tool_action"}


def test_r143_revision_merge_does_not_legitimize_missing_scope() -> None:
    contract_path = ROOT / "docs" / "history" / "runs" / "r143-host-contract-trace.json.gz"
    with gzip.open(contract_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    host_state = trace["host_state"]
    state = HostTargetLoopState(
        engagement_id=trace["engagement_id"],
        host_run_id="host_asset_url_798054e338c75cb22395_handoff_b403fd5ba713ae37",
        target="http://127.0.0.1:9100/",
        obligations={
            str(row["id"]): dict(row) for row in host_state.get("obligations") or ()
        },
        hypotheses=list(host_state.get("hypotheses") or ()),
        evidence_facts=list(host_state.get("evidence_facts") or ()),
        evidence_refs=list(host_state.get("evidence_refs") or ()),
    )

    ledger = build_canonical_domain_ledger(state)
    accepted = [row for row in ledger.verdicts if row.status == "accepted"]
    traversal = next(
        row for row in ledger.verdicts if row.claim_class == "path_traversal"
    )

    assert accepted
    assert all(row.missing == () for row in accepted)
    assert traversal.missing == ()


def test_r145_golden_trace_preserves_partial_coverage_and_repeat_regression() -> None:
    contract_path = ROOT / "docs" / "history" / "runs" / "r145-host-contract-trace.json.gz"
    behavior_path = ROOT / "docs" / "history" / "runs" / "r145-behavior-trace.json.gz"
    with gzip.open(contract_path, "rt", encoding="utf-8") as handle:
        contract_trace = json.load(handle)
    with gzip.open(behavior_path, "rt", encoding="utf-8") as handle:
        behavior_trace = json.load(handle)

    contract = replay.audit_events(contract_trace)
    behavior = replay.audit_behavior_trace(behavior_trace)

    assert contract["invariants_pass"] is True
    assert contract["violations"] == []
    assert contract["terminal_status"] == "finished"
    assert contract["turns"] == 110
    assert contract["findings"] == 16
    assert contract["coverage_debt"] == 17
    assert len(
        [
            row
            for row in behavior["failures"]
            if row["kind"] == "duplicate_successful_tool_action"
        ]
    ) == 7


def test_r124_golden_trace_preserves_the_twenty_finding_high_watermark() -> None:
    contract_path = ROOT / "docs" / "history" / "runs" / "r124-host-contract-trace.json.gz"
    with gzip.open(contract_path, "rt", encoding="utf-8") as handle:
        contract_trace = json.load(handle)

    contract = replay.audit_events(contract_trace)

    assert contract["invariants_pass"] is True
    assert contract["violations"] == []
    assert contract["terminal_status"] == "budget_exhausted"
    assert contract["turns"] == 117
    assert contract["findings"] == 20
    assert contract["coverage_debt"] == 16


def test_r148_golden_trace_is_a_capability_failure_baseline() -> None:
    contract_path = ROOT / "docs" / "history" / "runs" / "r148-host-contract-trace.json.gz"
    with gzip.open(contract_path, "rt", encoding="utf-8") as handle:
        contract_trace = json.load(handle)

    contract = replay.audit_events(contract_trace)

    assert contract["invariants_pass"] is True
    assert contract["turns"] == 115
    assert contract["findings"] == 13
    assert contract["coverage_debt"] == 27
    assert contract["findings"] < 20


def test_r146_golden_trace_preserves_false_unreachable_regression() -> None:
    contract_path = ROOT / "docs" / "history" / "runs" / "r146-host-contract-trace.json.gz"
    behavior_path = ROOT / "docs" / "history" / "runs" / "r146-behavior-trace.json.gz"
    with gzip.open(contract_path, "rt", encoding="utf-8") as handle:
        contract_trace = json.load(handle)
    with gzip.open(behavior_path, "rt", encoding="utf-8") as handle:
        behavior_trace = json.load(handle)

    contract = replay.audit_events(contract_trace)
    behavior = replay.audit_behavior_trace(behavior_trace)

    assert contract["invariants_pass"] is True
    assert contract["terminal_status"] == "budget_exhausted"
    assert contract["turns"] == 102
    assert contract["findings"] == 12
    assert contract["coverage_debt"] == 26
    assert len(
        [
            row
            for row in behavior["failures"]
            if row["kind"] == "duplicate_successful_tool_action"
        ]
    ) == 6
    assert "report_writer_reopened_by_plumbing" in {
        row["kind"] for row in behavior["failures"]
    }


def test_r135_behavior_trace_preserves_the_failure_signatures() -> None:
    trace_path = ROOT / "docs" / "history" / "runs" / "r135-behavior-trace.json.gz"
    with gzip.open(trace_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    result = replay.audit_behavior_trace(trace)
    kinds = {row["kind"] for row in result["failures"]}
    settlement = next(
        row for row in result["failures"] if row["kind"] == "settlement_reopened"
    )

    assert trace["schema_version"] == "netsec.host_behavior_trace/1"
    assert result["passed"] is False
    assert result["settlement_window_count"] == 2
    assert result["report_writer_completion_count"] == 2
    assert settlement["turns"] == [102, 110]
    assert {
        "all_payloads_matched",
        "duplicate_successful_tool_action",
        "settlement_reopened",
        "report_writer_reopened_by_plumbing",
    } <= kinds


def test_r135_execute_tool_decisions_run_through_current_host_validation() -> None:
    trace_path = ROOT / "docs" / "history" / "runs" / "r135-behavior-trace.json.gz"
    with gzip.open(trace_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    prior_results: list[dict] = []
    accepted_turns: list[int] = []
    suppressed_turns: list[int] = []
    for event in trace["events"]:
        if event["event_type"] != "host.tool_batch.completed":
            continue
        payload = event["payload"]
        decision = payload.get("last_decision") or {}
        if decision.get("decision") != "execute_tools":
            continue
        calls = []
        for index, result in enumerate(payload.get("recent_results") or ()):
            try:
                arguments = json.loads(
                    result.get("request_arguments_preview") or "{}"
                )
            except (TypeError, ValueError):
                arguments = {}
            calls.append(
                {
                    "call_id": result.get("call_id") or f"replay-{index}",
                    "tool_id": result.get("tool_id"),
                    "arguments": arguments,
                }
            )
        state = HostTargetLoopState(
            engagement_id=payload.get("engagement_id") or "eng-replay",
            host_run_id=payload.get("host_run_id") or "run-replay",
            target=payload.get("target") or "http://target.test/",
            turn_index=int(payload.get("turn_index") or 0),
            phase_label=payload.get("phase_label") or "",
            hypotheses=list(payload.get("hypotheses") or ()),
            obligations={
                str(row.get("id")): dict(row)
                for row in payload.get("obligations") or ()
                if row.get("id")
            },
            evidence_refs=list(payload.get("evidence_refs") or ()),
            input_points=list(payload.get("input_points") or ()),
            discovered_endpoints=list(payload.get("discovered_endpoints") or ()),
            visited_endpoints=list(payload.get("visited_endpoints") or ()),
            surface_review_records=list(
                payload.get("surface_review_records") or ()
            ),
            durable_mutations=list(payload.get("durable_mutations") or ()),
            recent_results=prior_results[-24:],
            budget=dict(payload.get("budget") or {}),
        )
        update, _condition = validate_agent_decision_turn(
            state,
            {
                "decision": "execute_tools",
                "phase_label": payload.get("phase_label") or "observe",
                "reason": decision.get("reason") or "recorded decision replay",
                "tool_calls": calls,
            },
        )
        accepted_turns.append(state.turn_index)
        if any(
            row.get("kind") == "duplicate_tool_calls_suppressed"
            for row in update.memory[-5:]
        ):
            suppressed_turns.append(state.turn_index)
        for result in payload.get("recent_results") or ():
            try:
                arguments = json.loads(
                    result.get("request_arguments_preview") or "{}"
                )
            except (TypeError, ValueError):
                arguments = {}
            prior_results.append(
                {
                    "tool_id": result.get("tool_id"),
                    "status": result.get("status"),
                    "argument_fingerprint": result.get("argument_fingerprint"),
                    "request_arguments": arguments,
                }
            )

    assert len(accepted_turns) == 70
    assert suppressed_turns == [36, 40, 55]
