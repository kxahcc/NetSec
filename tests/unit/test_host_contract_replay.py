from __future__ import annotations

import importlib.util
import gzip
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "host_contract_replay",
    ROOT / "scripts" / "host_contract_replay.py",
)
assert SPEC and SPEC.loader
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)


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
    assert result["prompt_token_median"] == 4000
    assert result["host_prompt_token_median"] == 6000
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
    trace_path = ROOT / "docs" / "r133-host-contract-trace.json.gz"
    with gzip.open(trace_path, "rt", encoding="utf-8") as handle:
        trace = json.load(handle)

    result = replay.audit_events(trace)

    assert result["invariants_pass"] is True
    assert result["violations"] == []
    assert result["findings"] == 14
