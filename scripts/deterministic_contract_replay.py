#!/usr/bin/env python3
"""Replay deterministic post-R164 contracts without target or model calls."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Callable


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopState,
    _compact_durable_tool_result,
    _execution_observation_control,
    _proof_tail_turn_allowance,
)
from netsec_agent_framework.domain_ledger import build_canonical_domain_ledger  # noqa: E402
from netsec_agent_framework.host_target_context import HostTargetPromptAssembler  # noqa: E402
from netsec_agent_framework.tool_gateway import durable_mutation_signal  # noqa: E402
from netsec_control_plane.host_target_state_contract import (  # noqa: E402
    validate_host_target_state_transition,
)
from netsec_control_plane.host_target_worker import (  # noqa: E402
    _HOST_TARGET_TOOL_CONTRACT_HINTS,
    _parse_leading_balanced_decision_object,
    _parse_truncated_decision_object,
)
from netsec_control_plane.runner_tool_mixins import (  # noqa: E402
    _normalize_query_parameter_map,
)
from netsec_v2_contracts import ContractViolation  # noqa: E402


def _scenario(name: str, check: Callable[[], None]) -> dict[str, Any]:
    try:
        check()
    except Exception as exc:  # noqa: BLE001 - replay must report every failure
        return {
            "name": name,
            "status": "failed",
            "error_type": type(exc).__name__,
            "error": str(exc),
        }
    return {"name": name, "status": "passed", "error_type": "", "error": ""}


def replay() -> dict[str, Any]:
    scenarios: list[dict[str, Any]] = []

    def scalar_query() -> None:
        assert _normalize_query_parameter_map(
            {"username": "admin", "password": ["password"], "Login": ""}
        ) == {
            "username": ["admin"],
            "password": ["password"],
            "Login": [""],
        }

    scenarios.append(_scenario("scalar_query_parameters", scalar_query))

    def proof_tail() -> None:
        surfaces = [
            {"endpoint": f"http://target.test/mechanism/{index}"}
            for index in range(5)
        ]
        assert _proof_tail_turn_allowance(surfaces) == 10
        assert _proof_tail_turn_allowance(
            [
                {"endpoint": f"http://target.test/mechanism/{index}"}
                for index in range(12)
            ]
        ) == 12

    scenarios.append(_scenario("proof_tail_scaling", proof_tail))

    def transient_post() -> None:
        signal = durable_mutation_signal(
            "browser_verify",
            {
                "url": "http://target.test/csp",
                "script": {
                    "actions": [
                        {"kind": "fill", "selector": "input[name=include]", "value": "jsonp"},
                        {"kind": "click", "selector": "input[type=submit]"},
                        {"kind": "expect", "script": "document.title === 'marker'"},
                    ]
                },
            },
        )
        assert signal == ""
        assert "transient POST form" in _HOST_TARGET_TOOL_CONTRACT_HINTS[
            "browser_verify"
        ]

    scenarios.append(_scenario("transient_post_contract", transient_post))

    def observation_freshness() -> None:
        call = {
            "call_id": "call-refresh",
            "tool_id": "curl_http_probe",
            "arguments": {
                "url": "http://target.test/oracle",
                "method": "GET",
                "fresh_observation": True,
                "reuse_policy": "refresh",
            },
        }
        result = {
            "call_id": "call-refresh",
            "tool_id": "curl_http_probe",
            "status": "success",
            "request_arguments": call["arguments"],
            "turn_index": 9,
        }
        result["observation_control"] = _execution_observation_control(result, call)
        result["intentional_refresh"] = True
        compact = _compact_durable_tool_result(result)
        assert compact["observation_control"]["fresh_observation"] is True
        assert compact["observation_control"]["reuse_policy"] == "refresh"
        assert compact["intentional_refresh"] is True

    scenarios.append(_scenario("observation_freshness_compaction", observation_freshness))

    def truncated_decision() -> None:
        recovered = _parse_truncated_decision_object(
            '{"decision":"finish","phase_label":"close","reason":"complete"'
        )
        assert recovered.get("decision") == "finish"

    scenarios.append(_scenario("truncated_decision_recovery", truncated_decision))

    def trailing_decision_noise() -> None:
        recovered = _parse_leading_balanced_decision_object(
            '{"decision":"record_state","reason":"complete"}\n'
            '{"compat":"trailing provider metadata"}'
        )
        assert recovered.get("decision") == "record_state"
        assert _parse_leading_balanced_decision_object(
            'prose {"decision":"finish"}'
        ) == {}

    scenarios.append(_scenario("leading_decision_object_recovery", trailing_decision_noise))

    def terminal_state_guard() -> None:
        validate_host_target_state_transition(
            {
                "engagement_id": "eng",
                "host_run_id": "run",
                "target": "http://target.test/",
                "turn_index": 4,
                "terminal_status": "",
                "evidence_refs": ["ev-1"],
                "obligations": {"obligation:1": {"status": "accepted"}},
            },
            {
                "engagement_id": "eng",
                "host_run_id": "run",
                "target": "http://target.test/",
                "turn_index": 5,
                "terminal_status": "",
                "evidence_refs": ["ev-1", "ev-2"],
                "obligations": {"obligation:1": {"status": "accepted"}},
            },
        )
        try:
            validate_host_target_state_transition(
                {
                    "engagement_id": "eng",
                    "host_run_id": "run",
                    "target": "http://target.test/",
                    "turn_index": 5,
                    "terminal_status": "finished",
                },
                {
                    "engagement_id": "eng",
                    "host_run_id": "run",
                    "target": "http://target.test/",
                    "turn_index": 6,
                    "terminal_status": "finished",
                },
            )
        except ContractViolation:
            return
        raise AssertionError("terminal state rewrite was accepted")

    scenarios.append(_scenario("terminal_state_persistence_guard", terminal_state_guard))

    def coverage_dispositions() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-replay",
            host_run_id="run-replay",
            target="http://target.test/",
            turn_index=3,
            visited_endpoints=["http://target.test/item"],
            surface_review_records=[
                {
                    "endpoint": "http://target.test/static",
                    "method": "GET",
                    "disposition": "not_applicable",
                    "reason": "static resource",
                    "basis": ["ev-static"],
                    "turn_index": 2,
                }
            ],
            durable_mutations=[
                {
                    "mutation_id": "mutation-replay",
                    "cleanup_status": "verified",
                    "cleanup_basis": "change_readback_rollback_verified",
                    "endpoints": ["http://target.test/item"],
                    "turn_index": 3,
                }
            ],
        )
        ledger = build_canonical_domain_ledger(state)
        statuses = {(row.kind, row.status) for row in ledger.coverage_dispositions}
        assert ("surface_review", "not_applicable") in statuses
        assert ("endpoint_visit", "observed") in statuses
        assert ("mutation", "restored") in statuses
        assert ledger.summary()["coverage_disposition_count"] == len(
            ledger.coverage_dispositions
        )

    scenarios.append(_scenario("coverage_disposition_history", coverage_dispositions))

    def context_chunk_projection() -> None:
        state = HostTargetLoopState(
            engagement_id="eng-context-replay",
            host_run_id="run-context-replay",
            target="http://target.test/",
            turn_index=300,
            transcript=[
                {
                    "role": "user",
                    "content": json.dumps(
                        {"kind": "historical_observation", "summary": "x" * 1800}
                    ),
                }
                for _ in range(300)
            ],
        )
        prompt = HostTargetPromptAssembler()(state)
        metrics = prompt.segment_metrics
        assert metrics["history_projection_chunk_count"] >= 8
        assert metrics["history_projection_compacted_messages"] >= 256
        assert metrics["history_projection_saved_chars"] > 0
        assert metrics["prompt_chars"] < 200_000

    scenarios.append(_scenario("context_chunk_projection", context_chunk_projection))

    return {
        "schema_version": "netsec.deterministic_contract_replay/1",
        "source_run": "r164",
        "passed": all(row["status"] == "passed" for row in scenarios),
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = replay()
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
