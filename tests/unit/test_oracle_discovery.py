"""Acceptance: the system discovers and submits to shape-different oracles itself.

The oracles live in ``scripts/synthetic_eval_oracles.py`` and are *targets*.
No production code knows their endpoints, their answer field/header, their
content type, or their success signal — the platform has to learn all of it by
reconnoitering the service (advertised contract, then the service's own
rejection) exactly as it would for any real evaluation harness.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.benchmark_oracle import (  # noqa: E402
    OracleContract,
    contract_from_events,
    contract_from_mapping,
    discover_oracle_contract,
    evaluate_success_signal,
    load_benchmark_profile,
    merge_contracts,
    recon_and_submit,
)


def _load_harness():
    spec = importlib.util.spec_from_file_location(
        "synthetic_eval_oracles", ROOT / "scripts" / "synthetic_eval_oracles.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


HARNESS = _load_harness()


@pytest.mark.parametrize(
    ("oracle_factory", "expected_shape", "expected_source"),
    (
        (HARNESS.JsonBodyOracle, "single_value:answer", "openapi_schema"),
        (HARNESS.HeaderOracle, "header:X-Submission-Answer", "service_index"),
        (HARNESS.PlainStringScoreOracle, "raw_string", "html_form"),
    ),
)
def test_shape_different_oracles_are_discovered_and_submitted(
    oracle_factory, expected_shape, expected_source
) -> None:
    oracle = oracle_factory()
    server, base_url = oracle.start()
    try:
        outcome = recon_and_submit(
            base_url,
            task="synthetic evaluation",
            target="http://target.test/",
            findings=HARNESS.FINDINGS,
            proof_text=oracle.answer,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert outcome.verdict == "success", outcome.attempts
    assert outcome.contract is not None
    assert expected_source in outcome.contract.source
    assert any(attempt["payload_shape"] == expected_shape for attempt in outcome.attempts), outcome.attempts
    assert outcome.attempts[-1]["http_status"] == 200
    # The oracle really received the answer in that shape, not in our default.
    assert oracle.received, "the oracle saw no request at all"


def test_silent_oracle_is_unknown_and_never_success() -> None:
    oracle = HARNESS.SilentOracle()
    server, base_url = oracle.start()
    try:
        outcome = recon_and_submit(
            base_url,
            task="synthetic evaluation",
            target="http://target.test/",
            findings=HARNESS.FINDINGS,
            proof_text=oracle.answer,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert outcome.ok is True, "the submission itself is reachable and accepted"
    assert outcome.attempts[-1]["http_status"] == 200
    assert outcome.verdict == "unknown", "HTTP 200 without a success signal is not success"
    assert outcome.verdict_source == ""


def test_a_learned_contract_is_reused_instead_of_rediscovered_by_trial() -> None:
    """The learned shape is remembered in the run scope and reused."""

    oracle = HARNESS.HeaderOracle()
    server, base_url = oracle.start()
    try:
        first = recon_and_submit(
            base_url,
            task="t",
            target="http://target.test/",
            findings=HARNESS.FINDINGS,
            proof_text=oracle.answer,
        )
        assert len(first.attempts) == 2, "first run learns the header from the 400"
        assert first.contract is not None
        second = recon_and_submit(
            base_url,
            task="t",
            target="http://target.test/",
            findings=HARNESS.FINDINGS,
            proof_text=oracle.answer,
            remembered=first.contract,
        )
    finally:
        server.shutdown()
        server.server_close()

    assert second.verdict == "success"
    assert len(second.attempts) == 1, "a remembered contract submits correctly on the first try"


def test_contract_learned_from_a_named_header_rejection_keeps_the_endpoint() -> None:
    from netsec_control_plane.benchmark_oracle import infer_oracle_contract_from_rejection

    learned = infer_oracle_contract_from_rejection(
        400, "missing required header 'X-Submission-Answer'"
    )
    assert learned is not None
    assert learned.location == "header"
    assert learned.field_name == "X-Submission-Answer"
    advertised = OracleContract(endpoint="/check", method="POST", source="service_index")
    merged = merge_contracts(learned, advertised)
    assert merged is not None
    assert merged.endpoint == "/check"
    assert merged.location == "header"


def test_result_route_named_in_a_rejection_is_learned() -> None:
    from netsec_control_plane.benchmark_oracle import infer_oracle_contract_from_rejection

    learned = infer_oracle_contract_from_rejection(
        404, "no route at /answer; POST /submit-answer instead"
    )
    assert learned is not None
    assert learned.endpoint == "/submit-answer"


def test_success_signal_must_be_explicit() -> None:
    assert evaluate_success_signal(json.dumps({"status": True}), 200) == ("success", "")
    assert evaluate_success_signal(json.dumps({"status": False}), 200)[0] == "not_success"
    # A bare HTTP 200 with a non-committal body is not an approval.
    assert evaluate_success_signal("<html>hello</html>", 200)[0] == "unknown"
    assert evaluate_success_signal(json.dumps({"ok": 1}), 200)[0] == "unknown"
    # A bare score is only a verdict when the service stated the criterion.
    assert evaluate_success_signal(json.dumps({"score": 100}), 200)[0] == "unknown"
    scored = OracleContract(success_signal="json:score>=100")
    assert evaluate_success_signal(json.dumps({"score": 100}), 200, contract=scored)[0] == "success"
    assert evaluate_success_signal(json.dumps({"score": 40}), 200, contract=scored)[0] == "not_success"


def _event(payload: dict, event_type: str = "agent_runtime.tool_loop_turn_recorded") -> SimpleNamespace:
    return SimpleNamespace(event_type=event_type, payload=payload)


def test_model_reconnaissance_contract_is_picked_up_from_the_run_scope() -> None:
    """The model's own recon (existing tools) lands in the run scope and is reused."""

    events = (
        _event(
            {
                "metadata": {
                    "oracle_contracts": [
                        {
                            "proof_channel": "http://oracle.test",
                            "endpoint": "/verify",
                            "method": "POST",
                            "location": "header",
                            "field_name": "X-Proof",
                            "success_signal": "json:passed==true",
                            "evidence_requirement": "exact file content",
                        }
                    ]
                }
            }
        ),
    )
    contract = contract_from_events(events, "http://oracle.test")
    assert contract is not None
    assert contract.source == "model_recon"
    assert contract.endpoint == "/verify"
    assert contract.location == "header"
    assert contract.field_name == "X-Proof"
    assert contract.success_signal == "json:passed==true"


def test_operator_profile_is_optional_and_applied_when_present(tmp_path) -> None:
    # No profile file at all: discovery still works (covered by the tests above).
    assert load_benchmark_profile("http://127.0.0.1:9", repo_root=tmp_path) is None

    (tmp_path / "configs").mkdir()
    (tmp_path / "configs" / "benchmark-profiles.yaml").write_text(
        "schema_version: netsec.benchmark_profiles/1\n"
        "enabled: true\n"
        "profiles:\n"
        "  - name: example\n"
        "    base_url: http://127.0.0.1:9\n"
        "    endpoint: /custom\n"
        "    method: PUT\n"
        "    location: header\n"
        "    field_name: X-Custom\n"
        "    success_signal: 'json:ok==true'\n",
        encoding="utf-8",
    )
    contract = load_benchmark_profile("http://127.0.0.1:9", repo_root=tmp_path)
    assert contract is not None
    assert contract.source == "profile"
    assert contract.endpoint == "/custom"
    assert contract.method == "PUT"
    assert contract.location == "header"


def test_profile_can_short_circuit_discovery_without_touching_the_service() -> None:
    profile = contract_from_mapping(
        {
            "base_url": "http://offline.harness.test",
            "endpoint": "/submit",
            "field_name": "answer",
            "success_signal": "json:solved==true",
        },
        source="profile",
    )
    assert profile is not None
    called: list[str] = []

    def _never(url: str, timeout: int = 6):
        called.append(url)
        return 0, {}, "unreachable"

    contract, probe_log = discover_oracle_contract(
        "http://offline.harness.test", profile=profile, fetch=_never
    )
    assert contract is not None
    assert contract.endpoint == "/submit"
    assert called == [], "a complete operator profile needs no probing"
    assert probe_log and probe_log[0]["kind"] == "profile"


def test_file_drop_oracle_is_served_by_writing_the_evidence_artifact() -> None:
    """Some evaluators read the answer from a file instead of an HTTP request."""

    oracle = HARNESS.FileDropOracle()
    server, base_url = oracle.start()
    try:
        outcome = recon_and_submit(
            base_url,
            task="synthetic evaluation",
            target="http://target.test/",
            findings=HARNESS.FINDINGS,
            proof_text=oracle.answer,
        )
        assert outcome.contract is not None
        assert outcome.contract.location == "file"
        assert outcome.contract.output_path == oracle.output_path
        assert outcome.attempts[-1]["method"] == "WRITE"
        assert outcome.attempts[-1]["ok"] is True
        verdict, _message, _raw = HARNESS.probe_verdict(outcome.contract, base_url)
    finally:
        server.shutdown()
        server.server_close()

    assert verdict == "success", "the declared verdict route confirms the written answer"


def test_answer_files_outside_the_allowed_roots_are_refused() -> None:
    from netsec_control_plane.benchmark_oracle import allowed_output_roots, write_oracle_output

    first_root = allowed_output_roots()[0]
    outside = first_root.parent / "definitely-outside-the-artifact-roots" / "answer.txt"
    contract = OracleContract(location="file", output_path=str(outside))
    outcome = write_oracle_output(contract, "ANSWER")
    assert outcome["ok"] is False
    assert "refused" in str(outcome["error"])
    assert not outside.exists(), "the primitive must not write outside the artifact/temp roots"
