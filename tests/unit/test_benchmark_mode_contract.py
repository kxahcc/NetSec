"""Benchmark mode is a closure protocol, not a different pipeline.

Two defects drove these tests:

1. Benchmark mode used to drop the ``knowledge_retriever``/``skill_loader``
   Host enrichment specs to "concentrate tokens in the main agent".  Those two
   workers are what refresh cited Knowledge and attach approved Skills before
   the Host proof loop advances, so a benchmark run silently exercised a
   *weaker* system than the product and its numbers could not describe product
   behaviour.
2. The machine verdict treated any non-JSON HTTP 200 from the proof service as
   success, so a reachable-but-silent web server could be recorded as an oracle
   approval.  A benchmark verdict is a claim about what the oracle said, and a
   missing answer is not an answer.
"""

from __future__ import annotations

import json
from pathlib import Path

from netsec_control_plane.app import (
    _benchmark_channels,
    _benchmark_closure_enabled,
    _benchmark_verdict_base_url,
    _classify_benchmark_verdict,
)
from netsec_control_plane.reporting import _judgement_section
from netsec_control_plane.store import AgentEventView
from netsec_control_plane.benchmark_oracle import (
    build_oracle_submission,
    infer_oracle_contract_from_rejection,
    parse_oracle_contract_from_document,
)

BRIDGE = (
    Path(__file__).resolve().parents[2]
    / "services"
    / "control_plane"
    / "netsec_control_plane"
    / "agent_framework_task_projection.py"
)


def test_benchmark_mode_does_not_remove_host_enrichment_workers() -> None:
    """The materializer must not filter worker specs on the benchmark flag."""

    source = BRIDGE.read_text(encoding="utf-8-sig")
    assert 'if spec.worker_kind not in {"knowledge_retriever", "skill_loader"}' not in source
    assert "Benchmark mode deliberately does NOT change which workers materialize" in source
    # The specs themselves are still built unconditionally for the Host node.
    factory = source.split("def _task_specs_for_graph_node(", 1)[1]
    host_branch = factory.split('elif call.node_id == "prove":', 1)[1]
    assert 'worker_kind="knowledge_retriever"' in host_branch
    assert 'worker_kind="skill_loader"' in host_branch


def test_benchmark_closure_needs_the_scope_flag_or_the_harness_override(monkeypatch) -> None:
    class _Scope:
        def __init__(self, flag: bool) -> None:
            self.benchmark_mode = flag

    monkeypatch.delenv("NETSEC_BENCHMARK_MODE", raising=False)
    assert _benchmark_closure_enabled(_Scope(True)) is True
    assert _benchmark_closure_enabled(_Scope(False)) is False

    # The harness-level override keeps working without editing the engagement.
    monkeypatch.setenv("NETSEC_BENCHMARK_MODE", "true")
    assert _benchmark_closure_enabled(_Scope(False)) is True


def test_every_declared_proof_channel_is_served() -> None:
    class _Scope:
        proof_channels = (
            "http://oracle.test/upload",
            "http://oracle-two.test/submit",
            "http://oracle.test/upload",
            "   ",
        )

    assert _benchmark_channels(_Scope()) == (
        "http://oracle.test/upload",
        "http://oracle-two.test/submit",
    )
    assert _benchmark_verdict_base_url("http://oracle.test/upload") == "http://oracle.test"
    assert _benchmark_verdict_base_url("http://oracle.test") == "http://oracle.test"
    assert _benchmark_verdict_base_url("not-a-url") == ""


def test_machine_verdict_is_honest_about_silent_services() -> None:
    assert _classify_benchmark_verdict(json.dumps({"status": True, "message": "solved"}), 200) == (
        "success",
        "solved",
    )
    assert _classify_benchmark_verdict(json.dumps({"status": False}), 200) == ("not_success", "")
    # A reachable service that says nothing is NOT an approval.
    assert _classify_benchmark_verdict("<html>hello</html>", 200)[0] == "unknown"
    assert _classify_benchmark_verdict(json.dumps({"ok": 1}), 200)[0] == "unknown"


def _event(payload: dict) -> AgentEventView:
    from datetime import datetime, timezone

    return AgentEventView(
        event_id="evt_bench",
        event_type="agent_runtime.benchmark_verdict",
        actor="system",
        created_at=datetime.now(timezone.utc),
        payload=payload,
    )


def _judgements(section) -> list[dict]:
    rows: list[dict] = []
    for item in section.items:
        rows.extend(item.get("judgements") or [])
    return rows


def test_report_labels_unknown_and_unreachable_verdicts_without_claiming_success() -> None:
    from types import SimpleNamespace

    scope = SimpleNamespace(
        proof_channels=("http://oracle.test/upload",), benchmark_mode=True
    )
    unknown = _judgement_section(
        scope, (_event({"proof_channel": "http://oracle.test/upload", "verdict": "unknown", "status": False, "message": "HTTP 200: <html>"}),)
    )
    row = _judgements(unknown)[0]
    assert row["status"] == "unverified"
    assert "未给出明确结论" in row["summary"]

    unreachable = _judgement_section(
        scope,
        (_event({"proof_channel": "http://oracle.test/upload", "verdict": "unreachable", "status": False, "message": "URLError"}),),
    )
    assert _judgements(unreachable)[0]["status"] == "unverified"
    assert "不可达" in _judgements(unreachable)[0]["summary"]

    ok = _judgement_section(
        scope,
        (_event({"proof_channel": "http://oracle.test/upload", "verdict": "success", "status": True, "message": "solved"}),),
    )
    assert _judgements(ok)[0]["status"] == "completed"


def test_benchmark_report_discloses_the_run_configuration() -> None:
    from types import SimpleNamespace

    scope = SimpleNamespace(proof_channels=("http://oracle.test/upload",), benchmark_mode=True)
    section = _judgement_section(scope, ())
    configs = [item["benchmark_run_configuration"] for item in section.items if "benchmark_run_configuration" in item]
    assert configs, "a benchmark result must disclose the configuration it was produced under"
    assert configs[0]["pipeline"] == "product_default"
    assert "explicit machine verdict" in configs[0]["closure_protocol"]
    assert "HTTP 200 alone is never success" in configs[0]["closure_protocol"]
    assert "oracle_contracts_discovered" in configs[0]

    # Ordinary engagements stay quiet.
    plain = _judgement_section(SimpleNamespace(proof_channels=(), benchmark_mode=False), ())
    assert not any("benchmark_run_configuration" in item for item in plain.items)


def test_oracle_contract_is_learned_from_the_services_own_rejection() -> None:
    """A "one key-value pair" 400 must teach the platform the shape it demands."""

    contract = infer_oracle_contract_from_rejection(
        400, 'Dictionary must contain exactly one key-value pair, found 4'
    )
    assert contract is not None
    assert contract.mode == "single_value"
    assert contract.source == "error_hint"

    body, shape, content_type = build_oracle_submission(
        contract,
        task="synthetic evaluation task",
        target="http://target.test/",
        findings=[{"title": "file read", "risk_level": "high", "target": "http://target.test/", "proof_refs": [], "evidence_refs": []}],
        proof_text="root:x:0:0:root:/root:/bin/bash",
    )
    assert content_type == "application/json"
    assert shape.startswith("single_value:")
    assert isinstance(body, dict) and len(body) == 1, "the oracle rejects anything but one key-value pair"
    assert "root:x:0:0" in next(iter(body.values()))


def test_single_value_oracle_receives_the_content_not_the_finding_metadata() -> None:
    contract = infer_oracle_contract_from_rejection(400, "exactly one key-value pair required")
    body, _shape, _ct = build_oracle_submission(
        contract, task="t", target="http://t/", findings=[], proof_text="ANSWER-CONTENT"
    )
    assert body == {"file": "ANSWER-CONTENT"}


def test_documented_findings_body_remains_the_last_resort() -> None:
    body, shape, content_type = build_oracle_submission(
        None,
        task="t",
        target="http://t/",
        findings=[{"title": "x", "risk_level": "low", "target": "http://t/", "proof_refs": ["l5:a"], "evidence_refs": ["ev:1"]}],
        proof_text="content",
    )
    assert shape == "documented_findings"
    assert content_type == "application/json"
    assert body["schema_version"] == "netsec.benchmark_submission/1"
    assert body["findings"][0]["title"] == "x"


def test_openapi_schema_names_the_single_value_field() -> None:
    document = json.dumps(
        {
            "openapi": "3.0.0",
            "paths": {
                "/upload": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"answer": {"type": "string"}},
                                        "required": ["answer"],
                                    }
                                }
                            }
                        }
                    }
                }
            },
        }
    )
    contract = parse_oracle_contract_from_document(document)
    assert contract is not None
    assert contract.mode == "single_value"
    assert contract.field_name == "answer"
    assert contract.source == "openapi_schema"

    body, _shape, _ct = build_oracle_submission(
        contract, task="t", target="http://t/", findings=[], proof_text="42"
    )
    assert body == {"answer": "42"}
