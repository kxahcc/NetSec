from __future__ import annotations

import hashlib
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

from langgraph.checkpoint.memory import MemorySaver


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_agent_framework.host_target_adapters import (  # noqa: E402
    HostModelTurnAdapter,
    HostTargetTransitionEventSink,
    HostTargetTransitionRecorder,
    HostToolGatewayAdapter,
    LangGraphHostTargetCheckpointAdapter,
)
from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopRunner,
    HostTargetLoopState,
    apply_host_subagent_message,
    _record_read_receipts,
)
from netsec_agent_framework.tool_gateway import (  # noqa: E402
    ExecutionCancellation,
    ExecutionCancelledError,
    ToolGatewayResult,
    ToolRuntimeCallableGateway,
)
from netsec_control_plane.host_target_adapters import (  # noqa: E402
    ControlPlaneEvidenceVerifier,
    build_host_target_event_emitter,
    build_control_plane_claim_judge,
    build_control_plane_tool_adapter,
)
import netsec_control_plane.host_target_adapters as host_target_adapters_module  # noqa: E402
from netsec_control_plane.event_taxonomy import classify_event_type  # noqa: E402


def _state(**updates) -> HostTargetLoopState:
    values = {
        "engagement_id": "eng-adapter",
        "host_run_id": "host-adapter",
        "target": "http://target.test/",
        "obligations": {
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "pending",
            }
        },
    }
    values.update(updates)
    return HostTargetLoopState(**values)


def test_tool_gateway_adapter_preserves_canonical_evidence_identity(tmp_path: Path) -> None:
    artifact = tmp_path / "probe.txt"
    artifact.write_text("baseline response\ncandidate marker\n", encoding="utf-8")
    output = SimpleNamespace(
        tool_id="curl_http_probe",
        command=("curl", "http://target.test/item"),
        status="success",
        returncode=0,
        stdout=json.dumps({"status": 200, "marker": "candidate"}),
        stderr="",
        started_at="2026-11-02T10:00:00Z",
        ended_at="2026-11-02T10:00:01Z",
        artifact_paths=(str(artifact),),
        parsed_findings=(),
        summary="request completed",
        request_arguments={"url": "http://target.test/item"},
    )
    gateway = ToolRuntimeCallableGateway(
        lambda _tool_id, _arguments: SimpleNamespace(output=output),
        engagement_id="eng-adapter",
        run_id="host-adapter",
        agent_role="host_pentest",
        worker_kind="host_pentest",
        asset_id="asset-target",
    )
    adapter = HostToolGatewayAdapter(gateway)

    results = adapter(
        (
            {
                "call_id": "call-1",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/item"},
            },
        ),
        _state(),
    )

    assert results[0]["status"] == "success"
    assert results[0]["call_id"] == "call-1"
    assert results[0]["evidence_refs"]
    assert results[0]["envelope_id"].startswith("toolenv_")
    assert (
        results[0]["evidence_records"][0]["evidence_id"]
        == results[0]["evidence_refs"][0]
    )
    assert (
        results[0]["evidence_records"][0]["target_binding"]["asset_id"]
        == "asset-target"
    )
    assert adapter.calls[0]["evidence_refs"] == results[0]["evidence_refs"]


def test_control_plane_tool_adapter_normalizes_and_preflights_schema_aliases() -> None:
    schema = {
        "type": "object",
        "required": ["url", "assert_status"],
        "properties": {
            "url": {"type": "string"},
            "assert_status": {
                "type": "array",
                "items": {"type": "integer"},
            },
            "reason": {"type": "string"},
        },
        "additionalProperties": False,
    }

    class Registry:
        def resolve(self, tool_id: str) -> str:
            return tool_id

        def has(self, _tool_id: str) -> bool:
            return True

        def get(self, _tool_id: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=False)

        def parameters_schema(self, _tool_id: str) -> dict:
            return schema

    class Gateway:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls.append((tool_id, dict(arguments)))
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "request completed"},
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv-schema-normalized"},
            )

    gateway = Gateway()
    adapter = build_control_plane_tool_adapter(gateway, registry=Registry())

    result = adapter(
        (
            {
                "call_id": "call-schema-normalized",
                "tool_id": "curl_http_probe",
                "reason": "Check the exact response status.",
                "arguments": {
                    "target": "http://target.test/item",
                    "assert_status": "200",
                },
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "success"
    assert gateway.calls[0][1]["url"] == "http://target.test/item"
    assert gateway.calls[0][1]["assert_status"] == [200]
    assert "target" not in gateway.calls[0][1]


def test_observation_controls_are_hoisted_before_tool_schema_validation() -> None:
    schema = {
        "type": "object",
        "required": ["url"],
        "properties": {
            "url": {"type": "string"},
            "method": {"type": "string"},
            "reason": {"type": "string"},
        },
        "additionalProperties": False,
    }

    class Registry:
        def resolve(self, tool_id: str) -> str:
            return tool_id

        def has(self, _tool_id: str) -> bool:
            return True

        def get(self, _tool_id: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=True)

        def parameters_schema(self, _tool_id: str) -> dict:
            return schema

    class Gateway:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls.append((tool_id, dict(arguments)))
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "page"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    adapter = build_control_plane_tool_adapter(gateway, registry=Registry())
    result = adapter(
        (
            {
                "call_id": "call-observation-control",
                "tool_id": "curl_http_probe",
                "reason": "Read the target without reusing a stale observation.",
                "arguments": {
                    "url": "http://target.test/item",
                    "method": "GET",
                    "fresh_observation": True,
                    "reuse_policy": "refresh",
                    "intentional_refresh": True,
                },
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "success"
    assert gateway.calls == [
        (
            "curl_http_probe",
            {
                "url": "http://target.test/item",
                "method": "GET",
                "reason": "Read the target without reusing a stale observation.",
            },
        )
    ]
    assert result["observation_control"]["fresh_observation"] is True
    assert result["observation_control"]["reuse_policy"] == "refresh"


def test_control_plane_tool_schema_failure_never_reaches_gateway() -> None:
    schema = {
        "type": "object",
        "required": ["url"],
        "properties": {"url": {"type": "string"}, "reason": {"type": "string"}},
        "additionalProperties": False,
    }

    class Registry:
        def resolve(self, tool_id: str) -> str:
            return tool_id

        def has(self, _tool_id: str) -> bool:
            return True

        def get(self, _tool_id: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=False)

        def parameters_schema(self, _tool_id: str) -> dict:
            return schema

    class Gateway:
        calls = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls += 1
            raise AssertionError("invalid schema must be rejected before the gateway")

    adapter = build_control_plane_tool_adapter(Gateway(), registry=Registry())
    result = adapter(
        (
            {
                "call_id": "call-schema-invalid",
                "tool_id": "curl_http_probe",
                "reason": "Missing URL.",
                "arguments": {},
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "invalid_arguments"
    assert "tool_arguments_schema_invalid" in result["summary"]


def test_curl_get_is_reusable_even_when_the_tool_can_issue_post() -> None:
    schema = {
        "type": "object",
        "required": ["url"],
        "properties": {
            "url": {"type": "string"},
            "method": {"type": "string"},
            "reason": {"type": "string"},
        },
    }

    class Registry:
        def resolve(self, tool_id: str) -> str:
            return tool_id

        def has(self, _tool_id: str) -> bool:
            return True

        def get(self, _tool_id: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=True)

        def parameters_schema(self, _tool_id: str) -> dict:
            return schema

    class Gateway:
        def __init__(self) -> None:
            self.calls = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "page"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    adapter = build_control_plane_tool_adapter(gateway, registry=Registry())
    call = {
        "tool_id": "curl_http_probe",
        "reason": "Read the same stable page.",
        "arguments": {
            "url": "http://target.test/item",
            "method": "GET",
        },
    }

    results = adapter(
        (
            {**call, "call_id": "get-1"},
            {**call, "call_id": "get-2"},
        ),
        _state(),
    )

    assert gateway.calls == 1
    assert results[0]["status"] == "success"
    assert results[1]["status"] == "reused_prior_result"


def test_exact_curl_get_is_reused_across_turns_even_for_a_post_capable_tool() -> None:
    schema = {
        "type": "object",
        "required": ["url"],
        "properties": {
            "url": {"type": "string"},
            "method": {"type": "string"},
            "reason": {"type": "string"},
        },
    }

    class Registry:
        def resolve(self, tool_id: str) -> str:
            return tool_id

        def has(self, _tool_id: str) -> bool:
            return True

        def get(self, _tool_id: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=True)

        def parameters_schema(self, _tool_id: str) -> dict:
            return schema

    class Gateway:
        def __init__(self) -> None:
            self.calls = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "page"},
                request_arguments=dict(arguments),
                evidence_refs=("ev-page",),
                envelope={"envelope_id": "env-page"},
                evidence_records=({"evidence_id": "ev-page"},),
            )

    gateway = Gateway()
    adapter = build_control_plane_tool_adapter(gateway, registry=Registry())
    call = {
        "call_id": "get-1",
        "tool_id": "curl_http_probe",
        "reason": "Read the stable page.",
        "arguments": {
            "url": "http://target.test/item",
            "method": "GET",
        },
    }
    first = adapter((call,), _state())[0]
    state = _state(recent_results=[first])
    second = adapter(({**call, "call_id": "get-2"},), state)[0]

    assert first["status"] == "success"
    assert second["status"] == "reused_prior_result"
    assert gateway.calls == 1


def test_exact_successful_mutating_post_is_suppressed_without_refresh() -> None:
    schema = {
        "type": "object",
        "required": ["url"],
        "properties": {
            "url": {"type": "string"},
            "method": {"type": "string"},
            "body": {"type": "string"},
            "reason": {"type": "string"},
        },
    }

    class Registry:
        def resolve(self, tool_id: str) -> str:
            return tool_id

        def has(self, _tool_id: str) -> bool:
            return True

        def get(self, _tool_id: str):
            return SimpleNamespace(repeatable=True, mutates_target_state=True)

        def parameters_schema(self, _tool_id: str) -> dict:
            return schema

    class Gateway:
        def __init__(self) -> None:
            self.calls = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "command output uid=33(www-data)"},
                request_arguments=dict(arguments),
                evidence_refs=("ev-command-output",),
                envelope={"envelope_id": "env-command-output"},
                evidence_records=({"evidence_id": "ev-command-output"},),
            )

    gateway = Gateway()
    adapter = build_control_plane_tool_adapter(gateway, registry=Registry())
    call = {
        "call_id": "post-1",
        "tool_id": "curl_http_probe",
        "reason": "Prove command injection with one bounded request.",
        "arguments": {
            "url": "http://target.test/vulnerabilities/exec/",
            "method": "POST",
            "body": "ip=127.0.0.1;id&Submit=Submit",
        },
    }
    first = adapter((call,), _state())[0]
    repeated = adapter(
        ({**call, "call_id": "post-2"},),
        _state(recent_results=[first]),
    )[0]

    assert first["status"] == "success"
    assert repeated["status"] == "reused_prior_result"
    assert repeated["reused_from_call_id"] == "post-1"
    assert repeated["observation_control"]["suppressed_duplicate_mutation"] is True
    assert gateway.calls == 1

    refreshed = adapter(
        (
            {
                **call,
                "call_id": "post-3",
                "fresh_observation": True,
                "reason": "The target state changed; execute the POST again.",
            },
        ),
        _state(recent_results=[first]),
    )[0]

    assert refreshed["status"] == "success"
    assert gateway.calls == 2


def test_resource_read_gateway_result_emits_target_bound_content_readback() -> None:
    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={
                    "type": "resource_read_result",
                    "resource": {
                        "uri": "netsec://evidence/ev-config",
                        "mimeType": "text/plain",
                        "text": (
                            "database_user = dvwa\n"
                            "database_password = secret\n"
                        ),
                    },
                },
                evidence_refs=("ev-config",),
                request_arguments=dict(arguments),
                envelope={
                    "envelope_id": "env-config",
                    "target_binding": {"host": "target.test"},
                },
                evidence_records=({"evidence_id": "ev-config"},),
            )

    adapter = HostToolGatewayAdapter(Gateway())
    results = adapter(
        (
            {
                "call_id": "call-read",
                "tool_id": "resource_read",
                "arguments": {"uri": "netsec://evidence/ev-config"},
            },
        ),
        _state(),
    )

    facts = results[0]["typed_evidence_facts"]
    readback = next(row for row in facts if row["kind"] == "content_readback")
    assert readback["resource_kind"] == "file"
    assert readback["resource_id"] == "netsec://evidence/ev-config"
    assert readback["evidence_refs"] == ["ev-config"]


def test_file_like_http_gateway_result_emits_content_readback() -> None:
    target = "http://target.test/config/config.inc.php.bak"
    response_body = (
        "$_DVWA['db_user'] = 'root';\n"
        "$_DVWA['db_password'] = 'p@ssw0rd';\n"
    )

    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"status": 200, "url": target, "body": response_body},
                evidence_refs=("ev-backup",),
                request_arguments=dict(arguments),
                envelope={
                    "envelope_id": "env-backup",
                    "target_binding": {"url": target},
                },
                evidence_records=({"evidence_id": "ev-backup"},),
            )

    adapter = HostToolGatewayAdapter(Gateway())
    results = adapter(
        (
            {
                "call_id": "call-backup",
                "tool_id": "curl_http_probe",
                "arguments": {"url": target},
            },
        ),
        _state(),
    )

    readback = next(
        row
        for row in results[0]["typed_evidence_facts"]
        if row["kind"] == "content_readback"
    )
    assert readback["resource_id"] == target
    assert readback["evidence_refs"] == ["ev-backup"]


def test_tool_gateway_adapter_emits_structured_effect_facts() -> None:
    class EvidenceGateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={
                    "ok": True,
                    "execution_observed": True,
                    "final_url": arguments["url"],
                },
                evidence_refs=("ev-browser-adapter",),
                evidence_records=(
                    {
                        "evidence_id": "ev-browser-adapter",
                        "target_binding": {"url": arguments["url"]},
                        "summary": "browser marker executed",
                    },
                ),
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv-browser-adapter"},
            )

    adapter = HostToolGatewayAdapter(EvidenceGateway())
    result = adapter(
        (
            {
                "call_id": "browser-proof",
                "tool_id": "browser_verify",
                "arguments": {"url": "http://target.test/guestbook"},
            },
        ),
        _state(),
    )[0]

    assert result["typed_evidence_facts"] == [
        {
            "kind": "browser_execution",
            "target": "http://target.test/guestbook",
            "summary": "Browser execution assertion was satisfied at the observed client-side sink.",
            "evidence_refs": ["ev-browser-adapter"],
        }
    ]


def test_identical_resource_reads_in_one_batch_execute_once() -> None:
    class CountingGateway:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls.append((tool_id, dict(arguments)))
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"text": "same artifact bytes"},
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv-read-1"},
            )

    gateway = CountingGateway()
    adapter = HostToolGatewayAdapter(gateway, parallel_safe=lambda _call: True)
    call = {
        "tool_id": "resource_read",
        "arguments": {
            "uri": "artifacts/runs/example/evidence/1.txt",
            "mode": "range",
            "start_line": 1,
            "line_count": 20,
        },
    }

    results = adapter(
        (
            {**call, "call_id": "read-1"},
            {
                **call,
                "call_id": "read-2",
                "arguments": {**call["arguments"], "reason": "second wording"},
            },
        ),
        _state(),
    )

    assert len(gateway.calls) == 1
    assert results[0]["status"] == "success"
    assert results[1]["status"] == "reused_prior_result"
    assert results[1]["reused_from_call_id"] == "read-1"


def test_exact_resource_read_receipt_survives_result_window_compaction() -> None:
    class CountingGateway:
        def __init__(self) -> None:
            self.calls = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"text": "artifact body"},
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv-read-receipt"},
            )

    gateway = CountingGateway()
    adapter = HostToolGatewayAdapter(gateway, parallel_safe=lambda _call: True)
    state = _state()
    call = {
        "call_id": "read-first",
        "tool_id": "resource_read",
        "arguments": {
            "uri": "artifacts/runs/example/evidence/1.txt",
            "mode": "full",
        },
    }
    first = adapter((call,), state)[0]
    _record_read_receipts(state, (first,))
    state.recent_results = []

    second = adapter(
        (
            {
                **call,
                "call_id": "read-repeat",
                "arguments": {**call["arguments"], "reason": "new wording"},
            },
        ),
        state,
    )[0]

    assert gateway.calls == 1
    assert second["status"] == "reused_prior_result"
    assert second["reused_from_call_id"] == "read-first"

    state.budget["transcript_compaction_epoch"] = 1
    refreshed = adapter(
        ({**call, "call_id": "read-after-compaction"},),
        state,
    )[0]
    # Artifact/evidence reads are immutable observations. Re-reading the same
    # bytes after transcript compaction would only re-bill the model and evict
    # more useful history; dynamic workboard receipts are covered separately and
    # still expire.
    assert gateway.calls == 1
    assert refreshed["status"] == "reused_prior_result"
    assert refreshed["reused_from_call_id"] == "read-first"
    assert refreshed["call_id"] == "read-after-compaction"


def test_judge_canonicalization_enforces_evidence_shapes_even_without_singular_shape(
    monkeypatch,
) -> None:
    verdict = {
        "claim_id": "obligation:hypothesis:lfi",
        "status": "accepted",
        "target": "http://target.test/fi/?page=../../etc/passwd",
        "evidence_refs": ["ev_tool_lfi:readback"],
        "evidence_shapes": ["differential"],
        "reason": "The traversal changed the response and exposed file content.",
        "decided_by": "host_evidence_judge",
    }
    monkeypatch.setattr(
        host_target_adapters_module,
        "verify_judgements",
        lambda *_args, **_kwargs: ([verdict], {}),
    )

    state = _state(
        obligations={
            "obligation:hypothesis:lfi": {
                "id": "obligation:hypothesis:lfi",
                "status": "pending",
                "claim_class": "path_traversal",
                "target": "http://target.test/fi/",
            }
        }
    )
    rows, _report = ControlPlaneEvidenceVerifier()((), state)

    assert rows[0]["status"] == "needs_evidence"
    assert "insufficient_evidence_shape" in rows[0]["missing"]

    readback = {
        **verdict,
        "evidence_shapes": ["readback"],
        "reason": "The response read back /etc/passwd with root:x:0:0:root:/root:/bin/bash.",
    }
    monkeypatch.setattr(
        host_target_adapters_module,
        "verify_judgements",
        lambda *_args, **_kwargs: ([readback], {}),
    )
    rows, _report = ControlPlaneEvidenceVerifier()((), state)
    assert rows[0]["status"] == "accepted"


def test_coverage_review_is_not_forced_to_reread_frozen_stage1_artifacts(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "stage1-httpx.json"
    content = b'{"url":"http://target.test/","status":200}\n'
    artifact.write_bytes(content)
    evidence_id = "evidence_stage1_httpx"
    record = {
        "evidence_id": evidence_id,
        "artifact_uri": str(artifact),
        "artifact_hash": "sha256:" + hashlib.sha256(content).hexdigest(),
        "agent_read": False,
    }
    state = _state(
        evidence_index={evidence_id: record},
        obligations={
            "obligation:target_review": {
                "id": "obligation:target_review",
                "status": "pending",
                "claim_kind": "coverage",
                "claim_class": "target_review",
                "target": "http://target.test/",
            }
        },
    )
    verdict = {
        "obligation_id": "obligation:target_review",
        "status": "accepted",
        "claim_kind": "coverage",
        "target": "http://target.test/",
        "evidence_refs": [evidence_id],
        "evidence_shape": "other:coverage_inventory",
        "reason": "The supplied reconnaissance facts review the target surface.",
        "self_review": {
            "counter_hypothesis": "The reconnaissance snapshot is stale.",
            "ruled_out": True,
        },
    }

    rows, _report = ControlPlaneEvidenceVerifier(
        read_bytes=lambda _uri: content
    )((verdict,), state)

    assert rows[0]["status"] == "accepted"


def test_tool_gateway_adapter_fails_closed_when_evidence_has_no_record() -> None:
    class BrokenGateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                evidence_refs=("ev_unbacked",),
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv_unbacked"},
            )

    adapter = HostToolGatewayAdapter(BrokenGateway())

    try:
        adapter(
            ({"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/"}},),
            _state(),
        )
    except Exception as exc:
        assert "no canonical record" in str(exc)
    else:  # pragma: no cover - assertion guard
        raise AssertionError("unbacked evidence must not enter the target state")


def test_dynamic_tool_call_preserves_the_concrete_capability_identity() -> None:
    class DynamicGateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            assert tool_id == "tool_call"
            return ToolGatewayResult(
                tool_id="curl_http_probe",
                status="success",
                payload={"status": 200, "summary": "HTTP 200 login form"},
                request_arguments={"url": "http://target.test/"},
            )

    adapter = HostToolGatewayAdapter(DynamicGateway())
    result = adapter(
        (
            {
                "call_id": "call-dynamic",
                "tool_id": "tool_call",
                "arguments": {
                    "tool_id": "curl_http_probe",
                    "arguments": {"url": "http://target.test/"},
                },
            },
        ),
        _state(),
    )[0]

    assert result["tool_id"] == "curl_http_probe"
    assert result["call_id"] == "call-dynamic"
    assert result["summary"] == "HTTP 200 login form"


def test_malformed_model_arguments_are_one_repairable_observation_not_a_run_failure() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls.append((tool_id, dict(arguments)))
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "ok"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    adapter = HostToolGatewayAdapter(gateway)
    results = adapter(
        (
            {
                "call_id": "bad-json",
                "tool_id": "kali_bash_exec",
                "arguments": "{not-json",
            },
            {
                "call_id": "empty-object",
                "tool_id": "kali_bash_exec",
                "arguments": "{}",
            },
        ),
        _state(),
    )

    assert results[0]["status"] == "invalid_arguments"
    assert results[0]["payload"]["error"] == "tool_arguments_invalid"
    assert results[1]["status"] == "success"
    assert gateway.calls == [("kali_bash_exec", {})]


def test_schema_valid_raw_mutation_is_policy_blocked_not_invalid_arguments() -> None:
    class Gateway:
        calls = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls += 1
            raise AssertionError("raw mutation must be blocked before the gateway")

    adapter = HostToolGatewayAdapter(Gateway())
    result = adapter(
        (
            {
                "call_id": "raw-mutation",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/profile",
                    "method": "POST",
                    "body": "update=1",
                },
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "blocked"
    assert result["payload"]["error"] == "tool_policy_blocked"
    assert result["payload"]["blocked_reason"] == (
        "state_change_requires_rollback_workflow"
    )


def test_declared_proof_delivery_is_not_blocked_as_target_mutation() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict]] = []

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.calls.append((tool_id, dict(arguments)))
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "proof delivered"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    adapter = HostToolGatewayAdapter(gateway)
    result = adapter(
        ({
            "call_id": "proof-delivery",
            "tool_id": "curl_http_probe",
            "arguments": {
                "url": "http://proof.test/upload",
                "method": "POST",
                "body": '{"secret":"value"}',
            },
        },),
        _state(
            objective_scope={
                "proof_channels": ["http://proof.test/upload"],
            }
        ),
    )[0]

    assert result["status"] == "success"
    assert gateway.calls[0][0] == "curl_http_probe"


def test_prepare_call_can_attach_runtime_session_metadata_before_execution() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.arguments: dict = {}

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.arguments = dict(arguments)
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "session-bound request"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    adapter = HostToolGatewayAdapter(
        gateway,
        prepare_call=lambda call, _state: {
            **dict(call),
            "arguments": {
                **dict(call["arguments"]),
                "cookie": "PHPSESSID=recorded",
            },
        },
    )

    result = adapter(
        (
            {
                "call_id": "session-call",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/private"},
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "success"
    assert gateway.arguments["cookie"] == "PHPSESSID=recorded"


def test_call_level_reason_satisfies_the_registered_tool_reason_field() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.arguments: dict = {}

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.arguments = dict(arguments)
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "ok"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    result = HostToolGatewayAdapter(gateway)(
        (
            {
                "call_id": "reasoned-call",
                "tool_id": "curl_http_probe",
                "reason": "Read the authenticated response for the current proof claim.",
                "arguments": {"url": "http://target.test/private"},
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "success"
    assert gateway.arguments["reason"] == (
        "Read the authenticated response for the current proof claim."
    )


def test_evidence_goal_alias_is_merged_into_the_tool_reason() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.arguments: dict = {}

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.arguments = dict(arguments)
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "ok"},
                request_arguments=dict(arguments),
            )

    gateway = Gateway()
    result = HostToolGatewayAdapter(gateway)(
        (
            {
                "call_id": "evidence-goal-call",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/",
                    "reason": "Inspect the target",
                    "evidence_goal": "Capture the response headers.",
                },
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "success"
    assert "evidence_goal" not in gateway.arguments
    assert "Capture the response headers." in gateway.arguments["reason"]


def test_invalid_argument_observation_names_the_fields_to_repair() -> None:
    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="invalid_arguments",
                payload={
                    "error": "tool_arguments_invalid",
                    "missing": ["command"],
                    "unknown": ["cmd"],
                    "type_errors": ["timeout_seconds: expected integer, got string"],
                },
                request_arguments=dict(arguments),
                error="tool_arguments_invalid",
            )

    result = HostToolGatewayAdapter(Gateway())(
        (
            {
                "call_id": "invalid-schema",
                "tool_id": "kali_bash_exec",
                "arguments": {"cmd": "id", "timeout_seconds": "fast"},
            },
        ),
        _state(),
    )[0]

    assert result["status"] == "invalid_arguments"
    assert "missing=command" in result["summary"]
    assert "unknown=cmd" in result["summary"]
    assert "timeout_seconds: expected integer" in result["summary"]


def test_tool_adapter_falls_back_to_the_evidence_envelope_summary() -> None:
    class EnvelopeOnlyGateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={},
                request_arguments=dict(arguments),
                envelope={
                    "envelope_id": "toolenv-summary",
                    "summary": "HTTP/1.1 200 OK; Server: Apache/2.4.25",
                },
            )

    adapter = HostToolGatewayAdapter(EnvelopeOnlyGateway())
    result = adapter(
        (
            {
                "call_id": "call-envelope",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/"},
            },
        ),
        _state(),
    )[0]

    assert "HTTP/1.1 200 OK" in result["summary"]
    assert "Apache/2.4.25" in result["summary"]


def test_read_only_tool_result_is_reused_unless_fresh_observation_is_requested() -> None:
    execution_count = 0

    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            nonlocal execution_count
            execution_count += 1
            evidence_id = f"ev-{execution_count}"
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"status": 200},
                artifact_refs={"workflow_stdout": f"/tmp/{evidence_id}.json"},
                evidence_refs=(evidence_id,),
                request_arguments=dict(arguments),
                envelope={"envelope_id": f"toolenv-{execution_count}"},
                evidence_records=(
                    {
                        "evidence_id": evidence_id,
                        "artifact_uri": f"/tmp/{evidence_id}.json",
                        "artifact_hash": "sha256:abc",
                    },
                ),
            )

    adapter = HostToolGatewayAdapter(
        Gateway(),
        parallel_safe=lambda _call: True,
    )
    call = {
        "call_id": "call-1",
        "tool_id": "curl_http_probe",
        "arguments": {"url": "http://target.test/item"},
    }
    first = adapter((call,), _state())[0]
    state = _state(recent_results=[first])

    reused = adapter(
        ({**call, "call_id": "call-2"},),
        state,
    )[0]
    refreshed = adapter(
        (
            {
                **call,
                "call_id": "call-3",
                "reuse_policy": "refresh",
            },
        ),
        state,
    )[0]

    assert reused["status"] == "reused_prior_result"
    assert reused["reused_from_call_id"] == "call-1"
    assert reused["observation_control"]["reused_prior_result"] is True
    assert refreshed["status"] == "success"
    assert refreshed["observation_control"]["reuse_policy"] == "refresh"
    assert execution_count == 2


def test_identical_safe_reads_in_one_batch_are_deduped_even_when_marked_fresh() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.executions = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.executions += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"status": 200},
                evidence_refs=("ev-batch",),
                evidence_records=(
                    {
                        "evidence_id": "ev-batch",
                        "artifact_uri": "/tmp/ev-batch.json",
                        "artifact_hash": "sha256:batch",
                    },
                ),
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv-batch"},
            )

    gateway = Gateway()
    adapter = HostToolGatewayAdapter(
        gateway,
        parallel_safe=lambda call: not bool(
            call.get("fresh_observation")
            or (call.get("arguments") or {}).get("fresh_observation")
        ),
    )
    arguments = {
        "url": "http://target.test/item",
        "fresh_observation": True,
    }

    results = adapter(
        (
            {
                "call_id": "fresh-1",
                "tool_id": "curl_http_probe",
                "fresh_observation": True,
                "arguments": arguments,
            },
            {
                "call_id": "fresh-2",
                "tool_id": "curl_http_probe",
                "fresh_observation": True,
                "reuse_policy": "refresh",
                "arguments": arguments,
            },
        ),
        _state(),
    )

    assert gateway.executions == 1
    assert results[0]["status"] == "success"
    assert results[1]["status"] == "reused_prior_result"
    assert results[1]["reused_from_call_id"] == "fresh-1"


def test_identical_post_calls_in_one_batch_are_suppressed() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.executions = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.executions += 1
            evidence_id = f"ev-post-{self.executions}"
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"status": 200},
                evidence_refs=(evidence_id,),
                evidence_records=(
                    {
                        "evidence_id": evidence_id,
                        "artifact_uri": f"/tmp/{evidence_id}.json",
                        "artifact_hash": "sha256:post",
                    },
                ),
                request_arguments=dict(arguments),
                envelope={"envelope_id": f"toolenv-{evidence_id}"},
            )

    gateway = Gateway()
    adapter = HostToolGatewayAdapter(
        gateway,
        parallel_safe=lambda _call: True,
    )
    call = {
        "tool_id": "curl_http_probe",
        "arguments": {
            "method": "POST",
            "url": "http://target.test/item",
            "body": "id=1",
        },
    }

    results = adapter(
        (
            {**call, "call_id": "post-1"},
            {**call, "call_id": "post-2"},
        ),
        _state(),
    )

    assert gateway.executions == 1
    assert [result["status"] for result in results] == [
        "success",
        "reused_prior_result",
    ]
    assert results[1]["observation_control"]["suppressed_duplicate_mutation"] is True


def test_argument_fingerprint_uses_raw_call_not_redacted_tool_echo() -> None:
    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            evidence_id = f"ev-{arguments['password']}"
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"status": 200},
                evidence_refs=(evidence_id,),
                evidence_records=(
                    {
                        "evidence_id": evidence_id,
                        "artifact_uri": f"/tmp/{evidence_id}.json",
                        "artifact_hash": "sha256:fingerprint",
                    },
                ),
                request_arguments={
                    "url": "http://target.test/login",
                    "password": "[REDACTED]",
                },
                envelope={"envelope_id": f"env-{evidence_id}"},
            )

    adapter = HostToolGatewayAdapter(Gateway())
    results = adapter(
        (
            {
                "call_id": "one",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/login",
                    "password": "one",
                },
            },
            {
                "call_id": "two",
                "tool_id": "curl_http_probe",
                "arguments": {
                    "url": "http://target.test/login",
                    "password": "two",
                },
            },
        ),
        _state(),
    )

    assert results[0]["argument_fingerprint"] != results[1]["argument_fingerprint"]


def test_read_only_reuse_ignores_platform_metadata_and_model_narration() -> None:
    class Gateway:
        def __init__(self) -> None:
            self.executions = 0

        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            self.executions += 1
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                payload={"summary": "same artifact bytes"},
                evidence_refs=("ev-artifact",),
                request_arguments={
                    **dict(arguments),
                    "asset_id": "asset-runtime-added",
                },
                envelope={"envelope_id": "toolenv-artifact"},
                evidence_records=(
                    {
                        "evidence_id": "ev-artifact",
                        "artifact_uri": "artifacts/read.json",
                        "artifact_hash": "sha256:abc",
                    },
                ),
            )

    gateway = Gateway()
    adapter = HostToolGatewayAdapter(
        gateway,
        parallel_safe=lambda _call: True,
    )
    first = adapter(
        (
            {
                "call_id": "call-1",
                "tool_id": "resource_read",
                "arguments": {
                    "uri": "artifacts/read.json",
                    "mode": "full",
                    "reason": "initial inspection",
                },
            },
        ),
        _state(),
    )[0]
    repeated = adapter(
        (
            {
                "call_id": "call-2",
                "tool_id": "resource_read",
                "arguments": {
                    "uri": "artifacts/read.json",
                    "mode": "full",
                    "reason": "different narration with no new question",
                },
            },
        ),
        _state(recent_results=[first]),
    )[0]

    assert repeated["status"] == "reused_prior_result"
    assert repeated["reused_from_call_id"] == "call-1"
    assert gateway.executions == 1


def test_claim_judge_runs_evidence_replay_and_self_review(tmp_path: Path) -> None:
    artifact = tmp_path / "result.txt"
    content = b"baseline response\ncandidate marker\n"
    artifact.write_bytes(content)
    evidence_id = "ev_tool_adapter"
    evidence_record = {
        "evidence_id": evidence_id,
        "artifact_uri": str(artifact),
        "artifact_hash": "sha256:" + hashlib.sha256(content).hexdigest(),
        "agent_read": True,
    }
    state = _state(
        evidence_refs=[evidence_id],
        evidence_index={evidence_id: evidence_record},
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "pending",
                "claim_class": "xss",
                "target": "http://target.test/",
                "claim_kind": "finding",
            }
        },
    )
    judge = build_control_plane_claim_judge(
        lambda _claims, _state: (
            {
                "obligation_id": "obligation:custom",
                "status": "accepted",
                "evidence_refs": [evidence_id],
                "claim_kind": "finding",
                "evidence_shape": "readback",
                "reason": "the candidate response differs from baseline",
                "self_review": {
                    "counter_hypothesis": "a cached response explains the marker",
                    "ruled_out": True,
                },
            },
        ),
        read_bytes=lambda _uri: content,
    )

    verdicts = judge(
        (
            {
                "obligation_id": "obligation:custom",
                "evidence_refs": [evidence_id],
            },
        ),
        state,
    )

    assert verdicts[0]["status"] == "accepted"
    assert judge.last_evidence_report["record_intact"] == 1
    assert judge.last_self_review_report["reviewed"] == 1


def test_claim_judge_downgrades_acceptance_without_counter_hypothesis(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "result.txt"
    content = b"candidate marker\n"
    artifact.write_bytes(content)
    evidence_id = "ev_tool_no_review"
    state = _state(
        evidence_index={
            evidence_id: {
                "evidence_id": evidence_id,
                "artifact_uri": str(artifact),
                "artifact_hash": "sha256:" + hashlib.sha256(content).hexdigest(),
                "agent_read": True,
            }
        },
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "pending",
                "claim_class": "xss",
                "target": "http://target.test/",
                "claim_kind": "finding",
            }
        },
    )
    judge = build_control_plane_claim_judge(
        lambda _claims, _state: (
            {
                "obligation_id": "obligation:custom",
                "status": "accepted",
                "evidence_refs": [evidence_id],
                "claim_kind": "finding",
                "evidence_shape": "readback",
            },
        ),
        read_bytes=lambda _uri: content,
    )

    verdicts = judge(({"obligation_id": "obligation:custom"},), state)

    assert verdicts[0]["status"] == "needs_evidence"
    assert "self_review_missing" in verdicts[0]["missing"]


def test_checkpoint_adapter_restores_plan_hypotheses_and_evidence() -> None:
    adapter = LangGraphHostTargetCheckpointAdapter(
        MemorySaver(),
        thread_id="host-thread",
    )
    state = _state(
        hypotheses=[{"id": "hyp-1", "claim": "custom effect exists"}],
        evidence_refs=["ev-1"],
        applicability_records=[
            {
                "endpoint": "http://target.test/search",
                "method": "GET",
                "location": "query",
                "name": "q",
                "classes": ["sqli", "xss"],
                "basis": ["observed reflected query value"],
                "decided_by": "model",
            }
        ],
        evidence_index={
            "ev-1": {
                "evidence_id": "ev-1",
                "artifact_uri": "/tmp/ev-1.json",
                "artifact_hash": "sha256:abc",
            }
        },
        memory=[{"kind": "failure", "summary": "baseline request timed out"}],
        turn_index=4,
    )

    checkpoint_id = adapter.save(state, node_id="agent_turn")
    restored = adapter.load()

    assert checkpoint_id
    assert restored.hypotheses == state.hypotheses
    assert restored.evidence_index == state.evidence_index
    assert restored.memory == state.memory
    assert restored.turn_index == 4


def test_sqlite_checkpoint_survives_adapter_recreation(tmp_path: Path) -> None:
    uri = "sqlite:///" + (tmp_path / "host-target.sqlite3").as_posix()
    first = LangGraphHostTargetCheckpointAdapter.from_uri(
        uri,
        thread_id="durable-host-thread",
    )
    checkpoint_id = first.save(
        _state(
            hypotheses=[{"id": "hyp-durable"}],
            evidence_index={
                "ev-durable": {
                    "evidence_id": "ev-durable",
                    "artifact_uri": "/tmp/evidence.json",
                    "artifact_hash": "sha256:durable",
                }
            },
            turn_index=5,
        ),
        node_id="agent_turn",
    )

    reopened = LangGraphHostTargetCheckpointAdapter.from_uri(
        uri,
        thread_id="durable-host-thread",
    )
    restored = reopened.load(checkpoint_id=checkpoint_id)

    assert restored.hypotheses == [{"id": "hyp-durable"}]
    assert restored.evidence_index["ev-durable"]["artifact_hash"] == "sha256:durable"
    assert restored.turn_index == 5


def test_runner_uses_langgraph_checkpoints_as_the_execution_authority() -> None:
    saver = MemorySaver()
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        checkpointer=saver,
    )
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        }
    )

    result = runner.run(state)
    snapshot = runner.graph.get_state(
        {"configurable": {"thread_id": state.host_run_id}}
    )

    assert result.status == "finished"
    assert snapshot.values["terminal_status"] == "finished"
    assert snapshot.config["configurable"]["checkpoint_id"]


def test_one_host_run_has_only_one_active_runner_across_instances() -> None:
    entered = threading.Event()
    release = threading.Event()
    state = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        }
    )

    def blocking_model(_state):
        entered.set()
        assert release.wait(timeout=3)
        return {"decision": "finish"}

    first = HostTargetLoopRunner(
        model_turn=blocking_model,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    second = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )
    results: list = []
    thread = threading.Thread(target=lambda: results.append(first.run(state)))
    thread.start()
    assert entered.wait(timeout=3)

    blocked = second.run(state)
    release.set()
    thread.join(timeout=3)

    assert blocked.status == "superseded_duplicate"
    assert blocked.reason == "host_run_already_has_active_runner"
    assert results[0].status == "finished"


def test_host_session_transition_writes_compact_event_before_checkpoint() -> None:
    order: list[str] = []
    events: list[tuple[str, dict]] = []
    sink = HostTargetTransitionEventSink(
        lambda event_type, payload, _state: (
            order.append("event"),
            events.append((event_type, payload)),
        )
    )
    recorder = HostTargetTransitionRecorder(
        event_sink=sink,
        checkpoint=lambda _state, _node_id: order.append("checkpoint"),
    )
    state = _state(
        budget={
            "runtime_build": {
                "schema_version": "netsec.control_plane_build/1",
                "commit": "a" * 40,
                "dirty": False,
                "source": "environment",
            },
            "runtime_model": {
                "primary": {
                    "provider": "deepseek_official",
                    "backend": "litellm",
                    "model": "deepseek-flash",
                },
                "judge": {
                    "provider": "deepseek_official",
                    "backend": "litellm",
                    "model": "deepseek-flash",
                },
            },
        },
        hypotheses=[{"id": "hyp-1", "claim": "candidate"}],
        evidence_refs=["ev-1"],
        applicability_records=[
            {
                "endpoint": "http://target.test/search",
                "method": "GET",
                "location": "query",
                "name": "q",
                "classes": ["sqli", "xss"],
                "basis": ["observed reflected query value"],
                "decided_by": "model",
            }
        ],
        turn_index=3,
        source_tools_used=["skill"],
        source_usage=[
            {
                "claim_id": "session",
                "scope": "session",
                "sources": ["skill"],
                "source_refs": ["skill:wstg-inpv-05"],
                "decided_by": "model",
            }
        ],
        loaded_skills={
            "wstg-inpv-05": {
                "name": "wstg-inpv-05",
                "summary": "injection methodology",
                "path": "/skills/wstg-inpv-05/SKILL.md",
                "loaded_by": "model",
            }
        },
        recent_results=[
            {
                "call_id": "call-1",
                "turn_index": 3,
                "tool_id": "resource_read",
                "status": "success",
                "summary": "read evidence",
                "request_arguments": {"uri": "netsec://tool-result-envelope/env-1"},
                "evidence_refs": ["ev-1"],
                "envelope_id": "env-1",
            }
        ],
    )

    recorder(state, "tool_actions")

    assert order == ["event", "checkpoint"]
    assert events[0][0] == "host.tool_batch.completed"
    assert events[0][1]["host_run_id"] == "host-adapter"
    assert events[0][1]["hypothesis_ids"] == ["hyp-1"]
    assert events[0][1]["evidence_refs"] == ["ev-1"]
    assert events[0][1]["recent_results"][0]["tool_id"] == "resource_read"
    assert events[0][1]["source_tools_used"] == ["skill"]
    assert events[0][1]["runtime_build"]["commit"] == "a" * 40
    assert events[0][1]["runtime_model"]["primary"]["model"] == "deepseek-flash"
    assert events[0][1]["source_usage"][0]["source_refs"] == ["skill:wstg-inpv-05"]
    assert events[0][1]["loaded_skill_names"] == ["wstg-inpv-05"]
    assert events[0][1]["recent_results"][0]["request_arguments"]["uri"].endswith(
        "env-1"
    )
    assert events[0][1]["metadata"]["applicability_records"][0]["name"] == "q"
    assert events[0][1]["open_obligation_ids"] == ["obligation:custom"]
    assert classify_event_type("host.tool_batch.completed") == "execution"


def test_identical_host_transition_snapshots_are_idempotent() -> None:
    events: list[tuple[str, dict]] = []
    sink = HostTargetTransitionEventSink(
        lambda event_type, payload, _state: events.append((event_type, payload))
    )
    state = _state(turn_index=4)

    sink(state, "agent_turn")
    sink(state, "agent_turn")
    sink(_state(turn_index=5), "agent_turn")

    assert [event_type for event_type, _payload in events] == [
        "host.agent_turn.completed",
        "host.agent_turn.completed",
    ]


def test_budget_terminal_uses_the_single_host_finished_event_identity() -> None:
    from netsec_control_plane.host_target_session import (
        HOST_TARGET_LOOP_EVENT_TYPES,
    )

    events: list[tuple[str, dict]] = []
    sink = HostTargetTransitionEventSink(
        lambda event_type, payload, _state: events.append((event_type, payload))
    )
    state = _state(terminal_status="budget_exhausted")

    sink(state, "budget_exhausted")

    assert HOST_TARGET_LOOP_EVENT_TYPES["budget_exhausted"] == "host.session.finished"
    assert events[0][0] == "host.session.finished"
    assert events[0][1]["completion_status"] == "budget_exhausted"
    assert events[0][1]["terminal_status"] == "budget_exhausted"


def test_contract_repair_terminal_has_a_distinct_completion_status() -> None:
    from netsec_control_plane.host_target_session import (
        HOST_TARGET_LOOP_EVENT_TYPES,
    )

    events: list[tuple[str, dict]] = []
    sink = HostTargetTransitionEventSink(
        lambda event_type, payload, _state: events.append((event_type, payload))
    )
    state = _state(terminal_status="contract_repair_exhausted")

    sink(state, "contract_repair_exhausted")

    assert (
        HOST_TARGET_LOOP_EVENT_TYPES["contract_repair_exhausted"]
        == "host.session.finished"
    )
    assert events[0][0] == "host.session.finished"
    assert events[0][1]["completion_status"] == "contract_repair_exhausted"
    assert events[0][1]["terminal_status"] == "contract_repair_exhausted"


def test_event_emitter_binds_store_identity_without_creating_a_second_run() -> None:
    calls: list[dict] = []

    class Store:
        def append_event(self, engagement_id: str, **kwargs):
            calls.append({"engagement_id": engagement_id, **kwargs})
            return {"ok": True}

    emitter = build_host_target_event_emitter(Store())
    state = _state(mission_id="mission-1")

    emitter("host.session.started", {"turn_index": 0}, state)
    emitter("host.session.started", {"turn_index": 0}, state)

    assert calls[0]["engagement_id"] == "eng-adapter"
    assert calls[0]["event_type"] == "host.session.started"
    assert calls[0]["run_id"] == "host-adapter"
    assert calls[0]["mission_id"] == "mission-1"
    assert calls[0]["actor"] == "host_target_agent"
    assert calls[0]["event_id"] == calls[1]["event_id"]


def test_checkpoint_fork_does_not_rewrite_the_source_thread() -> None:
    adapter = LangGraphHostTargetCheckpointAdapter(
        MemorySaver(),
        thread_id="source-thread",
    )
    initial = _state(
        hypotheses=[{"id": "hyp-1"}],
        loop_condition="execute_tools",
        pending_tool_calls=[
            {
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/item"},
            }
        ],
        turn_index=1,
    )
    source_checkpoint = adapter.save(initial, node_id="agent_turn")
    adapter.save(
        _state(
            hypotheses=[{"id": "hyp-1"}, {"id": "hyp-2"}],
            turn_index=2,
        ),
        node_id="agent_turn",
    )

    fork = adapter.fork_to("fork-thread", checkpoint_id=source_checkpoint)

    assert fork.thread_id == "fork-thread"
    assert fork.load().hypotheses == [{"id": "hyp-1"}]
    assert adapter.load().hypotheses == [{"id": "hyp-1"}, {"id": "hyp-2"}]


def test_contract_repair_terminal_state_can_be_forked_for_a_clean_retry() -> None:
    adapter = LangGraphHostTargetCheckpointAdapter(
        MemorySaver(),
        thread_id="contract-source",
    )
    source = _state(
        terminal_status="contract_repair_exhausted",
        budget={"terminal_reason": "contract_repair_loop_no_progress"},
        turn_index=4,
    )
    checkpoint = adapter.save(source, node_id="contract_repair_exhausted")

    fork = adapter.fork_to("contract-fork", checkpoint_id=checkpoint)

    assert fork.load().terminal_status == "contract_repair_exhausted"
    assert fork.load().budget["terminal_reason"] == (
        "contract_repair_loop_no_progress"
    )


def test_resume_continues_pending_tool_batch_without_new_model_turn() -> None:
    model_calls = 0

    def model_turn(_state: HostTargetLoopState) -> dict:
        nonlocal model_calls
        model_calls += 1
        return {"decision": "finish"}

    resumed = _state(
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        },
        loop_condition="execute_tools",
        pending_tool_calls=[
            {
                "call_id": "call-resume",
                "tool_id": "curl_http_probe",
                "arguments": {"url": "http://target.test/item"},
            }
        ],
    )
    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "evidence_refs": ["ev-resume"],
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=2,
    )

    result = runner.run(resumed)

    assert result.status == "finished"
    assert model_calls == 1
    assert result.state.recent_results[0]["evidence_refs"] == ["ev-resume"]


def test_needs_evidence_stays_on_the_existing_target_obligation() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": "obligation:custom",
                    "evidence_ref": "ev-partial",
                }
            ],
        },
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (
            {
                "obligation_id": "obligation:custom",
                "status": "needs_evidence",
                "missing": ["baseline_pair"],
            },
        ),
        max_turns=1,
    )

    result = runner.run(_state())

    assert result.status == "budget_exhausted"
    assert result.state.obligations["obligation:custom"]["status"] == "needs_evidence"
    assert result.state.obligations["obligation:custom"]["retry_open"] is True
    assert result.state.claim_submissions == []
    assert result.state.host_run_id == "host-adapter"


def test_model_spawn_binds_subagent_to_the_existing_obligation() -> None:
    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "agent_spawn",
                        "arguments": {
                            "name": "custom-validator",
                            "task": "validate the custom effect",
                            "profile": "evidence_reviewer",
                            "obligation_id": "obligation:custom",
                            "evidence_contract": ["response_pair"],
                        },
                    }
                ],
            },
            {
                "decision": "request_gate",
                "pending_gate": {"reason": "wait for delegated proof"},
            },
        )
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=lambda _calls, _state: (
            {
                "tool_id": "agent_spawn",
                "status": "success",
                "request_arguments": {
                    "name": "custom-validator",
                    "task": "validate the custom effect",
                    "profile": "evidence_reviewer",
                    "obligation_id": "obligation:custom",
                    "evidence_contract": ["response_pair"],
                },
                "payload": {
                    "agent_id": "subagent_1",
                    "task_id": "task.subagent_1",
                    "name": "custom-validator",
                    "status": "ready",
                },
            },
        ),
        verify_claims=lambda _claims, _state: (),
        max_turns=4,
    )

    result = runner.run(_state())

    assert result.status == "waiting_gate"
    assert result.state.subagents["subagent_1"]["obligation_id"] == "obligation:custom"
    assert result.state.subagents["subagent_1"]["evidence_contract"] == [
        "response_pair"
    ]


def test_agent_spawn_without_obligation_fails_closed() -> None:
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "agent_spawn",
                    "arguments": {"name": "unbound", "task": "do work"},
                }
            ],
        },
        execute_tools=lambda _calls, _state: (
            {
                "tool_id": "agent_spawn",
                "status": "success",
                "request_arguments": {"name": "unbound", "task": "do work"},
                "payload": {"agent_id": "subagent_unbound", "status": "ready"},
            },
        ),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(_state())

    assert result.status == "failed"
    assert result.reason == "agent_spawn_requires_obligation_id"


def test_subagent_message_wakes_the_same_parent_loop() -> None:
    waiting = _state(
        loop_condition="waiting_subagent",
        obligations={
            "obligation:custom": {
                "id": "obligation:custom",
                "status": "accepted",
            }
        },
        subagents={
            "subagent_1": {
                "agent_id": "subagent_1",
                "obligation_id": "obligation:custom",
                "status": "running",
            }
        },
    )
    woken = apply_host_subagent_message(
        waiting,
        {
            "agent_id": "subagent_1",
            "status": "completed",
            "result": {"summary": "custom effect reproduced"},
            "evidence_refs": ["ev-child"],
            "evidence_records": [
                {
                    "evidence_id": "ev-child",
                    "artifact_uri": "/tmp/ev-child.json",
                    "artifact_hash": "sha256:abc",
                }
            ],
        },
    )
    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(woken)

    assert waiting.loop_condition == "waiting_subagent"
    assert woken.loop_condition == ""
    assert woken.subagents["subagent_1"]["status"] == "completed"
    assert woken.subagents["subagent_1"]["evidence_refs"] == ["ev-child"]
    assert woken.evidence_refs == ["ev-child"]
    assert woken.evidence_index["ev-child"]["agent_read"] is True
    assert result.status == "finished"


def test_agent_wait_parks_without_burning_another_model_turn() -> None:
    model_calls = 0

    def model_turn(_state):
        nonlocal model_calls
        model_calls += 1
        return {
            "decision": "execute_tools",
            "tool_calls": [
                {
                    "tool_id": "agent_wait",
                    "arguments": {"reason": "wait for child", "timeout_seconds": 30},
                }
            ],
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (
            {
                "tool_id": "agent_wait",
                "status": "waiting_agent",
                "payload": {"wait_outcome": "waiting"},
            },
        ),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(_state())

    assert result.status == "waiting_subagent"
    assert result.state.loop_condition == "waiting_subagent"
    assert model_calls == 1


def test_terminal_checkpoint_never_resurrects_the_agent() -> None:
    model_calls = 0

    def model_turn(_state: HostTargetLoopState) -> dict:
        nonlocal model_calls
        model_calls += 1
        raise AssertionError("terminal state must not call the model")

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(_state(terminal_status="finished", obligations={}))

    assert result.status == "finished"
    assert model_calls == 0


def test_failed_terminal_state_never_resumes_the_agent() -> None:
    model_calls = 0

    def model_turn(_state):
        nonlocal model_calls
        model_calls += 1
        return {"decision": "finish"}

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
    )

    result = runner.run(
        _state(
            terminal_status="failed",
            budget={"failure_reason": "provider_contract_failed"},
        )
    )

    assert result.status == "failed"
    assert result.reason == "provider_contract_failed"
    assert model_calls == 0


def test_cancellation_is_checkpointed_as_terminal() -> None:
    cancellation = ExecutionCancellation()
    cancellation.cancel("operator_cancelled")
    checkpoints: list[tuple[str, str]] = []
    runner = HostTargetLoopRunner(
        model_turn=HostModelTurnAdapter(
            lambda _state: {"decision": "finish"},
            cancellation=cancellation,
        ),
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        checkpoint=lambda state, node_id: checkpoints.append(
            (node_id, state.terminal_status)
        ),
        cancellation=cancellation,
    )

    result = runner.run(_state())

    assert result.status == "cancelled"
    assert result.state.terminal_status == "cancelled"
    assert checkpoints == [
        ("initialize", ""),
        ("cancelled", "cancelled"),
    ]


def test_model_usage_survives_cancellation_during_the_provider_call() -> None:
    cancellation = ExecutionCancellation()

    def model_turn(_state):
        cancellation.cancel("operator_cancelled")
        return {
            "decision": "finish",
            "usage": {
                "prompt_tokens": 100,
                "cached_prompt_tokens": 80,
                "uncached_prompt_tokens": 20,
                "completion_tokens": 5,
            },
        }

    runner = HostTargetLoopRunner(
        model_turn=model_turn,
        execute_tools=lambda _calls, _state: (),
        verify_claims=lambda _claims, _state: (),
        cancellation=cancellation,
    )

    result = runner.run(_state())

    assert result.status == "cancelled"
    assert result.state.turn_index == 1
    assert result.state.model_usage["calls"] == 1
    assert result.state.model_usage["prompt_tokens"] == 100


def test_cancellation_after_tool_result_keeps_the_real_evidence() -> None:
    cancellation = ExecutionCancellation()
    saved: list[HostTargetLoopState] = []
    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/item"},
                    }
                ],
            },
        )
    )

    def execute_tools(_calls, _state):
        cancellation.cancel("operator_cancelled")
        return (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "evidence_refs": ["ev-before-cancel"],
                "evidence_records": [
                    {
                        "evidence_id": "ev-before-cancel",
                        "artifact_uri": "/tmp/evidence.json",
                        "artifact_hash": "sha256:abc",
                    }
                ],
            },
        )

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=execute_tools,
        verify_claims=lambda _claims, _state: (),
        checkpoint=lambda state, _node_id: saved.append(state),
        cancellation=cancellation,
    )

    result = runner.run(_state())

    assert result.status == "cancelled"
    assert "ev-before-cancel" in result.state.evidence_refs
    assert "ev-before-cancel" in result.state.evidence_index
    assert saved[-1].terminal_status == "cancelled"
    assert "ev-before-cancel" in saved[-1].evidence_index


def test_langgraph_cancellation_checkpoint_keeps_real_evidence() -> None:
    cancellation = ExecutionCancellation()
    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": "http://target.test/item"},
                    }
                ],
            },
        )
    )

    def execute_tools(_calls, _state):
        cancellation.cancel("operator_cancelled")
        return (
            {
                "tool_id": "curl_http_probe",
                "status": "success",
                "evidence_refs": ["ev-langgraph-cancel"],
                "evidence_records": [
                    {
                        "evidence_id": "ev-langgraph-cancel",
                        "artifact_uri": "/tmp/evidence.json",
                        "artifact_hash": "sha256:abc",
                    }
                ],
            },
        )

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=execute_tools,
        verify_claims=lambda _claims, _state: (),
        cancellation=cancellation,
        checkpointer=MemorySaver(),
    )
    state = _state()

    result = runner.run(state)
    snapshot = runner.graph.get_state(
        {"configurable": {"thread_id": state.host_run_id}}
    )

    assert result.status == "cancelled"
    assert snapshot.values["terminal_status"] == "cancelled"
    assert "ev-langgraph-cancel" in snapshot.values["evidence_index"]


def test_tool_adapter_blocks_after_cancellation() -> None:
    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            raise AssertionError("cancelled batch must not reach the gateway")

    cancellation = ExecutionCancellation()
    cancellation.cancel("operator_cancelled")
    adapter = HostToolGatewayAdapter(Gateway(), cancellation=cancellation)

    try:
        adapter(
            ({"tool_id": "curl_http_probe", "arguments": {}},),
            _state(),
        )
    except ExecutionCancelledError as exc:
        assert str(exc) == "operator_cancelled"
    else:  # pragma: no cover - assertion guard
        raise AssertionError("cancelled tool calls must not be executed")


def test_tool_adapter_preserves_the_first_real_result_when_cancelled_mid_batch() -> None:
    cancellation = ExecutionCancellation()
    executed: list[str] = []

    class Gateway:
        def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
            executed.append(tool_id)
            cancellation.cancel("operator_cancelled")
            return ToolGatewayResult(
                tool_id=tool_id,
                status="success",
                evidence_refs=("ev-before-cancel",),
                request_arguments=dict(arguments),
                envelope={"envelope_id": "toolenv-before-cancel"},
                evidence_records=(
                    {
                        "evidence_id": "ev-before-cancel",
                        "artifact_uri": "/tmp/ev-before-cancel.json",
                        "artifact_hash": "sha256:abc",
                    },
                ),
            )

    adapter = HostToolGatewayAdapter(
        Gateway(),
        cancellation=cancellation,
    )
    results = adapter(
        (
            {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/a"}},
            {"tool_id": "curl_http_probe", "arguments": {"url": "http://target.test/b"}},
        ),
        _state(),
    )

    assert len(results) == 1
    assert results[0]["evidence_refs"] == ["ev-before-cancel"]
    assert executed == ["curl_http_probe"]
