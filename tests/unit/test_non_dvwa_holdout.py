from __future__ import annotations

import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.error import URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from netsec_agent_framework.host_target_loop import (  # noqa: E402
    HostTargetLoopRunner,
    HostTargetLoopState,
    validate_agent_decision_turn,
)


class _TenantCacheHandler(BaseHTTPRequestHandler):
    """A non-DVWA target whose relevant class is not in the static matrix."""

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        tenant = self.headers.get("X-Tenant", "public")
        cache_scope = self.headers.get("X-Cache-Scope", "private")
        if self.path != "/api/feed":
            self.send_error(404)
            return
        if tenant == "blue" and cache_scope == "shared":
            marker = "CACHE_SCOPE_CONFUSION_MARKER_7A"
            body = f"tenant=blue\nmarker={marker}\n".encode()
            status = 200
        else:
            body = b"tenant=public\nmarker=none\n"
            status = 200
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class _LoopbackHTTPServer(ThreadingHTTPServer):
    """Release-gate-safe HTTP fixture with a non-tiny accept backlog."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def _loopback_get(url: str, headers: dict[str, str]) -> bytes:
    """Retry only transient local accepted-connection failures."""

    last_error: BaseException | None = None
    for delay in (0.0, 0.05, 0.2, 0.5):
        if delay:
            time.sleep(delay)
        try:
            request = Request(url, headers=headers)
            with urlopen(request, timeout=5) as response:  # noqa: S310 - loopback fixture only
                return response.read()
        except (TimeoutError, URLError) as exc:
            last_error = exc
    assert last_error is not None
    raise last_error


def test_non_dvwa_holdout_lets_the_model_open_and_prove_an_unknown_class() -> None:
    server = _LoopbackHTTPServer(("127.0.0.1", 0), _TenantCacheHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    turns = iter(
        (
            {
                "decision": "execute_tools",
                "tool_calls": [
                    {
                        "call_id": "baseline",
                        "tool_id": "curl_http_probe",
                        "arguments": {"url": f"{base_url}/api/feed"},
                    }
                ],
            },
            {
                "decision": "execute_tools",
                "hypothesis_updates": [
                    {
                        "id": "hyp-tenant-cache-scope",
                        "claim": (
                            "A caller can select another tenant's cached feed by "
                            "combining X-Tenant and X-Cache-Scope."
                        ),
                        "effect_kind": "data_access",
                        "target": f"{base_url}/api/feed",
                        "method": "GET",
                        "parameter": "X-Tenant",
                        "evidence_criteria": [
                            "the response returns the blue tenant marker only under the combined headers"
                        ],
                        "falsification_criteria": [
                            "the combined headers return only the public tenant marker"
                        ],
                        "status": "hypothesis",
                    }
                ],
                "tool_calls": [
                    {
                        "call_id": "proof",
                        "tool_id": "curl_http_probe",
                        "arguments": {
                            "url": f"{base_url}/api/feed",
                            "headers": {
                                "X-Tenant": "blue",
                                "X-Cache-Scope": "shared",
                            },
                        },
                    }
                ],
            },
            {
                "decision": "submit_claims",
                "claim_submissions": [
                    {
                        "obligation_id": "obligation:hypothesis:hyp-tenant-cache-scope",
                        "evidence_refs": ["ev_holdout_tenant_cache"],
                        "report_fields": {
                            "title": "Tenant cache scope confusion",
                            "description": "A caller-supplied tenant plus shared cache scope returns another tenant marker.",
                            "risk_level": "high",
                            "impact": "A caller can read a cached response belonging to another tenant.",
                            "poc": "GET /api/feed with X-Tenant: blue and X-Cache-Scope: shared",
                            "remediation": "Derive the tenant from the authenticated principal and isolate cache keys.",
                        },
                    }
                ],
            },
            {"decision": "finish"},
        )
    )

    def execute_tools(calls: list[dict], _state: HostTargetLoopState) -> tuple[dict, ...]:
        results: list[dict] = []
        for call in calls:
            arguments = call.get("arguments") or {}
            headers = arguments.get("headers") if isinstance(arguments.get("headers"), dict) else {}
            # This fixture is intentionally a real loopback HTTP transaction,
            # but the full release gate can briefly saturate the host thread
            # pool. A 3-second client timeout made the holdout nondeterministic
            # (TimeoutError on the baseline request) without changing any
            # product contract. Ten seconds keeps the real transport path while
            # removing that test-infrastructure race.
            body = _loopback_get(
                str(arguments.get("url") or ""),
                headers,
            ).decode()
            evidence_id = (
                "ev_holdout_tenant_cache"
                if "CACHE_SCOPE_CONFUSION_MARKER_7A" in body
                else "ev_holdout_baseline"
            )
            result = {
                    "call_id": call.get("call_id") or "",
                    "tool_id": call.get("tool_id") or "",
                    "status": "success",
                    "summary": body,
                    "request_arguments": arguments,
                    "evidence_refs": [evidence_id],
                    "evidence_records": [
                        {
                            "evidence_id": evidence_id,
                            "target_binding": {"url": str(arguments.get("url") or "")},
                            "summary": body,
                            "key_facts": [body.strip()],
                        }
                    ],
                }
            if evidence_id == "ev_holdout_tenant_cache":
                result["typed_evidence_facts"] = [
                    {
                        "kind": "http_differential",
                        "target": f"{base_url}/api/feed",
                        "summary": (
                            "The combined tenant/cache headers returned a blue "
                            "tenant marker absent from the baseline response."
                        ),
                        "evidence_refs": [evidence_id],
                        "resource_kind": "data_store",
                        "resource_id": "tenant-feed-cache",
                        "label": "tenant feed cache",
                    }
                ]
            results.append(result)
        return tuple(results)

    def verify_claims(claims: list[dict], _state: HostTargetLoopState) -> tuple[dict, ...]:
        return tuple(
            {
                "obligation_id": claim.get("obligation_id") or "",
                "status": "accepted",
                "evidence_refs": ["ev_holdout_tenant_cache"],
                "reason": "The target returned the blue tenant marker under the stated header pair.",
            }
            for claim in claims
        )

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: next(turns),
        execute_tools=execute_tools,
        verify_claims=verify_claims,
        max_turns=8,
    )
    try:
        result = runner.run(
            HostTargetLoopState(
                engagement_id="eng-holdout-tenant-cache",
                host_run_id="host-holdout-tenant-cache",
                target=f"{base_url}/",
                objective_scope={"objective": "Authorized synthetic holdout acceptance"},
                risk_mode="open_mode",
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)

    obligation_id = "obligation:hypothesis:hyp-tenant-cache-scope"
    assert obligation_id in result.state.obligations, {
        "status": result.status,
        "reason": result.reason,
        "terminal_reason": result.state.budget.get("terminal_reason"),
        "failure_reason": result.state.budget.get("failure_reason"),
        "turn_index": result.state.turn_index,
        "hypotheses": result.state.hypotheses[-4:],
        "evidence_refs": result.state.evidence_refs[-8:],
        "last_transcript": result.state.transcript[-4:],
    }
    obligation = result.state.obligations[obligation_id]
    assert result.status == "finished", {
        "status": result.status,
        "reason": result.reason,
        "terminal_reason": result.state.budget.get("terminal_reason"),
        "failure_reason": result.state.budget.get("failure_reason"),
        "turn_index": result.state.turn_index,
        "obligation": obligation,
        "last_transcript": result.state.transcript[-4:],
    }
    assert obligation["status"] == "accepted"
    assert obligation["claim_class"] == "custom_data_access"
    assert obligation["effect_kind"] == "data_access"
    assert obligation["evidence_refs"] == ["ev_holdout_tenant_cache"]
    assert "ev_holdout_tenant_cache" in result.state.evidence_refs
    assert any(
        resource.locator == f"{base_url}/api/feed"
        for resource in result.state.target_graph.resources
    ), [resource.locator for resource in result.state.target_graph.resources]
    assert any(
        resource.kind == "data_store"
        and resource.external_id == "tenant-feed-cache"
        for resource in result.state.target_graph.resources
    )


def test_late_run_target_can_move_from_get_observation_to_post_browser_proof() -> None:
    target = "http://holdout.test/csp/report"
    state = HostTargetLoopState(
        engagement_id="eng-holdout-csp",
        host_run_id="host-holdout-csp",
        target="http://holdout.test/",
        objective_scope={"objective": "Authorized synthetic holdout acceptance"},
        risk_mode="open_mode",
        turn_index=96,
        discovered_endpoints=[{"endpoint": target, "method": "GET"}],
        visited_endpoints=[target],
        visited_endpoint_methods={target: ["GET"]},
        input_points=[
            {
                "endpoint": target,
                "method": "POST",
                "location": "body_form",
                "name": "include",
                "declared_type": "text",
            }
        ],
        recent_results=[
            {
                "call_id": "csp-get-observation",
                "tool_id": "curl_http_probe",
                "status": "success",
                "turn_index": 95,
                "summary": (
                    "HTTP/1.1 200 OK\n"
                    '<form method="post"><input name="include"></form>'
                ),
                "request_arguments": {"url": target, "method": "GET"},
                "evidence_refs": ["ev-csp-get-observation"],
            }
        ],
        budget={"max_turns": 96},
    )
    actions = json.dumps(
        {
            "actions": [
                {
                    "kind": "fill",
                    "selector": "[name='include']",
                    "value": "/assets/helper.json?callback=CSP_MARKER_9Q",
                },
                {"kind": "click", "selector": "#report-preview"},
                {
                    "kind": "expect",
                    "script": "document.title.includes('CSP_MARKER_9Q')",
                },
            ]
        }
    )
    decision = {
        "decision": "execute_tools",
        "hypothesis_updates": [
            {
                "id": "hyp-csp-post",
                "claim": (
                    "The POST include field is rendered into a same-origin script "
                    "context and executes a callback-controlled JSONP response."
                ),
                "claim_class": "xss",
                "effect_kind": "client_execution",
                "target": target,
                "method": "POST",
                "parameter": "include",
                "evidence_criteria": [
                    "a POST form submission executes the marker-bearing callback in Chromium"
                ],
                "falsification_criteria": [
                    "the POST submission blocks the script or produces no payload execution"
                ],
                "status": "hypothesis",
            }
        ],
        "tool_calls": [
            {
                "call_id": "csp-post-browser",
                "tool_id": "browser_verify",
                "arguments": {"url": target, "script": actions},
            }
        ],
    }
    validated, condition = validate_agent_decision_turn(state, decision)

    assert condition == "execute_tools"
    assert validated.pending_tool_calls[0]["arguments"]["script"] == actions
    obligation_id = "obligation:hypothesis:hyp-csp-post"
    assert obligation_id in validated.obligations

    def execute_tools(calls: list[dict], _state: HostTargetLoopState) -> tuple[dict, ...]:
        return tuple(
            {
                "call_id": str(call.get("call_id") or ""),
                "tool_id": "browser_verify",
                "status": "success",
                "summary": "Chromium executed the POST-submitted marker.",
                "request_arguments": {
                    **(call.get("arguments") or {}),
                    "method": "POST",
                },
                "payload": {"execution_observed": True},
                "execution_observed": True,
                "evidence_refs": ["ev-csp-post-execution"],
                "typed_evidence_facts": [
                    {
                        "kind": "browser_execution",
                        "target": target,
                        "method": "POST",
                        "summary": "Chromium executed the POST-submitted marker.",
                        "evidence_refs": ["ev-csp-post-execution"],
                    }
                ],
                "evidence_records": [
                    {
                        "evidence_id": "ev-csp-post-execution",
                        "target_binding": {"url": target, "method": "POST"},
                        "summary": "The POST form submitted and the unique marker executed.",
                        "key_facts": ["POST client execution observed"],
                    }
                ],
            }
            for call in calls
        )

    runner = HostTargetLoopRunner(
        model_turn=lambda _state: {"decision": "finish"},
        execute_tools=execute_tools,
        verify_claims=lambda claims, _state: tuple(
            {
                "obligation_id": claim.get("obligation_id") or "",
                "status": "accepted",
                "evidence_refs": ["ev-csp-post-execution"],
                "reason": "The POST browser action produced target-bound execution evidence.",
            }
            for claim in claims
        ),
        max_turns=104,
    )
    after_tools_data = runner._tool_actions_node(validated)
    after_tools = HostTargetLoopState.model_validate(after_tools_data)

    assert any(
        row.get("kind") == "browser_execution"
        and row.get("method") == "POST"
        and "ev-csp-post-execution" in (row.get("evidence_refs") or ())
        for row in after_tools.evidence_facts
    )

    claim_turn, condition = validate_agent_decision_turn(
        after_tools,
        {
            "decision": "submit_claims",
            "claim_submissions": [
                {
                    "obligation_id": obligation_id,
                    "evidence_refs": ["ev-csp-post-execution"],
                    "report_fields": {
                        "title": "POST client-side execution",
                        "description": "The POST include value executed in the browser.",
                        "risk_level": "high",
                        "impact": "An authorized proof marker executed in the target origin.",
                        "poc": "Submit the include form and observe CSP_MARKER_9Q execution.",
                        "remediation": "Allowlist script origins and sanitize the include value.",
                    },
                }
            ],
        },
    )
    assert condition == "submit_claims"

    judged_data = runner._verify_claims_node(claim_turn)
    judged = HostTargetLoopState.model_validate(judged_data)
    assert judged.obligations[obligation_id]["status"] == "accepted"
    assert judged.obligations[obligation_id]["evidence_refs"] == [
        "ev-csp-post-execution"
    ]
