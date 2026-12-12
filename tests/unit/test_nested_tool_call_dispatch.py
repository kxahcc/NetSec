"""The ``tool_call`` bootstrap reaches every first-party tool the runtime implements.

The run instructions tell the model to select a tool with ``tool_search`` / ``tool_detail`` and
then invoke it through ``tool_call``.  ``_call_tool_runtime`` dispatched first-party ids twice --
once for a direct call, once inside that wrapper -- and the two copies had drifted: the nested one
was missing the id-based handlers, so the calls fell through to the shared executor, which has no
adapter for them.

Measured 2026-09-21 on r25 and r26: each called ``stage1_prioritisation`` twice and every call came
back ``not_implemented`` with "No executor adapter implemented yet for stage1_prioritisation." --
so the model's own prioritisation never landed and the console fell back to the heuristic rules
that mechanism exists to replace (C.46).  The four calls are in the recorded envelopes.
"""

from __future__ import annotations


def _runtime(client) -> object:
    from netsec_legacy_v2_runtime.agent_worker_runner import AgentWorkerRunnerConfig, _TaskToolRuntime

    return _TaskToolRuntime(
        client=client,
        config=AgentWorkerRunnerConfig(
            control_plane_url="http://control-plane.test",
            engagement_id="eng-test",
            actor_id="test",
        ),
        task={
            "task_id": "task.web",
            "metadata": {},
            "agent_role": "web_asset_intelligence",
            "worker_kind": "web_surface",
        },
        envelope={"risk_mode": "safe_mode"},
    )


class _RecordingClient:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, object]]] = []
        self.gets: list[str] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.posts.append((path, payload))
        if path.endswith("stage1/prioritisation:record"):
            return {"accepted": 0, "rejected": []}
        if path.endswith("knowledge/network-context:fetch"):
            return {"search": {"results": []}}
        return {}

    def get_json(self, path: str) -> dict[str, object]:
        self.gets.append(path)
        return {}


def test_the_nested_path_dispatches_the_id_based_tools() -> None:
    client = _RecordingClient()
    runtime = _runtime(client)

    # A malformed call is answered by *this tool's* handler -- with the field name it wanted --
    # instead of the executor's "needs an adapter" sentence.  That refusal is the loop the tool
    # exists to drive: the model can correct the call and try again.
    malformed = runtime._call_tool_runtime(
        "tool_call",
        {
            "tool_id": "stage1_prioritisation",
            "arguments": {"reason": "record priority", "priorities": [{"unit": "u"}]},
        },
    )
    assert malformed.output.status == "invalid_arguments"
    assert "items" in malformed.output.summary
    assert "required top-level: reason, items" in malformed.output.summary
    assert "accepted top-level:" in malformed.output.summary
    assert "adapter" not in malformed.output.summary

    runtime._call_tool_runtime(
        "tool_call",
        {"tool_id": "online_search", "arguments": {"query": "apache 2.4.25 default config"}},
    )
    assert any(path.endswith("knowledge/network-context:fetch") for path, _ in client.posts)


def test_direct_tool_search_reaches_the_first_party_catalog_handler() -> None:
    client = _RecordingClient()
    runtime = _runtime(client)

    result = runtime._call_tool_runtime(
        "tool_search",
        {"query": "cookie jar csrf replay"},
    )

    assert result.output.tool_id == "tool_search"
    assert result.output.status == "success"
    assert any(path.endswith("/agent-tools:inspect") for path, _ in client.posts)


def test_a_well_formed_nested_call_reaches_the_control_plane() -> None:
    """The model's own prioritisation must land, not die in the wrapper."""

    client = _RecordingClient()
    runtime = _runtime(client)

    runtime._call_tool_runtime(
        "tool_call",
        {
            "tool_id": "stage1_prioritisation",
            "arguments": {
                "reason": "record the model's mapping priority",
                "items": [
                    {
                        "unit": "http://127.0.0.1:9100/login.php",
                        "priority": "high",
                        "reason": "the login wall gates every other class on this target",
                        "evidence_refs": [],
                    }
                ],
            },
        },
    )
    assert any(path.endswith("stage1/prioritisation:record") for path, _ in client.posts), (
        "the model's own prioritisation must reach the control plane, not the executor's "
        "'needs an adapter' fallback"
    )


def test_a_provider_safe_external_mcp_name_reaches_the_connector() -> None:
    from agent.core.tool_call import provider_tool_function_name

    client = _RecordingClient()
    runtime = _runtime(client)
    provider_name = provider_tool_function_name("external_mcp:cve:cve_by_product")

    runtime._call_tool_runtime(
        "tool_call",
        {
            "tool_id": provider_name,
            "arguments": {"keyword": "Apache HTTP Server"},
            "reason": "fingerprint-to-CVE lookup",
        },
    )

    assert any(
        path.endswith("/mcp-connectors/cve/tools/cve_by_product:call")
        for path, _ in client.posts
    )


def test_a_direct_provider_safe_external_mcp_name_reaches_the_connector() -> None:
    from agent.core.tool_call import provider_tool_function_name

    client = _RecordingClient()
    runtime = _runtime(client)
    provider_name = provider_tool_function_name("external_mcp:cve:cve_by_product")

    runtime.execute_model_tool_call(
        {
            "id": "call-direct-mcp",
            "function": {
                "name": provider_name,
                "arguments": '{"keyword":"Apache HTTP Server","reason":"fingerprint CVE lookup"}',
            },
        }
    )

    assert any(
        path.endswith("/mcp-connectors/cve/tools/cve_by_product:call")
        for path, _ in client.posts
    )
