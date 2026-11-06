from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _source(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_provider_history_and_token_windows_use_langchain() -> None:
    host_loop = _source(
        "services/agent-framework/netsec_agent_framework/host_target_loop.py"
    )
    runner_helpers = _source("services/api/netsec_control_plane/runner_helpers.py")

    assert "trim_message_window" in host_loop
    assert "message_token_count" in host_loop
    assert "transcript_max_chars" not in host_loop
    assert "trim_message_window" in runner_helpers
    assert "message_token_count" in runner_helpers
    assert "_COMPACTION_TAIL_SIZES" not in runner_helpers


def test_engagement_claim_exclusion_uses_a_cross_process_lock() -> None:
    source = _source("services/api/netsec_control_plane/app_helpers.py")

    assert "from filelock import FileLock" in source
    assert "engagement-claim-" in source


def test_provider_retry_remains_in_the_provider_sdk() -> None:
    source = _source("agent/llm/litellm_provider.py")

    assert '"num_retries"' in source
    assert "NETSEC_LLM_REQUEST_RETRIES" in source


def test_product_services_do_not_import_the_legacy_orchestrator() -> None:
    offenders: list[str] = []
    for path in (ROOT / "services").rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and str(node.module or "").startswith(
                "agent.core.orchestrator"
            ):
                offenders.append(str(path.relative_to(ROOT)))
                break
            if isinstance(node, ast.Import) and any(
                alias.name.startswith("agent.core.orchestrator")
                for alias in node.names
            ):
                offenders.append(str(path.relative_to(ROOT)))
                break

    assert offenders == []
    graph_spec = _source(
        "services/agent-framework/netsec_agent_framework/obligation_graph_spec.py"
    )
    assert "agent.core.orchestrator" not in graph_spec



def test_direct_openai_compatible_retry_also_uses_tenacity() -> None:
    source = _source("agent/llm/openai_compatible.py")

    assert "Retrying" in source
    assert "retry_if_exception" in source
    assert "stop_after_attempt" in source
    assert "for attempt in range" not in source
    assert "while True" not in source


def test_provider_tool_schemas_have_one_sdk_conversion_source() -> None:
    helper = _source("agent/core/provider_tool_schema.py")
    registry = _source("agent/core/tool_registry.py")
    mcp = _source("agent/integrations/mcp.py")
    host_adapters = _source(
        "services/api/netsec_control_plane/host_target_adapters.py"
    )

    assert "convert_to_openai_tool" in helper
    assert "provider_tool_definition" in registry
    assert "provider_tool_definitions" in mcp
    assert "provider_tool_definition" in host_adapters
    assert '"parameters": _parameters_schema(tool)' not in registry
    assert '"parameters": tool.get("inputSchema")' not in mcp
    assert '"parameters": schema' not in host_adapters


def test_category_fanout_plan_is_not_auto_dispatched() -> None:
    calls: list[str] = []
    for path in (ROOT / "services").rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            name = (
                function.id
                if isinstance(function, ast.Name)
                else function.attr if isinstance(function, ast.Attribute) else ""
            )
            if name == "spawn_subagent_fanout":
                calls.append(str(path.relative_to(ROOT)))
                break

    assert calls == []


def test_generic_parallel_tool_batching_uses_langgraph_tool_node() -> None:
    helper = _source("services/agent-framework/netsec_agent_framework/sdk_tool_execution.py")
    worker = _source("services/api/netsec_control_plane/agent_worker_runner.py")

    assert "ToolNode" in helper
    assert "StateGraph(MessagesState)" in helper
    assert "execute_call_batch_with_tool_node" in worker
    assert "ThreadPoolExecutor" not in worker


def test_worker_pool_http_retry_uses_tenacity() -> None:
    runner = _source("services/api/netsec_control_plane/worker_pool_runner.py")
    requirements = _source("requirements.txt")

    assert "Retrying" in runner
    assert "retry_if_exception" in runner
    assert "sleep=time.sleep" in runner
    assert "tenacity" in requirements


def test_legacy_agent_runtime_source_is_retired() -> None:
    cli = _source("agent/cli.py")

    assert "from netsec_control_plane.cli import main" in cli
    assert "RunOrchestrator" not in cli
    assert "NETSEC_ALLOW_LEGACY_AGENT_RUNTIME" not in cli
    assert not (ROOT / "agent" / "core" / "orchestrator.py").exists()
    assert not (ROOT / "agent" / "ui" / "workbench.py").exists()


def test_legacy_host_stage_graph_cannot_be_reactivated() -> None:
    daemon = _source("services/api/netsec_control_plane/agent_worker_daemon.py")
    app = _source("services/api/netsec_control_plane/app.py")

    assert "if not _is_retired_host_stage_task(row)" in daemon
    assert "completed_host_graph" not in daemon
    assert "_continue_idle_host_graph(advance_client" not in daemon
    assert "legacy_host_stage_graph_retired" in app
