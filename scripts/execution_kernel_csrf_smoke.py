from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

import httpx


PROJECT_ROOT = Path(__file__).resolve().parents[1]
for relative in (
    "packages/contracts",
    "services/agent-framework",
    "services/web-intel-agent",
    "services/skill-service",
    "services/knowledge-service",
    "services/api",
    "tests/fixtures",
):
    sys.path.insert(0, str(PROJECT_ROOT / relative))

from agent.core.models import LLMConfig  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from agent.llm.factory import build_provider  # noqa: E402
from netsec_agent_framework.execution_kernel import (  # noqa: E402
    ProviderReportWriter,
    compile_execution_kernel,
)
from netsec_agent_framework import LangGraphExecutionCore  # noqa: E402
from netsec_agent_framework.tool_gateway import (  # noqa: E402
    CancellableToolGateway,
    ExternalMCPToolGateway,
    ExecutionCancellation,
    ExecutionCancelledError,
    ToolDispatchGateway,
    ToolGateway,
    ToolRuntimeCallableGateway,
)
from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    AgentWorkerRunnerConfig,
    _TaskToolRuntime,
)
from netsec_legacy_v2_runtime.worker_pool_runner import UrlLibJsonHttpClient  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the isolated LangGraph CSRF execution-kernel smoke test."
    )
    parser.add_argument("--control-plane-url", default="http://127.0.0.1:8000")
    parser.add_argument("--target", default="http://127.0.0.1:9100")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default="password")
    parser.add_argument("--engagement-id", default="")
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / ".tmp" / "execution-kernel-smoke"))
    parser.add_argument("--provider", default="zhipu")
    parser.add_argument("--model", default="glm-5.3-flash")
    parser.add_argument("--model-base-url", default="https://open.bigmodel.cn/api/paas/v4")
    parser.add_argument("--model-api-path", default="/chat/completions")
    parser.add_argument("--model-auth-env", default="ZHIPUAI_API_KEY")
    parser.add_argument("--change-marker", required=True)
    parser.add_argument("--rollback-marker", required=True)
    parser.add_argument("--readback-marker", required=True)
    parser.add_argument("--skip-model", action="store_true")
    parser.add_argument("--cache-probe-rounds", type=int, default=0)
    cancellation_group = parser.add_mutually_exclusive_group()
    cancellation_group.add_argument("--cancel-before", action="store_true")
    cancellation_group.add_argument("--cancel-during-tool", action="store_true")
    cancellation_group.add_argument("--cancel-during-model", action="store_true")
    return parser.parse_args()


def _write_config(output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        prefix="netsec-execution-kernel-",
        suffix=".yaml",
        delete=False,
        mode="w",
        encoding="utf-8",
    )
    with handle:
        handle.write(
            f"""
run:
  mode: open_mode
  output_dir: {output_dir.as_posix()}
  require_human_gate_for: []
scope:
  allowed_hosts: [127.0.0.1]
  allow_subnet_targets: false
llm:
  provider: zhipu
  backend: openai_compatible
  base_url: https://open.bigmodel.cn/api/paas/v4
  api_path: /chat/completions
  model: glm-5.3-flash
  auth_env: ZHIPUAI_API_KEY
"""
        )
    return Path(handle.name)


def _login_and_get_cookie(
    *,
    target: str,
    username: str,
    password: str,
) -> tuple[str, str]:
    with httpx.Client(base_url=target, follow_redirects=True, timeout=15) as client:
        login_page = client.get("/login.php")
        match = re.search(r"user_token.{0,20}value=.[^\" >]+", login_page.text)
        if match is None:
            raise RuntimeError("login user_token not found")
        token = match.group(0).rsplit("=", 1)[1].strip(chr(39) + chr(34))
        login = client.post(
            "/login.php",
            data={
                "username": username,
                "password": password,
                "Login": "Login",
                "user_token": token,
            },
        )
        if "You have logged in as" not in login.text:
            raise RuntimeError("target login failed")
        csrf = client.get("/vulnerabilities/csrf/")
        if (
            csrf.status_code != 200
            or "password_new" not in csrf.text
            or "user_token" in csrf.text
        ):
            raise RuntimeError("authenticated CSRF page preflight failed")
        cookie = "; ".join(f"{name}={value}" for name, value in client.cookies.items())
        return cookie, token


class RecordedReportWriter:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def write_report(self, finding: dict[str, Any]) -> str:
        self.calls.append({"finding": finding})
        return "Model report skipped by --skip-model."


class CancelDuringToolGateway:
    def __init__(
        self,
        gateway: ToolGateway,
        cancellation: ExecutionCancellation,
    ) -> None:
        self.gateway = gateway
        self.cancellation = cancellation

    def execute(self, tool_id: str, arguments: dict[str, Any]):
        result = self.gateway.execute(tool_id, arguments)
        self.cancellation.cancel("operator_cancelled_during_tool")
        return result


def _external_mcp_not_configured(
    tool_id: str,
    _arguments: dict[str, Any],
) -> dict[str, Any]:
    return {
        "status": "failed",
        "result": {
            "error": "external_mcp_not_configured_for_kernel_smoke",
            "tool_id": tool_id,
        },
        "error": "external_mcp_not_configured_for_kernel_smoke",
    }


class CancelDuringModelProvider:
    def __init__(self, provider: Any, cancellation: ExecutionCancellation) -> None:
        self.provider = provider
        self.cancellation = cancellation

    def chat(self, *args: Any, **kwargs: Any):
        result = self.provider.chat(*args, **kwargs)
        self.cancellation.cancel("operator_cancelled_during_model")
        return result


def _run_cache_probe(provider: Any, rounds: int) -> dict[str, Any]:
    messages = [
        {
            "role": "system",
            "content": ProviderReportWriter.SYSTEM_PROMPT,
        },
        {
            "role": "user",
            "content": (
                "Stable provider cache probe. Reply exactly OK. "
                "Do not change this prefix. "
            ) * 300,
        },
    ]
    serialized = json.dumps(messages, ensure_ascii=False, sort_keys=True)
    calls: list[dict[str, Any]] = []
    for round_index in range(1, max(1, rounds) + 1):
        result = provider.chat(messages, tools=None, temperature=0.1)
        usage = dict(getattr(result, "usage", {}) or {})
        calls.append({"round": round_index, "usage": usage})
    return {
        "rounds": max(1, rounds),
        "prompt_sha256": hashlib.sha256(serialized.encode("utf-8")).hexdigest(),
        "prompt_chars": len(serialized),
        "calls": calls,
    }


def main() -> int:
    args = parse_args()
    if args.skip_model and args.cache_probe_rounds:
        raise SystemExit("--cache-probe-rounds requires a real model provider")
    if args.skip_model and args.cancel_during_model:
        raise SystemExit("--cancel-during-model requires a real model provider")
    engagement_id = args.engagement_id or (
        "eng_execution_kernel_smoke_" + uuid.uuid4().hex[:10]
    )
    output_dir = Path(args.output_dir)
    config_path = _write_config(output_dir)
    control = UrlLibJsonHttpClient(args.control_plane_url, timeout_seconds=30)
    created = control.post_json(
        "/engagements",
        {
            "engagement_id": engagement_id,
            "root_domains": ["127.0.0.1"],
            "risk_mode": "open_mode",
        },
    )
    cookie, _token = _login_and_get_cookie(
        target=args.target,
        username=args.username,
        password=args.password,
    )
    runtime = _TaskToolRuntime(
        client=control,
        config=AgentWorkerRunnerConfig(
            control_plane_url=args.control_plane_url,
            engagement_id=engagement_id,
            config_path=str(config_path),
            tools_path=str(PROJECT_ROOT / "configs" / "shared" / "tool-registry.yaml"),
            execute_tools=True,
        ),
        task={
            "task_id": "execution-kernel-smoke",
            "engagement_id": engagement_id,
            "agent_role": "host_pentest",
            "worker_kind": "host_pentest",
            "host_run_id": "execution-kernel-smoke",
            "target_asset_ids": ["direct-127.0.0.1-9100"],
        },
        envelope={
            "risk_mode": "open_mode",
            "autonomy_mode": "lab_expansive",
            "target": {"url": args.target, "ip": "127.0.0.1", "port": 9100},
            "response_language": "en-US",
        },
    )
    registry = ToolRegistry.from_file(
        str(PROJECT_ROOT / "configs" / "shared" / "tool-registry.yaml")
    )
    cancellation = ExecutionCancellation()
    provider = None
    cache_probe: dict[str, Any] | None = None
    if args.skip_model:
        writer = RecordedReportWriter()
    else:
        provider = build_provider(
            LLMConfig(
                provider=args.provider,
                backend="openai_compatible",
                base_url=args.model_base_url,
                api_path=args.model_api_path,
                model=args.model,
                auth_env=args.model_auth_env,
                max_output_tokens=1200,
                reasoning_effort="low",
                timeout_seconds=90,
            )
        )
        if args.cache_probe_rounds:
            cache_probe = _run_cache_probe(provider, args.cache_probe_rounds)
        report_provider = (
            CancelDuringModelProvider(provider, cancellation)
            if args.cancel_during_model
            else provider
        )
        writer = ProviderReportWriter(
            report_provider,
            cancellation=cancellation,
        )
    native_gateway = ToolRuntimeCallableGateway(
        runtime._call_web_traffic_tool,
        engagement_id=engagement_id,
        run_id="execution-kernel-smoke",
        agent_role="host_pentest",
        worker_kind="host_pentest",
        asset_id="direct-127.0.0.1-9100",
        registry=registry,
    )
    base_gateway = ToolDispatchGateway(
        native_gateway=native_gateway,
        external_mcp_gateway=ExternalMCPToolGateway(_external_mcp_not_configured),
    )
    gateway = (
        CancelDuringToolGateway(base_gateway, cancellation)
        if args.cancel_during_tool
        else base_gateway
    )
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(gateway=gateway, cancellation=cancellation),
        report_writer=writer,
        cancellation=cancellation,
    )
    execution_core = LangGraphExecutionCore(
        graph,
        run_id="execution-kernel-smoke",
        cancellation=cancellation,
    )
    if args.cancel_before:
        cancellation.cancel("operator_cancelled_before_kernel")
    try:
        state = execution_core.run(
            {
                "target": args.target,
                "request_headers": {"Cookie": cookie},
                "state_change_assertions": {
                    "change": (args.change_marker,),
                    "rollback": (args.rollback_marker,),
                    "readback": (args.readback_marker,),
                },
            },
            thread_id=engagement_id,
        )
    except ExecutionCancelledError as exc:
        state = {
            "cancelled": True,
            "cancellation_reason": str(exc),
            "finding": None,
            "report": None,
            "tool_calls": len(base_gateway.calls),
            "model_calls": len(getattr(writer, "calls", [])),
            "writes": (
                ["tool:http_state_change_workflow"]
                if base_gateway.calls
                else []
            ),
            "tool_envelope": None,
            "evidence_records": [],
        }
    payload = {
        "engagement_id": engagement_id,
        "engagement_created": bool(created),
        "finding": state.get("finding"),
        "report": state.get("report"),
        "tool_calls": state.get("tool_calls", 0),
        "model_calls": state.get("model_calls", 0),
        "writes": state.get("writes", []),
        "tool_envelope": state.get("tool_envelope"),
        "evidence_records": state.get("evidence_records", []),
        "cancelled": state.get("cancelled", False),
        "cancellation_reason": state.get("cancellation_reason", ""),
        "cache_probe": cache_probe,
        "model_usage": getattr(writer, "calls", []),
        "gateway_calls": base_gateway.calls,
        "execution_core": execution_core.status(),
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if state.get("cancelled"):
        return 3
    if (state.get("finding") or {}).get("status") == "confirmed":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
