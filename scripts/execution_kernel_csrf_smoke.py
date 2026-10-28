from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
import uuid
from dataclasses import replace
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
):
    sys.path.insert(0, str(PROJECT_ROOT / relative))

from agent.core.models import LLMConfig  # noqa: E402
from netsec_agent_framework.execution_kernel import (  # noqa: E402
    CancellableToolGateway,
    ExecutionCancellation,
    ToolGatewayResult,
    build_provider_report_writer,
    compile_execution_kernel,
    normalize_tool_runtime_result,
)
from netsec_control_plane.agent_worker_runner import (  # noqa: E402
    AgentWorkerRunnerConfig,
    _TaskToolRuntime,
)
from netsec_control_plane.worker_pool_runner import UrlLibJsonHttpClient  # noqa: E402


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


class ToolRuntimeSmokeGateway:
    def __init__(self, runtime: _TaskToolRuntime) -> None:
        self.runtime = runtime

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        result = normalize_tool_runtime_result(
            self.runtime._call_web_traffic_tool(tool_id, arguments)
        )
        if result.evidence_refs:
            return result
        return replace(
            result,
            evidence_refs=tuple(f"artifact:{path}" for path in result.artifact_refs.values()),
        )


class RecordedReportWriter:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def write_report(self, finding: dict[str, Any]) -> str:
        self.calls.append({"finding": finding})
        return "Model report skipped by --skip-model."


def main() -> int:
    args = parse_args()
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
            tools_path=str(PROJECT_ROOT / "configs" / "tool-registry.yaml"),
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
    cancellation = ExecutionCancellation()
    if args.skip_model:
        writer = RecordedReportWriter()
    else:
        writer = build_provider_report_writer(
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
            ),
            cancellation=cancellation,
        )
    graph = compile_execution_kernel(
        gateway=CancellableToolGateway(
            gateway=ToolRuntimeSmokeGateway(runtime),
            cancellation=cancellation,
        ),
        report_writer=writer,
        cancellation=cancellation,
    )
    state = graph.invoke(
        {
            "target": args.target,
            "request_headers": {"Cookie": cookie},
            "state_change_assertions": {
                "change": (args.change_marker,),
                "rollback": (args.rollback_marker,),
                "readback": (args.readback_marker,),
            },
        }
    )
    payload = {
        "engagement_id": engagement_id,
        "engagement_created": bool(created),
        "finding": state.get("finding"),
        "report": state.get("report"),
        "tool_calls": state.get("tool_calls", 0),
        "model_calls": state.get("model_calls", 0),
        "writes": state.get("writes", []),
        "cancelled": state.get("cancelled", False),
        "model_usage": getattr(writer, "calls", []),
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    if state.get("cancelled"):
        return 3
    if (state.get("finding") or {}).get("status") == "confirmed":
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
