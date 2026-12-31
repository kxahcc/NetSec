from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import threading
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.benchmark_brief import (  # noqa: E402
    compile_benchmark_brief,
    load_benchmark_brief_contract,
)
from netsec_runtime_v3_cli.competition import load_competition_task  # noqa: E402
from netsec_runtime_v3_cli.competition_campaign import (  # noqa: E402
    load_competition_campaign,
)
from netsec_runtime_v3_cli.benchmark_campaign import (  # noqa: E402
    load_benchmark_suite,
)
from netsec_runtime_v3_cli.headless import load_challenge  # noqa: E402
from netsec_runtime_v3_cli.headless_providers import build_provider_bundle  # noqa: E402


EXAMPLE_DIR = ROOT / "examples" / "headless" / "minimal-benchmark"
TSECBENCH_DIR = ROOT / "examples" / "headless" / "tsecbench"


def _load_evaluator_module():
    path = EXAMPLE_DIR / "evaluator.py"
    spec = importlib.util.spec_from_file_location("minimal_benchmark_evaluator", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _replace_port(path: Path, port: int) -> None:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    evaluator = payload["task"]["evaluator"]
    evaluator["submission"]["url"] = f"http://127.0.0.1:{port}/submit"
    evaluator["scope_targets"] = [f"http://127.0.0.1:{port}"]
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def test_headless_benchmark_examples_load_and_keep_secrets_external(
    tmp_path: Path,
) -> None:
    scripted_task = load_competition_task(EXAMPLE_DIR / "task.scripted.yaml")
    live_task = load_competition_task(EXAMPLE_DIR / "task.live.yaml")
    campaign = load_competition_campaign(EXAMPLE_DIR / "campaign.scripted.yaml")

    assert scripted_task.spec.challenge_id == "minimal-headless-scripted"
    assert live_task.spec.challenge_id == "minimal-headless-live"
    assert live_task.challenge_path.name == "challenge.live.yaml"
    assert [name for name, _path in live_task.attachment_paths] == [
        "challenge.txt",
        "encoded.txt",
    ]
    live_payload = yaml.safe_load(
        live_task.challenge_path.read_text(encoding="utf-8")
    )
    assert live_payload["provider"]["api_key_env"] == "DEEPSEEK_API_KEY"
    assert live_payload["secret_env"] == ".env.provider"
    assert "api_key" not in live_payload["provider"]
    assert len(campaign.tasks) == 2
    assert campaign.spec.budget_policy is not None
    assert campaign.spec.budget_policy.mode == "adaptive_shared"

    tsecbench = load_challenge(TSECBENCH_DIR / "challenge.template.yaml")
    assert tsecbench.config.scope_targets == (
        "10.0.0.0/8",
    )
    assert tsecbench.config.tool_env_allowlist == ()
    lifecycle = tsecbench.config.external_target_lifecycle
    assert lifecycle is not None
    assert lifecycle.start.idempotent is True
    assert lifecycle.stop.idempotent is True
    assert lifecycle.retry.max_attempts == 5
    assert lifecycle.retry.backoff_seconds == 2.0
    assert lifecycle.reset is not None
    assert lifecycle.reset.max_attempts == 3
    assert lifecycle.target_scope_targets == ("10.0.0.0/8",)
    assert lifecycle.control_scope == ("${ENV:BENCHMARK_BASE_URL}",)
    hint = tsecbench.config.hint
    assert hint is not None
    assert hint.request.method == "GET"
    assert hint.request.query == {"unique_code": "{{challenge_id}}"}
    assert hint.response_text_path == "hint"
    assert hint.max_hints == 3
    assert tsecbench.config.task.task_type == "general"
    assert tsecbench.config.provider["environment"]["supports_shell"] is True
    assert tsecbench.config.limits.max_total_tokens is None
    assert tsecbench.config.limits.wall_time_seconds == 21000
    assert tsecbench.config.limits.max_cost_usd == 5.0
    assert tsecbench.config.limits.max_uncached_tokens == 2_500_000
    assert tsecbench.config.limits.max_tool_calls == 4000
    assert tsecbench.config.publication.enabled is True
    assert tsecbench.config.publication.project_id == "tsecbench-evaluations"
    task = tsecbench.config.task.compile_task(task_id="tsecbench-template")
    task = task.model_copy(
        update={
            "metadata": {
                **task.metadata,
                "scope_targets": list(tsecbench.config.scope_targets),
            }
        }
    )
    bundle = build_provider_bundle(
        {
            **tsecbench.config.provider,
            "_workspace_directory": str(tmp_path / "workspace"),
            "_artifact_directory": str(tmp_path / "artifacts"),
            "_tool_env_allowlist": list(tsecbench.config.tool_env_allowlist),
        },
        task=task,
        secrets={},
        mcp_tools=(),
    )
    assert not bundle.tools.runtime.policy.scope.authorize(
        "https://benchmark.example.invalid/openapi/v1/challenges"
    ).allowed
    assert bundle.tools.runtime.policy.scope.authorize("http://10.1.2.3:8080").allowed
    campaign_template = yaml.safe_load(
        (TSECBENCH_DIR / "campaign.template.yaml").read_text(encoding="utf-8")
    )
    assert campaign_template["budget_policy"]["mode"] == "verified_progress"
    assert campaign_template["scheduler"]["mode"] == "model"
    assert "max_total_tokens" not in campaign_template["limits"]
    assert "max_total_tokens" not in campaign_template["default_task_limits"]
    assert campaign_template["limits"]["max_cost_usd"] == 10.0
    assert campaign_template["limits"]["max_uncached_tokens"] == 5_000_000
    assert campaign_template["default_task_limits"]["max_tool_calls"] == 4000

    suite_dir = tmp_path / "tsecbench-suite"
    shutil.copytree(TSECBENCH_DIR, suite_dir)
    (suite_dir / "sp.md").write_text(
        "# TSecBench brief\n\nOperator-supplied evaluation instructions.\n",
        encoding="utf-8",
    )
    suite = load_benchmark_suite(suite_dir / "suite.template.yaml")
    assert suite.spec.catalog.url == (
        "${ENV:BENCHMARK_BASE_URL}/openapi/v1/challenges"
    )
    assert suite.spec.catalog.completion_field == "is_completed"
    assert suite.spec.catalog.score_field == ""
    assert len(suite.spec.preflight) == 1
    assert suite.spec.preflight[0].url == "http://10.0.100.58"
    assert suite.spec.preflight[0].expected_json_value == "ok"
    assert suite.spec.campaign.max_parallel == 3
    assert suite.spec.campaign.wall_time_seconds is None
    assert suite.spec.campaign.default_task_limits is not None
    assert suite.spec.campaign.default_task_limits.wall_time_seconds == 1440
    assert suite.spec.campaign.time_slice_seconds == 1500
    assert suite.spec.campaign.budget_policy is not None
    assert suite.spec.campaign.budget_policy.mode == "verified_progress"
    assert suite.spec.role_routing.planner is not None
    assert suite.spec.role_routing.planner.mode == "model"
    assert {route.id for route in suite.spec.role_routing.routes} >= {
        "crypto",
        "reverse",
        "web",
        "forensics",
        "misc",
    }
    assert all(route.description for route in suite.spec.role_routing.routes)
    assert suite.spec.close_targets is not None
    assert suite.spec.close_targets.query == {
        "unique_code": "{{challenge_id}}"
    }
    routed_roles = {route.role for route in suite.spec.role_routing.routes}
    assert {
        "cryptography_analyst",
        "reverse_engineer",
        "binary_and_pwn_analyst",
        "digital_forensics_analyst",
        "web_security_analyst",
        "miscellaneous_challenge_solver",
    } <= routed_roles


def test_tsecbench_brief_contract_template_compiles_declarative_suite(
    tmp_path: Path,
) -> None:
    contract = load_benchmark_brief_contract(
        TSECBENCH_DIR / "brief-contract.template.json"
    )
    brief = tmp_path / "sp.md"
    brief.write_text(
        "GET http://10.0.100.58 for VPN health; require HTTP 200 and status ok.\n",
        encoding="utf-8",
    )
    compiled = compile_benchmark_brief(
        brief_path=brief,
        contract=contract,
        provider_config={
            "type": "openai_compatible",
            "provider_name": "deepseek_official",
            "base_url": "https://api.deepseek.com",
            "model": "deepseek-flash",
            "api_key_env": "DEEPSEEK_API_KEY",
            "pricing": {
                "input_usd_per_million": 0.3,
                "output_usd_per_million": 1.2,
                "cached_input_usd_per_million": 0.006,
            },
        },
        target_scopes=("10.0.0.0/8",),
        output_dir=tmp_path / "compiled",
    )
    suite = load_benchmark_suite(compiled.suite_path)
    challenge = load_challenge(compiled.challenge_path)
    assert suite.spec.catalog.score_field == ""
    assert suite.spec.catalog.max_score_field == "total_score"
    assert suite.spec.catalog.method == "GET"
    assert suite.spec.preflight[0].url == "http://10.0.100.58"
    assert challenge.config.hint is not None
    lifecycle = challenge.config.external_target_lifecycle
    assert lifecycle is not None
    assert lifecycle.retry.max_attempts == 5
    assert lifecycle.retry.backoff_seconds == 2.0
    assert lifecycle.reset is not None
    assert lifecycle.reset.max_attempts == 3
    assert challenge.config.hint.request.method == "GET"
    assert challenge.config.hint.request.query == {
        "unique_code": "{{challenge_id}}"
    }


def test_minimal_headless_benchmark_runs_through_real_http_evaluator(
    tmp_path: Path,
    capsys,
) -> None:
    module = _load_evaluator_module()
    server = module.create_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        work = tmp_path / "minimal-benchmark"
        shutil.copytree(EXAMPLE_DIR, work)
        _replace_port(work / "challenge.scripted.yaml", port)

        code = cli_main(
            [
                "competition",
                "--task",
                str(work / "task.scripted.yaml"),
                "--sessions-dir",
                str(tmp_path / "sessions"),
            ]
        )
        captured = capsys.readouterr()
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()

    assert code == 0, captured.out + captured.err
    payload = json.loads(captured.out)
    assert payload["schema_version"] == "netsec.runtime_v3_competition_result/1"
    assert payload["status"] == "succeeded"
    assert payload["terminal_reason"] == "evaluator_accepted"
    assert payload["accepted"] is True
    assert payload["official_status"] == "accepted"
    assert payload["evaluator_attempts"] == 1
    assert payload["exit_code"] == 0
    assert Path(payload["database_path"]).is_file()
    assert Path(payload["report_path"]).is_file()
    bundle_path = Path(payload["bundle_path"])
    assert bundle_path.name == "competition_bundle.json"
    assert json.loads(bundle_path.read_text(encoding="utf-8"))["accepted"] is True
    session_root = Path(payload["database_path"]).parents[1]
    preserved_reports = session_root / "artifacts" / "user-reports"
    assert (preserved_reports / "scripted-smoke.zh-CN.md").is_file()
    assert (preserved_reports / "scripted-smoke.en-US.md").is_file()
    assert any("user-reports" in path for path in payload["artifact_paths"])


def test_minimal_headless_campaign_runs_two_isolated_sessions(
    tmp_path: Path,
    capsys,
) -> None:
    module = _load_evaluator_module()
    server = module.create_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        work = tmp_path / "minimal-benchmark"
        shutil.copytree(EXAMPLE_DIR, work)
        _replace_port(work / "challenge.scripted.yaml", port)

        code = cli_main(
            [
                "competition",
                "--campaign",
                str(work / "campaign.scripted.yaml"),
                "--sessions-dir",
                str(tmp_path / "campaign-sessions"),
            ]
        )
        captured = capsys.readouterr()
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()

    assert code == 0, captured.out + captured.err
    payload = json.loads(captured.out)
    assert payload["schema_version"] == "netsec.runtime_v3_competition_campaign_result/1"
    assert payload["status"] == "completed"
    assert payload["task_count"] == 2
    assert payload["accepted_count"] == 2
    assert payload["budget_policy"]["mode"] == "adaptive_shared"
    sessions = {item["session_id"] for item in payload["results"]}
    assert len(sessions) == 2
    assert Path(payload["result_path"]).is_file()
