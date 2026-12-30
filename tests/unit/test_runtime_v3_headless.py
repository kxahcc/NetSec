from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from netsec_runtime_v3_cli.headless import (  # noqa: E402
    HeadlessInfrastructureError,
    HeadlessPersistenceError,
    HeadlessRunner,
    ProviderBundle,
    load_challenge,
    request_control,
)
from netsec_runtime_v3_cli.headless_providers import build_provider_bundle  # noqa: E402
from netsec_runtime_v3_cli.cli import main as cli_main  # noqa: E402
from netsec_execution_service import TargetMaterialization  # noqa: E402
from agent.runtime import RuntimeV3ViewModelProjector  # noqa: E402
from agent.kernel.errors import ProviderUnavailableError  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    ModelVisibleContext,
    EvaluatorFeedback,
    RunEventType,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


class QueueModel:
    def __init__(self, actions: list[AgentAction]) -> None:
        self.actions = list(actions)

    def decide(
        self,
        context: ModelVisibleContext,
        capabilities,
    ) -> AgentAction:
        return self.actions.pop(0)


class AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        return VerificationResult(status="accepted")


class NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool must not run")


def _seed_bilingual_reports(base: Path) -> None:
    reports = base / "workspace" / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    (reports / "challenge-writeup.zh-CN.md").write_text(
        "# 解题报告\n\n完整解题过程与验证结果。\n",
        encoding="utf-8",
    )
    (reports / "challenge-writeup.en-US.md").write_text(
        "# Write-up\n\nComplete solution and validation.\n",
        encoding="utf-8",
    )


def _write_challenge(tmp_path: Path) -> Path:
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-run",
        "task": {
            "adapter_id": "headless-fixture",
            "task_type": "general",
            "objective": "Finish the headless task.",
            "target": "fixture://target",
            "outcome_contract": {
                "outcome_id": "headless-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
                "cleanup_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "finish", "finish_reason": "done"}],
            "verification_status": "accepted",
        },
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    path = tmp_path / "challenge.yaml"
    import yaml

    path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
    return path


def test_headless_runner_writes_result_report_and_matching_v3_database(
    tmp_path: Path,
) -> None:
    challenge = load_challenge(_write_challenge(tmp_path))
    result = HeadlessRunner().run(challenge)

    assert result.status == RunStatus.SUCCEEDED
    assert result.exit_code == 0
    payload = json.loads(Path(result.result_path).read_text(encoding="utf-8"))
    assert payload["run_id"] == "headless-run"
    assert payload["status"] == "succeeded"
    assert Path(result.report_path).is_file()
    from agent.runtime import RuntimeV3SQLiteStore

    view = RuntimeV3ViewModelProjector().project(
        "headless-run",
        RuntimeV3SQLiteStore(payload["database_path"]),
    )
    assert view.summary.status == RunStatus.SUCCEEDED
    assert view.report.status == "final"


def test_headless_scope_targets_cover_api_and_dynamic_target_network(
    tmp_path: Path,
) -> None:
    import yaml

    challenge_path = _write_challenge(tmp_path)
    payload = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    payload["scope_targets"] = ["http://api.tsec.local", "10.0.0.0/8"]
    payload["tool_env_allowlist"] = ["BENCHMARK_TOKEN"]
    challenge_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    captured: dict[str, TaskSpec] = {}
    provider_configs: list[dict] = []

    def provider_builder(config, *, task, secrets, mcp_tools):
        del secrets, mcp_tools
        provider_configs.append(dict(config))
        captured["task"] = task
        return ProviderBundle(
            model=QueueModel(
                [AgentAction(kind=ActionKind.FINISH, finish_reason="done")]
            ),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        )

    result = HeadlessRunner().run(
        load_challenge(challenge_path),
        provider_builder=provider_builder,
    )

    assert result.status == RunStatus.SUCCEEDED
    task = captured["task"]
    assert "http://api.tsec.local" in task.metadata["scope_targets"]
    assert "10.0.0.0/8" in task.metadata["scope_targets"]
    assert provider_configs[0]["_tool_env_allowlist"] == ["BENCHMARK_TOKEN"]
    bundle = build_provider_bundle(
        {
            "type": "openai_compatible",
            "base_url": "http://127.0.0.1:9/v1",
            "model": "scope-test",
            "api_key_env": "DEEPSEEK_API_KEY",
            "_tool_env_allowlist": ["BENCHMARK_TOKEN"],
            "pricing": {
                "input_usd_per_million": 0.0,
                "output_usd_per_million": 0.0,
            },
        },
        task=task,
        secrets={},
        mcp_tools=(),
    )
    policy = bundle.tools.runtime.policy
    assert policy.scope.authorize("http://api.tsec.local/openapi/v1/challenges").allowed
    assert policy.scope.authorize("http://10.42.7.9:8080").allowed
    assert not policy.scope.authorize("http://192.168.1.2:8080").allowed

    with pytest.raises(ValueError, match="must not include the provider api_key_env"):
        build_provider_bundle(
            {
                "type": "openai_compatible",
                "base_url": "http://127.0.0.1:9/v1",
                "model": "scope-test",
                "api_key_env": "BENCHMARK_TOKEN",
                "_tool_env_allowlist": ["BENCHMARK_TOKEN"],
                "pricing": {
                    "input_usd_per_million": 0.0,
                    "output_usd_per_million": 0.0,
                },
            },
            task=task,
            secrets={},
            mcp_tools=(),
        )


def test_headless_ephemeral_target_is_materialized_and_disposed_around_isolated_run(
    tmp_path: Path,
) -> None:
    import yaml

    class LifecycleDouble:
        def __init__(self) -> None:
            self.disposed: list[str] = []

        def materialize(self, *, run_id: str, task: TaskSpec, environment):
            target = "http://172.30.0.8:8080"
            metadata = {
                **task.metadata,
                "scope_targets": [target],
                "target_lifecycle_handle": {
                    "schema_version": "netsec.runtime_v3_target_handle/1",
                    "lifecycle": "ephemeral",
                    "owner": "platform",
                    "run_id": run_id,
                    "target": target,
                    "container_name": "netsec-v3-target-headless",
                    "network_name": "netsec-v3-net-headless",
                },
            }
            updated = task.model_copy(
                update={"target": target, "metadata": metadata}
            )
            return TargetMaterialization(
                task=updated,
                environment=environment,
                handle=metadata["target_lifecycle_handle"],
                provisioned=True,
            )

        def dispose(self, *, run_id: str, task: TaskSpec | None):
            del task
            self.disposed.append(run_id)
            return {
                "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": run_id,
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
                "errors": [],
            }

    class AcceptingEvaluator:
        def submit(self, task, action, observations):
            del task, action, observations
            return EvaluatorFeedback(status="accepted", message="accepted")

    provider_configs: list[dict] = []

    def provider_builder(config, *, task, secrets, mcp_tools):
        del task, secrets, mcp_tools
        provider_configs.append(dict(config))
        return ProviderBundle(
            model=QueueModel(
                [
                    AgentAction(
                        kind=ActionKind.SUBMIT_SOLUTION,
                        solution="flag{headless}",
                    ),
                    AgentAction(kind=ActionKind.FINISH, finish_reason="done"),
                ]
            ),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evaluator=AcceptingEvaluator(),
        )

    payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-ephemeral",
        "task": {
            "adapter_id": "headless-ephemeral",
            "task_type": "ctf",
            "objective": "Solve the isolated challenge.",
            "target_lifecycle": "ephemeral",
            "managed_target": {
                "image": "netsec/example-target:test",
                "container_port": 8080,
            },
            "environment_id": "runtime-v3-isolated-container",
            "outcome_contract": {
                "outcome_id": "outcome-headless-ephemeral",
                "kind": "ctf",
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": "headless-evaluator",
                "submission": {
                    "url": "https://oracle.test/submit",
                    "body_template": {"flag": "{{solution}}"},
                },
                "response": {},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {
            "type": "openai_compatible",
            "environment_profile": "competition-isolated",
        },
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    path = tmp_path / "ephemeral.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    challenge = load_challenge(path)
    lifecycle = LifecycleDouble()
    _seed_bilingual_reports(tmp_path)

    result = HeadlessRunner().run(
        challenge,
        provider_builder=provider_builder,
        ephemeral_target_manager=lifecycle,
    )

    assert result.status == RunStatus.SUCCEEDED
    assert provider_configs
    environment = provider_configs[0]["environment"]
    assert environment["network_policy"] == "isolated_container"
    assert environment["limits"]["container"]["mode"] == "docker"
    assert lifecycle.disposed == ["headless-ephemeral"]
    from agent.runtime import RuntimeV3SQLiteStore

    store = RuntimeV3SQLiteStore(Path(result.database_path))
    events = store.events("headless-ephemeral")
    types = [item.event_type for item in events]
    assert types.index(RunEventType.TARGET_PROVISIONED) < types.index(
        RunEventType.TARGET_DISPOSED
    ) < types.index(RunEventType.RUN_FINISHED)
    assert events[-1].payload["target_lifecycle_cleanup"]["cleanup_verified"] is True
    store.close()


def test_headless_resume_failure_disposes_newly_provisioned_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import yaml

    class LifecycleDouble:
        def __init__(self) -> None:
            self.calls = 0
            self.disposed: list[tuple[str, int]] = []
            self.minimum_generations: list[int] = []

        def materialize(
            self,
            *,
            run_id: str,
            task: TaskSpec,
            environment,
            allow_reprovision: bool = False,
            minimum_generation: int = 0,
        ):
            del allow_reprovision
            self.minimum_generations.append(minimum_generation)
            self.calls += 1
            target = f"http://172.30.0.{7 + self.calls}:8080"
            handle = {
                "schema_version": "netsec.runtime_v3_target_handle/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": run_id,
                "target": target,
                "container_name": "netsec-v3-target-resume-cleanup",
                "network_name": "netsec-v3-net-resume-cleanup",
                "generation": self.calls,
            }
            updated = task.model_copy(
                update={
                    "target": target,
                    "metadata": {
                        **task.metadata,
                        "scope_targets": [target],
                        "target_lifecycle_handle": handle,
                    },
                }
            )
            return TargetMaterialization(
                task=updated,
                environment=environment,
                handle=handle,
                provisioned=True,
            )

        def dispose(self, *, run_id: str, task: TaskSpec | None):
            raw = task.metadata.get("target_lifecycle_handle") if task else {}
            generation = int(raw.get("generation") or 0) if isinstance(raw, dict) else 0
            self.disposed.append((run_id, generation))
            return {
                "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
                "lifecycle": "ephemeral",
                "owner": "platform",
                "run_id": run_id,
                "generation": generation,
                "cleanup_verified": True,
                "container_absent": True,
                "network_absent": True,
                "errors": [],
            }

    payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-resume-cleanup",
        "task": {
            "adapter_id": "headless-resume-cleanup",
            "task_type": "ctf",
            "objective": "Resume a disposable target without leaking containers.",
            "target_lifecycle": "ephemeral",
            "managed_target": {
                "image": "netsec/example-target:test",
                "container_port": 8080,
            },
            "environment_id": "runtime-v3-isolated-container",
            "outcome_contract": {
                "outcome_id": "outcome-resume-cleanup",
                "kind": "ctf",
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": "resume-cleanup-evaluator",
                "submission": {
                    "url": "https://oracle.test/submit",
                    "body_template": {"flag": "{{solution}}"},
                },
                "response": {},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {"type": "scripted", "actions": []},
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 1, "wall_time_seconds": 30},
    }
    path = tmp_path / "resume-cleanup.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    challenge = load_challenge(path)
    lifecycle = LifecycleDouble()

    def provider_builder(config, *, task, secrets, mcp_tools):
        del config, task, secrets, mcp_tools
        return ProviderBundle(
            model=QueueModel(
                [AgentAction(kind=ActionKind.OBSERVATION, observation="partial")]
            ),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        )

    first = HeadlessRunner().run(
        challenge,
        provider_builder=provider_builder,
        ephemeral_target_manager=lifecycle,
    )
    assert first.status == RunStatus.PARTIAL
    assert lifecycle.disposed == [("headless-resume-cleanup", 1)]

    import netsec_runtime_v3_cli.headless as headless_module

    def fail_resume(*args, **kwargs):
        del args, kwargs
        raise RuntimeError("injected resume failure")

    monkeypatch.setattr(headless_module, "complete_headless_resume", fail_resume)
    with pytest.raises(RuntimeError, match="injected resume failure"):
        HeadlessRunner().run(
            challenge,
            provider_builder=provider_builder,
            ephemeral_target_manager=lifecycle,
            resume=True,
        )
    assert lifecycle.calls == 2
    assert lifecycle.minimum_generations == [0, 1]
    assert lifecycle.disposed == [
        ("headless-resume-cleanup", 1),
        ("headless-resume-cleanup", 2),
    ]


def test_single_cli_command_completes_challenge(tmp_path: Path, capsys) -> None:
    exit_code = cli_main(["run", "--task", str(_write_challenge(tmp_path))])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 0
    assert payload["run_id"] == "headless-run"
    assert payload["status"] == "succeeded"
    assert Path(payload["database_path"]).is_file()


def test_headless_status_pause_resume_and_cancel_use_durable_control(
    tmp_path: Path,
    capsys,
) -> None:
    challenge_path = _write_challenge(tmp_path)
    import yaml

    config = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    config["provider"]["actions"] = [
        {"kind": "observation", "observation": "still working"},
        {"kind": "finish", "finish_reason": "done"},
    ]
    challenge_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    challenge = load_challenge(challenge_path)
    request_control(challenge, "pause")

    first = HeadlessRunner().run(challenge)
    assert first.status == RunStatus.PAUSED
    assert HeadlessRunner().status(challenge)["status"] == "paused"

    capsys.readouterr()
    exit_code = cli_main(["resume", "--task", str(challenge_path)])
    resumed = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert resumed["status"] == "succeeded"
    assert HeadlessRunner().status(challenge)["status"] == "succeeded"

    second_path = tmp_path / "cancel-challenge.yaml"
    config["run_id"] = "headless-cancel"
    config["provider"]["actions"] = [
        {"kind": "observation", "observation": "working"},
        {"kind": "finish", "finish_reason": "done"},
    ]
    second_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    second = load_challenge(second_path)
    request_control(second, "pause")
    assert HeadlessRunner().run(second).status == RunStatus.PAUSED
    assert cli_main(["cancel", "--task", str(second_path)]) == 0
    capsys.readouterr()
    cancelled_exit = cli_main(["resume", "--task", str(second_path)])
    cancelled = json.loads(capsys.readouterr().out)
    assert cancelled_exit == 20
    assert cancelled["status"] == "cancelled"


def test_openai_compatible_portable_provider_runs_real_agent_loop(
    tmp_path: Path,
) -> None:
    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("content-length") or 0)
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            requests.append(payload)
            message: dict[str, object]
            if payload.get("tools"):
                planner_call = sum(
                    1 for item in requests if bool(item.get("tools"))
                )
                if planner_call == 1:
                    tool_name = next(
                        item["function"]["name"]
                        for item in payload["tools"]
                        if item["function"]["description"].startswith(
                            "whitebox.file.read:"
                        )
                    )
                    function_name = tool_name
                    arguments = {"path": str(evidence_path)}
                else:
                    function_name = "finish"
                    arguments = {"message": "file evidence observed"}
                message = {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": f"call_{planner_call}",
                            "type": "function",
                            "function": {
                                "name": function_name,
                                "arguments": json.dumps(arguments),
                            },
                        }
                    ],
                }
            else:
                message = {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "status": "accepted",
                            "reason": "file evidence satisfies the task",
                        }
                    ),
                }
            body = json.dumps(
                {
                    "choices": [{"message": message}],
                    "usage": {
                        "prompt_tokens": 1000,
                        "completion_tokens": 50,
                        "prompt_tokens_details": {"cached_tokens": 900},
                    },
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format, *args):
            del args

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        challenge_path = _write_challenge(tmp_path)
        import yaml

        workspace = tmp_path / "portable-workspace"
        workspace.mkdir()
        evidence_path = workspace / "evidence.txt"
        evidence_path.write_text("evidence-ok", encoding="utf-8")
        challenge = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
        challenge["task"]["capability_packs"] = ["exec-whitebox"]
        challenge["paths"]["workspace"] = str(workspace)
        challenge["provider"] = {
            "type": "openai_compatible",
            "base_url": f"http://127.0.0.1:{server.server_port}",
            "api_path": "/v1/chat/completions",
            "model": "portable-model",
            "auto_approve": True,
            "environment": {
                "environment_id": "portable-local",
                "kind": "local_vm",
                "network_policy": "operator_trusted",
                "filesystem_policy": "run_workspace",
                "supports_shell": True,
                "supports_persistent_workspace": True,
            },
        }
        challenge_path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
        result = HeadlessRunner().run(load_challenge(challenge_path))

        assert result.status == RunStatus.SUCCEEDED
        assert len(requests) == 3
        assert "native tool calling" in requests[0]["messages"][0]["content"]
        assert "action_shapes" not in requests[0]["messages"][0]["content"]
        tool_names = {
            item["function"]["name"] for item in requests[0]["tools"]
        }
        assert "finish" in tool_names
        assert "ask" not in tool_names
        roles = [item["role"] for item in requests[1]["messages"]]
        assert "assistant" in roles
        assert "tool" in roles
        assistant_message = next(
            item
            for item in requests[1]["messages"]
            if item["role"] == "assistant"
        )
        tool_message = next(
            item for item in requests[1]["messages"] if item["role"] == "tool"
        )
        history_call = assistant_message["tool_calls"][0]
        assert history_call["function"]["name"].startswith(
            "cap__whitebox_file_read_"
        )
        assert tool_message["tool_call_id"] == history_call["id"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cli_maps_pre_run_infrastructure_failure_to_exit_30(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    def fail_before_run(self, challenge):
        raise HeadlessInfrastructureError("event store unavailable")

    monkeypatch.setattr(HeadlessRunner, "run", fail_before_run)

    assert cli_main(["run", "--task", str(_write_challenge(tmp_path))]) == 30
    assert "infrastructure" in capsys.readouterr().err


def test_real_event_store_initialization_failure_is_exit_30(
    tmp_path: Path,
    capsys,
) -> None:
    challenge_path = _write_challenge(tmp_path)
    import yaml

    config = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    (tmp_path / "not-a-directory").write_text("blocked", encoding="utf-8")
    config["paths"]["database"] = "not-a-directory/runtime.sqlite3"
    challenge_path.write_text(yaml.safe_dump(config), encoding="utf-8")

    assert cli_main(["run", "--task", str(challenge_path)]) == 30
    assert "infrastructure" in capsys.readouterr().err
    assert not (tmp_path / "not-a-directory" / "runtime.sqlite3").exists()


def test_cli_maps_post_run_persistence_failure_to_exit_20(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    def fail_after_run(self, challenge):
        raise HeadlessPersistenceError("result volume became unavailable")

    monkeypatch.setattr(HeadlessRunner, "run", fail_after_run)

    assert cli_main(["run", "--task", str(_write_challenge(tmp_path))]) == 20
    assert "persistence" in capsys.readouterr().err


def test_headless_secret_is_not_projected_into_result_or_report(tmp_path: Path) -> None:
    challenge_path = _write_challenge(tmp_path)
    with challenge_path.open("a", encoding="utf-8") as stream:
        stream.write("\nsecret_env: secrets.env\n")
    (tmp_path / "secrets.env").write_text("API_TOKEN=super-secret\n", encoding="utf-8")

    result = HeadlessRunner().run(load_challenge(challenge_path))
    serialized = Path(result.result_path).read_text(encoding="utf-8")
    report = Path(result.report_path).read_text(encoding="utf-8")

    assert "super-secret" not in serialized
    assert "super-secret" not in report


def test_step_limit_is_a_truthful_partial_and_distinct_exit_code(tmp_path: Path) -> None:
    challenge_path = _write_challenge(tmp_path)
    # The existing fixture reaches finish on step 0, so a zero-action scripted
    # provider is used to exercise the bounded step limit explicitly.
    import yaml

    config = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    config["provider"]["actions"] = [
        {"kind": "observation", "observation": "still working"}
    ]
    config["limits"]["max_steps"] = 1
    challenge_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    result = HeadlessRunner().run(load_challenge(challenge_path))

    assert result.status == RunStatus.PARTIAL
    assert result.exit_code == 10


def test_provider_retry_and_mcp_secret_injection_are_headless_safe(
    tmp_path: Path,
) -> None:
    challenge_path = _write_challenge(tmp_path)
    import yaml

    config = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    config["mcp_tools"] = [{"name": "remote.fixture", "provider": "remote_mcp"}]
    config["secret_env"] = "secrets.env"
    challenge_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    (tmp_path / "secrets.env").write_text(
        "API_TOKEN=super-secret\n", encoding="utf-8"
    )
    challenge = load_challenge(challenge_path)
    captured: dict[str, object] = {}

    class TransientModel:
        def __init__(self) -> None:
            self.calls = 0

        def decide(self, context, capabilities):
            self.calls += 1
            if self.calls == 1:
                raise ProviderUnavailableError("temporary disconnect")
            return AgentAction(kind=ActionKind.FINISH, finish_reason="recovered")

    def builder(provider_config, *, task, secrets, mcp_tools):
        captured["secrets"] = dict(secrets)
        captured["mcp_tools"] = mcp_tools
        return ProviderBundle(
            model=TransientModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
            evidence_ledger=None,
        )

    result = HeadlessRunner().run(challenge, provider_builder=builder)

    assert result.status == RunStatus.SUCCEEDED
    assert captured["mcp_tools"] == (
        {"name": "remote.fixture", "provider": "remote_mcp"},
    )
    assert captured["secrets"] == {"API_TOKEN": "super-secret"}
    assert "super-secret" not in Path(result.result_path).read_text(encoding="utf-8")


def test_headless_official_evaluator_acceptance_is_terminal_authority(
    tmp_path: Path,
) -> None:
    challenge = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-ctf",
        "task": {
            "adapter_id": "headless-ctf",
            "task_type": "ctf",
            "objective": "Submit the flag.",
            "outcome_contract": {
                "outcome_id": "ctf-outcome",
                "kind": "ctf",
                "evaluator_required": True,
            },
            "evaluator": {
                "evaluator_id": "fixture-evaluator",
                "submission": {"url": "https://oracle.test/submit"},
                "scope_targets": ["https://oracle.test"],
            },
            "termination": {"mode": "evaluator", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "submit_solution", "solution": "flag{headless}"}],
            "verification_status": "rejected",
            "evaluator_status": "accepted",
        },
    }
    import yaml

    path = tmp_path / "ctf.yaml"
    path.write_text(yaml.safe_dump(challenge), encoding="utf-8")
    _seed_bilingual_reports(tmp_path)
    result = HeadlessRunner().run(load_challenge(path))

    assert result.status == RunStatus.SUCCEEDED
    assert result.reason.value == "evaluator_accepted"
    assert result.exit_code == 0
