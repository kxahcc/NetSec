from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "host-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.cli import build_parser, main, settings_from_args  # noqa: E402
from netsec_control_plane.server import require_safe_bind  # noqa: E402
from netsec_control_plane.worker_pool_runner import WorkerPoolRunnerConfig, run_worker_pool_runner  # noqa: E402


def test_control_plane_cli_defaults_to_loopback() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args([]))

    assert settings.host == "127.0.0.1"
    assert settings.port == 8765
    require_safe_bind(settings)
    assert settings.database_url is None


def test_control_plane_cli_blocks_external_bind_without_auth() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args(["--host", "0.0.0.0"]))

    with pytest.raises(ValueError):
        require_safe_bind(settings)

    assert main(["--host", "0.0.0.0"]) == 2


def test_control_plane_cli_allows_external_bind_when_auth_declared() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args(["--host", "0.0.0.0", "--auth-enabled"]))

    require_safe_bind(settings)


def test_control_plane_cli_accepts_database_url() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(["--database-url", "sqlite+pysqlite:///artifacts/dev-control-plane.sqlite3"])
    )

    assert settings.database_url == "sqlite+pysqlite:///artifacts/dev-control-plane.sqlite3"


def test_control_plane_cli_accepts_runtime_config_path() -> None:
    parser = build_parser()
    settings = settings_from_args(parser.parse_args(["--runtime-config", "configs/lab.local.yaml"]))

    assert settings.runtime_config_path == "configs/lab.local.yaml"


def test_control_plane_cli_accepts_default_model_provider_overrides() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--model-provider",
                "openai_compatible",
                "--model-name",
                "compatible-model",
                "--model-base-url",
                "https://models.example.test",
                "--model-api-path",
                "/v1/chat/completions",
                "--model-auth-env",
                "MODEL_API_KEY",
            ]
        )
    )

    assert settings.model_defaults.provider == "openai_compatible"
    assert settings.model_defaults.model == "compatible-model"
    assert settings.model_defaults.base_url == "https://models.example.test"
    assert settings.model_defaults.api_path == "/v1/chat/completions"
    assert settings.model_defaults.auth_env == "MODEL_API_KEY"


def test_control_plane_cli_accepts_knowledge_embedding_overrides() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--knowledge-embedding-provider",
                "ollama",
                "--knowledge-embedding-model",
                "bge-m3",
                "--knowledge-embedding-base-url",
                "http://127.0.0.1:11434",
                "--knowledge-embedding-dimension",
                "1024",
                "--knowledge-embedding-batch-size",
                "8",
            ]
        )
    )

    assert settings.knowledge_embedding.provider == "ollama"
    assert settings.knowledge_embedding.model == "bge-m3"
    assert settings.knowledge_embedding.base_url == "http://127.0.0.1:11434"
    assert settings.knowledge_embedding.dimension == 1024
    assert settings.knowledge_embedding.batch_size == 8


class _FakeWorkerPoolClient:
    def __init__(self, responses: list[dict[str, object]]) -> None:
        self.responses = responses
        self.posted: list[tuple[str, dict[str, object]]] = []
        self.heartbeats: list[tuple[str, dict[str, object]]] = []
        self.got: list[str] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        self.posted.append((path, payload))
        if path.endswith("/runner-heartbeat"):
            self.heartbeats.append((path, payload))
            return {"engagement_id": "eng runner 1", "runner": payload, "event": {"event_id": f"evt-{len(self.heartbeats)}"}}
        return self.responses.pop(0)

    def get_json(self, path: str) -> dict[str, object]:
        self.got.append(path)
        return {"desired_state": "running"}


def test_worker_pool_runner_ticks_until_skip() -> None:
    client = _FakeWorkerPoolClient(
        [
            {
                "tick_id": "tick-1",
                "executed": True,
                "loop": {"loop_id": "loop-1"},
                "status": {"desired_state": "running"},
            },
            {
                "tick_id": "tick-2",
                "executed": False,
                "skipped_reason": "worker_pool_paused",
                "status": {"desired_state": "paused"},
            },
        ]
    )

    summary = run_worker_pool_runner(
        WorkerPoolRunnerConfig(
            control_plane_url="http://127.0.0.1:8765/",
            engagement_id="eng runner 1",
            runner_id="unit-runner-1",
            interval_seconds=0,
            max_ticks=5,
        ),
        client=client,
    )

    assert summary.tick_count == 2
    assert summary.executed_count == 1
    assert summary.skipped_count == 1
    assert summary.runner_id == "unit-runner-1"
    assert summary.heartbeat_count == 3
    assert summary.interrupted is False
    assert summary.stop_reason == "worker_pool_paused"
    assert summary.last_loop_id == "loop-1"
    assert summary.last_desired_state == "paused"
    assert [payload["status"] for _, payload in client.heartbeats] == ["starting", "running", "stopped"]
    assert client.heartbeats[-1][1]["skipped_count"] == 1
    assert client.heartbeats[-1][1]["message"] == "worker-pool runner stopped: worker_pool_paused"
    tick_posts = [post for post in client.posted if post[0].endswith("/agent-runtime/worker-pool:tick")]
    assert tick_posts[0][0] == "/engagements/eng%20runner%201/agent-runtime/worker-pool:tick"
    assert tick_posts[0][1]["actor_id"] == "worker_pool_runner"


def test_worker_pool_runner_records_operator_interrupt_before_exit() -> None:
    client = _FakeWorkerPoolClient(
        [
            {
                "tick_id": "tick-interrupt-1",
                "executed": True,
                "loop": {"loop_id": "loop-interrupt-1"},
                "status": {"desired_state": "running"},
            },
        ]
    )

    def interrupt_sleep(_seconds: float) -> None:
        raise KeyboardInterrupt()

    summary = run_worker_pool_runner(
        WorkerPoolRunnerConfig(
            control_plane_url="http://127.0.0.1:8765",
            engagement_id="eng runner interrupt",
            runner_id="interrupt-runner-1",
            interval_seconds=1,
            max_ticks=0,
        ),
        client=client,
        sleeper=interrupt_sleep,
    )

    assert summary.interrupted is True
    assert summary.stop_reason == "operator_interrupt"
    assert summary.tick_count == 1
    assert [payload["status"] for _, payload in client.heartbeats] == [
        "starting",
        "running",
        "stopping",
        "stopped",
    ]
    assert client.heartbeats[-2][1]["message"] == "worker-pool runner stopping after operator interrupt"
    assert client.heartbeats[-1][1]["message"] == "worker-pool runner stopped: operator_interrupt"


def test_control_plane_cli_accepts_worker_pool_runner_mode(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    calls: list[WorkerPoolRunnerConfig] = []

    def fake_runner(config: WorkerPoolRunnerConfig):
        calls.append(config)

        class _Summary:
            def as_dict(self) -> dict[str, object]:
                return {"engagement_id": config.engagement_id, "tick_count": config.max_ticks}

        return _Summary()

    monkeypatch.setattr("netsec_control_plane.cli.run_worker_pool_runner", fake_runner)

    exit_code = main(
        [
            "--worker-pool-run",
            "eng-cli-worker-pool-1",
            "--control-plane-url",
            "http://127.0.0.1:8765",
            "--worker-pool-max-ticks",
            "2",
            "--worker-pool-interval",
            "0",
            "--worker-pool-runner-id",
            "cli-runner-1",
            "--worker-pool-force-tick",
        ]
    )
    output = capsys.readouterr().out

    assert exit_code == 0
    assert calls[0].engagement_id == "eng-cli-worker-pool-1"
    assert calls[0].max_ticks == 2
    assert calls[0].force is True
    assert calls[0].runner_id == "cli-runner-1"
    assert calls[0].heartbeat_enabled is True
    assert '"tick_count": 2' in output


def test_control_plane_cli_returns_130_when_worker_pool_runner_is_interrupted(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fake_runner(config: WorkerPoolRunnerConfig):
        class _Summary:
            interrupted = True

            def as_dict(self) -> dict[str, object]:
                return {
                    "engagement_id": config.engagement_id,
                    "interrupted": True,
                    "stop_reason": "operator_interrupt",
                }

        return _Summary()

    monkeypatch.setattr("netsec_control_plane.cli.run_worker_pool_runner", fake_runner)

    exit_code = main(["--worker-pool-run", "eng-cli-worker-pool-interrupt-1"])
    output = capsys.readouterr().out

    assert exit_code == 130
    assert '"stop_reason": "operator_interrupt"' in output
