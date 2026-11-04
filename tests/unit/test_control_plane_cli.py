from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "skill-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane.cli import build_parser, main, settings_from_args  # noqa: E402
from netsec_control_plane.server import require_safe_bind  # noqa: E402
from netsec_control_plane.worker_pool_runner import WorkerPoolRunnerConfig, run_worker_pool_runner  # noqa: E402
from netsec_control_plane.worker_pool_service_preflight import (  # noqa: E402
    WorkerPoolServicePreflightCheck,
    WorkerPoolServicePreflightConfig,
    WorkerPoolServicePreflightSummary,
    run_worker_pool_service_preflight,
)


def test_control_plane_cli_defaults_to_loopback(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("NETSEC_V2_DATABASE_URL", raising=False)
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--system-config-path",
                str(tmp_path / "system.json"),
                "--system-secret-path",
                str(tmp_path / "system.env"),
            ]
        )
    )

    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    require_safe_bind(settings)
    assert settings.database_url is not None
    assert settings.database_url.startswith("sqlite:///")
    assert settings.agent_worker_execution_mode == "execution"


def test_control_plane_cli_accepts_daemon_execution_mode(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("NETSEC_V2_AGENT_WORKER_EXECUTION_MODE", raising=False)
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--system-config-path",
                str(tmp_path / "system.json"),
                "--system-secret-path",
                str(tmp_path / "system.env"),
                "--agent-worker-execution-mode",
                "projection",
            ]
        )
    )

    assert settings.agent_worker_execution_mode == "projection"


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
    settings = settings_from_args(parser.parse_args(["--runtime-config", "configs/runtime.local.yaml"]))

    assert settings.runtime_config_path == "configs/runtime.local.yaml"


def test_control_plane_cli_accepts_default_model_provider_overrides() -> None:
    parser = build_parser()
    settings = settings_from_args(
        parser.parse_args(
            [
                "--model-provider",
                "openai_compatible",
                "--model-backend",
                "litellm",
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
    assert settings.model_defaults.backend == "litellm"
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


class _FakePreflightClient:
    def __init__(
        self,
        *,
        desired_state: str = "running",
        online_runner_count: int = 1,
        runner_count: int = 1,
        fail_health: bool = False,
    ) -> None:
        self.desired_state = desired_state
        self.online_runner_count = online_runner_count
        self.runner_count = runner_count
        self.fail_health = fail_health
        self.got: list[str] = []

    def post_json(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        raise AssertionError("worker-pool service preflight must be read-only")

    def get_json(self, path: str) -> dict[str, object]:
        self.got.append(path)
        if path == "/health":
            if self.fail_health:
                raise RuntimeError("control plane offline")
            return {"status": "ok"}
        if path.endswith("/agent-runtime/worker-pool"):
            return {"desired_state": self.desired_state}
        if path.endswith("/agent-context/preflight"):
            return {
                "agent_role": "web_asset_intelligence",
                "current_phase": "web_surface_assessment",
                "context_fingerprint": "ctx-preflight",
                "context_plan": {
                    "retrieval_lanes": [{"lane": "knowledge", "status": "ready"}],
                    "tool_preflight": {
                        "missing_required_tool_ids": [],
                        "gated_tool_ids": [],
                    },
                    "llm_contract": {"must_do": ["anchor to scope"]},
                },
                "runtime_context": {
                    "context_window": {
                        "sections": [{"section_id": "scope_policy"}],
                    }
                },
                "tool_catalog": {
                    "bootstrap_tools": [{"tool_id": "tool_search"}],
                    "callable_tools": [{"tool_id": "httpx_probe"}],
                },
            }
        if "/agent-runtime/worker-pool/runners" in path:
            return {
                "runners": [],
                "metrics": {
                    "runner_count": self.runner_count,
                    "online_runner_count": self.online_runner_count,
                },
            }
        raise AssertionError(f"unexpected preflight GET path: {path}")


def _write_worker_pool_preflight_repo(root: Path) -> Path:
    (root / "deploy" / "systemd").mkdir(parents=True)
    (root / "deploy" / "scripts" / "kali").mkdir(parents=True)
    (root / ".venv" / "bin").mkdir(parents=True)
    (root / "pyproject.toml").write_text("[project]\nname='netsec-test'\n", encoding="utf-8")
    (root / "deploy" / "systemd" / "netsec-v2-worker-pool@.service").write_text("[Service]\n", encoding="utf-8")
    (root / "deploy" / "scripts" / "kali" / "run-worker-pool-service.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    (root / "deploy" / "scripts" / "kali" / "install-worker-pool-user-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    (root / "deploy" / "systemd" / "netsec-v2-agent-worker@.service").write_text("[Service]\n", encoding="utf-8")
    (root / "deploy" / "scripts" / "kali" / "run-agent-worker-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    (root / "deploy" / "scripts" / "kali" / "install-agent-worker-user-service.sh").write_text(
        "#!/usr/bin/env bash\n",
        encoding="utf-8",
    )
    (root / ".venv" / "bin" / "python").write_text("#!/usr/bin/env python\n", encoding="utf-8")
    return root / ".venv" / "bin" / "python"


def _write_worker_pool_service_home(root: Path, engagement_id: str) -> None:
    (root / ".config" / "systemd" / "user").mkdir(parents=True)
    (root / ".config" / "netsec-agent" / "v2-worker-pool").mkdir(parents=True)
    (root / ".config" / "netsec-agent" / "v2-agent-worker").mkdir(parents=True)
    (root / ".config" / "systemd" / "user" / "netsec-v2-worker-pool@.service").write_text(
        "[Service]\n",
        encoding="utf-8",
    )
    (root / ".config" / "systemd" / "user" / "netsec-v2-agent-worker@.service").write_text(
        "[Service]\n",
        encoding="utf-8",
    )
    (root / ".config" / "netsec-agent" / "v2-worker-pool" / f"{engagement_id}.env").write_text(
        "NETSEC_V2_CONTROL_PLANE_URL=http://127.0.0.1:8000\n",
        encoding="utf-8",
    )
    (root / ".config" / "netsec-agent" / "v2-agent-worker" / f"{engagement_id}.env").write_text(
        "NETSEC_V2_CONTROL_PLANE_URL=http://127.0.0.1:8000\n",
        encoding="utf-8",
    )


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
            control_plane_url="http://127.0.0.1:8000/",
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
            control_plane_url="http://127.0.0.1:8000",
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
            "http://127.0.0.1:8000",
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


def test_url_lib_http_client_surfaces_control_plane_error_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io
    from email.message import Message
    from urllib.error import HTTPError

    from netsec_control_plane.worker_pool_runner import UrlLibJsonHttpClient

    def fake_request(**kwargs: Any) -> Any:
        raise HTTPError(
            str(kwargs["url"]),
            400,
            "Bad Request",
            Message(),
            io.BytesIO(b'{"detail":"invalid usage field"}'),
        )

    monkeypatch.setattr(
        "netsec_control_plane.worker_pool_runner.cancellable_http_request",
        fake_request,
    )
    client = UrlLibJsonHttpClient("http://127.0.0.1:1")

    with pytest.raises(HTTPError) as excinfo:
        client.post_json("/engagements/e/resources:read", {"uri": "netsec://current-context"})

    assert excinfo.value.code == 400
    assert "invalid usage field" in str(excinfo.value)


def test_worker_pool_service_preflight_reports_ready_background_execution(tmp_path: Path) -> None:
    engagement_id = "eng-preflight-ok-1"
    python_bin = _write_worker_pool_preflight_repo(tmp_path / "repo")
    home_dir = tmp_path / "home"
    _write_worker_pool_service_home(home_dir, engagement_id)

    summary = run_worker_pool_service_preflight(
        WorkerPoolServicePreflightConfig(
            engagement_id=engagement_id,
            repo_root=tmp_path / "repo",
            home_dir=home_dir,
            python_bin=python_bin,
            check_systemd=True,
        ),
        client=_FakePreflightClient(desired_state="running", online_runner_count=1, runner_count=1),
        service_status_provider=lambda unit_name: {
            "available": True,
            "active": True,
            "unit": unit_name,
            "summary": f"{unit_name} active",
        },
    )

    assert summary.overall_status == "ok"
    assert summary.ready_for_service_start is True
    assert summary.ready_for_background_execution is True
    assert summary.metrics["online_runner_count"] == 1
    assert summary.metrics["agent_context_plan_ready"] is True
    assert {check.check_id for check in summary.checks} >= {
        "source_assets",
        "python_venv",
        "control_plane_health",
        "agent_context_plan",
        "runner_heartbeat",
        "systemd_user_service",
    }


def test_worker_pool_service_preflight_warns_before_runner_is_online(tmp_path: Path) -> None:
    engagement_id = "eng-preflight-warn-1"
    python_bin = _write_worker_pool_preflight_repo(tmp_path / "repo")
    home_dir = tmp_path / "home"
    _write_worker_pool_service_home(home_dir, engagement_id)

    summary = run_worker_pool_service_preflight(
        WorkerPoolServicePreflightConfig(
            engagement_id=engagement_id,
            repo_root=tmp_path / "repo",
            home_dir=home_dir,
            python_bin=python_bin,
            require_online_runner=False,
            check_systemd=False,
        ),
        client=_FakePreflightClient(desired_state="running", online_runner_count=0, runner_count=0),
    )

    assert summary.overall_status == "warn"
    assert summary.ready_for_service_start is True
    assert summary.ready_for_background_execution is False
    assert summary.metrics["warning_count"] == 1


def test_worker_pool_service_preflight_can_require_online_runner(tmp_path: Path) -> None:
    engagement_id = "eng-preflight-blocked-runner-1"
    python_bin = _write_worker_pool_preflight_repo(tmp_path / "repo")
    home_dir = tmp_path / "home"
    _write_worker_pool_service_home(home_dir, engagement_id)

    summary = run_worker_pool_service_preflight(
        WorkerPoolServicePreflightConfig(
            engagement_id=engagement_id,
            repo_root=tmp_path / "repo",
            home_dir=home_dir,
            python_bin=python_bin,
            require_online_runner=True,
            check_systemd=False,
        ),
        client=_FakePreflightClient(desired_state="running", online_runner_count=0, runner_count=1),
    )

    assert summary.overall_status == "blocked"
    assert summary.ready_for_service_start is False
    assert summary.ready_for_background_execution is False
    assert summary.metrics["blocked_count"] == 1


def test_control_plane_cli_accepts_worker_pool_service_preflight(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    calls: list[WorkerPoolServicePreflightConfig] = []

    def fake_preflight(config: WorkerPoolServicePreflightConfig):
        calls.append(config)
        return WorkerPoolServicePreflightSummary(
            engagement_id=config.engagement_id,
            control_plane_url=config.control_plane_url,
            overall_status="warn",
            ready_for_service_start=True,
            ready_for_background_execution=False,
            checks=(
                WorkerPoolServicePreflightCheck(
                    check_id="runner_heartbeat",
                    status="warn",
                    summary="No online runner yet.",
                ),
            ),
            metrics={"warning_count": 1},
        )

    monkeypatch.setattr("netsec_control_plane.cli.run_worker_pool_service_preflight", fake_preflight)

    exit_code = main(
        [
            "--worker-pool-preflight",
            "eng-cli-preflight-1",
            "--control-plane-url",
            "http://127.0.0.1:8000",
            "--worker-pool-preflight-repo",
            str(tmp_path / "repo"),
            "--worker-pool-preflight-home",
            str(tmp_path / "home"),
            "--worker-pool-preflight-python",
            str(tmp_path / "repo" / ".venv" / "bin" / "python"),
            "--worker-pool-require-online-runner",
            "--worker-pool-skip-systemd-check",
        ]
    )
    output = capsys.readouterr().out

    assert exit_code == 0
    assert calls[0].engagement_id == "eng-cli-preflight-1"
    assert calls[0].repo_root == tmp_path / "repo"
    assert calls[0].home_dir == tmp_path / "home"
    assert calls[0].require_online_runner is True
    assert calls[0].check_systemd is False
    assert '"schema_version": "netsec.worker_pool_service_preflight/1"' in output
    assert '"overall_status": "warn"' in output


def test_control_plane_cli_blocks_on_worker_pool_service_preflight_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fake_preflight(config: WorkerPoolServicePreflightConfig):
        return WorkerPoolServicePreflightSummary(
            engagement_id=config.engagement_id,
            control_plane_url=config.control_plane_url,
            overall_status="blocked",
            ready_for_service_start=False,
            ready_for_background_execution=False,
            checks=(
                WorkerPoolServicePreflightCheck(
                    check_id="control_plane_health",
                    status="blocked",
                    summary="Control plane is offline.",
                ),
            ),
            metrics={"blocked_count": 1},
        )

    monkeypatch.setattr("netsec_control_plane.cli.run_worker_pool_service_preflight", fake_preflight)

    exit_code = main(["--worker-pool-preflight", "eng-cli-preflight-blocked-1"])
    output = capsys.readouterr().out

    assert exit_code == 1
    assert '"overall_status": "blocked"' in output
