from __future__ import annotations

import sys
import json
from pathlib import Path

import yaml
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "cli"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from netsec_control_plane import create_app  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
)
from netsec_runtime_v3_cli.cli import build_parser, main as cli_main  # noqa: E402
from netsec_runtime_v3_cli.headless import (  # noqa: E402
    HeadlessRunner,
    ProviderBundle,
    load_challenge,
)
from netsec_runtime_v3_cli.headless_providers import (  # noqa: E402
    ConstantVerifier,
    build_provider_bundle,
)
from netsec_runtime_v3_cli.headless_publication import (  # noqa: E402
    isolate_challenge_for_session,
)
from netsec_runtime_v3_cli.runtime_home import RuntimeHome  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    AgentAction,
    RunEventType,
    RunStatus,
    TaskSpec,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_settings  # noqa: E402


class _NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool execution is not configured")


class _MeteredModel:
    def __init__(self, *, finish: bool, cost: float = 0.0) -> None:
        self.finish = finish
        self.cost = cost
        self.last_usage: dict[str, int | float] = {}

    def decide(self, context, capabilities):
        del context, capabilities
        self.last_usage = {
            "prompt_tokens": 300,
            "cached_prompt_tokens": 0,
            "uncached_prompt_tokens": 300,
            "completion_tokens": 100,
            "estimated_cost_usd": self.cost,
        }
        if self.finish:
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")
        return AgentAction(kind=ActionKind.OBSERVATION, observation="still working")


def _builder(model: _MeteredModel):
    def build(provider, *, task, secrets, mcp_tools):
        del provider, task, secrets, mcp_tools
        return ProviderBundle(
            model=model,
            tools=_NoTools(),
            verifier=ConstantVerifier("accepted"),
        )

    return build


def _write_challenge(
    tmp_path: Path,
    home: RuntimeHome,
    *,
    run_id: str = "headless-published",
    max_cost_usd: float | None = None,
) -> Path:
    limits: dict[str, object] = {"max_steps": 10, "wall_time_seconds": 30}
    if max_cost_usd is not None:
        limits["max_cost_usd"] = max_cost_usd
    payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": run_id,
        "task": {
            "adapter_id": "headless-publication-fixture",
            "task_type": "general",
            "objective": "Publish a headless evaluation session for the product UI.",
            "outcome_contract": {
                "outcome_id": "headless-publication-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
                "cleanup_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "scope_targets": ["https://benchmark.example.invalid", "10.0.0.0/8"],
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "finish", "finish_reason": "done"}],
            "verification_status": "accepted",
        },
        "limits": limits,
        "publication": {
            "enabled": True,
            "runtime_home": str(home.root),
            "project_id": "headless-product-project",
            "project_title": "Headless Product Project",
            "work_session_title": "Autonomous benchmark run",
        },
    }
    path = tmp_path / "challenge.yaml"
    path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    return path


def test_headless_publication_is_visible_through_product_web_api(
    tmp_path: Path,
    monkeypatch,
) -> None:
    home = RuntimeHome.discover(tmp_path / "runtime-home")
    challenge_path = _write_challenge(tmp_path, home)
    captured: dict[str, str] = {}

    def provider_builder(provider, *, task, secrets, mcp_tools):
        captured["artifact_directory"] = str(provider["_artifact_directory"])
        return build_provider_bundle(
            provider,
            task=task,
            secrets=secrets,
            mcp_tools=mcp_tools,
        )

    result = HeadlessRunner().run(
        load_challenge(challenge_path),
        provider_builder=provider_builder,
    )

    assert result.status == RunStatus.SUCCEEDED
    assert result.project_id == "headless-product-project"
    assert result.work_session_id.startswith("ws_")
    assert Path(result.database_path) == home.runtime_database_path
    assert Path(captured["artifact_directory"]) == home.artifacts_dir
    store = RuntimeV3SQLiteStore(result.database_path)
    try:
        task = store.task(result.run_id)
    finally:
        store.close()
    assert task.metadata["project_id"] == result.project_id
    assert task.metadata["work_session_id"] == result.work_session_id
    assert task.metadata["scope_snapshot_id"].startswith("scope_")
    assert task.metadata["source_kind"] == "headless"
    assert task.metadata["execution_owner"] == "headless_cli"

    monkeypatch.setenv("NETSEC_TEST_DISABLE_BOOTSTRAP", "1")
    model_store = LocalModelConfigStore(
        ModelProviderDefaults(),
        config_path=tmp_path / "control" / "config" / "model-provider.json",
        secret_path=tmp_path / "control" / "secrets" / "model-provider.env",
        environ={},
    )
    settings = runtime_v3_settings(
        tmp_path / "control",
        runtime_v3_database_path=str(home.runtime_database_path),
        runtime_v3_memory_path=str(home.memory_database_path),
        runtime_v3_artifact_directory=str(home.artifacts_dir),
        runtime_v3_workspace_directory=str(home.workspaces_dir),
    )
    with TestClient(create_app(model_config_store=model_store, settings=settings)) as client:
        projects = client.get("/runtime-v3/projects")
        assert projects.status_code == 200, projects.text
        assert [item["project_id"] for item in projects.json()] == [
            "headless-product-project"
        ]
        project = projects.json()[0]
        assert project["run_count"] == 1
        assert project["work_session_count"] == 1
        assert project["last_run_status"] == "succeeded"
        sessions = client.get(
            "/runtime-v3/projects/headless-product-project/work-sessions"
        )
        assert sessions.status_code == 200, sessions.text
        assert [item["work_session_id"] for item in sessions.json()["work_sessions"]] == [
            result.work_session_id
        ]
        tasks = client.get("/runtime-v3/projects/headless-product-project/tasks")
        assert tasks.status_code == 200, tasks.text
        assert tasks.json()["tasks"][0]["run_id"] == result.run_id
        assert tasks.json()["tasks"][0]["source_kind"] == "headless"
        run = client.get(f"/runtime-v3/runs/{result.run_id}")
        assert run.status_code == 200, run.text
        manager = client.app.state.runtime_v3_product_surface.manager
        external_task = TaskSpec(
            task_id="task-external-headless-active",
            objective="Remain owned by the headless process.",
            task_type="general",
            metadata={"execution_owner": "headless_cli"},
        )
        manager.store.create_run("external-headless-active", external_task)
        manager.store.append_event(
            "external-headless-active",
            RunEventType.RUN_STARTED,
            {"task_id": external_task.task_id},
            actor="platform",
        )
        assert "external-headless-active" not in manager.recover_running()


def test_publication_resume_reuses_project_session_and_run(tmp_path: Path) -> None:
    home = RuntimeHome.discover(tmp_path / "runtime-home")
    challenge_path = _write_challenge(tmp_path, home, max_cost_usd=0.02)
    first = HeadlessRunner().run(
        load_challenge(challenge_path),
        provider_builder=_builder(_MeteredModel(finish=False, cost=0.02)),
    )
    assert first.status == RunStatus.PARTIAL

    resumed = HeadlessRunner().run(
        load_challenge(challenge_path),
        provider_builder=_builder(_MeteredModel(finish=True, cost=0.02)),
        resume=True,
        limit_overrides={"max_cost_usd": 0.05},
    )

    assert resumed.status == RunStatus.SUCCEEDED
    assert resumed.run_id == first.run_id
    assert resumed.project_id == first.project_id
    assert resumed.work_session_id == first.work_session_id
    from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore

    store = RuntimeV3ProductStore(home.runtime_database_path)
    projects = store.list_projects()
    sessions = store.list_work_sessions(project_id=resumed.project_id)
    assert [item.project_id for item in projects] == ["headless-product-project"]
    assert [item.work_session_id for item in sessions] == [resumed.work_session_id]
    assert store.get_run_link(resumed.run_id).work_session_id == resumed.work_session_id


def test_cli_exposes_headless_publication_controls() -> None:
    args = build_parser().parse_args(
        [
            "run",
            "--task",
            "challenge.yaml",
            "--publish-home",
            "runtime",
            "--project-id",
            "headless-product-project",
            "--project-title",
            "Headless Product Project",
            "--work-session-title",
            "Autonomous benchmark run",
        ]
    )
    assert args.publish_home == "runtime"
    assert args.project_id == "headless-product-project"
    assert args.project_title == "Headless Product Project"
    assert args.work_session_title == "Autonomous benchmark run"


def test_challenge_publication_resolves_relative_runtime_home(tmp_path: Path) -> None:
    home = RuntimeHome.discover(tmp_path / "runtime-home")
    challenge_path = _write_challenge(tmp_path, home)
    payload = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    payload["publication"]["runtime_home"] = "runtime-home"
    challenge_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    loaded = load_challenge(challenge_path)

    assert loaded.config.publication.runtime_home == str(home.root)


def test_cli_publish_home_registers_run_in_runtime_home(tmp_path: Path, capsys) -> None:
    home = RuntimeHome.discover(tmp_path / "runtime-home")
    challenge_path = _write_challenge(tmp_path, home)
    payload = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    payload.pop("publication", None)
    challenge_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    exit_code = cli_main(
        [
            "run",
            "--task",
            str(challenge_path),
            "--publish-home",
            str(home.root),
            "--project-id",
            "cli-headless-project",
            "--project-title",
            "CLI Headless Project",
            "--work-session-title",
            "CLI published session",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0, captured.err
    result = json.loads(captured.out)
    assert result["project_id"] == "cli-headless-project"
    assert result["work_session_id"].startswith("ws_")
    assert Path(result["database_path"]) == home.runtime_database_path
    from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore

    store = RuntimeV3ProductStore(home.runtime_database_path)
    assert store.get_project("cli-headless-project").title == "CLI Headless Project"
    session = store.get_work_session(result["work_session_id"])
    assert session.title == "CLI published session"
    assert store.get_run_link(result["run_id"]).project_id == "cli-headless-project"


def test_published_run_identity_is_unique_per_session_root(tmp_path: Path) -> None:
    home = RuntimeHome.discover(tmp_path / "runtime-home")
    source = _write_challenge(tmp_path, home)
    loaded = load_challenge(source)
    session_a = tmp_path / "run-a" / "sessions" / "cybench-final-campaign-task"
    session_b = tmp_path / "run-b" / "sessions" / "cybench-final-campaign-task"
    session_a.mkdir(parents=True)
    session_b.mkdir(parents=True)

    first = isolate_challenge_for_session(loaded, session_a, None)
    first_resume = isolate_challenge_for_session(loaded, session_a, None)
    second = isolate_challenge_for_session(loaded, session_b, None)

    assert first.config.run_id == first_resume.config.run_id
    assert first.config.run_id != second.config.run_id
