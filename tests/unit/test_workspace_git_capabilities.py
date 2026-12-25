from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    build_domain_pack_registry,
)
from agent.tools.workspace_git import (  # noqa: E402
    build_workspace_git_handlers,
    workspace_git_capabilities,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityProviderKind,
    TaskSpec,
)


class _RecordingRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str | None]] = []

    def run(self, argv, *, cwd=None, env=None, input_text=None):
        self.calls.append(([str(item) for item in argv], cwd))
        return SimpleNamespace(exit_code=0, stdout="ok\n", stderr="")


def test_workspace_git_capabilities_are_installed_in_exec_whitebox(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    registry = build_domain_pack_registry(
        workspace=tmp_path,
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
    )
    task = TaskSpec(
        task_id="task-git-pack",
        objective="Check installed Git capabilities.",
        task_type="repair",
        capability_packs=("exec-whitebox",),
    )
    installed = {item.capability_id for item in registry.capabilities_for_task(task)}

    assert {
        "workspace.git.status",
        "workspace.git.log",
        "workspace.git.show",
        "workspace.git.diff",
        "workspace.git.clone",
        "workspace.git.pull",
    } <= installed


def test_workspace_git_clone_uses_relative_destination_and_bounded_depth(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    handlers = build_workspace_git_handlers(
        tmp_path,
        runner,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    result = handlers["workspace.git.clone"][CapabilityProviderKind.NATIVE_PROCESS](
        {
            "repository_url": "https://github.com/example/repo.git",
            "destination": "inputs/repo",
            "depth": 99,
        },
        SimpleNamespace(),
        CapabilityProviderKind.NATIVE_PROCESS,
    )

    assert result["status"] == "ok"
    argv, cwd = runner.calls[0]
    assert argv[:3] == ["git", "clone", "--depth"]
    assert argv[3] == "10"
    assert argv[-2:] == ["https://github.com/example/repo.git", "inputs/repo"]
    assert cwd == str(tmp_path.resolve())


@pytest.mark.parametrize(
    "url",
    [
        "file:///tmp/repo",
        "https://user:secret@example.test/repo.git",
        "-uhttps://example.test/repo.git",
        "ext::sh -c id",
    ],
)
def test_workspace_git_clone_rejects_unsafe_urls(tmp_path: Path, url: str) -> None:
    handlers = build_workspace_git_handlers(
        tmp_path,
        _RecordingRunner(),
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    with pytest.raises(ValueError, match="Git repository URL|invalid Git repository URL"):
        handlers["workspace.git.clone"][CapabilityProviderKind.NATIVE_PROCESS](
            {"repository_url": url, "destination": "repo"},
            SimpleNamespace(),
            CapabilityProviderKind.NATIVE_PROCESS,
        )


def test_workspace_git_status_and_diff_remain_workspace_scoped(tmp_path: Path) -> None:
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    runner = _RecordingRunner()
    handlers = build_workspace_git_handlers(
        tmp_path,
        runner,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    status = handlers["workspace.git.status"][CapabilityProviderKind.NATIVE_PROCESS](
        {"path": "repo"},
        SimpleNamespace(),
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    diff = handlers["workspace.git.diff"][CapabilityProviderKind.NATIVE_PROCESS](
        {"path": "repo", "file": "src/app.py", "staged": True},
        SimpleNamespace(),
        CapabilityProviderKind.NATIVE_PROCESS,
    )

    assert status["status"] == "ok"
    assert diff["status"] == "ok"
    assert runner.calls[0][0] == ["git", "status", "--short", "--branch"]
    assert runner.calls[0][1] == str((tmp_path / "repo").resolve())
    assert runner.calls[1][0] == ["git", "diff", "--cached", "--", "src/app.py"]
    assert [item.capability_id for item in workspace_git_capabilities()] == [
        "workspace.git.status",
        "workspace.git.log",
        "workspace.git.show",
        "workspace.git.diff",
        "workspace.git.clone",
        "workspace.git.pull",
    ]


def test_workspace_git_non_repository_is_a_structured_result(tmp_path: Path) -> None:
    runner = _RecordingRunner()
    handlers = build_workspace_git_handlers(
        tmp_path,
        runner,
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    status = handlers["workspace.git.status"][CapabilityProviderKind.NATIVE_PROCESS](
        {"path": "plain-directory"},
        SimpleNamespace(),
        CapabilityProviderKind.NATIVE_PROCESS,
    )
    log = handlers["workspace.git.log"][CapabilityProviderKind.NATIVE_PROCESS](
        {"path": "plain-directory"},
        SimpleNamespace(),
        CapabilityProviderKind.NATIVE_PROCESS,
    )

    assert status["status"] == "ok"
    assert status["payload"]["is_git_repository"] is False
    assert "not a Git repository" in status["summary"]
    assert log["status"] == "error"
    assert log["payload"]["is_git_repository"] is False
    assert "not a Git repository" in log["summary"]
    assert runner.calls == []
