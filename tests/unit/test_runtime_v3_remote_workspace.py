from __future__ import annotations

import hashlib
import io
import re
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.providers.providers import SshProcessRunner  # noqa: E402
from agent.runtime import build_domain_pack_registry  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    RunEventType,
)
from netsec_execution_service import create_browser_driver  # noqa: E402
from netsec_control_plane.runtime_v3_workspace_sync import (  # noqa: E402
    build_terminal_cleanup_with_workspace_sync,
)


class _RemoteCopyRunner:
    """Simulate SSH archive creation and SCP without touching a real host."""

    def __init__(self, remote_root: Path) -> None:
        self.remote_root = remote_root

    def run(self, argv, **_kwargs):
        command = [str(item) for item in argv]
        if command[0] == "ssh":
            remote_command = command[-1]
            match = re.search(r"tar -czf ([^ ]+) -C", remote_command)
            if match:
                archive_path = self.remote_root.parent / Path(match.group(1)).name
                with tarfile.open(archive_path, "w:gz") as archive:
                    for item in sorted(self.remote_root.iterdir()):
                        archive.add(item, arcname=item.name)
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            if remote_command.startswith("rm -f --"):
                archive_path = Path(remote_command.split("--", 1)[1].strip().strip("'"))
                archive_path = self.remote_root.parent / archive_path.name
                archive_path.unlink(missing_ok=True)
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            if "test -d" in remote_command:
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            return SimpleNamespace(exit_code=0, stdout="true\n", stderr="")
        if command[0] == "scp":
            source = self.remote_root.parent / Path(
                command[-2].split(":", 1)[1]
            ).name
            target = Path(command[-1])
            target.write_bytes(Path(source).read_bytes())
            return SimpleNamespace(exit_code=0, stdout="", stderr="")
        raise AssertionError(command)


def test_remote_workspace_pull_applies_changes_and_preserves_conflicts(tmp_path: Path) -> None:
    local = tmp_path / "workspace"
    remote = tmp_path / "remote"
    local.mkdir()
    remote.mkdir()
    (local / "modify.txt").write_text("before\n", encoding="utf-8")
    (local / "delete.txt").write_text("delete me\n", encoding="utf-8")
    (local / "conflict.txt").write_text("baseline\n", encoding="utf-8")
    for item in local.iterdir():
        (remote / item.name).write_bytes(item.read_bytes())

    runner = SshProcessRunner(
        host="kali.test",
        user="operator",
        known_hosts_file=str(tmp_path / "known_hosts"),
        workspace=local,
        remote_workspace="/srv/workspace",
        isolate_run_workspace=True,
        workspace_limit_bytes=16 * 1024 * 1024,
    )
    runner._write_workspace_baseline(runner._workspace_file_hashes(local))
    (local / "conflict.txt").write_text("local edit\n", encoding="utf-8")
    (remote / "modify.txt").write_text("remote changed\n", encoding="utf-8")
    (remote / "conflict.txt").write_text("remote changed\n", encoding="utf-8")
    (remote / "added.txt").write_text("remote added\n", encoding="utf-8")
    (remote / "delete.txt").unlink()
    runner.runner = _RemoteCopyRunner(remote)

    summary = runner.pull_workspace()

    assert summary["verified"] is True
    assert (local / "modify.txt").read_text(encoding="utf-8") == "remote changed\n"
    assert (local / "added.txt").read_text(encoding="utf-8") == "remote added\n"
    assert not (local / "delete.txt").exists()
    assert (local / "conflict.txt").read_text(encoding="utf-8") == "remote changed\n"
    assert summary["counts"]["conflicts"] == 1
    backup = Path(summary["conflicts"][0]["local_backup"])
    assert backup.read_text(encoding="utf-8") == "local edit\n"
    assert summary["remote_tree_sha256"]
    assert summary["baseline_tree_sha256"]


def test_remote_environment_disables_host_browser_and_host_workspace_python(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "input.txt").write_text("hello\n", encoding="utf-8")
    environment = ExecutionEnvironmentSpec(
        environment_id="remote-hybrid",
        kind=ExecutionEnvironmentKind.HYBRID,
        supports_shell=True,
        supports_browser=True,
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
        limits={
            "remote_shell": {
                "host": "kali.test",
                "user": "operator",
                "known_hosts_file": str(tmp_path / "known_hosts"),
                "remote_workspace": "/srv/workspace",
            },
            "available_providers": ["native_process", "python_runtime"],
        },
    )
    assert create_browser_driver(environment) is None
    runner = SshProcessRunner(
        host="kali.test",
        user="operator",
        known_hosts_file=str(tmp_path / "known_hosts"),
        workspace=workspace,
        remote_workspace="/srv/workspace",
        isolate_run_workspace=True,
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=runner,
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
        workspace_runtime_local=False,
    )
    resolution = registry.resolve("whitebox.file.read", environment)
    assert resolution.available is False
    assert "no provider" in resolution.unavailable_reason


class _EventStore:
    def __init__(self) -> None:
        self.events: list[tuple[object, dict[str, object]]] = []

    def append_event(self, _run_id, event_type, payload, **_kwargs):
        self.events.append((event_type, dict(payload)))


def test_workspace_sync_failure_makes_terminal_cleanup_unverified(tmp_path: Path) -> None:
    store = _EventStore()

    def fail_sync():
        raise RuntimeError("remote connection lost")

    cleanup = build_terminal_cleanup_with_workspace_sync(
        base_cleanup=lambda _task, _run_id, _status: {"cleanup_verified": True},
        workspace_sync=fail_sync,
        store=store,
        runtime=None,
    )
    assert cleanup is not None
    result = cleanup(None, "run-remote", None)
    assert result["cleanup_verified"] is False
    assert result["target_lifecycle"]["cleanup_verified"] is True
    assert result["workspace_sync"]["status"] == "failed"
    assert store.events[0][0] is RunEventType.WORKSPACE_SYNC_FAILED


def test_verified_workspace_sync_records_audited_terminal_event(tmp_path: Path) -> None:
    store = _EventStore()
    cleanup = build_terminal_cleanup_with_workspace_sync(
        base_cleanup=None,
        workspace_sync=lambda: {
            "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
            "status": "verified",
            "verified": True,
            "local_workspace": str(tmp_path),
        },
        store=store,
        runtime=None,
    )
    assert cleanup is not None
    result = cleanup(None, "run-remote-ok", None)
    assert result["cleanup_verified"] is True
    assert store.events[0][0] is RunEventType.WORKSPACE_SYNCED
