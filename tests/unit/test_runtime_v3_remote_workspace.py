from __future__ import annotations

import gzip
import hashlib
import io
import os
import re
import shutil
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
    RuntimeV3WorkspaceMirror,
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


class _IncrementalRemoteCopyRunner:
    """Simulate manifest, checksum, incremental tar and SCP operations."""

    def __init__(self, remote_root: Path) -> None:
        self.remote_root = remote_root
        self.scp_count = 0

    def _temp(self, remote_path: str) -> Path:
        return self.remote_root.parent / Path(remote_path).name

    def _manifest(self, remote_path: str) -> None:
        records: list[bytes] = []
        for current_root, _directories, files in os.walk(self.remote_root):
            current = Path(current_root)
            for name in sorted(files):
                path = current / name
                if path.is_symlink() or not path.is_file():
                    continue
                stat = path.stat()
                relative = path.relative_to(self.remote_root).as_posix()
                stamp = f"{stat.st_mtime_ns // 1_000_000_000}."
                stamp += f"{stat.st_mtime_ns % 1_000_000_000:09d}"
                records.extend(
                    (
                        relative.encode("utf-8"),
                        str(stat.st_size).encode("ascii"),
                        stamp.encode("ascii"),
                    )
                )
        blob = b"\0".join(records) + (b"\0" if records else b"")
        self._temp(remote_path).write_bytes(gzip.compress(blob))

    def _changed_files(self, remote_command: str, input_text: str) -> None:
        match = re.search(r"netsec-workspace-paths-([0-9a-f]+)", remote_command)
        assert match is not None
        suffix = match.group(1)
        paths = [item for item in str(input_text or "").split("\0") if item]
        hash_records: list[bytes] = []
        for relative in paths:
            source = self.remote_root / Path(*relative.split("/"))
            digest = hashlib.sha256(source.read_bytes()).hexdigest().encode("ascii")
            hash_records.append(digest + b"  " + relative.encode("utf-8") + b"\0")
        hashes_path = self._temp(f"/tmp/netsec-workspace-hashes-{suffix}.gz")
        hashes_path.write_bytes(gzip.compress(b"".join(hash_records)))
        archive_path = self._temp(
            f"/tmp/netsec-workspace-changes-{suffix}.tar.gz"
        )
        with tarfile.open(archive_path, "w:gz") as archive:
            for relative in paths:
                archive.add(
                    self.remote_root / Path(*relative.split("/")),
                    arcname=relative,
                    recursive=False,
                )

    def run(self, argv, **kwargs):
        command = [str(item) for item in argv]
        if command[0] == "ssh":
            remote_command = command[-1]
            if remote_command.startswith("rm -f --"):
                for token in re.findall(
                    r"/tmp/netsec-workspace-[A-Za-z0-9._-]+",
                    remote_command,
                ):
                    self._temp(token).unlink(missing_ok=True)
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            if "netsec-workspace-manifest-" in remote_command and "find -P" in remote_command:
                manifest_match = re.search(
                    r"/tmp/netsec-workspace-manifest-[0-9a-f]+\.gz",
                    remote_command,
                )
                assert manifest_match is not None
                self._manifest(manifest_match.group(0))
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            if "netsec-workspace-changes-" in remote_command:
                self._changed_files(
                    remote_command,
                    str(kwargs.get("input_text") or ""),
                )
                return SimpleNamespace(exit_code=0, stdout="", stderr="")
            return SimpleNamespace(exit_code=0, stdout="true\n", stderr="")
        if command[0] == "scp":
            self.scp_count += 1
            remote_path = command[-2].split(":", 1)[1]
            target = Path(command[-1])
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self._temp(remote_path).read_bytes())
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


def test_remote_workspace_incremental_sync_mirrors_changes_and_conflicts(
    tmp_path: Path,
) -> None:
    local = tmp_path / "workspace"
    remote = tmp_path / "remote"
    local.mkdir()
    remote.mkdir()
    for name, content in {
        "modify.txt": "before\n",
        "delete.txt": "delete me\n",
        "conflict.txt": "baseline\n",
    }.items():
        source = local / name
        source.write_text(content, encoding="utf-8")
        shutil.copy2(source, remote / name)
    runner = SshProcessRunner(
        host="kali.test",
        user="operator",
        known_hosts_file=str(tmp_path / "known_hosts"),
        workspace=local,
        remote_workspace="/srv/workspace",
        isolate_run_workspace=False,
        workspace_limit_bytes=16 * 1024 * 1024,
    )
    runner._write_workspace_baseline(runner._workspace_file_hashes(local))
    (local / "local-only.txt").write_text("keep\n", encoding="utf-8")
    fake = _IncrementalRemoteCopyRunner(remote)
    runner.runner = fake

    (local / "conflict.txt").write_text("local edit\n", encoding="utf-8")
    (remote / "modify.txt").write_text("remote changed\n", encoding="utf-8")
    (remote / "conflict.txt").write_text("remote changed\n", encoding="utf-8")
    (remote / "added.txt").write_text("remote added\n", encoding="utf-8")
    (remote / "delete.txt").unlink()
    manifest_first_pass_count = fake.scp_count

    summary = runner.sync_workspace()

    assert summary["verified"] is True
    assert summary["sync_mode"] == "incremental"
    assert summary["status"] == "completed"
    assert (local / "modify.txt").read_text(encoding="utf-8") == "remote changed\n"
    assert (local / "added.txt").read_text(encoding="utf-8") == "remote added\n"
    assert not (local / "delete.txt").exists()
    assert (local / "conflict.txt").read_text(encoding="utf-8") == "remote changed\n"
    assert (local / "local-only.txt").read_text(encoding="utf-8") == "keep\n"
    assert summary["counts"] == {
        "added": 1,
        "modified": 2,
        "deleted": 1,
        "conflicts": 1,
    }
    backup = Path(summary["conflicts"][0]["local_backup"])
    assert backup.read_text(encoding="utf-8") == "local edit\n"
    assert fake.scp_count > manifest_first_pass_count

    after_first_sync = fake.scp_count
    unchanged = runner.sync_workspace()
    assert unchanged["status"] == "unchanged"
    assert unchanged["verified"] is True
    assert fake.scp_count == after_first_sync + 1


def test_workspace_live_mirror_records_deduped_failures_and_recovery(
    tmp_path: Path,
) -> None:
    store = _EventStore()
    outcomes: list[object] = [
        RuntimeError("remote unavailable"),
        RuntimeError("remote unavailable"),
        {
            "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
            "status": "completed",
            "verified": True,
            "sync_mode": "incremental",
            "revision": 3,
            "counts": {"added": 1, "modified": 0, "deleted": 0, "conflicts": 0},
        },
        RuntimeError("remote unavailable again"),
    ]

    def sync():
        value = outcomes.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    mirror = RuntimeV3WorkspaceMirror(
        run_id="run-live-mirror",
        workspace_sync=sync,
        store=store,
        runtime=None,
        interval_seconds=1,
    )
    assert mirror.sync_once() is False
    assert mirror.sync_once() is False
    assert mirror.sync_once() is True
    assert mirror.sync_once() is False
    types = [event_type for event_type, _payload in store.events]
    assert types.count(RunEventType.WORKSPACE_SYNC_FAILED) == 2
    assert types.count(RunEventType.WORKSPACE_SYNCED) == 1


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
