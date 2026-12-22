from __future__ import annotations

import hashlib
import json
import shlex
import sys
import tarfile
from pathlib import Path
from typing import Any, Mapping, Sequence

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import agent.providers.providers as providers_module  # noqa: E402
from agent.providers.providers import SshProcessRunner  # noqa: E402
from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from agent.tools.domain_packs import build_domain_pack_registry  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunManager,
)
from netsec_control_plane.runtime_v3_project_materials import (  # noqa: E402
    seed_project_materials,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


class _ProcessRecorder:
    def __init__(self) -> None:
        self.calls: list[tuple[Sequence[str], str | None]] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
    ) -> Any:
        del env, input_text
        self.calls.append((tuple(argv), cwd))
        return providers_module.ProcessResult(
            exit_code=0,
            stdout="ok",
            stderr="",
        )


class _SshRecorder:
    def __init__(self, exit_codes: Sequence[int] = (0, 0)) -> None:
        self.commands: list[list[str]] = []
        self.exit_codes = tuple(exit_codes)

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
    ) -> Any:
        del cwd, env, input_text
        self.commands.append([str(item) for item in argv])
        index = min(len(self.commands) - 1, len(self.exit_codes) - 1)
        return providers_module.ProcessResult(
            exit_code=int(self.exit_codes[index]),
            stdout="",
            stderr="simulated failure" if self.exit_codes[index] else "",
        )


def _material_manifest(
    root: Path,
    *,
    content: bytes,
) -> dict[str, object]:
    source = root / "note.txt"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(content)
    body: dict[str, object] = {
        "schema_version": "netsec.runtime_v3_project_material_manifest/1",
        "project_id": "project-material",
        "materials": [
            {
                "material_id": "material-note",
                "name": "note",
                "kind": "file",
                "source_relpath": "note.txt",
                "workspace_dir": "inputs",
                "workspace_path": "inputs/note.txt",
                "content_sha256": hashlib.sha256(content).hexdigest(),
                "size_bytes": len(content),
                "file_count": 1,
                "source_ref": "",
                "resolved_commit": "",
            }
        ],
    }
    digest = hashlib.sha256(
        json.dumps(
            body,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return {**body, "manifest_sha256": digest}


def _directory_material_manifest(
    root: Path,
    *,
    files: Mapping[str, bytes],
) -> dict[str, object]:
    repository = root / "repository"
    for relative, content in files.items():
        destination = repository / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
    body: dict[str, object] = {
        "schema_version": "netsec.runtime_v3_project_material_manifest/1",
        "project_id": "project-material",
        "materials": [
            {
                "material_id": "material-repository",
                "name": "repository",
                "kind": "git_repository",
                "source_relpath": "repository",
                "workspace_dir": "inputs/repository",
                "workspace_path": "inputs/repository",
                "content_sha256": hashlib.sha256(b"repository").hexdigest(),
                "size_bytes": sum(len(item) for item in files.values()),
                "file_count": len(files),
                "source_ref": "main",
                "resolved_commit": "a" * 40,
            }
        ],
    }
    digest = hashlib.sha256(
        json.dumps(
            body,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return {**body, "manifest_sha256": digest}


def test_process_capabilities_reject_workspace_cwd_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "source").mkdir(parents=True)
    recorder = _ProcessRecorder()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=recorder,
    )
    task = TaskSpec(
        task_id="task-process-cwd",
        objective="Keep process cwd inside the workspace.",
        task_type="web",
        target=str(workspace),
        capability_packs=("exec-whitebox", "host-ad"),
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_persistent_workspace=True,
    )

    for capability_id in ("exec.process.run", "host.process.run"):
        before = len(recorder.calls)
        rejected = registry.execute(
            run_id="run-process-cwd",
            step=0,
            task=task,
            environment=environment,
            capability_id=capability_id,
            arguments={"argv": ["true"], "cwd": "../outside"},
        )
        assert rejected.status == "error"
        assert rejected.error_code is not None
        assert rejected.error_code.value == "invalid_argument"
        assert len(recorder.calls) == before

        accepted = registry.execute(
            run_id="run-process-cwd",
            step=1,
            task=task,
            environment=environment,
            capability_id=capability_id,
            arguments={"argv": ["true"], "cwd": "source"},
        )
        assert accepted.status == "ok"
        assert recorder.calls[-1] == (
            ("true",),
            str((workspace / "source").resolve()),
        )


def test_project_material_marker_is_outside_workspace_and_manifest_bound(
    tmp_path: Path,
) -> None:
    materials = tmp_path / "materials"
    manifest = _material_manifest(materials, content=b"version-one\n")
    workspace = tmp_path / "workspaces" / "task-material"
    spoofed = workspace / ".netsec" / "project-materials.json"
    spoofed.parent.mkdir(parents=True)
    spoofed.write_text(
        json.dumps(
            {
                "schema_version": "netsec.runtime_v3_project_material_manifest/1",
                "manifest_sha256": manifest["manifest_sha256"],
            }
        ),
        encoding="utf-8",
    )

    seeded = seed_project_materials(materials, workspace, manifest)

    assert seeded is not None
    destination = workspace / "inputs" / "note.txt"
    assert destination.read_bytes() == b"version-one\n"
    markers = list(workspace.parent.glob(".netsec-project-materials-*.json"))
    assert len(markers) == 1
    assert markers[0].parent != workspace
    marker_payload = json.loads(markers[0].read_text(encoding="utf-8"))
    assert marker_payload["manifest_sha256"] == manifest["manifest_sha256"]
    assert marker_payload["workspace"] == str(workspace.resolve())

    destination.write_bytes(b"local-change\n")
    seed_project_materials(materials, workspace, manifest)
    assert destination.read_bytes() == b"local-change\n"

    changed_manifest = _material_manifest(materials, content=b"version-two\n")
    with pytest.raises(ValueError, match="does not match"):
        seed_project_materials(materials, workspace, changed_manifest)
    assert destination.read_bytes() == b"local-change\n"


def test_project_material_marker_corruption_fails_closed(tmp_path: Path) -> None:
    materials = tmp_path / "materials"
    manifest = _material_manifest(materials, content=b"version-one\n")
    workspace = tmp_path / "workspaces" / "task-corrupt-marker"
    seed_project_materials(materials, workspace, manifest)
    marker = next(workspace.parent.glob(".netsec-project-materials-*.json"))
    marker.write_text("{broken", encoding="utf-8")

    with pytest.raises(ValueError, match="unreadable"):
        seed_project_materials(materials, workspace, manifest)


def test_project_material_seed_resumes_partial_directory_copy(tmp_path: Path) -> None:
    materials = tmp_path / "materials"
    manifest = _directory_material_manifest(
        materials,
        files={
            "README.md": b"frozen readme\n",
            "src/main.py": b"print('hello')\n",
        },
    )
    workspace = tmp_path / "workspaces" / "task-partial-material"
    partial = workspace / "inputs" / "repository" / "README.md"
    partial.parent.mkdir(parents=True)
    partial.write_bytes(b"frozen readme\n")

    seeded = seed_project_materials(materials, workspace, manifest)

    assert seeded is not None
    assert partial.read_bytes() == b"frozen readme\n"
    assert (
        workspace / "inputs" / "repository" / "src" / "main.py"
    ).read_bytes() == b"print('hello')\n"
    assert list(workspace.parent.glob(".netsec-project-materials-*.json"))


def test_project_material_seed_does_not_overwrite_conflicting_destination(
    tmp_path: Path,
) -> None:
    materials = tmp_path / "materials"
    manifest = _material_manifest(materials, content=b"frozen\n")
    workspace = tmp_path / "workspaces" / "task-conflicting-material"
    destination = workspace / "inputs" / "note.txt"
    destination.parent.mkdir(parents=True)
    destination.write_bytes(b"agent-or-operator-change\n")

    with pytest.raises(ValueError, match="conflicts"):
        seed_project_materials(materials, workspace, manifest)

    assert destination.read_bytes() == b"agent-or-operator-change\n"
    assert not list(workspace.parent.glob(".netsec-project-materials-*.json"))


def test_project_material_marker_symlink_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    materials = tmp_path / "materials"
    manifest = _material_manifest(materials, content=b"version-one\n")
    workspace = tmp_path / "workspaces" / "task-marker-link"
    token = hashlib.sha256(str(workspace.resolve()).encode("utf-8")).hexdigest()[:24]
    marker = workspace.parent / f".netsec-project-materials-{token}.json"
    original_is_symlink = Path.is_symlink

    def simulated_is_symlink(path: Path) -> bool:
        return path == marker or original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", simulated_is_symlink)

    with pytest.raises(ValueError, match="symbolic link"):
        seed_project_materials(materials, workspace, manifest)

    assert not (workspace / "inputs" / "note.txt").exists()


class _RemoteStageRunner:
    def __init__(self) -> None:
        self.host = "runner.test"
        self.user = "kali"
        self.port = 22
        self.remote_workspace = "/challenge/task-remote"
        self.calls = 0

    def stage_workspace(self) -> None:
        self.calls += 1


def test_remote_staging_marker_is_outside_workspace_and_identity_bound(
    tmp_path: Path,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    workspace = tmp_path / "workspaces" / "task-stage"
    workspace.mkdir(parents=True)
    spoofed = workspace / ".netsec" / "remote-staged"
    spoofed.parent.mkdir(parents=True)
    spoofed.write_text("staged\n", encoding="utf-8")
    runner = _RemoteStageRunner()
    task = TaskSpec(
        task_id="task-stage",
        objective="Stage a remote task.",
        task_type="web",
        target="https://target.test",
    )

    manager._stage_remote_workspace(
        process_runner=runner,
        workspace=workspace,
        task=task,
    )
    assert runner.calls == 1
    marker = tmp_path / "workspaces" / ".remote-staging" / "task-stage.json"
    assert marker.is_file()
    assert marker.parent != workspace
    identity = json.loads(marker.read_text(encoding="utf-8"))
    assert identity["task_id"] == task.task_id
    assert identity["local_workspace"] == str(workspace)
    assert identity["remote_workspace"] == runner.remote_workspace

    manager._stage_remote_workspace(
        process_runner=runner,
        workspace=workspace,
        task=task,
    )
    assert runner.calls == 1

    runner.host = "other-runner.test"
    with pytest.raises(ValueError, match="identity mismatch"):
        manager._stage_remote_workspace(
            process_runner=runner,
            workspace=workspace,
            task=task,
        )
    assert runner.calls == 1

    marker.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="unreadable"):
        manager._stage_remote_workspace(
            process_runner=runner,
            workspace=workspace,
            task=task,
        )
    manager.store.close()


def test_remote_staging_marker_symlink_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspaces",
        model_status_provider=lambda _role: {},
        secret_provider=lambda: {},
    )
    workspace = tmp_path / "workspaces" / "task-marker-link"
    workspace.mkdir(parents=True)
    marker = tmp_path / "workspaces" / ".remote-staging" / "task-marker-link.json"
    original_is_symlink = Path.is_symlink

    def simulated_is_symlink(path: Path) -> bool:
        return path == marker or original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", simulated_is_symlink)
    runner = _RemoteStageRunner()
    task = TaskSpec(
        task_id="task-marker-link",
        objective="Reject a linked marker.",
        task_type="web",
        target="https://target.test",
    )

    with pytest.raises(ValueError, match="symbolic link"):
        manager._stage_remote_workspace(
            process_runner=runner,
            workspace=workspace,
            task=task,
        )

    assert runner.calls == 0
    manager.store.close()


def test_ssh_staging_rejects_symlink_and_special_archive_members(
    tmp_path: Path,
) -> None:
    symlink_archive = tmp_path / "symlink.tar.gz"
    with tarfile.open(symlink_archive, "w:gz") as archive:
        member = tarfile.TarInfo("escape")
        member.type = tarfile.SYMTYPE
        member.linkname = "/outside"
        archive.addfile(member)
    with pytest.raises(ValueError, match="regular files"):
        providers_module._validate_staging_archive(symlink_archive)

    fifo_archive = tmp_path / "fifo.tar.gz"
    with tarfile.open(fifo_archive, "w:gz") as archive:
        member = tarfile.TarInfo("pipe")
        member.type = tarfile.FIFOTYPE
        archive.addfile(member)
    with pytest.raises(ValueError, match="regular files"):
        providers_module._validate_staging_archive(fifo_archive)


def test_ssh_staging_scans_the_workspace_before_any_upload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    escape = workspace / "escape"
    escape.write_text("not a real link", encoding="utf-8")
    target_path = str(escape.resolve())
    original_is_symlink = Path.is_symlink

    def simulated_is_symlink(path: Path) -> bool:
        return str(path) == target_path or original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", simulated_is_symlink)
    recorder = _SshRecorder((0, 0))
    runner = SshProcessRunner(
        host="target.test",
        user="kali",
        known_hosts_file="/workspace/known_hosts",
        workspace=workspace,
        remote_workspace="/challenge",
        runner=recorder,
    )

    with pytest.raises(ValueError, match="symbolic links"):
        runner.stage_workspace()

    assert recorder.commands == []


def test_ssh_staging_trap_quotes_cleanup_without_nested_quotes(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "input.txt").write_text("input\n", encoding="utf-8")
    recorder = _SshRecorder((0, 0))
    runner = SshProcessRunner(
        host="target.test",
        user="kali",
        known_hosts_file="/workspace/known_hosts",
        workspace=workspace,
        remote_workspace="/challenge",
        runner=recorder,
    )

    runner.stage_workspace()

    scp_command = recorder.commands[0]
    remote_archive = scp_command[-1].split(":", 1)[1]
    trap_command = shlex.quote(f"rm -f -- {shlex.quote(remote_archive)}")
    remote_command = recorder.commands[1][-1]
    assert remote_command.startswith(f"set -e; trap {trap_command} EXIT; ")
    assert "trap 'rm -f -- '/tmp/" not in remote_command
    assert shlex.split(trap_command) == [f"rm -f -- {remote_archive}"]


def test_ssh_staging_cleans_partial_archive_when_scp_fails(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "input.txt").write_text("input\n", encoding="utf-8")
    recorder = _SshRecorder((1, 0))
    runner = SshProcessRunner(
        host="target.test",
        user="kali",
        known_hosts_file="/workspace/known_hosts",
        workspace=workspace,
        remote_workspace="/challenge",
        runner=recorder,
    )

    with pytest.raises(RuntimeError, match="upload failed"):
        runner.stage_workspace()

    assert len(recorder.commands) == 2
    remote_archive = recorder.commands[0][-1].split(":", 1)[1]
    assert recorder.commands[1][0] == "ssh"
    assert recorder.commands[1][-1] == f"rm -f -- {remote_archive}"


def test_ssh_staging_archive_verification_failure_keeps_trap_cleanup(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "input.txt").write_text("input\n", encoding="utf-8")
    recorder = _SshRecorder((0, 1))
    runner = SshProcessRunner(
        host="target.test",
        user="kali",
        known_hosts_file="/workspace/known_hosts",
        workspace=workspace,
        remote_workspace="/challenge",
        runner=recorder,
    )

    with pytest.raises(RuntimeError, match="verification/extraction failed"):
        runner.stage_workspace()

    remote_archive = recorder.commands[0][-1].split(":", 1)[1]
    remote_command = recorder.commands[1][-1]
    assert "trap " in remote_command
    assert f"rm -f -- {remote_archive}" in remote_command
    assert "EXIT;" in remote_command
