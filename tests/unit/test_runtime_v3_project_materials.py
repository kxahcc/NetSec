from __future__ import annotations

import io
import os
import shutil
import base64
import sqlite3
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from netsec_runtime_v3_contracts import TaskSpec  # noqa: E402
from agent.runtime import RuntimeV3ContextBuilder  # noqa: E402
from netsec_control_plane.runtime_v3_product_models import (  # noqa: E402
    ProjectResourcePolicy,
    ProjectScopeSnapshot,
    ResourceSelection,
)
from netsec_control_plane.runtime_v3_product_store import RuntimeV3ProductStore  # noqa: E402
from netsec_control_plane.runtime_v3_project_material_models import (  # noqa: E402
    ProjectMaterialGitCreateRequest,
    ProjectMaterialKind,
    ProjectMaterialStatus,
)
from netsec_control_plane import runtime_v3_project_materials as material_module  # noqa: E402
from netsec_control_plane.runtime_v3_project_materials import (  # noqa: E402
    ProjectMaterialService,
    _ssh_keygen_decrypt_private_key,
    seed_project_materials,
)


def test_material_directory_publish_retries_transient_permission_error(
    tmp_path: Path,
    monkeypatch,
) -> None:
    staged = tmp_path / "staged"
    destination = tmp_path / "published"
    staged.mkdir()
    (staged / "README.md").write_text("material\n", encoding="utf-8")
    real_replace = os.replace
    calls = 0

    def flaky_replace(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise PermissionError("transient directory sharing violation")
        real_replace(source, target)

    delays: list[float] = []
    monkeypatch.setattr(material_module.os, "replace", flaky_replace)
    monkeypatch.setattr(material_module.time, "sleep", delays.append)

    material_module._publish_material_directory(
        staged,
        destination,
        already_exists="already published",
    )

    assert calls == 3
    assert delays == [0.04, 0.08]
    assert destination.is_dir()
    assert (destination / "README.md").read_text(encoding="utf-8") == "material\n"
    assert not staged.exists()


def test_material_directory_publish_does_not_hide_persistent_permission_error(
    tmp_path: Path,
    monkeypatch,
) -> None:
    staged = tmp_path / "staged"
    destination = tmp_path / "published"
    staged.mkdir()
    calls = 0

    def denied_replace(_source: Path, _target: Path) -> None:
        nonlocal calls
        calls += 1
        raise PermissionError("persistent denial")

    delays: list[float] = []
    monkeypatch.setattr(material_module.os, "replace", denied_replace)
    monkeypatch.setattr(material_module.time, "sleep", delays.append)

    with pytest.raises(PermissionError, match="persistent denial"):
        material_module._publish_material_directory(
            staged,
            destination,
            already_exists="already published",
            attempts=4,
        )

    assert calls == 4
    assert delays == [0.04, 0.08, 0.16]
    assert staged.is_dir()
    assert not destination.exists()


def test_material_directory_publish_never_replaces_a_concurrently_created_target(
    tmp_path: Path,
    monkeypatch,
) -> None:
    staged = tmp_path / "staged"
    destination = tmp_path / "published"
    staged.mkdir()
    calls = 0

    def competing_replace(_source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        target.mkdir()
        raise PermissionError("target appeared during publish")

    delays: list[float] = []
    monkeypatch.setattr(material_module.os, "replace", competing_replace)
    monkeypatch.setattr(material_module.time, "sleep", delays.append)

    with pytest.raises(FileExistsError, match="already published"):
        material_module._publish_material_directory(
            staged,
            destination,
            already_exists="already published",
        )

    assert calls == 1
    assert delays == []
    assert staged.is_dir()
    assert destination.is_dir()


def _zip_bytes(entries: list[tuple[Any, ...]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for entry in entries:
            name = str(entry[0])
            payload = bytes(entry[1])
            mode = int(entry[2]) if len(entry) > 2 else 0o644
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = mode << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


def _store(tmp_path: Path) -> RuntimeV3ProductStore:
    store = RuntimeV3ProductStore(tmp_path / "product.sqlite3")
    resource_policy = ProjectResourcePolicy(
        capability_packs=ResourceSelection(),
        environment_profiles=ResourceSelection(),
        skills=ResourceSelection(),
        mcp_connectors=ResourceSelection(),
        knowledge_collections=ResourceSelection(),
    )
    scope = ProjectScopeSnapshot(
        snapshot_id="scope-project-material",
        project_id="proj-material",
        title="Material Project",
        allowed_roots=("https://target.test",),
    )
    store.create_project(
        "proj-material",
        scope,
        owner_user_id="operator",
        resource_policy=resource_policy,
    )
    return store


def _service(tmp_path: Path, store: RuntimeV3ProductStore, **kwargs) -> ProjectMaterialService:
    return ProjectMaterialService(
        product_store=store,
        material_directory=tmp_path / "project-materials",
        **kwargs,
    )


def test_project_material_upload_archive_manifest_and_seed(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)

    file_record = service.install_upload(
        "proj-material",
        filename="sample.bin",
        content=b"ELF-fixture",
        display_name="sample binary",
    )
    archive_record = service.install_upload(
        "proj-material",
        filename="source.zip",
        content=_zip_bytes(
            [
                ("src/main.py", b"print('hello')\n"),
                ("README.md", b"sample source\n"),
            ]
        ),
        display_name="source archive",
    )

    assert file_record.kind is ProjectMaterialKind.FILE
    assert file_record.status is ProjectMaterialStatus.READY
    assert archive_record.kind is ProjectMaterialKind.ARCHIVE
    assert archive_record.file_count == 2
    listed = service.list_materials("proj-material")
    assert {item.material_id for item in listed} == {
        file_record.material_id,
        archive_record.material_id,
    }

    manifest = service.build_manifest("proj-material")
    assert manifest["project_id"] == "proj-material"
    entries = manifest["materials"]
    assert len(entries) == 2
    assert len(str(manifest["manifest_sha256"])) == 64
    assert {entry["kind"] for entry in entries} == {"file", "archive"}

    workspace = tmp_path / "run-workspace"
    seeded = seed_project_materials(service.root, workspace, manifest)
    assert seeded is not None
    file_entry = next(entry for entry in entries if entry["kind"] == "file")
    archive_entry = next(entry for entry in entries if entry["kind"] == "archive")
    assert (workspace / file_entry["workspace_path"]).read_bytes() == b"ELF-fixture"
    assert (workspace / archive_entry["workspace_path"] / "src" / "main.py").read_text(
        encoding="utf-8"
    ) == "print('hello')\n"


def test_project_material_archive_preview_is_bounded_and_safe(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)
    archive_record = service.install_upload(
        "proj-material",
        filename="source.zip",
        content=_zip_bytes(
            [
                ("src/main.py", b"print('hello')\n"),
                ("src/nested/notes.txt", b"notes\n"),
                ("README.md", b"sample source\n"),
                ("binary.bin", b"ELF\x00payload"),
            ]
        ),
        display_name="source archive",
    )

    preview = service.preview_material(
        "proj-material",
        archive_record.material_id,
        max_entries=50,
        max_depth=4,
    )
    paths = {entry.path for entry in preview.entries}
    assert {"src", "src/main.py", "README.md", "binary.bin"} <= paths
    assert preview.truncated is False

    text_preview = service.preview_material_file(
        "proj-material",
        archive_record.material_id,
        "src/main.py",
    )
    assert text_preview.previewable is True
    assert text_preview.text == "print('hello')\n"
    assert text_preview.truncated is False

    binary_preview = service.preview_material_file(
        "proj-material",
        archive_record.material_id,
        "binary.bin",
    )
    assert binary_preview.previewable is False
    assert binary_preview.reason == "binary"

    with pytest.raises(ValueError, match="invalid project material file path"):
        service.preview_material_file(
            "proj-material",
            archive_record.material_id,
            "../README.md",
        )


def test_project_material_git_https_credential_uses_child_environment_only(tmp_path: Path) -> None:
    store = _store(tmp_path)
    captured: dict[str, str] = {}
    commit = "b" * 40

    class _SecretBox:
        def get_secret(self, name: str) -> str:
            assert name == "GIT_CREDENTIAL_PRIVATE_REPO"
            return '{"username":"deploy-bot","password":"token-value"}'

    def credential_runner(argv, _timeout, extra_env):
        captured.update(extra_env)
        destination = Path(list(argv)[-1])
        destination.mkdir(parents=True)
        (destination / "README.md").write_text("private\n", encoding="utf-8")
        (destination / ".git").mkdir()
        return subprocess.CompletedProcess(list(argv), 0, "", "")

    def command_runner(argv, _timeout):
        assert list(argv)[:2] == ["git", "-C"]
        return subprocess.CompletedProcess(list(argv), 0, commit + "\n", "")

    service = _service(
        tmp_path,
        store,
        command_runner=command_runner,
        credential_command_runner=credential_runner,
        secret_store=_SecretBox(),
    )
    record = service.install_git_repository(
        "proj-material",
        ProjectMaterialGitCreateRequest(
            repository_url="https://github.com/example/private.git",
            ref="main",
            credential_ref="GIT_CREDENTIAL_PRIVATE_REPO",
            credential_kind="https_token",
        ),
    )
    assert captured["GIT_CONFIG_COUNT"] == "1"
    assert captured["GIT_CONFIG_KEY_0"] == "http.extraHeader"
    assert captured["GIT_CONFIG_VALUE_0"].startswith("Authorization: Basic ")
    assert "token-value" not in " ".join(captured.values())
    assert record.metadata["credential_ref"] == "GIT_CREDENTIAL_PRIVATE_REPO"
    assert "token-value" not in str(record.model_dump(mode="json"))


def test_passphrase_protected_git_key_is_unlocked_in_temp_without_exposing_secret(tmp_path: Path) -> None:
    store = _store(tmp_path)
    captured: dict[str, str] = {}
    observed_key: list[str] = []
    commit = "d" * 40

    class _SecretBox:
        def get_secret(self, name: str) -> str:
            assert name == "GIT_CREDENTIAL_ENCRYPTED_KEY"
            return (
                '{"private_key":"ENCRYPTED-PRIVATE-KEY",'
                '"passphrase":"unlock-secret"}'
            )

    def decryptor(key_path: Path, passphrase: str) -> None:
        assert passphrase == "unlock-secret"
        observed_key.append(key_path.read_text(encoding="utf-8"))
        key_path.write_text("DECRYPTED-PRIVATE-KEY\n", encoding="utf-8")

    def credential_runner(argv, _timeout, extra_env):
        captured.update(extra_env)
        destination = Path(list(argv)[-1])
        destination.mkdir(parents=True)
        (destination / "README.md").write_text("private\n", encoding="utf-8")
        (destination / ".git").mkdir()
        return subprocess.CompletedProcess(list(argv), 0, "", "")

    def command_runner(argv, _timeout):
        return subprocess.CompletedProcess(list(argv), 0, commit + "\n", "")

    service = _service(
        tmp_path,
        store,
        command_runner=command_runner,
        credential_command_runner=credential_runner,
        secret_store=_SecretBox(),
        ssh_key_decryptor=decryptor,
    )
    record = service.install_git_repository(
        "proj-material",
        ProjectMaterialGitCreateRequest(
            repository_url="git@github.com:example/private.git",
            credential_ref="GIT_CREDENTIAL_ENCRYPTED_KEY",
            credential_kind="ssh_key",
        ),
    )
    assert observed_key == ["ENCRYPTED-PRIVATE-KEY\n"]
    assert "GIT_SSH_COMMAND" in captured
    assert "unlock-secret" not in " ".join(captured.values())
    assert "unlock-secret" not in str(record.model_dump(mode="json"))
    assert record.status is ProjectMaterialStatus.READY


def test_ssh_keygen_unlocks_passphrase_protected_key_when_available(tmp_path: Path) -> None:
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen is not installed")
    key_path = tmp_path / "id_ed25519"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "test-passphrase", "-f", str(key_path)],
        check=True,
    )
    encoded = "".join(key_path.read_text(encoding="utf-8").splitlines()[1:-1])
    assert b"bcrypt" in base64.b64decode(encoded)
    _ssh_keygen_decrypt_private_key(key_path, "test-passphrase")
    decrypted = "".join(key_path.read_text(encoding="utf-8").splitlines()[1:-1])
    assert b"bcrypt" not in base64.b64decode(decrypted)
    subprocess.run(
        ["ssh-keygen", "-y", "-P", "", "-f", str(key_path)],
        check=True,
        capture_output=True,
    )


def test_project_material_upload_rejects_archive_path_escape(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)

    with pytest.raises(ValueError, match="path escape"):
        service.install_upload(
            "proj-material",
            filename="escape.zip",
            content=_zip_bytes([("../escape.txt", b"x")]),
        )
    assert service.list_materials("proj-material") == ()


def test_failed_upload_is_persisted_without_payload_and_excluded_from_manifest(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)

    failed = service.record_upload_failure(
        "proj-material",
        filename="broken.zip",
        content=b"not-a-valid-archive",
        display_name="broken archive",
        error="project material archive is invalid",
    )
    listed = service.list_materials("proj-material")
    assert [item.material_id for item in listed] == [failed.material_id]
    assert failed.status is ProjectMaterialStatus.FAILED
    assert failed.kind is ProjectMaterialKind.ARCHIVE
    assert failed.error == "project material archive is invalid"
    assert failed.metadata["retry_requires_upload"] is True
    assert service.build_manifest("proj-material")["materials"] == []
    with pytest.raises(ValueError, match="only ready project materials can be previewed"):
        service.preview_material("proj-material", failed.material_id)


def test_failed_git_import_can_be_retried_and_failure_is_archived(tmp_path: Path) -> None:
    store = _store(tmp_path)
    commit = "c" * 40

    def command_runner(argv, _timeout):
        args = list(argv)
        if args[:2] == ["git", "clone"]:
            destination = Path(args[-1])
            destination.mkdir(parents=True)
            (destination / "README.md").write_text("retried\n", encoding="utf-8")
            (destination / ".git").mkdir()
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, commit + "\n", "")

    service = _service(tmp_path, store, command_runner=command_runner)
    request = ProjectMaterialGitCreateRequest(
        name="private repo",
        repository_url="https://github.com/example/private.git",
        ref="main",
    )
    failed = service.record_git_failure(
        "proj-material",
        request,
        error="Git clone failed: network unavailable",
    )
    assert failed.status is ProjectMaterialStatus.FAILED
    assert failed.repository_url == "https://github.com/example/private.git"

    installed = service.retry_failed_git_material(
        "proj-material",
        failed.material_id,
    )
    assert installed.status is ProjectMaterialStatus.READY
    assert installed.resolved_commit == commit
    archived = store.get_project_material("proj-material", failed.material_id)
    assert archived.status is ProjectMaterialStatus.ARCHIVED
    assert [item.material_id for item in service.list_materials("proj-material")] == [
        installed.material_id
    ]


def test_project_material_archive_preserves_safe_executable_bit(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)
    service.install_upload(
        "proj-material",
        filename="challenge.zip",
        content=_zip_bytes(
            [
                ("bin/challenge", b"#!/bin/sh\nexit 0\n", 0o775),
                ("README.txt", b"fixture\n", 0o666),
            ]
        ),
    )

    manifest = service.build_manifest("proj-material")
    workspace = tmp_path / "executable-workspace"
    seed_project_materials(service.root, workspace, manifest)
    archive_entry = manifest["materials"][0]
    root = workspace / archive_entry["workspace_path"]
    executable = root / "bin" / "challenge"
    document = root / "README.txt"

    assert executable.read_bytes() == b"#!/bin/sh\nexit 0\n"
    if os.name != "nt":
        assert stat.S_IMODE(executable.stat().st_mode) == 0o755
        assert stat.S_IMODE(document.stat().st_mode) == 0o644


def test_project_material_archive_hides_from_default_list(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)
    record = service.install_upload(
        "proj-material",
        filename="note.txt",
        content=b"evidence input",
    )
    from netsec_control_plane.runtime_v3_project_material_models import (
        ProjectMaterialArchiveRequest,
    )

    archived = service.archive_material(
        "proj-material",
        record.material_id,
        ProjectMaterialArchiveRequest(actor_id="operator", reason="test archive"),
    )

    assert archived.status is ProjectMaterialStatus.ARCHIVED
    assert service.list_materials("proj-material") == ()
    assert len(service.list_materials("proj-material", include_archived=True)) == 1
    assert service.build_manifest("proj-material")["materials"] == []


def test_project_material_git_import_records_resolved_commit(tmp_path: Path) -> None:
    store = _store(tmp_path)
    commit = "a" * 40

    def runner(argv, _timeout):
        if list(argv)[:2] == ["git", "clone"]:
            destination = Path(list(argv)[-1])
            destination.mkdir(parents=True)
            (destination / "README.md").write_text("repo\n", encoding="utf-8")
            (destination / ".git").mkdir()
            (destination / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            return subprocess.CompletedProcess(list(argv), 0, "", "")
        if list(argv)[:2] == ["git", "-C"]:
            return subprocess.CompletedProcess(list(argv), 0, commit + "\n", "")
        raise AssertionError(list(argv))

    service = _service(tmp_path, store, command_runner=runner)
    record = service.install_git_repository(
        "proj-material",
        ProjectMaterialGitCreateRequest(
            name="upstream",
            repository_url="https://github.com/example/repo.git",
            ref="main",
        ),
    )

    assert record.kind is ProjectMaterialKind.GIT_REPOSITORY
    assert record.resolved_commit == commit
    assert record.repository_url == "https://github.com/example/repo.git"
    manifest = service.build_manifest("proj-material")
    entry = manifest["materials"][0]
    assert entry["resolved_commit"] == commit
    workspace = tmp_path / "git-workspace"
    seed_project_materials(service.root, workspace, manifest)
    assert (workspace / entry["workspace_path"] / "README.md").read_text(encoding="utf-8") == "repo\n"
    assert (workspace / entry["workspace_path"] / ".git" / "HEAD").is_file()


@pytest.mark.parametrize(
    "repository_url",
    [
        "file:///tmp/repo",
        "https://user:secret@example.test/repo.git",
        "-uhttps://example.test/repo.git",
        "ext::sh -c id",
    ],
)
def test_project_material_git_import_rejects_unsafe_urls(
    tmp_path: Path,
    repository_url: str,
) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)

    with pytest.raises(ValueError, match="Git repository URL|invalid Git repository URL"):
        service.install_git_repository(
            "proj-material",
            ProjectMaterialGitCreateRequest(repository_url=repository_url),
        )


def test_project_materials_enter_stable_context_without_internal_ids(tmp_path: Path) -> None:
    store = _store(tmp_path)
    service = _service(tmp_path, store)
    service.install_upload(
        "proj-material",
        filename="challenge.bin",
        content=b"binary",
        display_name="challenge",
    )
    manifest = service.build_manifest("proj-material")
    task = TaskSpec(
        task_id="task-context-material",
        objective="Analyze the project material.",
        task_type="binary",
        metadata={"project_material_manifest": manifest},
    )
    builder = RuntimeV3ContextBuilder()
    prefix = builder.stable_prefix(task)
    assert "challenge" in prefix["project_materials"]
    assert "material_id" not in prefix["project_materials"]
    assert "source_relpath" not in prefix["project_materials"]

    context = builder.build(
        run_id="run-context-material",
        step=0,
        task=task,
        observations=(),
        capabilities=(),
    )
    assert len(context.project_materials) == 1
    assert context.project_materials[0].workspace_path.startswith("inputs/")
    assert context.project_materials[0].content_sha256


def test_product_schema_three_migrates_additively_and_creates_material_table(
    tmp_path: Path,
) -> None:
    path = tmp_path / "product-v3.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE runtime_v3_product_schema (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO runtime_v3_product_schema (key, value) VALUES ('schema_version', ?)",
            ("netsec.runtime_v3_product_schema/3",),
        )
        connection.commit()

    store = RuntimeV3ProductStore(path)
    assert store.schema_version() == "netsec.runtime_v3_product_schema/10"
    with store._connection() as connection:
        table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runtime_v3_project_materials'"
        ).fetchone()
    assert table is not None
