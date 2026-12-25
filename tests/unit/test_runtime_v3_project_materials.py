from __future__ import annotations

import io
import os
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
from netsec_control_plane.runtime_v3_project_materials import (  # noqa: E402
    ProjectMaterialService,
    seed_project_materials,
)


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
    assert store.schema_version() == "netsec.runtime_v3_product_schema/7"
    with store._connection() as connection:
        table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runtime_v3_project_materials'"
        ).fetchone()
    assert table is not None
