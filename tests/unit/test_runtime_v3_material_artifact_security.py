from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[2]
for relative in (
    "packages/contracts",
    "services/control_plane",
    "services/web_intel",
):
    sys.path.insert(0, str(ROOT / relative))

from agent.runtime.artifacts import ArtifactStore  # noqa: E402
from netsec_control_plane.runtime_v3_project_material_models import (  # noqa: E402
    ProjectMaterialGitCreateRequest,
)
from netsec_control_plane.runtime_v3_project_materials import (  # noqa: E402
    ProjectMaterialService,
    seed_project_materials,
)


def _manifest(source_relpath: str, workspace_path: str) -> dict[str, object]:
    body: dict[str, object] = {
        "schema_version": "netsec.runtime_v3_project_material_manifest/1",
        "project_id": "project-security",
        "materials": [
            {
                "material_id": "mat-security",
                "name": "repository",
                "kind": "git_repository",
                "source_relpath": source_relpath,
                "workspace_path": workspace_path,
            }
        ],
    }
    rendered = json.dumps(
        body,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return {**body, "manifest_sha256": hashlib.sha256(rendered).hexdigest()}


def test_artifact_store_rejects_noncanonical_identity_and_symlink_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = ArtifactStore(tmp_path / "artifacts")
    artifact = store.write(
        b"artifact-security-boundary",
        media_type="text/plain",
        summary="fixture",
    )
    forged = artifact.model_copy(update={"artifact_id": "artifact-forged"})
    with pytest.raises(ValueError, match="identity"):
        store.read(forged)

    original_is_symlink = Path.is_symlink

    def fake_symlink(path: Path) -> bool:
        return path.name == artifact.sha256 or original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", fake_symlink)
    with pytest.raises(ValueError, match="regular content-addressed"):
        store.read(artifact)


def test_project_material_seed_rejects_symlink_without_copying(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    materials = tmp_path / "materials"
    source = materials / "bucket" / "mat-security" / "content"
    source.mkdir(parents=True)
    (source / "regular.txt").write_text("regular", encoding="utf-8")
    (source / "link").write_text("must not be treated as symlink target", encoding="utf-8")
    workspace = tmp_path / "workspace"
    manifest = _manifest(
        "bucket/mat-security/content",
        "inputs/repository",
    )
    original_is_symlink = Path.is_symlink

    def fake_symlink(path: Path) -> bool:
        return path.name == "link" or original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", fake_symlink)
    with pytest.raises(ValueError, match="symbolic links"):
        seed_project_materials(materials, workspace, manifest)

    assert not (workspace / "inputs" / "repository").exists()


def test_git_material_import_rejects_symlink_before_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Store:
        def project_material_bytes(self, project_id: str) -> int:
            del project_id
            return 0

        def create_project_material(self, record):
            raise AssertionError(f"unsafe material was committed: {record}")

    def runner(argv, timeout):
        del timeout
        if "clone" not in argv:
            raise AssertionError(f"unexpected git command: {argv}")
        content = Path(argv[-1])
        content.mkdir(parents=True)
        (content / "regular.txt").write_text("regular", encoding="utf-8")
        (content / "link").write_text("fake symlink", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    original_is_symlink = Path.is_symlink

    def fake_symlink(path: Path) -> bool:
        return path.name == "link" or original_is_symlink(path)

    monkeypatch.setattr(Path, "is_symlink", fake_symlink)
    service = ProjectMaterialService(
        product_store=Store(),
        material_directory=tmp_path / "materials",
        command_runner=runner,
    )
    with pytest.raises(ValueError, match="symbolic links"):
        service.install_git_repository(
            "project-security",
            ProjectMaterialGitCreateRequest(
                repository_url="https://example.test/org/repository.git",
                actor_id="operator",
            ),
        )
    assert list((tmp_path / "materials").glob("*/mat_*")) == []
