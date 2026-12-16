from __future__ import annotations

import io
import stat
import tarfile
import warnings
import zipfile
from pathlib import Path

import pytest

import netsec_control_plane.runtime_v3_packages as package_installer
from netsec_control_plane.runtime_v3_packages import install_task_package


def _zip_bytes(entries: list[tuple[zipfile.ZipInfo | str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


def test_zip_task_package_installs_atomically_with_provenance(tmp_path: Path) -> None:
    root = tmp_path / "packages"
    payload = _zip_bytes(
        [
            ("nested/task.yaml", b"objective: fixture\n"),
            ("nested/readme.txt", b"bounded package content\n"),
        ]
    )

    installed = install_task_package(
        root,
        package_name="sample-task",
        filename="sample-task.zip",
        content=payload,
    )

    assert installed["package_name"] == "sample-task"
    assert installed["filename"] == "sample-task.zip"
    assert installed["file_count"] == 2
    assert installed["archive_bytes"] == len(payload)
    assert (root / "sample-task" / "nested" / "task.yaml").read_bytes() == b"objective: fixture\n"
    with pytest.raises(FileExistsError):
        install_task_package(
            root,
            package_name="sample-task",
            filename="sample-task.zip",
            content=payload,
        )


def test_zip_task_package_rejects_path_escape_duplicates_and_links(
    tmp_path: Path,
) -> None:
    root = tmp_path / "packages"
    traversal = _zip_bytes([("../escape.txt", b"x")])
    with pytest.raises(ValueError, match="path escape"):
        install_task_package(
            root,
            package_name="traversal",
            filename="traversal.zip",
            content=traversal,
        )

    duplicate_buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(duplicate_buffer, "w") as archive:
            archive.writestr("same.txt", b"a")
            archive.writestr("same.txt", b"b")
    with pytest.raises(ValueError, match="duplicate paths"):
        install_task_package(
            root,
            package_name="duplicate",
            filename="duplicate.zip",
            content=duplicate_buffer.getvalue(),
        )

    link = zipfile.ZipInfo("link.txt")
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ValueError, match="symbolic links"):
        install_task_package(
            root,
            package_name="link",
            filename="link.zip",
            content=_zip_bytes([(link, b"target.txt")]),
        )

    special = zipfile.ZipInfo("pipe")
    special.external_attr = (stat.S_IFIFO | 0o600) << 16
    with pytest.raises(ValueError, match="special file"):
        install_task_package(
            root,
            package_name="special",
            filename="special.zip",
            content=_zip_bytes([(special, b"")]),
        )
    assert not (tmp_path / "escape.txt").exists()


def test_tar_task_package_rejects_links_and_accepts_regular_files(
    tmp_path: Path,
) -> None:
    root = tmp_path / "packages"
    valid_buffer = io.BytesIO()
    with tarfile.open(fileobj=valid_buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("task/prompt.txt")
        content = b"bounded prompt input"
        info.size = len(content)
        archive.addfile(info, io.BytesIO(content))
    installed = install_task_package(
        root,
        package_name="tar-fixture",
        filename="tar-fixture.tar.gz",
        content=valid_buffer.getvalue(),
    )
    assert installed["file_count"] == 1
    assert (root / "tar-fixture" / "task" / "prompt.txt").read_bytes() == b"bounded prompt input"

    link_buffer = io.BytesIO()
    with tarfile.open(fileobj=link_buffer, mode="w") as archive:
        info = tarfile.TarInfo("linked.txt")
        info.type = tarfile.SYMTYPE
        info.linkname = "secret.txt"
        archive.addfile(info)
    with pytest.raises(ValueError, match="must not contain links"):
        install_task_package(
            root,
            package_name="tar-link",
            filename="tar-link.tar",
            content=link_buffer.getvalue(),
        )

    hardlink_buffer = io.BytesIO()
    with tarfile.open(fileobj=hardlink_buffer, mode="w") as archive:
        info = tarfile.TarInfo("hardlinked.txt")
        info.type = tarfile.LNKTYPE
        info.linkname = "task/prompt.txt"
        archive.addfile(info)
    with pytest.raises(ValueError, match="must not contain links"):
        install_task_package(
            root,
            package_name="tar-hardlink",
            filename="tar-hardlink.tar",
            content=hardlink_buffer.getvalue(),
        )


def test_task_package_rejects_malformed_archives_and_case_collisions(
    tmp_path: Path,
) -> None:
    root = tmp_path / "packages"
    with pytest.raises(ValueError, match="malformed or unsupported"):
        install_task_package(
            root,
            package_name="malformed",
            filename="malformed.zip",
            content=b"not a zip archive",
        )

    collision = _zip_bytes([("Task.txt", b"a"), ("task.txt", b"b")])
    with pytest.raises(ValueError, match="duplicate paths"):
        install_task_package(
            root,
            package_name="collision",
            filename="collision.zip",
            content=collision,
        )

    for package_name in ("CON", "task.", "../task"):
        with pytest.raises(ValueError, match="invalid task package name"):
            install_task_package(
                root,
                package_name=package_name,
                filename="valid.zip",
                content=_zip_bytes([("task.txt", b"ok")]),
            )
    with pytest.raises(ValueError, match="non-portable path"):
        install_task_package(
            root,
            package_name="reserved-path",
            filename="reserved.zip",
            content=_zip_bytes([("nested/CON.txt", b"not portable")]),
        )
    for entries in (
        [("node", b"file"), ("node/child.txt", b"child")],
        [("node/child.txt", b"child"), ("node", b"file")],
    ):
        with pytest.raises(ValueError, match="conflicting paths"):
            install_task_package(
                root,
                package_name="conflict",
                filename="conflict.zip",
                content=_zip_bytes(entries),
            )


def test_task_package_enforces_configured_archive_and_entry_limits(
    tmp_path: Path,
    monkeypatch,
) -> None:
    root = tmp_path / "packages"
    monkeypatch.setattr(package_installer, "MAX_ARCHIVE_BYTES", 1024 * 1024)
    with pytest.raises(ValueError, match="exceeds 1 MiB"):
        install_task_package(
            root,
            package_name="too-large",
            filename="too-large.zip",
            content=b"x" * (1024 * 1024 + 1),
        )

    monkeypatch.setattr(package_installer, "MAX_FILES", 1)
    with pytest.raises(ValueError, match="more than 1 entries"):
        install_task_package(
            root,
            package_name="too-many",
            filename="too-many.zip",
            content=_zip_bytes([("one.txt", b"1"), ("two.txt", b"2")]),
        )
