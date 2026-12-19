from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tarfile
import tempfile
import threading
import unicodedata
import zipfile
from collections.abc import Mapping
from pathlib import Path, PurePosixPath


MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_FILES = 4096
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
_WINDOWS_RESERVED_NAMES = {
    "AUX",
    "CON",
    "NUL",
    "PRN",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
_NON_PORTABLE_NAME_CHARS = frozenset('<>:"|?*')
_ROOT_LOCKS: dict[str, threading.Lock] = {}
_ROOT_LOCKS_GUARD = threading.Lock()


def _root_lock(root: Path) -> threading.Lock:
    key = str(root.resolve())
    with _ROOT_LOCKS_GUARD:
        lock = _ROOT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _ROOT_LOCKS[key] = lock
        return lock


def _member_path(name: str) -> PurePosixPath | None:
    normalized = unicodedata.normalize("NFC", str(name).replace("\\", "/"))
    if not normalized or normalized.startswith("/"):
        raise ValueError("task package archive contains an absolute path")
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if not parts:
        return None
    if any(part == ".." or ":" in part for part in parts):
        raise ValueError("task package archive contains a path escape")
    for part in parts:
        if any(character in _NON_PORTABLE_NAME_CHARS or ord(character) < 32 for character in part):
            raise ValueError("task package archive contains a non-portable path")
        if part.endswith((" ", ".")) or part.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise ValueError("task package archive contains a non-portable path")
    return PurePosixPath(*parts)


def _validated_package_name(value: str) -> str:
    name = str(value or "").strip()
    if (
        not _PACKAGE_NAME.fullmatch(name)
        or ".." in name
        or name.endswith(".")
        or name.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES
    ):
        raise ValueError("invalid task package name")
    return name


def _destination(staging: Path, relative: PurePosixPath) -> Path:
    destination = (staging / Path(*relative.parts)).resolve()
    try:
        destination.relative_to(staging.resolve())
    except ValueError as exc:
        raise ValueError("task package archive contains a path escape") from exc
    return destination


def _write_bounded(source, destination: Path, state: dict[str, int]) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            state["bytes"] += len(chunk)
            if state["bytes"] > MAX_EXTRACTED_BYTES:
                limit_mib = MAX_EXTRACTED_BYTES // (1024 * 1024)
                raise ValueError(
                    f"task package extracted content exceeds {limit_mib} MiB"
                )
            output.write(chunk)
    state["files"] += 1


def _count_entry(state: dict[str, int]) -> None:
    state["entries"] += 1
    if state["entries"] > MAX_FILES:
        raise ValueError(
            f"task package contains more than {MAX_FILES} entries"
        )


def _claim_entry(
    relative: PurePosixPath,
    *,
    directory: bool,
    seen: dict[str, bool],
) -> None:
    key = relative.as_posix().casefold()
    if key in seen:
        raise ValueError("task package archive contains duplicate paths")
    for parent in relative.parents:
        if parent == PurePosixPath("."):
            continue
        parent_key = parent.as_posix().casefold()
        if parent_key in seen and not seen[parent_key]:
            raise ValueError("task package archive contains conflicting paths")
    if not directory and any(existing.startswith(f"{key}/") for existing in seen):
        raise ValueError("task package archive contains conflicting paths")
    seen[key] = directory


def _extract_zip(
    path: Path,
    staging: Path,
    *,
    state: dict[str, int],
    seen: dict[str, bool],
) -> None:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            relative = _member_path(info.filename)
            if relative is None:
                continue
            _count_entry(state)
            unix_mode = (int(info.external_attr) >> 16) & 0xFFFF
            file_type = stat.S_IFMT(unix_mode)
            if file_type == stat.S_IFLNK:
                raise ValueError("task package archive must not contain symbolic links")
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError("task package archive contains a special file")
            is_directory = info.is_dir() or file_type == stat.S_IFDIR
            _claim_entry(relative, directory=is_directory, seen=seen)
            destination = _destination(staging, relative)
            if is_directory:
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if info.flag_bits & 0x1:
                raise ValueError("encrypted task package archives are not supported")
            if int(info.file_size) > MAX_EXTRACTED_BYTES:
                raise ValueError("task package archive member is too large")
            with archive.open(info, "r") as source:
                _write_bounded(source, destination, state)


def _extract_tar(
    path: Path,
    staging: Path,
    *,
    state: dict[str, int],
    seen: dict[str, bool],
) -> None:
    mode = "r:gz" if path.name.endswith((".tar.gz", ".tgz")) else "r:"
    with tarfile.open(path, mode) as archive:
        for member in archive.getmembers():
            relative = _member_path(member.name)
            if relative is None:
                continue
            _count_entry(state)
            if member.issym() or member.islnk():
                raise ValueError("task package archive must not contain links")
            if not (member.isdir() or member.isfile()):
                raise ValueError("task package archive contains a special file")
            _claim_entry(relative, directory=member.isdir(), seen=seen)
            destination = _destination(staging, relative)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if int(member.size) > MAX_EXTRACTED_BYTES:
                raise ValueError("task package archive member is too large")
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("task package archive member is unreadable")
            with source:
                _write_bounded(source, destination, state)


def install_task_package(
    package_root: str | Path,
    *,
    package_name: str,
    filename: str,
    content: bytes,
) -> Mapping[str, object]:
    name = _validated_package_name(package_name)
    payload = bytes(content)
    if not payload:
        raise ValueError("task package archive is empty")
    if len(payload) > MAX_ARCHIVE_BYTES:
        limit_mib = MAX_ARCHIVE_BYTES // (1024 * 1024)
        raise ValueError(f"task package archive exceeds {limit_mib} MiB")
    suffix = Path(str(filename or "")).name.casefold()
    if not suffix.endswith((".zip", ".tar", ".tar.gz", ".tgz")):
        raise ValueError("task package must be .zip, .tar, .tar.gz or .tgz")
    root = Path(package_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    with _root_lock(root):
        destination = root / name
        if destination.exists():
            raise FileExistsError(f"task package already exists: {name}")
        temporary = Path(tempfile.mkdtemp(prefix=f".{name}-", dir=root))
        staging = temporary / "package"
        staging.mkdir()
        state = {"bytes": 0, "files": 0, "entries": 0}
        seen: dict[str, bool] = {}
        try:
            archive_path = temporary / Path(suffix).name
            archive_path.write_bytes(payload)
            try:
                if suffix.endswith(".zip"):
                    _extract_zip(
                        archive_path,
                        staging,
                        state=state,
                        seen=seen,
                    )
                else:
                    _extract_tar(
                        archive_path,
                        staging,
                        state=state,
                        seen=seen,
                    )
            except (zipfile.BadZipFile, tarfile.TarError, NotImplementedError) as exc:
                raise ValueError("task package archive is malformed or unsupported") from exc
            if state["files"] == 0:
                raise ValueError("task package archive contains no files")
            if destination.exists():
                raise FileExistsError(f"task package already exists: {name}")
            os.replace(staging, destination)
        finally:
            shutil.rmtree(temporary, ignore_errors=True)
    return {
        "package_name": name,
        "filename": Path(str(filename)).name,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "archive_bytes": len(payload),
        "file_count": state["files"],
        "extracted_bytes": state["bytes"],
    }
