"""Bounded inert task-package installation for Runtime V3."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import threading
from collections.abc import Mapping
from pathlib import Path

from .runtime_v3_archive import extract_safe_archive


MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_FILES = 4096
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
_WINDOWS_RESERVED_NAMES = {
    "AUX", "CON", "NUL", "PRN",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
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
        try:
            archive_path = temporary / Path(suffix).name
            archive_path.write_bytes(payload)
            state = extract_safe_archive(
                archive_path,
                staging,
                label="task package",
                max_extracted_bytes=MAX_EXTRACTED_BYTES,
                max_files=MAX_FILES,
            )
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


__all__ = [
    "MAX_ARCHIVE_BYTES",
    "MAX_EXTRACTED_BYTES",
    "MAX_FILES",
    "install_task_package",
]
