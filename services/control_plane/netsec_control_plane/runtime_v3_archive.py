"""Bounded, path-safe extraction shared by task packages and project inputs."""

from __future__ import annotations

import stat
import tarfile
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any


_WINDOWS_RESERVED_NAMES = {
    "AUX",
    "CON",
    "NUL",
    "PRN",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
_NON_PORTABLE_NAME_CHARS = frozenset('<>:"|?*')


def _member_path(name: str, *, label: str) -> PurePosixPath | None:
    normalized = unicodedata.normalize("NFC", str(name).replace("\\", "/"))
    if not normalized or normalized.startswith("/"):
        raise ValueError(f"{label} archive contains an absolute path")
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if not parts:
        return None
    if any(part == ".." or ":" in part for part in parts):
        raise ValueError(f"{label} archive contains a path escape")
    for part in parts:
        if any(character in _NON_PORTABLE_NAME_CHARS or ord(character) < 32 for character in part):
            raise ValueError(f"{label} archive contains a non-portable path")
        if part.endswith((" ", ".")) or part.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise ValueError(f"{label} archive contains a non-portable path")
    return PurePosixPath(*parts)


def _destination(staging: Path, relative: PurePosixPath, *, label: str) -> Path:
    destination = (staging / Path(*relative.parts)).resolve()
    try:
        destination.relative_to(staging.resolve())
    except ValueError as exc:
        raise ValueError(f"{label} archive contains a path escape") from exc
    return destination


def _write_bounded(
    source: Any,
    destination: Path,
    state: dict[str, int],
    *,
    label: str,
    max_extracted_bytes: int,
    archive_mode: int | None = None,
) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output:
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            state["bytes"] += len(chunk)
            if state["bytes"] > max_extracted_bytes:
                limit_mib = max_extracted_bytes // (1024 * 1024)
                raise ValueError(
                    f"{label} extracted content exceeds {limit_mib} MiB"
                )
            output.write(chunk)
    if archive_mode is not None:
        # Preserve only the portable file/executable distinction from the
        # archive. Setuid, group-write and other host-sensitive bits are never
        # copied into a Run workspace.
        destination.chmod(0o755 if archive_mode & 0o111 else 0o644)
    state["files"] += 1


def _count_entry(state: dict[str, int], *, label: str, max_files: int) -> None:
    state["entries"] += 1
    if state["entries"] > max_files:
        raise ValueError(f"{label} contains more than {max_files} entries")


def _claim_entry(
    relative: PurePosixPath,
    *,
    directory: bool,
    seen: dict[str, bool],
    label: str,
) -> None:
    key = relative.as_posix().casefold()
    if key in seen:
        raise ValueError(f"{label} archive contains duplicate paths")
    for parent in relative.parents:
        if parent == PurePosixPath("."):
            continue
        parent_key = parent.as_posix().casefold()
        if parent_key in seen and not seen[parent_key]:
            raise ValueError(f"{label} archive contains conflicting paths")
    if not directory and any(existing.startswith(f"{key}/") for existing in seen):
        raise ValueError(f"{label} archive contains conflicting paths")
    seen[key] = directory


def _extract_zip(
    path: Path,
    staging: Path,
    *,
    state: dict[str, int],
    seen: dict[str, bool],
    label: str,
    max_extracted_bytes: int,
    max_files: int,
) -> None:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            relative = _member_path(info.filename, label=label)
            if relative is None:
                continue
            _count_entry(state, label=label, max_files=max_files)
            unix_mode = (int(info.external_attr) >> 16) & 0xFFFF
            file_type = stat.S_IFMT(unix_mode)
            if file_type == stat.S_IFLNK:
                raise ValueError(f"{label} archive must not contain symbolic links")
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError(f"{label} archive contains a special file")
            is_directory = info.is_dir() or file_type == stat.S_IFDIR
            _claim_entry(relative, directory=is_directory, seen=seen, label=label)
            destination = _destination(staging, relative, label=label)
            if is_directory:
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if info.flag_bits & 0x1:
                raise ValueError(f"encrypted {label} archives are not supported")
            if int(info.file_size) > max_extracted_bytes:
                raise ValueError(f"{label} archive member is too large")
            with archive.open(info, "r") as source:
                _write_bounded(
                    source,
                    destination,
                    state,
                    label=label,
                    max_extracted_bytes=max_extracted_bytes,
                    archive_mode=int(unix_mode) & 0o777,
                )


def _extract_tar(
    path: Path,
    staging: Path,
    *,
    state: dict[str, int],
    seen: dict[str, bool],
    label: str,
    max_extracted_bytes: int,
    max_files: int,
) -> None:
    mode = "r:gz" if path.name.endswith((".tar.gz", ".tgz")) else "r:"
    with tarfile.open(path, mode) as archive:
        for member in archive.getmembers():
            relative = _member_path(member.name, label=label)
            if relative is None:
                continue
            _count_entry(state, label=label, max_files=max_files)
            if member.issym() or member.islnk():
                raise ValueError(f"{label} archive must not contain links")
            if not (member.isdir() or member.isfile()):
                raise ValueError(f"{label} archive contains a special file")
            _claim_entry(relative, directory=member.isdir(), seen=seen, label=label)
            destination = _destination(staging, relative, label=label)
            if member.isdir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            if int(member.size) > max_extracted_bytes:
                raise ValueError(f"{label} archive member is too large")
            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"{label} archive member is unreadable")
            with source:
                _write_bounded(
                    source,
                    destination,
                    state,
                    label=label,
                    max_extracted_bytes=max_extracted_bytes,
                    archive_mode=int(member.mode),
                )


def extract_safe_archive(
    archive_path: Path,
    staging: Path,
    *,
    label: str,
    max_extracted_bytes: int,
    max_files: int,
) -> dict[str, int]:
    suffix = archive_path.name.casefold()
    state = {"bytes": 0, "files": 0, "entries": 0}
    seen: dict[str, bool] = {}
    try:
        if suffix.endswith(".zip"):
            _extract_zip(
                archive_path,
                staging,
                state=state,
                seen=seen,
                label=label,
                max_extracted_bytes=max_extracted_bytes,
                max_files=max_files,
            )
        elif suffix.endswith((".tar", ".tar.gz", ".tgz")):
            _extract_tar(
                archive_path,
                staging,
                state=state,
                seen=seen,
                label=label,
                max_extracted_bytes=max_extracted_bytes,
                max_files=max_files,
            )
        else:
            raise ValueError(
                f"{label} must be .zip, .tar, .tar.gz or .tgz"
            )
    except (zipfile.BadZipFile, tarfile.TarError, NotImplementedError) as exc:
        raise ValueError(f"{label} archive is malformed or unsupported") from exc
    if state["files"] == 0:
        raise ValueError(f"{label} archive contains no files")
    return state


__all__ = ["extract_safe_archive"]
