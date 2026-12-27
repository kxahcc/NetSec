#!/usr/bin/env python3
"""Safely prune generated development/test temp files without touching runtime truth."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import shutil
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]

# Only known NETSec development-transfer and throwaway test artifacts are eligible.
# Active production files (netsec-control.log/pid), runtime state, audit output,
# skills/ and knowledge/ are deliberately never matched.
SYSTEM_TEMP_PATTERNS = (
    "netsec-*.bundle",
    "runtime-v3-*.bundle",
    "kali-*.bundle",
    "v4*.bundle",
    "r4-*.bundle",
    "*-sync.bundle",
    "netsec-*.patch",
    "runtime-v3-*.patch",
    "r4-*.patch",
    "r206-*.out",
    "r208-*.out",
    "seed-r4-browser.py",
    "run-r4-browser.py",
    "netsec-runtime-v3.pre-v41.sqlite3",
    "netsec-sync.git",
    "netsec-r4-closure",
    "netsec-r4-browser*",
    "pytest-v3-*",
    "netsec-ffuf-wordlist-*",
    "netsec-r3-pytest",
    "netsec-app-index.html",
    "netsec-v4*-browser*",
    "netsec-sandbox-build-*",
    "r4-accept.bin",
    "r4-source.zip",
)
RUNTIME_GENERATED_PATTERNS = (
    "gates",
    "tmp",
    "diagnostics",
    "ui-audit",
    "ui-audit-*",
)


def _newest_mtime(path: Path) -> float:
    """Return the newest mtime in a tree so active directories are not removed."""

    if path.is_symlink():
        return 0.0
    newest = path.lstat().st_mtime
    if path.is_dir():
        for child in path.rglob("*"):
            if child.is_symlink():
                continue
            try:
                newest = max(newest, child.lstat().st_mtime)
            except OSError:
                continue
    return newest


def _tree_bytes(path: Path) -> int:
    if path.is_symlink() or not path.exists():
        return 0
    if path.is_file():
        try:
            return path.stat().st_size
        except OSError:
            return 0
    total = 0
    for child in path.rglob("*"):
        if child.is_symlink() or not child.is_file():
            continue
        try:
            total += child.stat().st_size
        except OSError:
            continue
    return total


def _remove_readonly(func: Any, path: str, _exc: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        raise


def _remove_tree(path: Path) -> None:
    try:
        shutil.rmtree(path, onexc=_remove_readonly)
    except TypeError:  # Python < 3.12 compatibility
        shutil.rmtree(path, onerror=_remove_readonly)


def _remove_file(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except PermissionError:
        os.chmod(path, stat.S_IWRITE)
        path.unlink(missing_ok=True)


def _matches(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def _is_old(path: Path, cutoff: datetime) -> bool:
    newest = datetime.fromtimestamp(_newest_mtime(path), tz=timezone.utc)
    return newest < cutoff


def _add_candidate(
    entries: list[dict[str, Any]],
    *,
    path: Path,
    kind: str,
    cutoff: datetime,
    protect: set[Path],
) -> None:
    try:
        resolved = path.resolve()
    except OSError:
        return
    if resolved in protect or path.is_symlink() or not path.exists():
        return
    if not _is_old(path, cutoff):
        return
    entries.append(
        {
            "kind": kind,
            "path": str(path),
            "bytes": _tree_bytes(path),
        }
    )


def cleanup_temp(
    *,
    root: str | Path = ROOT,
    system_temp: str | Path | None = None,
    older_than_hours: float = 24.0,
    dry_run: bool = True,
    runtime_generated: bool = False,
    scan_system_temp: bool = True,
) -> dict[str, Any]:
    root_path = Path(root).resolve()
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(0.0, float(older_than_hours)))
    entries: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    protected: list[dict[str, str]] = []

    # Repository-owned generated directories. Never touch output/, runtime/, skills/ or knowledge/.
    protect = {(root_path / "output").resolve(), (root_path / "runtime").resolve(), (root_path / "skills").resolve(), (root_path / "knowledge").resolve()}
    for candidate in root_path.glob(".pytest-tmp*"):
        if not candidate.is_dir():
            continue
        _add_candidate(entries, path=candidate, kind="repo_pytest_tmp", cutoff=cutoff, protect=protect)

    for temp_dir in (root_path / ".tmp", root_path / "output" / "tmp"):
        if not temp_dir.is_dir() or temp_dir.is_symlink():
            continue
        for child in temp_dir.iterdir():
            _add_candidate(entries, path=child, kind="repo_tmp_child", cutoff=cutoff, protect=protect)

    if runtime_generated:
        runtime_dir = root_path / "runtime"
        if runtime_dir.is_dir() and not runtime_dir.is_symlink():
            for child in runtime_dir.iterdir():
                if not child.is_dir() or child.is_symlink():
                    continue
                if _matches(child.name, RUNTIME_GENERATED_PATTERNS):
                    _add_candidate(
                        entries,
                        path=child,
                        kind="runtime_generated",
                        cutoff=cutoff,
                        protect=protect,
                    )

    # Bounded system-temp cleanup for NETSec-owned throwaway files/directories only.
    temp_path: Path | None = None
    if scan_system_temp:
        if system_temp is not None:
            temp_path = Path(system_temp).resolve()
        else:
            candidate = Path(tempfile.gettempdir()).resolve()
            if candidate.exists():
                temp_path = candidate
    if temp_path is not None and temp_path.is_dir():
        for child in temp_path.iterdir():
            if _matches(child.name, SYSTEM_TEMP_PATTERNS):
                _add_candidate(entries, path=child, kind="system_temp", cutoff=cutoff, protect=protect)

    freed_bytes = 0
    for entry in entries:
        path = Path(entry["path"])
        if dry_run:
            freed_bytes += int(entry["bytes"])
            continue
        try:
            if path.is_dir() and not path.is_symlink():
                _remove_tree(path)
            else:
                _remove_file(path)
            freed_bytes += int(entry["bytes"])
        except OSError as exc:
            if path.exists() and _tree_bytes(path) == 0:
                # A zero-byte ACL-locked leftover cannot fill the disk; keep it visible
                # without turning every scheduled cleanup into a false hard failure.
                protected.append({"path": str(path), "reason": str(exc)})
            else:
                errors.append({"path": str(path), "error": str(exc)})

    free_bytes = shutil.disk_usage(root_path).free if root_path.exists() else 0
    return {
        "schema_version": "netsec.dev_tmp_cleanup/1",
        "dry_run": dry_run,
        "cutoff": cutoff.isoformat(),
        "root": str(root_path),
        "system_temp": str(temp_path) if temp_path is not None else "",
        "entries": entries,
        "freed_bytes": freed_bytes,
        "remaining_free_bytes": free_bytes,
        "protected": protected,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT), help="Repository root")
    parser.add_argument("--system-temp", default=None, help="Override system temp root for inspection/tests")
    parser.add_argument("--older-than-hours", type=float, default=24.0, help="Only remove entries older than this age")
    parser.add_argument("--apply", action="store_true", help="Delete candidates; default is dry-run")
    parser.add_argument("--no-system-temp", action="store_true", help="Only clean repository-local generated temp files")
    parser.add_argument(
        "--runtime-generated",
        action="store_true",
        help="Also prune explicitly disposable runtime/{gates,tmp,diagnostics,ui-audit*} while preserving config, secrets and state",
    )
    args = parser.parse_args(argv)
    result = cleanup_temp(
        root=args.root,
        system_temp=None if args.no_system_temp else (args.system_temp or Path(tempfile.gettempdir())),
        older_than_hours=args.older_than_hours,
        dry_run=not args.apply,
        runtime_generated=args.runtime_generated,
        scan_system_temp=not args.no_system_temp,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not result["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
