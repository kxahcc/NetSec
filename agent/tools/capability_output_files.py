"""Bounded, discoverable output files for workspace-scoped capabilities."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
import zipfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


OUTPUT_ROOT = "artifacts"


def _path_token(value: str, *, fallback: str, maximum: int = 64) -> str:
    raw = "".join(
        character if character.isascii() and character.isalnum() else "-"
        for character in str(value or "").casefold()
    )
    token = re.sub(r"-+", "-", raw).strip("-")
    return token[:maximum].rstrip("-") or fallback


def capability_output_path(
    workspace: Path,
    capability_id: str,
    arguments: Mapping[str, Any],
    *,
    suffix: str,
    label: str = "",
) -> Path:
    """Return a stable semantic output path inside the task workspace."""

    workspace_root = workspace.resolve()
    capability_parts = [
        _path_token(part, fallback="")
        for part in str(capability_id or "").split(".")
        if _path_token(part, fallback="")
    ]
    domain = capability_parts[0] if capability_parts else "other"
    capability_name = (
        "-".join(capability_parts[1:])
        if len(capability_parts) > 1
        else domain
    )
    capability_name = _path_token(capability_name, fallback=domain)
    semantic_name = _path_token(
        label
        or (capability_parts[-1] if capability_parts else "")
        or capability_name,
        fallback="output",
    )
    root = workspace_root
    for part in (OUTPUT_ROOT, domain, capability_name):
        candidate = root / part
        if candidate.is_symlink():
            raise RuntimeError("capability output directory cannot be a symlink")
        candidate.mkdir(exist_ok=True)
        if not candidate.resolve().is_relative_to(workspace_root):
            raise RuntimeError("capability output directory escaped the task workspace")
        root = candidate
    encoded = json.dumps(
        arguments,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()[:12]
    normalized_suffix = suffix if suffix.startswith(".") else f".{suffix}"
    return root / f"{semantic_name}-{digest}{normalized_suffix}"


def write_text_output(
    destination: Path,
    text: str,
    *,
    maximum_bytes: int,
) -> tuple[str, int, bool]:
    """Atomically write bounded UTF-8 text and report hash/size/truncation."""

    raw = text.encode("utf-8", errors="replace")
    truncated = len(raw) > maximum_bytes
    bounded = raw[:maximum_bytes]
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise RuntimeError("capability output file cannot be a symlink")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_bytes(bounded)
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return hashlib.sha256(bounded).hexdigest(), len(bounded), truncated


def write_bounded_zip(
    destination: Path,
    entries: Sequence[tuple[Path, str]],
    *,
    manifest: Mapping[str, Any],
    maximum_bytes: int,
    maximum_files: int,
) -> dict[str, Any]:
    """Atomically zip bounded regular files plus a JSON manifest."""

    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        raise RuntimeError("capability output file cannot be a symlink")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    written: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    total = 0
    try:
        with zipfile.ZipFile(
            temporary,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
            allowZip64=False,
        ) as archive:
            for source, archive_name in entries:
                clean_name = archive_name.replace("\\", "/").lstrip("/")
                if not clean_name or ".." in Path(clean_name).parts:
                    skipped.append({"name": str(archive_name)[:500], "reason": "invalid_name"})
                    continue
                if len(written) >= maximum_files:
                    skipped.append({"name": clean_name[:500], "reason": "file_limit"})
                    continue
                try:
                    if source.is_symlink() or not source.is_file():
                        skipped.append({"name": clean_name[:500], "reason": "not_regular_file"})
                        continue
                    size = source.stat().st_size
                except OSError as exc:
                    skipped.append(
                        {
                            "name": clean_name[:500],
                            "reason": f"{type(exc).__name__}: {exc}"[:500],
                        }
                    )
                    continue
                if total + size > maximum_bytes:
                    skipped.append({"name": clean_name[:500], "reason": "size_limit"})
                    continue
                try:
                    archive.write(source, arcname=clean_name)
                except OSError as exc:
                    skipped.append(
                        {
                            "name": clean_name[:500],
                            "reason": f"{type(exc).__name__}: {exc}"[:500],
                        }
                    )
                    continue
                total += size
                written.append({"name": clean_name[:500], "size": size})
            archive.writestr(
                "manifest.json",
                json.dumps(
                    {
                        **dict(manifest),
                        "files": written,
                        "skipped": skipped[:256],
                        "file_count": len(written),
                        "uncompressed_bytes": total,
                        "maximum_files": maximum_files,
                        "maximum_bytes": maximum_bytes,
                        "truncated": bool(skipped),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                    indent=2,
                ),
            )
        os.replace(temporary, destination)
        digest = hashlib.sha256()
        byte_count = 0
        with destination.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
                byte_count += len(chunk)
    finally:
        if temporary.exists():
            temporary.unlink()
    return {
        "sha256": digest.hexdigest(),
        "bytes": byte_count,
        "file_count": len(written),
        "uncompressed_bytes": total,
        "skipped_count": len(skipped),
        "truncated": bool(skipped),
    }


__all__ = [
    "OUTPUT_ROOT",
    "capability_output_path",
    "write_bounded_zip",
    "write_text_output",
]
