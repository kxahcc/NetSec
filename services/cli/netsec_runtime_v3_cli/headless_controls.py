"""Durable file controls for a headless Runtime V3 challenge."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

from .headless_providers import spec_safe


def _resolve(base: Path, value: str) -> Path:
    path = Path(value).expanduser()
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def _control_directory(challenge: Any) -> Path:
    config = challenge.config
    database_path = _resolve(challenge.base_dir, config.paths.database)
    return database_path.parent / ".netsec-runtime-v3-control" / spec_safe(
        config.run_id
    )


def control_file(
    challenge: Any,
    operation: Literal["pause", "cancel"],
) -> Path:
    return _control_directory(challenge) / operation


def request_control(
    challenge: Any,
    operation: Literal["pause", "cancel"],
) -> Path:
    path = control_file(challenge, operation)
    _atomic_write(path, f"{operation}_requested\n")
    return path


def clear_control(
    challenge: Any,
    operation: Literal["pause", "cancel"],
) -> bool:
    path = control_file(challenge, operation)
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    return True


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


__all__ = ["_atomic_write", "clear_control", "control_file", "request_control"]
