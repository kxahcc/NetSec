"""Validated inert task manifests bound to reusable Runtime V3 adapter profiles."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import TaskAdapterSpec, TaskManifestSpec


TASK_MANIFEST_FILENAME = "netsec-task-manifest.json"
INSTALLED_MANIFEST_DIRECTORY = ".task-manifests"
TASK_ADAPTER_PREFIX = "task-package:"
MAX_TASK_MANIFEST_BYTES = 65_536
INSTALLED_MANIFEST_SCHEMA_VERSION = "netsec.runtime_v3_installed_task_manifest/1"


def task_adapter_id(package_name: str) -> str:
    return f"{TASK_ADAPTER_PREFIX}{package_name}"


def task_package_from_adapter_id(adapter_id: str) -> str:
    value = str(adapter_id or "")
    return value[len(TASK_ADAPTER_PREFIX) :] if value.startswith(TASK_ADAPTER_PREFIX) else ""


def is_task_manifest_adapter(adapter_id: str) -> bool:
    return str(adapter_id or "").startswith(TASK_ADAPTER_PREFIX)


def read_embedded_task_manifest(package_directory: Path) -> TaskManifestSpec | None:
    """Read and validate the optional inert manifest at a package root."""

    path = package_directory / TASK_MANIFEST_FILENAME
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError("task manifest must be a regular file")
    if path.stat().st_size > MAX_TASK_MANIFEST_BYTES:
        raise ValueError("task manifest exceeds 64 KiB")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"task manifest is not valid JSON: {exc}") from exc
    return TaskManifestSpec.model_validate(payload)


def _manifest_path(package_root: Path, package_name: str) -> Path:
    directory = package_root / INSTALLED_MANIFEST_DIRECTORY
    return directory / f"{package_name}.json"


def write_installed_task_manifest(
    package_root: Path,
    *,
    project_id: str,
    package_name: str,
    manifest: TaskManifestSpec,
) -> Path:
    """Persist normalized task metadata outside the package's workspace files."""

    target = _manifest_path(package_root, package_name)
    target.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "schema_version": INSTALLED_MANIFEST_SCHEMA_VERSION,
        "project_id": str(project_id or ""),
        "package_name": package_name,
        "adapter_id": task_adapter_id(package_name),
        "installed_at": datetime.now(timezone.utc).isoformat(),
        "manifest": manifest.model_dump(mode="json"),
    }
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{package_name}.",
        suffix=".json",
        dir=target.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return target


def remove_installed_task_manifest(package_root: Path, package_name: str) -> None:
    try:
        _manifest_path(package_root, package_name).unlink(missing_ok=True)
    except OSError:
        pass


@dataclass(frozen=True)
class InstalledTaskManifestRecord:
    package_name: str
    source_project_id: str
    manifest: TaskManifestSpec | None = None
    error: str = ""

    @property
    def installed_adapter_id(self) -> str:
        return task_adapter_id(self.package_name)


class TaskManifestRepository:
    """Read installed task manifests; records are ordinary inert JSON data."""

    def __init__(self, package_root: str | Path | None) -> None:
        value = str(package_root or "").strip()
        self.package_root = Path(value).resolve() if value else None

    def list_records(self) -> tuple[InstalledTaskManifestRecord, ...]:
        if self.package_root is None:
            return ()
        directory = self.package_root / INSTALLED_MANIFEST_DIRECTORY
        if not directory.is_dir() or directory.is_symlink():
            return ()
        records: list[InstalledTaskManifestRecord] = []
        for path in sorted(directory.glob("*.json")):
            package_name = path.stem
            try:
                if path.is_symlink() or not path.is_file():
                    raise ValueError("installed task manifest must be a regular file")
                if path.stat().st_size > MAX_TASK_MANIFEST_BYTES * 2:
                    raise ValueError("installed task manifest exceeds the size limit")
                payload = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("installed task manifest record must be an object")
                if payload.get("schema_version") != INSTALLED_MANIFEST_SCHEMA_VERSION:
                    raise ValueError("unsupported installed task manifest schema")
                if str(payload.get("package_name") or "") != package_name:
                    raise ValueError("installed task manifest package identity mismatch")
                manifest = TaskManifestSpec.model_validate(payload.get("manifest") or {})
                records.append(
                    InstalledTaskManifestRecord(
                        package_name=package_name,
                        source_project_id=str(payload.get("project_id") or ""),
                        manifest=manifest,
                    )
                )
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                records.append(
                    InstalledTaskManifestRecord(
                        package_name=package_name,
                        source_project_id="",
                        error=f"{type(exc).__name__}: {exc}",
                    )
                )
        return tuple(records)

    def get(self, adapter_id: str) -> InstalledTaskManifestRecord | None:
        package_name = task_package_from_adapter_id(adapter_id)
        if not package_name:
            return None
        for record in self.list_records():
            if record.package_name == package_name:
                return record
        return None


def effective_adapter_for_manifest(
    registry: Any,
    manifest: TaskManifestSpec,
) -> TaskAdapterSpec:
    profile = registry.spec(manifest.adapter_id)
    return profile.bind_task_manifest(manifest)


__all__ = [
    "INSTALLED_MANIFEST_DIRECTORY",
    "InstalledTaskManifestRecord",
    "MAX_TASK_MANIFEST_BYTES",
    "TASK_ADAPTER_PREFIX",
    "TASK_MANIFEST_FILENAME",
    "TaskManifestRepository",
    "effective_adapter_for_manifest",
    "is_task_manifest_adapter",
    "read_embedded_task_manifest",
    "remove_installed_task_manifest",
    "task_adapter_id",
    "task_package_from_adapter_id",
    "write_installed_task_manifest",
]
