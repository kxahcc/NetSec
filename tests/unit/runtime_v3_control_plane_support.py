from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from netsec_control_plane import ServerSettings, create_app


def runtime_v3_settings(
    tmp_path: Path,
    **overrides: Any,
) -> ServerSettings:
    """Build hermetic Runtime V3 control-plane settings under ``tmp_path``."""

    values: dict[str, Any] = {
        "auth_secret_path": str(tmp_path / "secrets" / "auth-secret.key"),
        "auth_audit_path": str(tmp_path / "state" / "auth-audit.jsonl"),
        "model_config_path": str(tmp_path / "config" / "model-provider.json"),
        "model_secret_path": str(tmp_path / "secrets" / "model-provider.env"),
        "system_config_path": str(tmp_path / "config" / "system.json"),
        "system_secret_path": str(tmp_path / "secrets" / "system.env"),
        "runtime_v3_database_path": str(tmp_path / "runtime-v3.sqlite3"),
        "runtime_v3_memory_enabled": False,
        "runtime_v3_memory_path": str(tmp_path / "memory.sqlite3"),
        "runtime_v3_artifact_directory": str(tmp_path / "artifacts"),
        "runtime_v3_workspace_directory": str(tmp_path / "workspaces"),
        "runtime_v3_package_directory": str(tmp_path / "packages"),
        "runtime_v3_project_materials_directory": str(tmp_path / "project-materials"),
        "runtime_v3_auto_recover": False,
        "knowledge_inbox_path": str(tmp_path / "knowledge-inbox"),
        "knowledge_inbox_manifest_path": str(tmp_path / "state" / "knowledge-manifest.json"),
    }
    values.update(overrides)
    return ServerSettings(**values)


def runtime_v3_client(
    tmp_path: Path,
    *,
    settings: ServerSettings | None = None,
    **app_kwargs: Any,
) -> TestClient:
    active_settings = settings or runtime_v3_settings(tmp_path)
    return TestClient(create_app(settings=active_settings, **app_kwargs))
