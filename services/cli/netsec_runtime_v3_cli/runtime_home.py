"""Typed durable-home layout shared by onboarding and serving commands."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from netsec_execution_service import ENVIRONMENT_PROFILES_SCHEMA_VERSION


RUNTIME_HOME_SCHEMA_VERSION = "netsec.runtime_v3_home/1"


def _discover_project_root() -> Path:
    explicit = os.environ.get("NETSEC_PROJECT_ROOT", "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve()
    candidates = [*Path(__file__).resolve().parents, Path.cwd().resolve()]
    for candidate in candidates:
        for parent in (candidate, *candidate.parents):
            if (parent / "configs" / "runtime-v3" / "environment-profiles.yaml").is_file():
                return parent
    return Path.cwd().resolve()


PROJECT_ROOT = _discover_project_root()


def _absolute_home(value: str | Path | None) -> Path:
    raw = value or os.environ.get("NETSEC_HOME") or PROJECT_ROOT / "runtime"
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    return path.resolve()


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.stem}.",
        suffix=".json",
        dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _atomic_yaml(path: Path, payload: dict[str, Any], *, exclusive: bool = False) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return False
    if exclusive and not path.exists():
        try:
            with path.open("x", encoding="utf-8") as stream:
                yaml.safe_dump(payload, stream, allow_unicode=True, sort_keys=False)
            return True
        except FileExistsError:
            return False
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.stem}.",
        suffix=".yaml",
        dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            yaml.safe_dump(payload, stream, allow_unicode=True, sort_keys=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


@dataclass(frozen=True)
class RuntimeHome:
    """Resolved durable directories for one Runtime V3 installation."""

    root: Path
    project_root: Path = PROJECT_ROOT

    @classmethod
    def discover(
        cls,
        value: str | Path | None = None,
        *,
        project_root: str | Path | None = None,
    ) -> RuntimeHome:
        project = Path(project_root or PROJECT_ROOT).resolve()
        return cls(root=_absolute_home(value), project_root=project)

    @property
    def repository_layout(self) -> bool:
        return self.root == (self.project_root / "runtime").resolve()

    @property
    def path_profile(self) -> str:
        return "repository" if self.repository_layout else "portable"

    @property
    def manifest_path(self) -> Path:
        return self.root / "netsec-home.json"

    @property
    def config_dir(self) -> Path:
        return self.root / "config"

    @property
    def secrets_dir(self) -> Path:
        return self.root / "secrets"

    @property
    def state_dir(self) -> Path:
        return self.root / "state"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def artifacts_dir(self) -> Path:
        return (
            self.project_root / "artifacts" / "runtime-v3"
            if self.repository_layout
            else self.root / "artifacts"
        )

    @property
    def workspaces_dir(self) -> Path:
        return (
            self.root / "runtime-v3-workspaces"
            if self.repository_layout
            else self.root / "workspaces"
        )

    @property
    def packages_dir(self) -> Path:
        return (
            self.root / "runtime-v3-packages"
            if self.repository_layout
            else self.root / "packages"
        )

    @property
    def materials_dir(self) -> Path:
        return (
            self.root / "runtime-v3-project-materials"
            if self.repository_layout
            else self.root / "materials"
        )

    @property
    def knowledge_inbox_dir(self) -> Path:
        return (
            self.project_root / "knowledge" / "inbox"
            if self.repository_layout
            else self.root / "knowledge" / "inbox"
        )

    @property
    def environment_profiles_path(self) -> Path:
        return self.config_dir / "environment-profiles.yaml"

    @property
    def external_tools_path(self) -> Path:
        return self.config_dir / "external-tools.yaml"

    @property
    def mcp_connectors_path(self) -> Path:
        return self.config_dir / "mcp-connectors.yaml"

    @property
    def system_config_path(self) -> Path:
        return self.config_dir / "system.json"

    @property
    def system_secret_path(self) -> Path:
        return self.secrets_dir / "system.env"

    @property
    def model_config_path(self) -> Path:
        return self.config_dir / "model-provider.json"

    @property
    def model_secret_path(self) -> Path:
        return self.secrets_dir / "model-provider.env"

    @property
    def mcp_secret_path(self) -> Path:
        return self.secrets_dir / "mcp-connectors.env"

    @property
    def auth_secret_path(self) -> Path:
        return self.secrets_dir / "auth-secret.key"

    @property
    def runtime_database_path(self) -> Path:
        return self.state_dir / "netsec-runtime-v3.sqlite3"

    @property
    def memory_database_path(self) -> Path:
        return self.state_dir / "netsec-runtime-v3-memory.sqlite3"

    @property
    def auth_audit_path(self) -> Path:
        return self.state_dir / "auth-audit.jsonl"

    @property
    def knowledge_manifest_path(self) -> Path:
        return self.state_dir / "knowledge-inbox-manifest.json"

    @property
    def control_plane_defaults_path(self) -> Path:
        return self.project_root / "configs" / "runtime-v3" / "control-plane.yaml"

    @property
    def adapter_config_path(self) -> Path:
        return self.config_dir / "adapters.yaml"

    def directories(self) -> dict[str, Path]:
        return {
            "root": self.root,
            "config": self.config_dir,
            "secrets": self.secrets_dir,
            "state": self.state_dir,
            "logs": self.logs_dir,
            "artifacts": self.artifacts_dir,
            "workspaces": self.workspaces_dir,
            "packages": self.packages_dir,
            "materials": self.materials_dir,
            "knowledge_inbox": self.knowledge_inbox_dir,
        }

    def ensure_layout(self) -> list[str]:
        created: list[str] = []
        for path in self.directories().values():
            if not path.exists():
                path.mkdir(parents=True, exist_ok=True)
                created.append(str(path))
        if os.name == "posix":
            try:
                self.secrets_dir.chmod(0o700)
            except OSError:
                pass
        return created

    def load_manifest(self) -> dict[str, Any] | None:
        if not self.manifest_path.exists():
            return None
        try:
            raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"runtime home manifest is unreadable: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("runtime home manifest must be an object")
        if raw.get("schema_version") != RUNTIME_HOME_SCHEMA_VERSION:
            raise ValueError(
                "unsupported runtime home manifest schema: "
                f"{raw.get('schema_version')!r}"
            )
        if str(raw.get("root") or "") != str(self.root):
            raise ValueError("runtime home manifest belongs to a different root")
        return raw

    def manifest_payload(self) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        existing = self.load_manifest() or {}
        return {
            "schema_version": RUNTIME_HOME_SCHEMA_VERSION,
            "layout_version": 1,
            "path_profile": self.path_profile,
            "root": str(self.root),
            "project_root": str(self.project_root),
            "created_at": str(existing.get("created_at") or now),
            "updated_at": now,
            "paths": {
                name: str(path)
                for name, path in sorted(self.directories().items())
                if name != "root"
            },
        }

    def initialize(self) -> dict[str, Any]:
        created_dirs = self.ensure_layout()
        created_files: list[str] = []
        if not self.environment_profiles_path.exists():
            if _atomic_yaml(
                self.environment_profiles_path,
                {
                    "schema_version": ENVIRONMENT_PROFILES_SCHEMA_VERSION,
                    "profiles": {},
                },
                exclusive=True,
            ):
                created_files.append(str(self.environment_profiles_path))
        manifest = self.load_manifest()
        if manifest is None:
            manifest = self.manifest_payload()
            _atomic_json(self.manifest_path, manifest)
            created_files.append(str(self.manifest_path))
        manifest = self.load_manifest() or manifest
        return {
            "schema_version": "netsec.runtime_v3_init/1",
            "home": str(self.root),
            "path_profile": self.path_profile,
            "created_directories": created_dirs,
            "created_files": created_files,
            "manifest_path": str(self.manifest_path),
            "environment_profiles_path": str(self.environment_profiles_path),
            "paths": {
                name: str(path)
                for name, path in sorted(self.directories().items())
            },
        }

    def environment_overrides(self) -> dict[str, str]:
        overrides = {
            "NETSEC_HOME": str(self.root),
            "NETSEC_RUNTIME_V3_ENVIRONMENT_OPERATOR_PROFILES": str(
                self.environment_profiles_path
            ),
            "NETSEC_RUNTIME_V3_EXTERNAL_TOOLS_CONFIG": str(self.external_tools_path),
            "NETSEC_MCP_SECRET_FILE": str(self.mcp_secret_path),
        }
        if self.adapter_config_path.exists():
            overrides["NETSEC_RUNTIME_V3_ADAPTER_CONFIG"] = str(
                self.adapter_config_path
            )
        return overrides

    def apply_environment(self) -> dict[str, str]:
        overrides = self.environment_overrides()
        os.environ.update(overrides)
        return overrides


__all__ = [
    "PROJECT_ROOT",
    "RUNTIME_HOME_SCHEMA_VERSION",
    "RuntimeHome",
]
