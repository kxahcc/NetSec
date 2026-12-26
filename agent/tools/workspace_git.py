"""Bounded workspace Git capabilities for source and repair tasks.

These are ordinary model-selectable tools. They do not prescribe a source
analysis or repair workflow; the model decides when to clone, inspect history
or refresh a working copy.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
)

from agent.tools.capability_pack_support import workspace_path


_GIT_URL_SCP = re.compile(r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+$")
_GIT_REVISION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@^~-]{0,199}$")
_GIT_FILE_PATH = re.compile(r"^[^\\\x00]+$")
_MAX_LOG_LIMIT = 50


def _safe_git_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw or raw.startswith("-") or any(ord(ch) < 32 for ch in raw):
        raise ValueError("Git repository URL is invalid")
    if _GIT_URL_SCP.fullmatch(raw):
        return raw
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"https", "http", "ssh"}:
        raise ValueError("Git repository URL must use https, http or ssh")
    if parsed.username or parsed.password:
        raise ValueError("Git repository URL must not embed credentials")
    if not parsed.hostname:
        raise ValueError("Git repository URL requires a host")
    return raw


def _safe_revision(value: Any) -> str:
    raw = str(value or "HEAD").strip()
    if raw.startswith("-") or not _GIT_REVISION.fullmatch(raw):
        raise ValueError("Git revision is invalid")
    return raw


def _safe_file_path(value: Any) -> str:
    raw = str(value or "").strip().replace("\\", "/")
    if not raw:
        return "."
    if raw.startswith("-") or raw.startswith("/") or ".." in raw.split("/"):
        raise ValueError("Git file path must stay inside the repository")
    if not _GIT_FILE_PATH.fullmatch(raw):
        raise ValueError("Git file path is invalid")
    return raw


def _git_repository_root(path: Path, workspace: Path) -> Path | None:
    """Find a Git working tree at or above ``path`` inside ``workspace``."""

    workspace_root = workspace.resolve()
    candidate = path.resolve()
    try:
        candidate.relative_to(workspace_root)
    except ValueError:
        return None
    if candidate.is_file():
        candidate = candidate.parent
    for current in (candidate, *candidate.parents):
        if (current / ".git").exists():
            return current
        if current == workspace_root:
            break
    return None


def _descriptor(
    capability_id: str,
    description: str,
    *,
    input_schema: Mapping[str, Any],
    effect: EffectClass = EffectClass.READ_ONLY,
    risk: str = "low",
    metadata: Mapping[str, Any] | None = None,
) -> CapabilityDescriptor:
    return CapabilityDescriptor(
        capability_id=capability_id,
        domains=("git", "source", "workspace", "repair"),
        description=description,
        input_schema=dict(input_schema),
        scope_type="workspace",
        effect_class=effect,
        supports_cleanup=effect != EffectClass.READ_ONLY,
        risk=risk,
        provider_chain=(
            CapabilityProviderKind.CONTAINER_PROCESS,
            CapabilityProviderKind.NATIVE_PROCESS,
        ),
        metadata=dict(metadata or {}),
    )


def workspace_git_capabilities() -> tuple[CapabilityDescriptor, ...]:
    return (
        _descriptor(
            "workspace.git.status",
            "Show the working tree and branch status of a workspace Git repository.",
            input_schema={"path": {"type": "string", "required": False}},
        ),
        _descriptor(
            "workspace.git.log",
            "Show bounded recent commit history for a workspace Git repository.",
            input_schema={
                "path": {"type": "string", "required": False},
                "limit": {"type": "integer", "required": False, "minimum": 1, "maximum": _MAX_LOG_LIMIT},
            },
        ),
        _descriptor(
            "workspace.git.show",
            "Show one bounded commit or object summary from a workspace Git repository.",
            input_schema={
                "path": {"type": "string", "required": False},
                "revision": {"type": "string", "required": False},
            },
        ),
        _descriptor(
            "workspace.git.diff",
            "Show the current workspace diff, optionally limited to one repository file.",
            input_schema={
                "path": {"type": "string", "required": False},
                "file": {"type": "string", "required": False},
                "staged": {"type": "boolean", "required": False},
            },
        ),
        _descriptor(
            "workspace.git.clone",
            "Clone an authorized open-source Git repository into a bounded workspace directory.",
            effect=EffectClass.MUTATING,
            risk="medium",
            metadata={"requires_cleanup": False},
            input_schema={
                "repository_url": {"type": "string", "required": True},
                "destination": {"type": "string", "required": True},
                "depth": {"type": "integer", "required": False, "minimum": 1, "maximum": 10},
            },
        ),
        _descriptor(
            "workspace.git.pull",
            "Refresh an existing workspace Git working copy with a fast-forward-only pull.",
            effect=EffectClass.MUTATING,
            risk="medium",
            metadata={"requires_cleanup": False},
            input_schema={"path": {"type": "string", "required": False}},
        ),
    )


def build_workspace_git_handlers(
    workspace: Path,
    process_runner: Any | None,
    process_provider: CapabilityProviderKind | None,
) -> dict[str, dict[CapabilityProviderKind, Callable[..., Mapping[str, Any]]]]:
    if process_runner is None or process_provider is None:
        return {}

    remote_repository_check = getattr(
        process_runner,
        "workspace_git_repository",
        None,
    )
    remote_path_exists = getattr(
        process_runner,
        "workspace_path_exists",
        None,
    )

    def is_repository(path: Path) -> bool:
        if callable(remote_repository_check):
            return bool(remote_repository_check(path))
        return _git_repository_root(path, workspace) is not None

    def run_git(
        argv: Sequence[str],
        *,
        cwd: Path,
        kind: str,
    ) -> Mapping[str, Any]:
        result = process_runner.run(list(argv), cwd=str(cwd))
        return {
            "kind": kind,
            "status": "ok" if int(getattr(result, "exit_code", 1)) == 0 else "error",
            "summary": f"git {kind.split('.')[-1]} exited {getattr(result, 'exit_code', 1)}",
            "payload": {
                "argv": list(argv),
                "stdout": str(getattr(result, "stdout", "") or ""),
                "stderr": str(getattr(result, "stderr", "") or ""),
                "exit_code": int(getattr(result, "exit_code", 1)),
            },
        }

    def non_repository(kind: str, path: Path) -> Mapping[str, Any]:
        status = "ok" if kind == "workspace.git.status" else "error"
        exists = (
            bool(remote_path_exists(path))
            if callable(remote_path_exists)
            else path.exists()
        )
        return {
            "kind": kind,
            "status": status,
            "summary": (
                f"{path} is not a Git repository"
                if exists
                else f"{path} does not exist and is not a Git repository"
            ),
            "payload": {
                "is_git_repository": False,
                "exists": exists,
                "path": str(path),
            },
        }

    def repository(arguments: Mapping[str, Any]) -> Path:
        value = workspace_path(workspace, arguments.get("path") or ".", required=False)
        return value or workspace.resolve()

    def status(arguments: Mapping[str, Any], _task: Any, _provider: CapabilityProviderKind):
        cwd = repository(arguments)
        if not is_repository(cwd):
            return non_repository("workspace.git.status", cwd)
        return run_git(("git", "status", "--short", "--branch"), cwd=cwd, kind="workspace.git.status")

    def log(arguments: Mapping[str, Any], _task: Any, _provider: CapabilityProviderKind):
        limit = max(1, min(int(arguments.get("limit") or 10), _MAX_LOG_LIMIT))
        cwd = repository(arguments)
        if not is_repository(cwd):
            return non_repository("workspace.git.log", cwd)
        return run_git(("git", "log", f"-n{limit}", "--oneline", "--decorate"), cwd=cwd, kind="workspace.git.log")

    def show(arguments: Mapping[str, Any], _task: Any, _provider: CapabilityProviderKind):
        revision = _safe_revision(arguments.get("revision"))
        cwd = repository(arguments)
        if not is_repository(cwd):
            return non_repository("workspace.git.show", cwd)
        return run_git(("git", "show", "--stat", "--oneline", "--no-renames", revision), cwd=cwd, kind="workspace.git.show")

    def diff(arguments: Mapping[str, Any], _task: Any, _provider: CapabilityProviderKind):
        file_path = _safe_file_path(arguments.get("file"))
        argv = ["git", "diff"]
        if bool(arguments.get("staged")):
            argv.append("--cached")
        argv.extend(["--", file_path])
        cwd = repository(arguments)
        if not is_repository(cwd):
            return non_repository("workspace.git.diff", cwd)
        return run_git(tuple(argv), cwd=cwd, kind="workspace.git.diff")

    def clone(arguments: Mapping[str, Any], _task: Any, _provider: CapabilityProviderKind):
        repository_url = _safe_git_url(arguments.get("repository_url"))
        destination = workspace_path(workspace, arguments.get("destination"), required=True)
        assert destination is not None
        workspace_root = workspace.resolve()
        destination_exists = (
            bool(remote_path_exists(destination))
            if callable(remote_path_exists)
            else destination.exists()
        )
        if destination == workspace_root or destination_exists:
            raise ValueError("Git clone destination must be a new workspace directory")
        destination_relative = destination.relative_to(workspace_root).as_posix()
        depth = max(1, min(int(arguments.get("depth") or 1), 10))
        argv = [
            "git", "clone", "--depth", str(depth), "--no-tags", "--single-branch",
            "--no-recurse-submodules", "--", repository_url, destination_relative,
        ]
        return run_git(tuple(argv), cwd=workspace.resolve(), kind="workspace.git.clone")

    def pull(arguments: Mapping[str, Any], _task: Any, _provider: CapabilityProviderKind):
        cwd = repository(arguments)
        if not is_repository(cwd):
            return non_repository("workspace.git.pull", cwd)
        return run_git(("git", "pull", "--ff-only"), cwd=cwd, kind="workspace.git.pull")

    handlers = {
        "workspace.git.status": status,
        "workspace.git.log": log,
        "workspace.git.show": show,
        "workspace.git.diff": diff,
        "workspace.git.clone": clone,
        "workspace.git.pull": pull,
    }
    return {capability_id: {process_provider: handler} for capability_id, handler in handlers.items()}


__all__ = [
    "build_workspace_git_handlers",
    "workspace_git_capabilities",
]
