"""Publish a headless Run into the same Runtime V3 product store used by Web."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from netsec_runtime_v3_contracts import TaskSpec

from .headless_config import (
    LoadedHeadlessChallenge,
    PathConfig,
    PublicationConfig,
)
from .runtime_home import RuntimeHome


@dataclass(frozen=True)
class PublicationPaths:
    runtime_home: Path
    database_path: Path
    memory_database_path: Path
    artifact_store_dir: Path


@dataclass(frozen=True)
class HeadlessPublicationState:
    product_store: Any
    run_id: str
    project_id: str
    work_session_id: str
    work_session_version: int
    config_snapshot_id: str
    scope_snapshot_id: str
    source_kind: str
    title: str

    def link_run(self) -> None:
        from netsec_control_plane.runtime_v3_product_models import (
            WorkSessionRunLink,
            utc_now,
        )

        self.product_store.link_run(
            WorkSessionRunLink(
                work_session_id=self.work_session_id,
                run_id=self.run_id,
                project_id=self.project_id,
                source_kind=self.source_kind,
                work_session_version=self.work_session_version,
                config_snapshot_id=self.config_snapshot_id,
                created_at=utc_now(),
            )
        )


def apply_publication_config(
    config: Any,
    overrides: Mapping[str, Any] | None,
) -> Any:
    if not overrides:
        return config
    allowed = {
        "enabled",
        "runtime_home",
        "project_id",
        "project_title",
        "work_session_title",
    }
    updates = {
        key: value
        for key, value in overrides.items()
        if key in allowed and value is not None
    }
    if not updates:
        return config
    current = config.publication.model_dump()
    current.update(updates)
    publication = PublicationConfig.model_validate(current)
    if publication == config.publication:
        return config
    return config.model_copy(update={"publication": publication})


def with_publication_overrides(loaded: Any, overrides: Mapping[str, Any] | None) -> Any:
    config = apply_publication_config(loaded.config, overrides)
    if config == loaded.config:
        return loaded
    return loaded.__class__(
        config=config,
        base_dir=loaded.base_dir,
        secret_values=loaded.secret_values,
        source_path=loaded.source_path,
    )


def isolate_challenge_for_session(
    loaded: Any,
    session_dir: Path,
    overrides: Mapping[str, Any] | None,
) -> LoadedHeadlessChallenge:
    config = apply_publication_config(loaded.config, overrides)
    if config.publication.enabled:
        if config.publication.runtime_home.strip():
            resolved = resolve_publication_paths(config.publication, loaded.base_dir)
            assert resolved is not None
            config = config.model_copy(
                update={
                    "publication": config.publication.model_copy(
                        update={"runtime_home": str(resolved.runtime_home)}
                    )
                }
            )
        digest = hashlib.sha256(
            str(session_dir.expanduser().resolve()).encode("utf-8")
        ).hexdigest()[:8]
        config = config.model_copy(
            update={"run_id": f"{config.run_id[:191]}-{digest}"}
        )
    return LoadedHeadlessChallenge(
        config=config.model_copy(
            update={
                "paths": PathConfig(
                    database="state/runtime-v3.sqlite3",
                    artifacts="artifacts",
                    workspace="workspace",
                )
            }
        ),
        base_dir=session_dir,
        secret_values=loaded.secret_values,
        source_path=loaded.source_path,
    )


def resolve_publication_paths(
    publication: PublicationConfig,
    base_dir: Path,
) -> PublicationPaths | None:
    if not publication.enabled:
        return None
    raw = publication.runtime_home.strip()
    root: Path | None = None
    if raw:
        candidate = Path(raw).expanduser()
        root = candidate if candidate.is_absolute() else (base_dir / candidate).resolve()
    home = RuntimeHome.discover(root)
    return PublicationPaths(
        runtime_home=home.root,
        database_path=home.runtime_database_path,
        memory_database_path=home.memory_database_path,
        artifact_store_dir=home.artifacts_dir,
    )


def headless_database_path(config: Any, base_dir: Path, fallback: Path) -> Path:
    publication_paths = resolve_publication_paths(config.publication, base_dir)
    if publication_paths is not None:
        return publication_paths.database_path
    return Path(fallback).resolve()


def normalize_publication_runtime_home(config: Any, base_dir: Path) -> Any:
    if not config.publication.enabled or not config.publication.runtime_home.strip():
        return config
    resolved = resolve_publication_paths(config.publication, Path(base_dir))
    assert resolved is not None
    runtime_home = str(resolved.runtime_home)
    if runtime_home == config.publication.runtime_home:
        return config
    return config.model_copy(
        update={
            "publication": config.publication.model_copy(
                update={"runtime_home": runtime_home}
            )
        }
    )


def _auto_project_id(task: TaskSpec) -> str:
    source = str(
        task.adapter_id
        or task.metadata.get("adapter_id")
        or (task.agent_profile.preset_id if task.agent_profile else "")
        or task.task_type
        or "task"
    )
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "-", source).strip(".-_").lower()[:80] or "task"
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:10]
    return f"headless-{stem}-{digest}"


def _project_targets(task: TaskSpec) -> tuple[str, ...]:
    raw = task.metadata.get("scope_targets")
    values = list(raw) if isinstance(raw, (list, tuple)) else []
    if task.target:
        values.append(task.target)
    return tuple(dict.fromkeys(str(item).strip() for item in values if str(item).strip()))


def _expand_roots(roots: tuple[str, ...]) -> tuple[str, ...]:
    expanded: list[str] = []
    for root in roots:
        normalized = root.rstrip(".").casefold()
        try:
            ipaddress.ip_address(normalized)
            is_ip = True
        except ValueError:
            is_ip = False
        bare_host = (
            "://" not in normalized
            and "/" not in normalized
            and ":" not in normalized
            and not normalized.startswith("*.")
            and not re.fullmatch(r"as\d+", normalized)
        )
        if bare_host and not is_ip:
            expanded.extend((root, f"*.{root}"))
        else:
            expanded.append(root)
    return tuple(dict.fromkeys(expanded))


def _ensure_project(
    store: Any,
    publication: PublicationConfig,
    task: TaskSpec,
    run_id: str,
) -> Any:
    from netsec_control_plane.runtime_v3_product_models import (
        ProjectModelPolicy,
        ProjectResourcePolicy,
        ProjectScopeSnapshot,
        ResourceSelection,
        ResourceSelectionMode,
    )

    targets = _project_targets(task)
    requested_id = (
        str(task.metadata.get("project_id") or "").strip()
        or publication.project_id.strip()
    )
    project_id = requested_id or _auto_project_id(task)
    active = None
    try:
        active = store.get_project(project_id)
    except KeyError:
        active = None
    if active is not None:
        _require_project_scope(active, targets)
        return active

    if not targets:
        raise ValueError(
            "headless publication requires scope_targets or an existing project_id"
        )
    title = (
        publication.project_title.strip()
        or f"Headless · {task.adapter_id or task.agent_profile.preset_id or task.task_type}"
    )[:200]
    all_installed = ResourceSelection(mode=ResourceSelectionMode.ALL_INSTALLED)
    none = ResourceSelection(mode=ResourceSelectionMode.NONE)
    scope = ProjectScopeSnapshot(
        snapshot_id=f"scope_{uuid4().hex}",
        project_id=project_id,
        title=title,
        allowed_roots=tuple(dict.fromkeys(targets)),
        default_target_context="competition" if task.metadata.get("competition") else "lab",
    )
    try:
        project, _config = store.create_project(
            project_id,
            scope,
            owner_user_id=None,
            resource_policy=ProjectResourcePolicy(
                capability_packs=all_installed,
                environment_profiles=all_installed,
                skills=none,
                mcp_connectors=none,
                knowledge_collections=none,
            ),
            model_policy=ProjectModelPolicy(),
            actor_id="headless_cli",
            reason=f"auto-created for headless run {run_id}",
        )
        return project
    except ValueError as exc:
        if "already exists" in str(exc):
            try:
                concurrent = store.get_project(project_id)
            except KeyError:
                concurrent = None
            if concurrent is not None:
                _require_project_scope(concurrent, targets)
                return concurrent
        if requested_id or "already exists" not in str(exc):
            raise
        fallback_id = f"{project_id[:180]}-{hashlib.sha256(run_id.encode()).hexdigest()[:8]}"
        scope = scope.model_copy(update={"project_id": fallback_id})
        project, _config = store.create_project(
            fallback_id,
            scope,
            owner_user_id=None,
            resource_policy=ProjectResourcePolicy(
                capability_packs=all_installed,
                environment_profiles=all_installed,
                skills=none,
                mcp_connectors=none,
                knowledge_collections=none,
            ),
            model_policy=ProjectModelPolicy(),
            actor_id="headless_cli",
            reason=f"auto-created for headless run {run_id}",
        )
        return project


def _require_project_scope(project: Any, targets: tuple[str, ...]) -> None:
    from agent.runtime.scope import ScopeEnvelope

    envelope = ScopeEnvelope(_expand_roots(project.scope_snapshot.allowed_roots))
    denied = [
        target for target in targets
        if not envelope.authorize(target).allowed
    ]
    if denied:
        raise ValueError(
            f"project {project.project_id} does not authorize headless targets: "
            + ", ".join(denied)
        )


def _ensure_work_session(
    store: Any,
    project_id: str,
    publication: PublicationConfig,
    task: TaskSpec,
    run_id: str,
    config_snapshot_id: str,
) -> Any:
    from netsec_control_plane.runtime_v3_product_models import (
        WorkSessionCreateRequest,
        WorkSessionKind,
    )

    existing_id = str(task.metadata.get("work_session_id") or "").strip()
    if existing_id:
        session = store.get_work_session(existing_id)
        if session.status.value == "archived":
            raise ValueError("cannot resume a headless run whose work session was deleted")
        if session.project_id and session.project_id != project_id:
            raise ValueError("headless work session belongs to a different project")
        return session
    title = (
        publication.work_session_title.strip()
        or str(task.metadata.get("title") or "").strip()
        or str(task.objective or "").strip()
        or task.adapter_id
        or run_id
    )[:200]
    return store.create_work_session(
        WorkSessionCreateRequest(
            project_id=project_id,
            kind=WorkSessionKind.AGENT_CHAT,
            title=title,
            objective=task.objective,
            metadata={
                "origin": "headless",
                "headless": True,
                "adapter_id": task.adapter_id,
                "run_id": run_id,
            },
            created_by="headless_cli",
        ),
        config_snapshot_id=config_snapshot_id,
    )


def prepare_headless_publication(
    *,
    product_store: Any,
    task: TaskSpec,
    run_id: str,
    publication: PublicationConfig,
) -> HeadlessPublicationState:
    project = _ensure_project(product_store, publication, task, run_id)
    config = product_store.latest_config_snapshot(project.project_id)
    session = _ensure_work_session(
        product_store,
        project.project_id,
        publication,
        task,
        run_id,
        config.config_snapshot_id,
    )
    persisted_session_id = str(task.metadata.get("work_session_id") or "").strip()
    scope_snapshot_id = str(
        task.metadata.get("scope_snapshot_id") or project.scope_snapshot.snapshot_id
    )
    if persisted_session_id:
        version = int(task.metadata.get("work_session_version") or session.current_version)
        snapshot_id = str(task.metadata.get("config_snapshot_id") or config.config_snapshot_id)
    else:
        version = session.current_version
        snapshot_id = config.config_snapshot_id
    return HeadlessPublicationState(
        product_store=product_store,
        run_id=run_id,
        project_id=project.project_id,
        work_session_id=session.work_session_id,
        work_session_version=version,
        config_snapshot_id=snapshot_id,
        scope_snapshot_id=scope_snapshot_id,
        source_kind="headless",
        title=session.title,
    )


def publication_task(task: TaskSpec, state: HeadlessPublicationState) -> TaskSpec:
    metadata = {
        **dict(task.metadata),
        "project_id": state.project_id,
        "work_session_id": state.work_session_id,
        "work_session_version": state.work_session_version,
        "config_snapshot_id": state.config_snapshot_id,
        "scope_snapshot_id": state.scope_snapshot_id,
        "source_kind": state.source_kind,
        "execution_owner": "headless_cli",
    }
    if not metadata.get("title"):
        metadata["title"] = state.title
    return task.model_copy(update={"metadata": metadata})


__all__ = [
    "HeadlessPublicationState",
    "PublicationPaths",
    "apply_publication_config",
    "headless_database_path",
    "isolate_challenge_for_session",
    "normalize_publication_runtime_home",
    "prepare_headless_publication",
    "publication_task",
    "resolve_publication_paths",
    "with_publication_overrides",
]
