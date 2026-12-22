"""Project-scoped persistent input materials for Runtime V3 runs.

Materials are content-addressed immutable inputs owned by the product layer.
They are copied into a per-run workspace snapshot when a run starts; the
agent never receives direct write access to the project-owned source tree.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from uuid import uuid4

from .runtime_v3_archive import extract_safe_archive
from .runtime_v3_product_store import RuntimeV3ProductStore
from .runtime_v3_project_material_models import (
    ProjectMaterialArchiveRequest,
    ProjectMaterialGitCreateRequest,
    ProjectMaterialKind,
    ProjectMaterialRecord,
    ProjectMaterialSourceKind,
    ProjectMaterialStatus,
)


MAX_MATERIAL_UPLOAD_BYTES = 128 * 1024 * 1024
MAX_MATERIAL_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_MATERIAL_FILES = 20_000
MAX_PROJECT_MATERIAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_GIT_REPOSITORY_BYTES = 1 * 1024 * 1024 * 1024
MAX_GIT_REPOSITORY_FILES = 50_000
MAX_GIT_CLONE_TIMEOUT_SECONDS = 180

_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz")
_NON_PORTABLE_NAME_CHARS = frozenset('<>:"|?*')
_WINDOWS_RESERVED_NAMES = {
    "AUX", "CON", "NUL", "PRN",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
_GIT_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@+-]{0,239}$")
_SCP_GIT_URL_PATTERN = re.compile(r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _write_json_marker(path: Path, payload: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.",
        dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(
                json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2)
                + "\n"
            )
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _safe_leaf_name(value: str, *, fallback: str) -> str:
    normalized = unicodedata.normalize("NFC", str(value or "").replace("\\", "/"))
    leaf = PurePosixPath(normalized).name.strip()
    if not leaf or leaf in {".", ".."} or leaf.startswith("."):
        leaf = fallback
    cleaned = "".join(
        character
        for character in leaf
        if ord(character) >= 32 and character not in _NON_PORTABLE_NAME_CHARS
    ).strip().rstrip(".")
    if not cleaned or cleaned.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = fallback
    return cleaned[:200] or fallback


def _workspace_slug(value: str, *, fallback: str) -> str:
    text = unicodedata.normalize("NFKD", str(value or ""))
    ascii_text = text.encode("ascii", "ignore").decode("ascii") or fallback
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", ascii_text).strip("-._")
    return (cleaned[:64] or fallback)


def _project_bucket(project_id: str) -> str:
    return hashlib.sha256(str(project_id).encode("utf-8")).hexdigest()[:24]


def _validate_git_url(value: str) -> str:
    raw = str(value or "").strip()
    if not raw or raw.startswith("-") or any(ord(ch) < 32 for ch in raw):
        raise ValueError("invalid Git repository URL")
    if _SCP_GIT_URL_PATTERN.fullmatch(raw):
        return raw
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"https", "http", "ssh"}:
        raise ValueError("Git repository URL must use https, http or ssh")
    if parsed.username or parsed.password:
        raise ValueError("Git repository URL must not embed credentials")
    if not parsed.hostname:
        raise ValueError("Git repository URL requires a host")
    return raw


def _validate_git_ref(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if not _GIT_REF_PATTERN.fullmatch(raw) or ".." in raw or raw.startswith("-"):
        raise ValueError("invalid Git ref")
    return raw


def _material_workspace_path(
    record: ProjectMaterialRecord,
    *,
    duplicate_names: set[str],
) -> tuple[str, str]:
    base = _workspace_slug(record.name, fallback=record.material_id[-8:])
    if record.name.casefold() in duplicate_names:
        base = f"{base}-{record.material_id[-6:]}"
    directory = f"inputs/{base}"
    if record.kind is ProjectMaterialKind.FILE:
        filename = _safe_leaf_name(record.filename, fallback="file.bin")
        return directory, f"{directory}/{filename}"
    return directory, directory


def _scan_tree(
    root: Path,
    *,
    max_files: int,
    max_bytes: int,
) -> tuple[int, int]:
    files = 0
    byte_count = 0
    for current_root, directory_names, file_names in os.walk(root, followlinks=False):
        current = Path(current_root)
        for name in (*directory_names, *file_names):
            item = current / name
            try:
                metadata = item.lstat()
            except OSError as exc:
                raise ValueError("project material contains an unreadable file") from exc
            if item.is_symlink():
                raise ValueError("project material must not contain symbolic links")
            if item.is_dir():
                continue
            if not item.is_file():
                raise ValueError("project material may contain only regular files and directories")
            files += 1
            byte_count += int(metadata.st_size)
            if files > max_files:
                raise ValueError(f"project material contains more than {max_files} files")
            if byte_count > max_bytes:
                limit_mib = max_bytes // (1024 * 1024)
                raise ValueError(f"project material exceeds {limit_mib} MiB")
    return files, byte_count


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _copy_or_verify_material_file(source: str | Path, destination: str | Path) -> str:
    source_path = Path(source)
    destination_path = Path(destination)
    if os.path.lexists(destination_path):
        if destination_path.is_symlink():
            raise ValueError("project material destination must not contain symbolic links")
        if not destination_path.is_file():
            raise ValueError("project material destination contains a non-file conflict")
        if _file_sha256(source_path) != _file_sha256(destination_path):
            raise ValueError("project material destination conflicts with the frozen source")
        return str(destination_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_path, destination_path)
    return str(destination_path)


def _ensure_material_destination_tree(root: Path) -> None:
    for current_root, directory_names, file_names in os.walk(root, followlinks=False):
        current = Path(current_root)
        for name in (*directory_names, *file_names):
            item = current / name
            if item.is_symlink():
                raise ValueError("project material destination must not contain symbolic links")
            if not (item.is_dir() or item.is_file()):
                raise ValueError(
                    "project material destination may contain only regular files and directories"
                )


def _run_git_command(argv: Sequence[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("LC_ALL", "C")
    return subprocess.run(
        [str(item) for item in argv],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        env=env,
    )


class ProjectMaterialService:
    """Own project material ingestion metadata and content-addressed storage."""

    def __init__(
        self,
        *,
        product_store: RuntimeV3ProductStore,
        material_directory: str | Path,
        command_runner: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.product_store = product_store
        self.root = Path(material_directory).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.command_runner = command_runner or _run_git_command

    def list_materials(
        self,
        project_id: str,
        *,
        include_archived: bool = False,
    ) -> tuple[ProjectMaterialRecord, ...]:
        return self.product_store.list_project_materials(
            project_id,
            include_archived=include_archived,
        )

    def get_material(self, project_id: str, material_id: str) -> ProjectMaterialRecord:
        return self.product_store.get_project_material(project_id, material_id)

    def install_upload(
        self,
        project_id: str,
        *,
        filename: str,
        content: bytes,
        display_name: str = "",
        media_type: str = "application/octet-stream",
        actor_id: str = "operator",
    ) -> ProjectMaterialRecord:
        payload = bytes(content)
        if not payload:
            raise ValueError("project material upload is empty")
        if len(payload) > MAX_MATERIAL_UPLOAD_BYTES:
            limit_mib = MAX_MATERIAL_UPLOAD_BYTES // (1024 * 1024)
            raise ValueError(f"project material upload exceeds {limit_mib} MiB")
        safe_filename = _safe_leaf_name(filename, fallback="material.bin")
        suffix = safe_filename.casefold()
        kind = (
            ProjectMaterialKind.ARCHIVE
            if suffix.endswith(_ARCHIVE_SUFFIXES)
            else ProjectMaterialKind.FILE
        )
        if (
            self.product_store.project_material_bytes(project_id) + len(payload)
            > MAX_PROJECT_MATERIAL_BYTES
        ):
            raise ValueError("project material quota exceeded")
        material_id = f"mat_{uuid4().hex}"
        bucket = _project_bucket(project_id)
        bucket_root = self.root / bucket
        bucket_root.mkdir(parents=True, exist_ok=True)
        final_dir = bucket_root / material_id
        temporary = Path(tempfile.mkdtemp(prefix=f".{material_id}-", dir=bucket_root))
        try:
            content_dir = temporary / "content"
            if kind is ProjectMaterialKind.ARCHIVE:
                source_dir = temporary / "source"
                source_dir.mkdir(parents=True, exist_ok=True)
                archive_path = source_dir / safe_filename
                archive_path.write_bytes(payload)
                content_dir.mkdir(parents=True, exist_ok=True)
                state = extract_safe_archive(
                    archive_path,
                    content_dir,
                    label="project material",
                    max_extracted_bytes=MAX_MATERIAL_EXTRACTED_BYTES,
                    max_files=MAX_MATERIAL_FILES,
                )
                file_count = state["files"]
                stored_bytes = state["bytes"]
            else:
                content_dir.mkdir(parents=True, exist_ok=True)
                (content_dir / safe_filename).write_bytes(payload)
                file_count = 1
                stored_bytes = len(payload)
            if (
                self.product_store.project_material_bytes(project_id) + stored_bytes
                > MAX_PROJECT_MATERIAL_BYTES
            ):
                raise ValueError("project material quota exceeded")
            now = _utc_now()
            record = ProjectMaterialRecord(
                material_id=material_id,
                project_id=project_id,
                name=_safe_leaf_name(display_name, fallback=safe_filename),
                kind=kind,
                source_kind=ProjectMaterialSourceKind.UPLOAD,
                media_type=str(media_type or "application/octet-stream")[:200],
                filename=safe_filename,
                content_sha256=hashlib.sha256(payload).hexdigest(),
                size_bytes=stored_bytes,
                file_count=file_count,
                status=ProjectMaterialStatus.READY,
                root_relpath=f"{bucket}/{material_id}",
                content_relpath="content",
                created_by=str(actor_id or "operator")[:160],
                created_at=now,
                updated_at=now,
                metadata={
                    "upload_bytes": len(payload),
                    "extracted": kind is ProjectMaterialKind.ARCHIVE,
                },
            )
            if final_dir.exists():
                raise FileExistsError(f"project material already exists: {material_id}")
            os.replace(temporary, final_dir)
            try:
                return self.product_store.create_project_material(record)
            except Exception:
                shutil.rmtree(final_dir, ignore_errors=True)
                raise
        finally:
            if temporary.exists():
                shutil.rmtree(temporary, ignore_errors=True)

    def install_git_repository(
        self,
        project_id: str,
        request: ProjectMaterialGitCreateRequest,
    ) -> ProjectMaterialRecord:
        repository_url = _validate_git_url(request.repository_url)
        requested_ref = _validate_git_ref(request.ref)
        derived_name = urlsplit(repository_url).path.rstrip("/").rsplit("/", 1)[-1]
        if not derived_name:
            derived_name = "repository"
        display_name = _safe_leaf_name(
            request.name or derived_name.removesuffix(".git"),
            fallback="repository",
        )
        current_bytes = self.product_store.project_material_bytes(project_id)
        if current_bytes >= MAX_PROJECT_MATERIAL_BYTES:
            raise ValueError("project material quota exceeded")
        material_id = f"mat_{uuid4().hex}"
        bucket = _project_bucket(project_id)
        bucket_root = self.root / bucket
        bucket_root.mkdir(parents=True, exist_ok=True)
        final_dir = bucket_root / material_id
        temporary = Path(tempfile.mkdtemp(prefix=f".{material_id}-", dir=bucket_root))
        try:
            content_dir = temporary / "content"
            argv = [
                "git", "clone", "--depth", "1", "--no-tags", "--single-branch",
                "--no-recurse-submodules",
            ]
            if requested_ref:
                argv.extend(["--branch", requested_ref])
            argv.extend(["--", repository_url, str(content_dir)])
            completed = self.command_runner(argv, MAX_GIT_CLONE_TIMEOUT_SECONDS)
            if int(getattr(completed, "returncode", 1)) != 0 or not content_dir.is_dir():
                detail = str(getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or "")
                detail = re.sub(r"https?://[^@\s]+@", "https://", detail)
                raise ValueError(f"Git clone failed: {detail.strip()[:600] or 'unknown error'}")
            file_count, byte_count = _scan_tree(
                content_dir,
                max_files=MAX_GIT_REPOSITORY_FILES,
                max_bytes=min(
                    MAX_GIT_REPOSITORY_BYTES,
                    max(0, MAX_PROJECT_MATERIAL_BYTES - current_bytes),
                ),
            )
            head = self.command_runner(
                ["git", "-C", str(content_dir), "rev-parse", "HEAD"],
                MAX_GIT_CLONE_TIMEOUT_SECONDS,
            )
            commit = str(getattr(head, "stdout", "") or "").strip()
            if int(getattr(head, "returncode", 1)) != 0 or not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
                raise ValueError("Git repository did not resolve a valid HEAD commit")
            now = _utc_now()
            record = ProjectMaterialRecord(
                material_id=material_id,
                project_id=project_id,
                name=display_name,
                kind=ProjectMaterialKind.GIT_REPOSITORY,
                source_kind=ProjectMaterialSourceKind.GIT,
                media_type="application/x-git-repository",
                filename=derived_name,
                content_sha256=commit.lower(),
                size_bytes=byte_count,
                file_count=file_count,
                status=ProjectMaterialStatus.READY,
                root_relpath=f"{bucket}/{material_id}",
                content_relpath="content",
                source_ref=requested_ref,
                resolved_commit=commit,
                repository_url=repository_url,
                created_by=str(request.actor_id or "operator")[:160],
                created_at=now,
                updated_at=now,
                metadata={
                    "shallow": True,
                    "submodules": False,
                    "requested_ref": requested_ref,
                },
            )
            if final_dir.exists():
                raise FileExistsError(f"project material already exists: {material_id}")
            os.replace(temporary, final_dir)
            try:
                return self.product_store.create_project_material(record)
            except Exception:
                shutil.rmtree(final_dir, ignore_errors=True)
                raise
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Git clone timed out") from exc
        finally:
            if temporary.exists():
                shutil.rmtree(temporary, ignore_errors=True)

    def archive_material(
        self,
        project_id: str,
        material_id: str,
        request: ProjectMaterialArchiveRequest,
    ) -> ProjectMaterialRecord:
        return self.product_store.archive_project_material(
            project_id,
            material_id,
            actor_id=request.actor_id,
            reason=request.reason,
        )

    def build_manifest(
        self,
        project_id: str,
        material_ids: Sequence[str] | None = None,
    ) -> dict[str, object]:
        available = self.product_store.list_project_materials(project_id)
        ready = [record for record in available if record.status is ProjectMaterialStatus.READY]
        by_id = {record.material_id: record for record in ready}
        if material_ids is None:
            selected = list(ready)
        else:
            missing = [item for item in material_ids if str(item) not in by_id]
            if missing:
                raise ValueError(
                    "unknown or unavailable project material: " + ",".join(str(item) for item in missing)
                )
            selected = [by_id[str(item)] for item in dict.fromkeys(material_ids)]
        names = [record.name.casefold() for record in selected]
        duplicates = {name for name in names if names.count(name) > 1}
        entries: list[dict[str, object]] = []
        for record in selected:
            directory, workspace_path = _material_workspace_path(
                record,
                duplicate_names=duplicates,
            )
            source_path = f"{record.root_relpath}/{record.content_relpath}"
            if record.kind is ProjectMaterialKind.FILE:
                filename = _safe_leaf_name(record.filename, fallback="file.bin")
                source_path = f"{source_path}/{filename}"
            entries.append(
                {
                    "material_id": record.material_id,
                    "name": record.name,
                    "kind": record.kind.value,
                    "source_relpath": source_path,
                    "workspace_dir": directory,
                    "workspace_path": workspace_path,
                    "content_sha256": record.content_sha256,
                    "size_bytes": record.size_bytes,
                    "file_count": record.file_count,
                    "source_ref": record.source_ref,
                    "resolved_commit": record.resolved_commit,
                }
            )
        manifest_body = {
            "schema_version": "netsec.runtime_v3_project_material_manifest/1",
            "project_id": project_id,
            "materials": entries,
        }
        manifest = dict(manifest_body)
        manifest["manifest_sha256"] = hashlib.sha256(
            _canonical_json(manifest_body).encode("utf-8")
        ).hexdigest()
        return manifest


def validate_material_manifest(manifest: Mapping[str, object]) -> dict[str, object]:
    if str(manifest.get("schema_version") or "") != "netsec.runtime_v3_project_material_manifest/1":
        raise ValueError("unsupported project material manifest schema")
    body = {
        "schema_version": manifest.get("schema_version"),
        "project_id": manifest.get("project_id"),
        "materials": manifest.get("materials") if isinstance(manifest.get("materials"), list) else [],
    }
    expected = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
    if str(manifest.get("manifest_sha256") or "") != expected:
        raise ValueError("project material manifest digest mismatch")
    return dict(manifest)


def seed_project_materials(
    materials_root: str | Path,
    workspace: str | Path,
    manifest: Mapping[str, object] | None,
) -> dict[str, object] | None:
    """Copy one frozen project-material manifest into a new run workspace."""

    if not manifest:
        return None
    validated = validate_material_manifest(manifest)
    root = Path(materials_root).expanduser().resolve()
    target_root = Path(workspace).expanduser().resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    marker_token = hashlib.sha256(str(target_root).encode("utf-8")).hexdigest()[:24]
    marker = target_root.parent / f".netsec-project-materials-{marker_token}.json"
    marker_identity = {
        "schema_version": "netsec.runtime_v3_project_material_seed/1",
        "manifest_sha256": str(validated.get("manifest_sha256") or ""),
        "workspace": str(target_root),
    }
    if marker.is_symlink():
        raise ValueError("project material seed marker must not be a symbolic link")
    if marker.exists():
        # A resumed run keeps its run-scoped inputs and any local changes; the
        # project-owned source snapshot is never re-applied over live work.
        try:
            existing = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("project material seed marker is unreadable") from exc
        if existing != marker_identity:
            raise ValueError("project material seed marker does not match the frozen manifest")
        return dict(validated)
    entries = validated.get("materials") if isinstance(validated.get("materials"), list) else []
    total_bytes = 0
    total_files = 0
    for raw_entry in entries:
        if not isinstance(raw_entry, Mapping):
            raise ValueError("project material manifest entry must be an object")
        source_rel = str(raw_entry.get("source_relpath") or "").strip()
        workspace_path = str(raw_entry.get("workspace_path") or "").strip()
        if not source_rel or not workspace_path:
            raise ValueError("project material manifest entry is incomplete")
        source = (root / Path(*PurePosixPath(source_rel).parts)).resolve()
        try:
            source.relative_to(root)
        except ValueError as exc:
            raise ValueError("project material source escapes the material root") from exc
        destination = (target_root / Path(*PurePosixPath(workspace_path).parts)).resolve()
        try:
            destination.relative_to(target_root)
        except ValueError as exc:
            raise ValueError("project material destination escapes the run workspace") from exc
        if not source.exists():
            raise ValueError("project material source is missing")
        if source.is_symlink():
            raise ValueError("project material source must not be a symbolic link")
        if source.is_dir():
            file_count, byte_count = _scan_tree(
                source,
                max_files=MAX_MATERIAL_FILES,
                max_bytes=MAX_MATERIAL_EXTRACTED_BYTES,
            )
            total_files += file_count
            total_bytes += byte_count
            if total_files > MAX_MATERIAL_FILES or total_bytes > MAX_PROJECT_MATERIAL_BYTES:
                raise ValueError("project material workspace exceeds the staging limit")
            destination.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(destination):
                if destination.is_symlink():
                    raise ValueError(
                        "project material destination must not contain symbolic links"
                    )
                if not destination.is_dir():
                    raise ValueError(
                        "project material destination conflicts with the frozen source"
                    )
                _ensure_material_destination_tree(destination)
                shutil.copytree(
                    source,
                    destination,
                    symlinks=False,
                    dirs_exist_ok=True,
                    copy_function=_copy_or_verify_material_file,
                )
            else:
                shutil.copytree(source, destination, symlinks=False, dirs_exist_ok=False)
        else:
            size = source.stat().st_size
            total_files += 1
            total_bytes += size
            if total_files > MAX_MATERIAL_FILES or total_bytes > MAX_PROJECT_MATERIAL_BYTES:
                raise ValueError("project material workspace exceeds the staging limit")
            destination.parent.mkdir(parents=True, exist_ok=True)
            _copy_or_verify_material_file(source, destination)
    _write_json_marker(marker, marker_identity)
    return validated


__all__ = [
    "MAX_GIT_REPOSITORY_BYTES",
    "MAX_GIT_REPOSITORY_FILES",
    "MAX_MATERIAL_EXTRACTED_BYTES",
    "MAX_MATERIAL_FILES",
    "MAX_MATERIAL_UPLOAD_BYTES",
    "MAX_PROJECT_MATERIAL_BYTES",
    "ProjectMaterialService",
    "seed_project_materials",
    "validate_material_manifest",
]
