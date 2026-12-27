"""Project-scoped persistent input materials for Runtime V3 runs.

Materials are content-addressed immutable inputs owned by the product layer.
They are copied into a per-run workspace snapshot when a run starts; the
agent never receives direct write access to the project-owned source tree.
"""

from __future__ import annotations

import hashlib
import base64
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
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
    ProjectMaterialFilePreview,
    ProjectMaterialGitCreateRequest,
    ProjectMaterialKind,
    ProjectMaterialRecord,
    ProjectMaterialSourceKind,
    ProjectMaterialStatus,
    ProjectMaterialTreeEntry,
    ProjectMaterialPreviewResponse,
)


MAX_MATERIAL_UPLOAD_BYTES = 128 * 1024 * 1024
MAX_MATERIAL_EXTRACTED_BYTES = 512 * 1024 * 1024
MAX_MATERIAL_FILES = 20_000
MAX_PROJECT_MATERIAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_GIT_REPOSITORY_BYTES = 1 * 1024 * 1024 * 1024
MAX_GIT_REPOSITORY_FILES = 50_000
MAX_GIT_CLONE_TIMEOUT_SECONDS = 180
MATERIAL_PREVIEW_MAX_BYTES = 256 * 1024
MATERIAL_PREVIEW_TEXT_CHARS = 4000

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


def _publish_material_directory(
    source: Path,
    destination: Path,
    *,
    already_exists: str,
    attempts: int = 5,
    base_delay_seconds: float = 0.04,
) -> None:
    """Publish a staged directory with bounded retries for transient sharing violations."""

    for attempt in range(attempts):
        if destination.exists():
            raise FileExistsError(already_exists)
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if destination.exists():
                raise FileExistsError(already_exists) from None
            if attempt + 1 >= attempts:
                raise
            time.sleep(base_delay_seconds * (2**attempt))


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


def _run_git_command(
    argv: Sequence[str],
    timeout_seconds: int,
    extra_env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("LC_ALL", "C")
    if extra_env:
        env.update({str(key): str(value) for key, value in extra_env.items()})
    return subprocess.run(
        [str(item) for item in argv],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
        env=env,
    )


def _ssh_keygen_decrypt_private_key(key_path: Path, passphrase: str) -> None:
    """Temporarily unlock a private key without placing the secret in argv."""

    if os.name == "nt":
        askpass = key_path.parent / "netsec-ssh-askpass.cmd"
        ask_content = "@echo off\r\necho %NETSEC_GIT_SSH_PASSPHRASE%\r\n"
    else:
        askpass = key_path.parent / "netsec-ssh-askpass.sh"
        ask_content = "#!/bin/sh\nprintf '%s\\n' \"$NETSEC_GIT_SSH_PASSPHRASE\"\n"
    askpass.write_text(ask_content, encoding="utf-8")
    try:
        askpass.chmod(0o700)
    except OSError:
        pass
    env = os.environ.copy()
    env.update(
        {
            "SSH_ASKPASS": str(askpass),
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": env.get("DISPLAY") or "netsec",
            "NETSEC_GIT_SSH_PASSPHRASE": passphrase,
        }
    )
    try:
        completed = subprocess.run(
            ["ssh-keygen", "-p", "-N", "", "-f", str(key_path)],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except OSError as exc:
        raise ValueError(
            "ssh-keygen is required to unlock passphrase-protected SSH keys"
        ) from exc
    finally:
        askpass.unlink(missing_ok=True)
    if completed.returncode != 0:
        raise ValueError("failed to unlock passphrase-protected SSH private key")


class ProjectMaterialService:
    """Own project material ingestion metadata and content-addressed storage."""

    def __init__(
        self,
        *,
        product_store: RuntimeV3ProductStore,
        material_directory: str | Path,
        command_runner: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None,
        credential_command_runner: Callable[[Sequence[str], int, Mapping[str, str]], subprocess.CompletedProcess[str]] | None = None,
        secret_store: Any | None = None,
        ssh_key_decryptor: Callable[[Path, str], None] | None = None,
    ) -> None:
        self.product_store = product_store
        self.root = Path(material_directory).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.command_runner = command_runner or _run_git_command
        self._default_command_runner = command_runner is None
        self.credential_command_runner = credential_command_runner
        self.secret_store = secret_store
        self.ssh_key_decryptor = ssh_key_decryptor or _ssh_keygen_decrypt_private_key

    def _git_credential_environment(
        self,
        request: ProjectMaterialGitCreateRequest,
        repository_url: str,
        temporary: Path,
    ) -> dict[str, str]:
        credential_ref = request.credential_ref.strip()
        if not credential_ref:
            return {}
        if self.secret_store is None:
            raise ValueError("Git credential store is unavailable")
        try:
            document = self.secret_store.get_secret(credential_ref)
        except KeyError:
            raise ValueError(
                "Git credential reference is not configured"
            ) from None
        try:
            payload = json.loads(str(document))
        except (TypeError, ValueError):
            raise ValueError("Git credential document is invalid") from None
        if not isinstance(payload, Mapping):
            raise ValueError("Git credential document must be an object")

        is_scp = bool(_SCP_GIT_URL_PATTERN.fullmatch(repository_url))
        scheme = "ssh" if is_scp else urlsplit(repository_url).scheme.lower()
        if request.credential_kind == "https_token":
            if scheme not in {"http", "https"}:
                raise ValueError(
                    "https_token credentials require an HTTP(S) repository URL"
                )
            username = str(payload.get("username") or "x-access-token").strip()
            password = str(payload.get("password") or "").strip()
            if not username or not password:
                raise ValueError(
                    "https_token credential requires username and password/token"
                )
            encoded = base64.b64encode(
                f"{username}:{password}".encode("utf-8")
            ).decode("ascii")
            return {
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_KEY_0": "http.extraHeader",
                "GIT_CONFIG_VALUE_0": f"Authorization: Basic {encoded}",
            }
        if scheme != "ssh":
            raise ValueError(
                "ssh_key credentials require an SSH or git@ repository URL"
            )
        private_key = str(payload.get("private_key") or "")
        if not private_key.strip():
            raise ValueError("ssh_key credential requires private_key")
        passphrase = str(payload.get("passphrase") or "")
        key_path = temporary / "git-ssh-key"
        key_path.write_text(private_key.rstrip() + "\n", encoding="utf-8")
        try:
            key_path.chmod(0o600)
        except OSError:
            pass
        if passphrase:
            try:
                self.ssh_key_decryptor(key_path, passphrase)
            except ValueError:
                raise
            except Exception as exc:  # noqa: BLE001 - never echo key secrets
                raise ValueError(
                    "failed to unlock passphrase-protected SSH private key"
                ) from exc
        return {
            "GIT_SSH_COMMAND": (
                f"ssh -i {shlex.quote(str(key_path))} -o IdentitiesOnly=yes "
                "-o BatchMode=yes -o StrictHostKeyChecking=accept-new"
            ),
        }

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

    def _material_content_root(
        self,
        project_id: str,
        material_id: str,
    ) -> tuple[ProjectMaterialRecord, Path]:
        record = self.get_material(project_id, material_id)
        if record.status is not ProjectMaterialStatus.READY:
            raise ValueError("only ready project materials can be previewed")
        root = (
            self.root
            / record.root_relpath
            / record.content_relpath
        ).resolve()
        if not root.is_relative_to(self.root) or not root.is_dir():
            raise ValueError("project material content root is unavailable")
        return record, root

    def preview_material(
        self,
        project_id: str,
        material_id: str,
        *,
        max_entries: int = 500,
        max_depth: int = 6,
    ) -> ProjectMaterialPreviewResponse:
        limit = max(1, min(int(max_entries), 5000))
        depth_limit = max(0, min(int(max_depth), 32))
        _record, root = self._material_content_root(project_id, material_id)
        entries: list[ProjectMaterialTreeEntry] = []
        truncated = False
        stack: list[tuple[Path, str, int]] = [(root, "", 0)]
        while stack and not truncated:
            current, relative, depth = stack.pop()
            try:
                children = sorted(current.iterdir(), key=lambda item: item.name.casefold())
            except OSError:
                continue
            nested: list[tuple[Path, str, int]] = []
            for child in children:
                if child.is_symlink():
                    continue
                child_relative = (
                    f"{relative}/{child.name}" if relative else child.name
                ).replace("\\", "/")
                child_depth = depth + 1
                if len(entries) >= limit:
                    truncated = True
                    break
                if child.is_dir():
                    entries.append(
                        ProjectMaterialTreeEntry(
                            path=child_relative,
                            kind="directory",
                            depth=child_depth,
                        )
                    )
                    if child_depth < depth_limit:
                        nested.append((child, child_relative, child_depth))
                elif child.is_file():
                    entries.append(
                        ProjectMaterialTreeEntry(
                            path=child_relative,
                            kind="file",
                            size_bytes=child.stat().st_size,
                            depth=child_depth,
                        )
                    )
            stack.extend(reversed(nested))
        return ProjectMaterialPreviewResponse(
            project_id=project_id,
            material_id=material_id,
            entries=tuple(entries),
            truncated=truncated,
            max_entries=limit,
            max_depth=depth_limit,
        )

    def preview_material_file(
        self,
        project_id: str,
        material_id: str,
        relative_path: str,
    ) -> ProjectMaterialFilePreview:
        requested = str(relative_path or "").replace("\\", "/").strip()
        path = PurePosixPath(requested)
        if (
            not requested
            or path.is_absolute()
            or ".." in path.parts
            or any(ord(character) < 32 for character in requested)
        ):
            raise ValueError("invalid project material file path")
        _record, root = self._material_content_root(project_id, material_id)
        candidate = (root / Path(*path.parts)).resolve()
        if (
            not candidate.is_relative_to(root)
            or candidate.is_symlink()
            or not candidate.is_file()
        ):
            raise ValueError("project material file is outside the preview root")
        size_bytes = candidate.stat().st_size
        with candidate.open("rb") as stream:
            sample = stream.read(MATERIAL_PREVIEW_MAX_BYTES + 1)
        truncated = len(sample) > MATERIAL_PREVIEW_MAX_BYTES
        sample = sample[:MATERIAL_PREVIEW_MAX_BYTES]
        if b"\x00" in sample:
            return ProjectMaterialFilePreview(
                project_id=project_id,
                material_id=material_id,
                path=path.as_posix(),
                size_bytes=size_bytes,
                previewable=False,
                reason="binary",
            )
        try:
            decoded = sample.decode("utf-8")
        except UnicodeDecodeError:
            return ProjectMaterialFilePreview(
                project_id=project_id,
                material_id=material_id,
                path=path.as_posix(),
                size_bytes=size_bytes,
                previewable=False,
                reason="not_utf8",
            )
        text = decoded[:MATERIAL_PREVIEW_TEXT_CHARS]
        return ProjectMaterialFilePreview(
            project_id=project_id,
            material_id=material_id,
            path=path.as_posix(),
            size_bytes=size_bytes,
            previewable=True,
            text=text,
            truncated=truncated or len(decoded) > len(text),
        )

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
            _publish_material_directory(
                temporary,
                final_dir,
                already_exists=f"project material already exists: {material_id}",
            )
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
            credential_env = self._git_credential_environment(
                request,
                repository_url,
                temporary,
            )
            argv = [
                "git", "clone", "--depth", "1", "--no-tags", "--single-branch",
                "--no-recurse-submodules",
            ]
            if requested_ref:
                argv.extend(["--branch", requested_ref])
            argv.extend(["--", repository_url, str(content_dir)])
            if credential_env:
                if self.credential_command_runner is not None:
                    completed = self.credential_command_runner(
                        argv,
                        MAX_GIT_CLONE_TIMEOUT_SECONDS,
                        credential_env,
                    )
                elif self._default_command_runner:
                    completed = _run_git_command(
                        argv,
                        MAX_GIT_CLONE_TIMEOUT_SECONDS,
                        credential_env,
                    )
                else:
                    raise ValueError(
                        "credential-aware Git command runner is unavailable"
                    )
            else:
                completed = self.command_runner(
                    argv,
                    MAX_GIT_CLONE_TIMEOUT_SECONDS,
                )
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
                    "credential_ref": request.credential_ref,
                    "credential_kind": (
                        request.credential_kind
                        if request.credential_ref
                        else ""
                    ),
                },
            )
            _publish_material_directory(
                temporary,
                final_dir,
                already_exists=f"project material already exists: {material_id}",
            )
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

    def record_upload_failure(
        self,
        project_id: str,
        *,
        filename: str,
        content: bytes,
        display_name: str = "",
        media_type: str = "application/octet-stream",
        error: str = "",
        actor_id: str = "operator",
    ) -> ProjectMaterialRecord:
        """Persist a failed upload attempt without retaining the payload."""

        safe_filename = _safe_leaf_name(filename, fallback="material.bin")
        kind = (
            ProjectMaterialKind.ARCHIVE
            if safe_filename.casefold().endswith(_ARCHIVE_SUFFIXES)
            else ProjectMaterialKind.FILE
        )
        safe_name = _safe_leaf_name(display_name, fallback=safe_filename)
        payload = bytes(content)
        now = _utc_now()
        record = ProjectMaterialRecord(
            material_id=f"mat_{uuid4().hex}",
            project_id=project_id,
            name=safe_name,
            kind=kind,
            source_kind=ProjectMaterialSourceKind.UPLOAD,
            media_type=str(media_type or "application/octet-stream")[:200],
            filename=safe_filename,
            content_sha256=(
                hashlib.sha256(payload).hexdigest()
                if len(payload) <= MAX_MATERIAL_UPLOAD_BYTES
                else ""
            ),
            size_bytes=0,
            file_count=0,
            status=ProjectMaterialStatus.FAILED,
            error=str(error or "project material upload failed")[:1200],
            created_by=str(actor_id or "operator")[:160],
            created_at=now,
            updated_at=now,
            metadata={
                "upload_bytes": len(payload),
                "retry_requires_upload": True,
            },
        )
        return self.product_store.create_project_material(record)

    def record_git_failure(
        self,
        project_id: str,
        request: ProjectMaterialGitCreateRequest,
        *,
        error: str = "",
    ) -> ProjectMaterialRecord:
        """Persist a failed Git import with retryable, non-secret metadata."""

        try:
            repository_url = _validate_git_url(request.repository_url)
        except ValueError:
            repository_url = ""
        try:
            requested_ref = _validate_git_ref(request.ref)
        except ValueError:
            requested_ref = ""
        derived_name = (
            urlsplit(repository_url).path.rstrip("/").rsplit("/", 1)[-1]
            if repository_url
            else ""
        )
        name = _safe_leaf_name(
            request.name or derived_name.removesuffix(".git") or "repository",
            fallback="repository",
        )
        now = _utc_now()
        record = ProjectMaterialRecord(
            material_id=f"mat_{uuid4().hex}",
            project_id=project_id,
            name=name,
            kind=ProjectMaterialKind.GIT_REPOSITORY,
            source_kind=ProjectMaterialSourceKind.GIT,
            media_type="application/x-git-repository",
            filename=name,
            status=ProjectMaterialStatus.FAILED,
            repository_url=repository_url,
            source_ref=requested_ref,
            error=str(error or "Git repository import failed")[:1200],
            created_by=str(request.actor_id or "operator")[:160],
            created_at=now,
            updated_at=now,
            metadata={
                "requested_ref": requested_ref,
                "retry_requires_input": not bool(repository_url),
                "credential_ref": request.credential_ref,
                "credential_kind": (
                    request.credential_kind if request.credential_ref else ""
                ),
            },
        )
        return self.product_store.create_project_material(record)

    def retry_failed_git_material(
        self,
        project_id: str,
        material_id: str,
        *,
        actor_id: str = "operator",
    ) -> ProjectMaterialRecord:
        record = self.get_material(project_id, material_id)
        if record.status is not ProjectMaterialStatus.FAILED:
            raise ValueError("only failed project materials can be retried")
        if (
            record.kind is not ProjectMaterialKind.GIT_REPOSITORY
            or not record.repository_url
        ):
            raise ValueError(
                "this failed material has no retained import source; "
                "re-select or re-enter the material to retry"
            )
        metadata = dict(record.metadata)
        request = ProjectMaterialGitCreateRequest(
            name=record.name,
            repository_url=record.repository_url,
            ref=record.source_ref,
            credential_ref=str(metadata.get("credential_ref") or ""),
            credential_kind=str(metadata.get("credential_kind") or "https_token"),
            actor_id=actor_id,
        )
        try:
            installed = self.install_git_repository(project_id, request)
        except ValueError as exc:
            self.product_store.update_project_material(
                record,
                status=ProjectMaterialStatus.FAILED,
                error=str(exc),
            )
            raise
        self.product_store.archive_project_material(
            project_id,
            material_id,
            actor_id=actor_id,
            reason="retried successfully",
        )
        return installed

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
