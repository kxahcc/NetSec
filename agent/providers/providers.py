from __future__ import annotations

import importlib.util
import gzip
import os
import hashlib
import json
import posixpath
import queue
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request

from netsec_runtime_v3_contracts import ArtifactRef

from agent.kernel.arguments import CapabilityArgumentError
from agent.kernel.errors import ToolTimeoutError
from agent.kernel.execution_limits import remaining_timeout_seconds
from agent.providers.process_environment import inherited_process_environment
from agent.providers.http_transport import build_opener_with_address_fallback


@dataclass
class _BoundedTextCapture:
    limit: int
    chunks: list[str] = field(default_factory=list)
    captured: int = 0
    truncated: bool = False

    def append(self, chunk: str) -> None:
        if not chunk:
            return
        remaining = max(0, self.limit - self.captured)
        if remaining <= 0:
            self.truncated = True
            return
        bounded = chunk[:remaining]
        self.chunks.append(bounded)
        self.captured += len(bounded)
        if len(chunk) > len(bounded):
            self.truncated = True

    @property
    def text(self) -> str:
        return "".join(self.chunks)


def _drain_bounded_text(stream, capture: _BoundedTextCapture) -> None:
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                break
            capture.append(chunk)
    except (OSError, ValueError):
        return


def _write_input(stream, text: str) -> None:
    try:
        if text:
            stream.write(text)
            stream.flush()
    except (BrokenPipeError, OSError, ValueError):
        return
    finally:
        try:
            stream.close()
        except (OSError, ValueError):
            pass


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False


class LocalProcessRunner:
    def __init__(
        self,
        *,
        timeout_seconds: float = 120,
        output_limit: int = 1_000_000,
        env_allowlist: Sequence[str] = (),
        env_values: Mapping[str, str] | None = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.output_limit = output_limit
        self.env_allowlist = tuple(
            dict.fromkeys(
                name
                for name in (str(item).strip() for item in env_allowlist)
                if name
            )
        )
        if any("=" in name or "\x00" in name for name in self.env_allowlist):
            raise ValueError("LocalProcessRunner env_allowlist contains an invalid name")
        self.env_values = {
            str(key): str(value)
            for key, value in dict(env_values or {}).items()
        }

    def _inherited_environment(self) -> dict[str, str]:
        environment = inherited_process_environment()
        for name in self.env_allowlist:
            value = self.env_values.get(name, os.environ.get(name))
            if value is not None:
                environment[name] = value
        return environment

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
        timeout_seconds: float | None = None,
    ) -> ProcessResult:
        if not argv:
            raise ValueError("local process argv must not be empty")
        configured_timeout = float(self.timeout_seconds)
        if timeout_seconds is not None and float(timeout_seconds) > 0:
            configured_timeout = min(configured_timeout, float(timeout_seconds))
        timeout = remaining_timeout_seconds(configured_timeout)
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        process = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env={**self._inherited_environment(), **(env or {})},
            stdin=subprocess.PIPE if input_text is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=os.name != "nt",
            creationflags=creationflags,
        )
        stdout_capture = _BoundedTextCapture(self.output_limit)
        stderr_capture = _BoundedTextCapture(self.output_limit)
        readers = [
            threading.Thread(
                target=_drain_bounded_text,
                args=(process.stdout, stdout_capture),
                daemon=True,
            ),
            threading.Thread(
                target=_drain_bounded_text,
                args=(process.stderr, stderr_capture),
                daemon=True,
            ),
        ]
        writer: threading.Thread | None = None
        if input_text is not None:
            assert process.stdin is not None
            writer = threading.Thread(
                target=_write_input,
                args=(process.stdin, input_text),
                daemon=True,
            )
            writer.start()
        for reader in readers:
            reader.start()
        timed_out = False
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_tree(process)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
        finally:
            for reader in readers:
                reader.join(timeout=2)
            if writer is not None:
                writer.join(timeout=1)
        stdout = stdout_capture.text
        stderr = stderr_capture.text
        if timed_out:
            raise ToolTimeoutError(
                "local process timed out",
                stdout=stdout,
                stderr=stderr,
                stdout_truncated=stdout_capture.truncated,
                stderr_truncated=stderr_capture.truncated,
            )
        return ProcessResult(
            exit_code=int(process.returncode or 0),
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=stdout_capture.truncated,
            stderr_truncated=stderr_capture.truncated,
        )

    def open_shell(
        self,
        *,
        cwd: str | None = None,
        timeout_seconds: float | None = None,
    ) -> "PersistentShellSession":
        return PersistentShellSession(
            cwd=cwd,
            env=self._inherited_environment(),
            timeout_seconds=float(
                self.timeout_seconds if timeout_seconds is None else timeout_seconds
            ),
            output_limit=self.output_limit,
        ).start()

    def open_process(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 5,
        output_limit: int | None = None,
    ) -> "InteractiveProcessSession":
        return InteractiveProcessSession(
            argv,
            cwd=cwd,
            env={**self._inherited_environment(), **(env or {})},
            timeout_seconds=timeout_seconds,
            output_limit=int(output_limit or self.output_limit),
        ).start()

    @staticmethod
    def _kill_tree(process: subprocess.Popen[str]) -> None:
        if os.name == "nt":
            if process.poll() is not None:
                return
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
            )
        else:
            try:
                os.killpg(process.pid, 9)
            except ProcessLookupError:
                # ``poll`` and process-group termination are not atomic. A
                # short-lived or naturally completed child may disappear
                # between the two calls; cleanup remains successful because
                # the desired terminal condition already holds.
                pass


def _validate_staging_archive(
    archive_path: Path,
    *,
    max_bytes: int = 512 * 1024 * 1024,
    max_members: int = 50_000,
) -> None:
    """Reject archive members that could escape the remote workspace boundary."""

    seen: set[str] = set()
    total_bytes = 0
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        if len(members) > max_members:
            raise ValueError("SSH workspace archive exceeds the member limit")
        for member in members:
            if member.issym() or member.islnk() or not (
                member.isfile() or member.isdir()
            ):
                raise ValueError(
                    "SSH workspace staging archive may contain only regular files "
                    "and directories"
                )
            raw_name = str(member.name or "").replace("\\", "/")
            path = PurePosixPath(raw_name)
            if (
                not raw_name
                or path.is_absolute()
                or ".." in path.parts
                or any(ord(character) < 32 for character in raw_name)
            ):
                raise ValueError(
                    "SSH workspace archive contains an unsafe member path"
                )
            normalized = path.as_posix().rstrip("/") or "."
            if normalized in seen:
                raise ValueError(
                    "SSH workspace archive contains duplicate member paths"
                )
            seen.add(normalized)
            total_bytes += max(0, int(member.size or 0))
            if total_bytes > max_bytes:
                raise ValueError("SSH workspace archive exceeds the size limit")


def _extract_staging_archive(archive_path: Path, destination: Path) -> None:
    """Extract a validated archive without following links or overwriting outside."""

    destination = destination.resolve()
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            relative = PurePosixPath(str(member.name).replace("\\", "/"))
            target = (destination / Path(*relative.parts)).resolve()
            if not target.is_relative_to(destination):
                raise ValueError("SSH workspace archive extraction escaped")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("SSH workspace archive member is unreadable")
            with target.open("wb") as stream:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    stream.write(chunk)


def _remote_relative_parts(relative: str) -> tuple[str, ...]:
    text = str(relative or "")
    if (
        not text
        or text.startswith("/")
        or "\\" in text
        or any(ord(character) < 32 for character in text)
    ):
        raise ValueError("remote workspace contains an unsafe relative path")
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts or "." in path.parts:
        raise ValueError("remote workspace contains an unsafe relative path")
    if path.as_posix() != text:
        raise ValueError("remote workspace contains a non-canonical path")
    return path.parts


def _mtime_to_ns(text: str) -> str:
    raw = str(text or "").strip()
    if not raw:
        raise ValueError("remote workspace mtime is missing")
    whole, separator, fraction = raw.partition(".")
    if not whole.isdigit() or (separator and not fraction.isdigit()):
        raise ValueError("remote workspace mtime is invalid")
    nanoseconds = fraction[:9].ljust(9, "0") if separator else "000000000"
    return str(int(whole) * 1_000_000_000 + int(nanoseconds))


def _parse_remote_manifest(blob: bytes, *, total_limit: int) -> dict[str, tuple[int, str]]:
    parts = blob.split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    if len(parts) % 3 != 0:
        raise ValueError("remote workspace manifest is malformed")
    manifest: dict[str, tuple[int, str]] = {}
    total_bytes = 0
    for index in range(0, len(parts), 3):
        try:
            relative = parts[index].decode("utf-8")
            size = int(parts[index + 1].decode("ascii"))
            mtime = _mtime_to_ns(parts[index + 2].decode("ascii"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("remote workspace manifest entry is invalid") from exc
        _remote_relative_parts(relative)
        if size < 0 or not mtime:
            raise ValueError("remote workspace manifest entry is invalid")
        if relative in manifest:
            raise ValueError("remote workspace manifest contains duplicate paths")
        total_bytes += size
        if total_bytes > total_limit:
            raise ValueError("remote workspace exceeds the configured byte limit")
        manifest[relative] = (size, mtime)
        if len(manifest) > 50_000:
            raise ValueError("remote workspace exceeds the file-count limit")
    return manifest


def _parse_remote_hashes(blob: bytes) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for entry in blob.split(b"\0"):
        if not entry:
            continue
        digest_raw, separator, path_raw = entry.partition(b"  ")
        if separator != b"  ":
            raise ValueError("remote workspace checksum manifest is malformed")
        try:
            digest = digest_raw.decode("ascii")
            relative = path_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("remote workspace checksum entry is invalid") from exc
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError("remote workspace checksum entry is invalid")
        _remote_relative_parts(relative)
        if relative in hashes:
            raise ValueError("remote workspace checksum manifest contains duplicates")
        hashes[relative] = digest
    return hashes


class SshProcessRunner:
    """Execute an argv command through strict, non-interactive SSH."""

    def __init__(
        self,
        *,
        host: str,
        user: str = "",
        port: int = 22,
        known_hosts_file: str,
        identity_file: str = "",
        certificate_file: str = "",
        proxy_jump: str = "",
        identities_only: bool = False,
        workspace: str | Path | None = None,
        remote_workspace: str = "/workspace",
        timeout_seconds: float = 120,
        runner: LocalProcessRunner | None = None,
        isolate_run_workspace: bool = False,
        workspace_limit_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        if not host.strip():
            raise ValueError("SSH host is required")
        if not known_hosts_file.strip():
            raise ValueError("SSH known_hosts_file is required")
        def path_value(value: str, label: str) -> str:
            text = str(value or "").strip()
            if any(char in text for char in "\x00\r\n"):
                raise ValueError(f"SSH {label} must not contain control characters")
            return text

        self.host = host.strip()
        self.user = user.strip()
        self.port = int(port)
        self.known_hosts_file = path_value(known_hosts_file, "known_hosts_file")
        self.identity_file = path_value(identity_file, "identity_file")
        self.certificate_file = path_value(certificate_file, "certificate_file")
        proxy = str(proxy_jump or "").strip()
        if proxy and (
            proxy.startswith("-")
            or any(char in proxy for char in " \t\r\n\x00")
        ):
            raise ValueError("SSH proxy_jump must be a host chain without whitespace")
        self.proxy_jump = proxy
        self.identities_only = bool(identities_only)
        self.workspace = Path(workspace).resolve() if workspace else None
        self.workspace_limit_bytes = max(1, int(workspace_limit_bytes))
        self._mirror_lock = threading.RLock()
        self._mirror_manifest: dict[str, tuple[int, str]] | None = None
        self._mirror_hashes: dict[str, str] | None = None
        self._mirror_revision = 0
        self._baseline_path = (
            self.workspace.parent / f".{self.workspace.name}.remote-baseline.json"
            if self.workspace is not None
            else None
        )
        remote_root = "/" + str(remote_workspace).strip().strip("/")
        if remote_root == "/":
            raise ValueError("remote workspace must not be root")
        if isolate_run_workspace and self.workspace is not None:
            run_name = re.sub(
                r"[^A-Za-z0-9._-]+",
                "-",
                self.workspace.name,
            ).strip("-._")[:100] or "run"
            self.remote_workspace = posixpath.join(remote_root, run_name)
        else:
            self.remote_workspace = remote_root
        self.runner = runner or LocalProcessRunner(
            timeout_seconds=timeout_seconds
        )

    def _connection_args(self, *, scp: bool = False) -> list[str]:
        args = [
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-P" if scp else "-p",
            str(self.port),
        ]
        if self.proxy_jump:
            args.extend(("-J", self.proxy_jump))
        if self.identities_only:
            args.extend(("-o", "IdentitiesOnly=yes"))
        if self.certificate_file:
            args.extend(("-o", f"CertificateFile={self.certificate_file}"))
        if self.identity_file:
            args.extend(("-i", self.identity_file))
        return args

    def _remote_cwd(self, cwd: str | None) -> str | None:
        if cwd is None or not str(cwd).strip():
            return None
        raw = str(cwd).strip()
        if raw == self.remote_workspace or raw.startswith(self.remote_workspace + "/"):
            return raw
        candidate = Path(raw)
        if not candidate.is_absolute():
            return posixpath.join(self.remote_workspace, raw.replace("\\", "/"))
        if self.workspace is None:
            return raw
        try:
            relative = candidate.resolve().relative_to(self.workspace)
        except (OSError, ValueError) as exc:
            raise ValueError("SSH cwd is outside the task workspace") from exc
        return posixpath.join(
            self.remote_workspace,
            relative.as_posix(),
        )

    def service_command(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
    ) -> list[str]:
        """Build a non-interactive SSH service channel for a typed worker."""

        if not argv:
            raise ValueError("SSH service argv must not be empty")
        remote = shlex.join([str(item) for item in argv])
        remote_cwd = self._remote_cwd(cwd)
        if remote_cwd:
            remote = f"cd -- {shlex.quote(remote_cwd)} && {remote}"
        target = f"{self.user}@{self.host}" if self.user else self.host
        return [
            "ssh",
            "-T",
            *self._connection_args(),
            "--",
            target,
            remote,
        ]

    def remote_workspace_path(self, path: str | Path) -> str:
        if self.workspace is None:
            raise ValueError("SSH workspace path mapping requires a local workspace")
        candidate = Path(path).resolve()
        try:
            relative = candidate.relative_to(self.workspace)
        except ValueError as exc:
            raise ValueError("SSH workspace path is outside the task workspace") from exc
        return posixpath.join(self.remote_workspace, relative.as_posix())

    def workspace_path_exists(self, path: str | Path) -> bool:
        remote_path = self.remote_workspace_path(path)
        result = self.run(["test", "-e", remote_path])
        return int(result.exit_code) == 0

    def workspace_git_repository(self, path: str | Path) -> bool:
        remote_path = self.remote_workspace_path(path)
        result = self.run(
            ["git", "-C", remote_path, "rev-parse", "--is-inside-work-tree"]
        )
        return (
            int(result.exit_code) == 0
            and str(result.stdout or "").strip() == "true"
        )

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
        timeout_seconds: float | None = None,
    ) -> ProcessResult:
        command = self.service_command(argv, cwd=cwd)
        if timeout_seconds is not None and timeout_seconds > 0:
            return self.runner.run(
                command,
                env=env,
                input_text=input_text,
                timeout_seconds=timeout_seconds,
            )
        return self.runner.run(command, env=env, input_text=input_text)

    def stage_workspace(self, *, timeout_seconds: float = 180.0) -> None:
        """Upload the local run workspace to this runner's remote directory.

        The archive is content-hashed and verified on the remote host before it
        is extracted.  This is intentionally a workspace staging primitive, not
        a per-command synchronization loop: resumed runs keep their remote
        workspace once staged, and tool outputs remain owned by the run.
        """

        if self.workspace is None or not self.workspace.is_dir():
            raise ValueError("SSH workspace staging requires a local workspace directory")
        for current_root, directory_names, file_names in os.walk(
            self.workspace,
            followlinks=False,
        ):
            current = Path(current_root)
            for name in (*directory_names, *file_names):
                item = current / name
                if item.is_symlink():
                    raise ValueError(
                        "SSH workspace staging must not contain symbolic links"
                    )
                if not (item.is_dir() or item.is_file()):
                    raise ValueError(
                        "SSH workspace staging may contain only regular files and directories"
                    )
        local_size = sum(
            path.stat().st_size
            for path in self.workspace.rglob("*")
            if path.is_file() and not path.is_symlink()
        )
        if local_size > self.workspace_limit_bytes:
            raise ValueError("SSH workspace staging exceeds the workspace limit")
        digest = hashlib.sha256()
        with tempfile.TemporaryDirectory(prefix="netsec-workspace-") as temporary:
            archive_path = Path(temporary) / "workspace.tar.gz"
            with tarfile.open(archive_path, "w:gz") as archive:
                for item in sorted(self.workspace.iterdir(), key=lambda entry: entry.name):
                    archive.add(item, arcname=item.name, recursive=True)
            _validate_staging_archive(archive_path)
            with archive_path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            expected_sha = digest.hexdigest()
            remote_archive = (
                f"/tmp/netsec-workspace-{expected_sha[:24]}-{uuid.uuid4().hex[:12]}.tar.gz"
            )
            target = f"{self.user}@{self.host}" if self.user else self.host
            scp_command = ["scp", "-q", *self._connection_args(scp=True)]
            scp_command.extend((str(archive_path), f"{target}:{remote_archive}"))
            copied = self.runner.run(scp_command)
            if int(copied.exit_code) != 0:
                detail = str(copied.stderr or copied.stdout or "").strip()[:500]
                cleanup_command = f"rm -f -- {shlex.quote(remote_archive)}"
                self.runner.run(
                    [
                        "ssh",
                        "-T",
                        *self._connection_args(),
                        "--",
                        target,
                        cleanup_command,
                    ]
                )
                raise RuntimeError(f"SSH workspace upload failed: {detail or 'scp failed'}")
            quoted_remote_dir = shlex.quote(self.remote_workspace)
            quoted_archive = shlex.quote(remote_archive)
            cleanup_command = shlex.quote(
                f"rm -f -- {shlex.quote(remote_archive)}"
            )
            remote_command = (
                "set -e; "
                f"trap {cleanup_command} EXIT; "
                f"mkdir -p -- {quoted_remote_dir}; "
                f"actual=$(sha256sum -- {quoted_archive} | awk '{{print $1}}'); "
                f"test \"$actual\" = {shlex.quote(expected_sha)}; "
                f"tar -xzf {quoted_archive} -C {quoted_remote_dir}"
            )
            ssh_command = [
                "ssh",
                "-T",
                *self._connection_args(),
            ]
            ssh_command.extend(("--", target, remote_command))
            extracted = self.runner.run(ssh_command)
            if int(extracted.exit_code) != 0:
                detail = str(extracted.stderr or extracted.stdout or "").strip()[:500]
                raise RuntimeError(
                    "SSH workspace verification/extraction failed: "
                    + (detail or "remote command failed")
                )
            hashes = self._workspace_file_hashes(self.workspace)
            self._write_workspace_baseline(hashes)
            with self._mirror_lock:
                self._mirror_hashes = dict(hashes)
                self._mirror_manifest = self._workspace_fingerprints(self.workspace)
                self._mirror_revision = max(1, self._mirror_revision)

    @staticmethod
    def _workspace_file_hashes(root: Path) -> dict[str, str]:
        hashes: dict[str, str] = {}
        for current_root, directories, files in os.walk(root, followlinks=False):
            directories.sort()
            current = Path(current_root)
            for name in sorted(files):
                path = current / name
                if path.is_symlink() or not path.is_file():
                    continue
                relative = path.relative_to(root).as_posix()
                digest = hashlib.sha256()
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                hashes[relative] = digest.hexdigest()
        return hashes

    @staticmethod
    def _workspace_fingerprints(root: Path) -> dict[str, tuple[int, str]]:
        fingerprints: dict[str, tuple[int, str]] = {}
        for current_root, directories, files in os.walk(root, followlinks=False):
            directories.sort()
            current = Path(current_root)
            for name in sorted(files):
                path = current / name
                if path.is_symlink() or not path.is_file():
                    continue
                relative = path.relative_to(root).as_posix()
                stat = path.stat()
                fingerprints[relative] = (int(stat.st_size), str(stat.st_mtime_ns))
        return fingerprints

    @staticmethod
    def _workspace_tree_digest(hashes: Mapping[str, str]) -> str:
        return hashlib.sha256(
            json.dumps(
                dict(sorted(hashes.items())),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

    def _write_workspace_baseline(self, hashes: Mapping[str, str]) -> None:
        if self._baseline_path is None:
            return
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{self._baseline_path.name}.",
            dir=self._baseline_path.parent,
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(dict(sorted(hashes.items())), stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self._baseline_path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _read_workspace_baseline(self) -> dict[str, str]:
        if self._baseline_path is None or not self._baseline_path.is_file():
            return {}
        try:
            raw = json.loads(self._baseline_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, Mapping):
            return {}
        return {
            str(key): str(value)
            for key, value in raw.items()
            if isinstance(key, str) and isinstance(value, str)
        }

    def pull_workspace(self, *, timeout_seconds: float = 180.0) -> dict[str, Any]:
        """Return remote workspace changes with verified local readback."""

        with self._mirror_lock:
            return self._pull_workspace_locked(timeout_seconds=timeout_seconds)

    def _pull_workspace_locked(
        self,
        *,
        timeout_seconds: float = 180.0,
    ) -> dict[str, Any]:
        """Return remote workspace changes with verified local readback."""

        if self.workspace is None or not self.workspace.is_dir():
            raise ValueError("SSH workspace pull requires a local workspace directory")
        target = f"{self.user}@{self.host}" if self.user else self.host
        remote_archive = f"/tmp/netsec-workspace-pull-{uuid.uuid4().hex}.tar.gz"
        quoted_workspace = shlex.quote(self.remote_workspace)
        quoted_archive = shlex.quote(remote_archive)
        limit = int(self.workspace_limit_bytes)
        remote_command = (
            "set -e; "
            f"test -d {quoted_workspace}; "
            f"size=$(du -sb -- {quoted_workspace} | awk '{{print $1}}'); "
            f"test \"$size\" -le {limit}; "
            f"tar -czf {quoted_archive} -C {quoted_workspace} .; "
            f"chmod 600 {quoted_archive}"
        )
        try:
            archived = self.runner.run(
                [
                    "ssh",
                    "-T",
                    *self._connection_args(),
                    "--",
                    target,
                    remote_command,
                ]
            )
            if int(archived.exit_code) != 0:
                detail = str(archived.stderr or archived.stdout or "").strip()[:500]
                raise RuntimeError(
                    "SSH workspace pull archive failed: "
                    + (detail or "remote command failed")
                )
            with tempfile.TemporaryDirectory(prefix="netsec-workspace-pull-") as temporary:
                local_archive = Path(temporary) / "remote-workspace.tar.gz"
                copied = self.runner.run(
                    [
                        "scp",
                        "-q",
                        *self._connection_args(scp=True),
                        f"{target}:{remote_archive}",
                        str(local_archive),
                    ]
                )
                if int(copied.exit_code) != 0:
                    detail = str(copied.stderr or copied.stdout or "").strip()[:500]
                    raise RuntimeError(
                        "SSH workspace pull transfer failed: "
                        + (detail or "scp failed")
                    )
                _validate_staging_archive(
                    local_archive,
                    max_bytes=self.workspace_limit_bytes,
                )
                extracted = Path(temporary) / "remote"
                extracted.mkdir()
                _extract_staging_archive(local_archive, extracted)
                summary = self._merge_remote_workspace(extracted)
                remote_hashes = self._workspace_file_hashes(extracted)
                self._write_workspace_baseline(remote_hashes)
                self._mirror_manifest = None
                self._mirror_hashes = dict(remote_hashes)
                self._mirror_revision += 1
                summary["revision"] = self._mirror_revision
                return summary
        finally:
            try:
                self.runner.run(
                    [
                        "ssh",
                        "-T",
                        *self._connection_args(),
                        "--",
                        target,
                        f"rm -f -- {quoted_archive}",
                    ]
                )
            except Exception:
                pass

    def _merge_remote_workspace(self, remote_root: Path) -> dict[str, Any]:
        assert self.workspace is not None
        remote_hashes = self._workspace_file_hashes(remote_root)
        local_hashes = self._workspace_file_hashes(self.workspace)
        baseline = self._read_workspace_baseline() or dict(local_hashes)
        added: list[str] = []
        modified: list[str] = []
        deleted: list[str] = []
        conflicts: list[dict[str, str]] = []
        backup_root: Path | None = None

        def backup(relative: str) -> str:
            nonlocal backup_root
            if backup_root is None:
                backup_root = (
                    self.workspace.parent
                    / f".{self.workspace.name}.sync-conflicts"
                    / uuid.uuid4().hex
                )
            source = self.workspace / Path(*PurePosixPath(relative).parts)
            destination = backup_root / Path(*PurePosixPath(relative).parts)
            if source.is_file() and not source.is_symlink():
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            return str(destination)

        for relative, remote_hash in sorted(remote_hashes.items()):
            source = remote_root / Path(*PurePosixPath(relative).parts)
            destination = self.workspace / Path(*PurePosixPath(relative).parts)
            local_hash = local_hashes.get(relative)
            baseline_hash = baseline.get(relative)
            if local_hash != remote_hash:
                if local_hash is not None and baseline_hash is not None and local_hash != baseline_hash and remote_hash != baseline_hash:
                    conflicts.append(
                        {
                            "path": relative,
                            "resolution": "remote_applied",
                            "local_backup": backup(relative),
                        }
                    )
                elif local_hash is None and relative in baseline:
                    conflicts.append(
                        {
                            "path": relative,
                            "resolution": "remote_restored",
                            "local_backup": "",
                        }
                    )
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
                if local_hash is None:
                    added.append(relative)
                else:
                    modified.append(relative)

        for relative in sorted(set(baseline) - set(remote_hashes)):
            destination = self.workspace / Path(*PurePosixPath(relative).parts)
            local_hash = local_hashes.get(relative)
            if not destination.exists():
                continue
            if local_hash == baseline.get(relative):
                destination.unlink()
                deleted.append(relative)
            else:
                conflicts.append(
                    {
                        "path": relative,
                        "resolution": "remote_deleted",
                        "local_backup": backup(relative),
                    }
                )
                if destination.exists():
                    destination.unlink()
                deleted.append(relative)

        verified_hashes = self._workspace_file_hashes(self.workspace)
        for relative, remote_hash in remote_hashes.items():
            if verified_hashes.get(relative) != remote_hash:
                raise RuntimeError(
                    "SSH workspace local readback verification failed: " + relative
                )
        for relative in set(baseline) - set(remote_hashes):
            if (self.workspace / Path(*PurePosixPath(relative).parts)).exists():
                raise RuntimeError(
                    "SSH workspace deletion readback verification failed: " + relative
                )
        return {
            "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
            "status": "completed",
            "verified": True,
            "sync_mode": "full",
            "remote_workspace": self.remote_workspace,
            "local_workspace": str(self.workspace),
            "baseline_tree_sha256": self._workspace_tree_digest(baseline),
            "remote_tree_sha256": self._workspace_tree_digest(remote_hashes),
            "added": added[:200],
            "modified": modified[:200],
            "deleted": deleted[:200],
            "conflicts": conflicts[:200],
            "counts": {
                "added": len(added),
                "modified": len(modified),
                "deleted": len(deleted),
                "conflicts": len(conflicts),
            },
            "truncated": any(len(values) > 200 for values in (added, modified, deleted, conflicts)),
            "conflict_backup_directory": str(backup_root) if backup_root else "",
        }

    def sync_workspace(self, *, timeout_seconds: float = 180.0) -> dict[str, Any]:
        """Incrementally mirror remote-generated files into the local workspace."""

        with self._mirror_lock:
            return self._sync_workspace_locked(timeout_seconds=timeout_seconds)

    def _sync_workspace_locked(self, *, timeout_seconds: float) -> dict[str, Any]:
        assert self.workspace is not None
        if not self.workspace.is_dir():
            raise ValueError("SSH workspace sync requires a local workspace directory")
        manifest = self._read_remote_workspace_manifest(
            timeout_seconds=timeout_seconds
        )
        previous = self._mirror_manifest or self._workspace_fingerprints(
            self.workspace
        )
        baseline = dict(
            self._mirror_hashes
            or self._read_workspace_baseline()
            or self._workspace_file_hashes(self.workspace)
        )
        changed = sorted(
            relative
            for relative, fingerprint in manifest.items()
            if previous.get(relative) != fingerprint
        )
        deleted = sorted(
            relative
            for relative in previous
            if relative in baseline and relative not in manifest
        )
        if not changed and not deleted:
            self._mirror_manifest = manifest
            self._mirror_hashes = baseline
            return self._workspace_sync_summary(
                status="unchanged",
                baseline=baseline,
                remote_hashes=baseline,
                added=[],
                modified=[],
                deleted=[],
                conflicts=[],
                backup_root=None,
                revision=self._mirror_revision,
            )

        try:
            with tempfile.TemporaryDirectory(prefix="netsec-workspace-sync-") as temporary:
                remote_hashes: dict[str, str] = {}
                remote_root = Path(temporary) / "remote"
                remote_root.mkdir()
                if changed:
                    remote_hashes = self._fetch_changed_remote_files(
                        changed,
                        remote_root,
                        timeout_seconds=timeout_seconds,
                    )
                result = self._merge_remote_changes(
                    remote_root,
                    remote_hashes=remote_hashes,
                    deleted=deleted,
                    baseline=baseline,
                )
                updated_baseline = dict(baseline)
                updated_baseline.update(remote_hashes)
                for relative in deleted:
                    updated_baseline.pop(relative, None)
                self._write_workspace_baseline(updated_baseline)
                self._mirror_manifest = manifest
                self._mirror_hashes = updated_baseline
                applied_any = bool(
                    result["added"]
                    or result["modified"]
                    or result["deleted"]
                    or result["conflicts"]
                )
                if applied_any:
                    self._mirror_revision += 1
                return self._workspace_sync_summary(
                    status="completed" if applied_any else "unchanged",
                    baseline=baseline,
                    remote_hashes=updated_baseline,
                    revision=self._mirror_revision,
                    **result,
                )
        except Exception:
            self._mirror_manifest = None
            self._mirror_hashes = None
            raise

    def _workspace_sync_summary(
        self,
        *,
        status: str,
        baseline: Mapping[str, str],
        remote_hashes: Mapping[str, str],
        added: Sequence[str],
        modified: Sequence[str],
        deleted: Sequence[str],
        conflicts: Sequence[Mapping[str, str]],
        backup_root: Path | None,
        revision: int,
        local_tree_sha256: str = "",
    ) -> dict[str, Any]:
        assert self.workspace is not None
        return {
            "schema_version": "netsec.runtime_v3_remote_workspace_sync/1",
            "status": status,
            "verified": True,
            "sync_mode": "incremental",
            "revision": revision,
            "remote_workspace": self.remote_workspace,
            "local_workspace": str(self.workspace),
            "baseline_tree_sha256": self._workspace_tree_digest(baseline),
            "remote_tree_sha256": self._workspace_tree_digest(remote_hashes),
            "local_tree_sha256": local_tree_sha256,
            "added": list(added[:200]),
            "modified": list(modified[:200]),
            "deleted": list(deleted[:200]),
            "conflicts": [dict(item) for item in conflicts[:200]],
            "counts": {
                "added": len(added),
                "modified": len(modified),
                "deleted": len(deleted),
                "conflicts": len(conflicts),
            },
            "truncated": any(
                len(values) > 200 for values in (added, modified, deleted, conflicts)
            ),
            "conflict_backup_directory": str(backup_root) if backup_root else "",
        }

    def _workspace_destination(self, relative: str) -> Path:
        assert self.workspace is not None
        parts = _remote_relative_parts(relative)
        current = self.workspace
        for part in parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("SSH workspace path traverses a symbolic link")
        if not current.parent.resolve().is_relative_to(self.workspace.resolve()):
            raise ValueError("SSH workspace path escaped the local workspace")
        return current

    def _read_remote_workspace_manifest(
        self,
        *,
        timeout_seconds: float,
    ) -> dict[str, tuple[int, str]]:
        target = f"{self.user}@{self.host}" if self.user else self.host
        remote_manifest = f"/tmp/netsec-workspace-manifest-{uuid.uuid4().hex}.gz"
        quoted_root = shlex.quote(self.remote_workspace)
        quoted_manifest = shlex.quote(remote_manifest)
        remote_command = (
            "set -e; umask 077; "
            f"test -d {quoted_root}; "
            f"bad=$(find -P {quoted_root} -mindepth 1 ! -type d ! -type f -print -quit); "
            "test -z \"$bad\" || { echo 'unsupported remote workspace entry' >&2; exit 27; }; "
            f"find -P {quoted_root} -mindepth 1 -type f -printf '%P\\0%s\\0%T@\\0' "
            f"| gzip -c > {quoted_manifest}; "
            f"chmod 600 {quoted_manifest}"
        )
        try:
            listed = self.runner.run(
                [
                    "ssh",
                    "-T",
                    *self._connection_args(),
                    "--",
                    target,
                    remote_command,
                ]
            )
            if int(listed.exit_code) != 0:
                detail = str(listed.stderr or listed.stdout or "").strip()[:500]
                raise RuntimeError(
                    "SSH workspace manifest failed: "
                    + (detail or "remote command failed")
                )
            with tempfile.TemporaryDirectory(prefix="netsec-workspace-manifest-") as temporary:
                local_manifest = Path(temporary) / "manifest.gz"
                copied = self.runner.run(
                    [
                        "scp",
                        "-q",
                        *self._connection_args(scp=True),
                        f"{target}:{remote_manifest}",
                        str(local_manifest),
                    ]
                )
                if int(copied.exit_code) != 0 or not local_manifest.is_file():
                    detail = str(copied.stderr or copied.stdout or "").strip()[:500]
                    raise RuntimeError(
                        "SSH workspace manifest transfer failed: "
                        + (detail or "scp failed")
                    )
                if local_manifest.stat().st_size > 16 * 1024 * 1024:
                    raise ValueError("remote workspace manifest exceeds the size limit")
                with gzip.open(local_manifest, "rb") as stream:
                    blob = stream.read(16 * 1024 * 1024 + 1)
                if len(blob) > 16 * 1024 * 1024:
                    raise ValueError("remote workspace manifest exceeds the size limit")
                return _parse_remote_manifest(
                    blob,
                    total_limit=self.workspace_limit_bytes,
                )
        finally:
            try:
                self.runner.run(
                    [
                        "ssh",
                        "-T",
                        *self._connection_args(),
                        "--",
                        target,
                        f"rm -f -- {quoted_manifest}",
                    ]
                )
            except Exception:
                pass

    def _fetch_changed_remote_files(
        self,
        paths: Sequence[str],
        destination: Path,
        *,
        timeout_seconds: float,
    ) -> dict[str, str]:
        normalized = [PurePosixPath(path).as_posix() for path in sorted(set(paths))]
        for relative in normalized:
            _remote_relative_parts(relative)
        if not normalized:
            return {}
        payload = "\0".join(normalized) + "\0"
        if len(payload.encode("utf-8")) > 8 * 1024 * 1024:
            raise ValueError("remote workspace change manifest is too large")
        target = f"{self.user}@{self.host}" if self.user else self.host
        suffix = uuid.uuid4().hex
        remote_paths = f"/tmp/netsec-workspace-paths-{suffix}"
        remote_hashes = f"/tmp/netsec-workspace-hashes-{suffix}.gz"
        remote_archive = f"/tmp/netsec-workspace-changes-{suffix}.tar.gz"
        quoted_root = shlex.quote(self.remote_workspace)
        quoted_paths = shlex.quote(remote_paths)
        quoted_hashes = shlex.quote(remote_hashes)
        quoted_archive = shlex.quote(remote_archive)
        remote_command = (
            "set -e; umask 077; "
            f"cat > {quoted_paths}; "
            f"cd {quoted_root}; "
            f"xargs -0 -r sha256sum -z -- < {quoted_paths} > {quoted_hashes}.raw; "
            f"gzip -c {quoted_hashes}.raw > {quoted_hashes}; "
            f"rm -f -- {quoted_hashes}.raw; "
            f"tar -czf {quoted_archive} --null --verbatim-files-from -T {quoted_paths}; "
            f"rm -f -- {quoted_paths}; "
            f"chmod 600 {quoted_hashes} {quoted_archive}"
        )
        try:
            archived = self.runner.run(
                [
                    "ssh",
                    "-T",
                    *self._connection_args(),
                    "--",
                    target,
                    remote_command,
                ],
                input_text=payload,
            )
            if int(archived.exit_code) != 0:
                detail = str(archived.stderr or archived.stdout or "").strip()[:500]
                raise RuntimeError(
                    "SSH incremental workspace archive failed: "
                    + (detail or "remote command failed")
                )
            with tempfile.TemporaryDirectory(prefix="netsec-workspace-change-") as temporary:
                root = Path(temporary)
                local_hashes = root / "hashes.gz"
                local_archive = root / "changes.tar.gz"
                for remote_path, local_path in (
                    (remote_hashes, local_hashes),
                    (remote_archive, local_archive),
                ):
                    copied = self.runner.run(
                        [
                            "scp",
                            "-q",
                            *self._connection_args(scp=True),
                            f"{target}:{remote_path}",
                            str(local_path),
                        ]
                    )
                    if int(copied.exit_code) != 0 or not local_path.is_file():
                        detail = str(copied.stderr or copied.stdout or "").strip()[:500]
                        raise RuntimeError(
                            "SSH incremental workspace transfer failed: "
                            + (detail or "scp failed")
                        )
                if local_hashes.stat().st_size > 32 * 1024 * 1024:
                    raise ValueError("remote workspace checksum manifest is too large")
                with gzip.open(local_hashes, "rb") as stream:
                    hash_blob = stream.read(32 * 1024 * 1024 + 1)
                if len(hash_blob) > 32 * 1024 * 1024:
                    raise ValueError("remote workspace checksum manifest is too large")
                expected_hashes = _parse_remote_hashes(hash_blob)
                if set(expected_hashes) != set(normalized):
                    raise RuntimeError(
                        "remote workspace checksum manifest does not match requested paths"
                    )
                _validate_staging_archive(
                    local_archive,
                    max_bytes=self.workspace_limit_bytes,
                )
                destination.mkdir(parents=True, exist_ok=True)
                _extract_staging_archive(local_archive, destination)
                extracted_hashes = self._workspace_file_hashes(destination)
                if extracted_hashes != expected_hashes:
                    raise RuntimeError(
                        "SSH workspace transfer checksum verification failed"
                    )
                return expected_hashes
        finally:
            try:
                self.runner.run(
                    [
                        "ssh",
                        "-T",
                        *self._connection_args(),
                        "--",
                        target,
                        f"rm -f -- {quoted_paths} {quoted_hashes} {quoted_hashes}.raw {quoted_archive}",
                    ]
                )
            except Exception:
                pass

    def _merge_remote_changes(
        self,
        remote_root: Path,
        *,
        remote_hashes: Mapping[str, str],
        deleted: Sequence[str],
        baseline: Mapping[str, str],
    ) -> dict[str, Any]:
        assert self.workspace is not None
        local_hashes = self._workspace_file_hashes(self.workspace)
        added: list[str] = []
        modified: list[str] = []
        deleted_paths: list[str] = []
        conflicts: list[dict[str, str]] = []
        backup_root: Path | None = None

        def backup(relative: str) -> str:
            nonlocal backup_root
            source = self._workspace_destination(relative)
            if not source.exists() or source.is_symlink():
                return ""
            if backup_root is None:
                backup_root = (
                    self.workspace.parent
                    / f".{self.workspace.name}.sync-conflicts"
                    / uuid.uuid4().hex
                )
            destination = backup_root.joinpath(
                *_remote_relative_parts(relative)
            )
            if source.is_file():
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            else:
                raise RuntimeError(
                    "remote workspace conflict cannot replace a non-file path: "
                    + relative
                )
            return str(destination)

        for relative, remote_hash in sorted(remote_hashes.items()):
            source = remote_root.joinpath(*_remote_relative_parts(relative))
            if source.is_symlink() or not source.is_file():
                raise RuntimeError(
                    "remote workspace changed file is not a regular file: " + relative
                )
            destination = self._workspace_destination(relative)
            if destination.exists() and not destination.is_file():
                raise RuntimeError(
                    "remote workspace file conflicts with a local directory: "
                    + relative
                )
            local_hash = local_hashes.get(relative)
            baseline_hash = baseline.get(relative)
            if baseline_hash is None:
                if local_hash == remote_hash:
                    continue
                if local_hash is not None:
                    conflicts.append(
                        {
                            "path": relative,
                            "resolution": "local_collision",
                            "local_backup": backup(relative),
                        }
                    )
                applied = local_hash is not None
            else:
                if remote_hash == baseline_hash:
                    # Only local metadata/content changed; a read-only mirror
                    # must not overwrite an unchanged remote baseline.
                    continue
                if local_hash == remote_hash:
                    continue
                applied = True
                if local_hash is None:
                    conflicts.append(
                        {
                            "path": relative,
                            "resolution": "remote_restored",
                            "local_backup": "",
                        }
                    )
                elif local_hash != baseline_hash:
                    conflicts.append(
                        {
                            "path": relative,
                            "resolution": "remote_applied",
                            "local_backup": backup(relative),
                        }
                    )
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            except OSError as exc:
                raise RuntimeError(
                    "SSH workspace local write failed: "
                    + relative
                    + f" ({type(exc).__name__})"
                ) from exc
            if local_hash is None:
                added.append(relative)
            elif applied:
                modified.append(relative)
            local_hashes[relative] = remote_hash

        for relative in sorted(set(deleted)):
            destination = self._workspace_destination(relative)
            if not destination.exists():
                local_hashes.pop(relative, None)
                continue
            if destination.is_symlink() or destination.is_dir():
                raise RuntimeError(
                    "remote workspace deletion conflicts with a non-file path: "
                    + relative
                )
            local_hash = local_hashes.get(relative)
            if local_hash != baseline.get(relative):
                conflicts.append(
                    {
                        "path": relative,
                        "resolution": "remote_deleted",
                        "local_backup": backup(relative),
                    }
                )
            destination.unlink()
            local_hashes.pop(relative, None)
            deleted_paths.append(relative)

        verified = self._workspace_file_hashes(self.workspace)
        for relative in (*added, *modified):
            expected = remote_hashes.get(relative)
            if expected and verified.get(relative) != expected:
                raise RuntimeError(
                    "SSH workspace local readback verification failed: " + relative
                )
        for relative in deleted_paths:
            if self._workspace_destination(relative).exists():
                raise RuntimeError(
                    "SSH workspace deletion readback verification failed: " + relative
                )
        return {
            "added": added,
            "modified": modified,
            "deleted": deleted_paths,
            "conflicts": conflicts,
            "backup_root": backup_root,
            "local_tree_sha256": self._workspace_tree_digest(verified),
        }

    def open_shell(
        self,
        *,
        cwd: str | None = None,
        timeout_seconds: float = 300,
    ) -> "PersistentProcessSession":
        """Open one persistent POSIX shell over the same SSH trust boundary."""

        command = [
            "ssh",
            "-T",
            *self._connection_args(),
        ]
        remote_cwd = self._remote_cwd(cwd)
        remote = (
            f"cd -- {shlex.quote(remote_cwd)} && exec /bin/sh"
            if remote_cwd
            else "exec /bin/sh"
        )
        command.extend(
            (
                "--",
                f"{self.user}@{self.host}" if self.user else self.host,
                remote,
            )
        )
        return PersistentProcessSession(
            command,
            timeout_seconds=timeout_seconds,
            output_limit=getattr(self.runner, "output_limit", 1_000_000),
            marker_command=lambda marker: f"echo {marker}:$?",
        ).start()

    def open_process(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 5,
        output_limit: int = 1_000_000,
    ) -> "InteractiveProcessSession":
        remote_cwd = self._remote_cwd(cwd)
        remote = shlex.join([str(item) for item in argv])
        if remote_cwd:
            remote = f"cd -- {shlex.quote(remote_cwd)} && {remote}"
        command = [
            "ssh",
            "-T",
            *self._connection_args(),
        ]
        command.extend(
            (
                "--",
                f"{self.user}@{self.host}" if self.user else self.host,
                remote,
            )
        )
        return InteractiveProcessSession(
            command,
            env=env,
            timeout_seconds=timeout_seconds,
            output_limit=output_limit,
        ).start()


def _workspace_supplementary_gid(
    *,
    workspace_mode: int,
    workspace_gid: int,
    user: str,
) -> int | None:
    """Keep the configured container UID while joining the workspace group."""

    if not (workspace_mode & 0o020):
        return None
    configured_gid: int | None = None
    if ":" in user:
        try:
            configured_gid = int(user.split(":", 1)[1])
        except (TypeError, ValueError):
            configured_gid = None
    if configured_gid == workspace_gid:
        return None
    return workspace_gid


class ContainerProcessRunner:
    """Run argv inside a least-privilege, task-scoped container.

    The Host launches the container engine, but commands execute only inside the
    container. The run workspace is the only writable bind mount; the image root
    filesystem is read-only and host environment variables are not inherited.
    """

    def __init__(
        self,
        *,
        engine: str,
        image: str,
        workspace: str | Path,
        workspace_mount: str = "/workspace",
        network_mode: str = "none",
        user: str = "65532:65532",
        memory: str = "1g",
        cpus: str = "2",
        pids_limit: int = 512,
        tmpfs_size: str = "128m",
        timeout_seconds: float = 120,
        output_limit: int = 1_000_000,
        env_allowlist: Sequence[str] = (),
        runner: LocalProcessRunner | None = None,
    ) -> None:
        engine_value = str(engine).strip()
        image_value = str(image).strip()
        if not engine_value:
            raise ValueError("container engine is required")
        if not image_value:
            raise ValueError("container image is required")
        mount = "/" + str(workspace_mount).strip().strip("/")
        if mount == "/":
            raise ValueError("container workspace mount must not be root")
        network = str(network_mode).strip() or "none"
        if network == "host":
            raise ValueError("host networking is not an allowed container boundary")
        self.engine = engine_value
        self.image = image_value
        self.workspace = Path(workspace).resolve()
        self.workspace_mount = mount
        self.network_mode = network
        self.user = str(user).strip()
        self.memory = str(memory).strip()
        self.cpus = str(cpus).strip()
        self.pids_limit = int(pids_limit)
        self.tmpfs_size = str(tmpfs_size).strip()
        self.timeout_seconds = float(timeout_seconds)
        self.output_limit = int(output_limit)
        self.env_allowlist = frozenset(str(item) for item in env_allowlist)
        self.runner = runner or LocalProcessRunner(
            timeout_seconds=self.timeout_seconds,
            output_limit=self.output_limit,
        )

    def _container_cwd(self, cwd: str | None) -> str:
        if cwd is None or not str(cwd).strip():
            return self.workspace_mount
        raw = str(cwd).strip()
        if raw == self.workspace_mount or raw.startswith(self.workspace_mount + "/"):
            relative = raw[len(self.workspace_mount) :].lstrip("/")
        else:
            candidate = Path(raw)
            if not candidate.is_absolute():
                relative = raw
            else:
                try:
                    relative = str(candidate.resolve().relative_to(self.workspace))
                except (OSError, ValueError) as exc:
                    raise ValueError(
                        "container cwd is outside the task workspace"
                    ) from exc
        normalized = posixpath.normpath(relative.replace("\\", "/"))
        if normalized in {"", "."}:
            return self.workspace_mount
        if normalized == ".." or normalized.startswith("../"):
            raise ValueError("container cwd is outside the task workspace")
        return posixpath.join(self.workspace_mount, normalized)

    def _environment(self, env: Mapping[str, str] | None) -> list[str]:
        requested = dict(env or {})
        unexpected = sorted(set(requested) - self.env_allowlist)
        if unexpected:
            raise ValueError(
                "container environment keys are not allowed: "
                + ",".join(unexpected)
            )
        result: list[str] = []
        for key in sorted(requested):
            value = str(requested[key])
            if not key or "=" in key or "\x00" in value:
                raise ValueError("invalid container environment entry")
            result.extend(("-e", f"{key}={value}"))
        return result

    def _workspace_group_add(self) -> int | None:
        if os.name != "posix" or not self.user:
            return None
        try:
            workspace_stat = self.workspace.stat()
        except OSError:
            return None
        return _workspace_supplementary_gid(
            workspace_mode=int(workspace_stat.st_mode),
            workspace_gid=int(workspace_stat.st_gid),
            user=self.user,
        )

    def _container_command(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None,
        env: Mapping[str, str] | None,
        name: str = "",
        interactive: bool = False,
    ) -> list[str]:
        command = [
            self.engine,
            "run",
            "--rm",
            "--init",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            str(max(1, self.pids_limit)),
            "--memory",
            self.memory,
            "--cpus",
            self.cpus,
            "--network",
            self.network_mode,
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={self.tmpfs_size}",
            "--mount",
            f"type=bind,src={self.workspace},dst={self.workspace_mount}",
            "--workdir",
            self._container_cwd(cwd),
        ]
        if interactive:
            command.append("-i")
        if self.user:
            command.extend(("--user", self.user))
        group_add = self._workspace_group_add()
        if group_add is not None:
            command.extend(("--group-add", str(group_add)))
        if name:
            command.extend(("--name", name))
        command.extend(self._environment(env))
        command.append(self.image)
        command.extend(str(item) for item in argv)
        return command

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
        timeout_seconds: float | None = None,
    ) -> ProcessResult:
        if not argv:
            raise ValueError("container argv must not be empty")
        command = self._container_command(argv, cwd=cwd, env=env)
        if timeout_seconds is not None and timeout_seconds > 0:
            return self.runner.run(
                command,
                input_text=input_text,
                timeout_seconds=timeout_seconds,
            )
        return self.runner.run(command, input_text=input_text)

    def open_shell(
        self,
        *,
        cwd: str | None = None,
        timeout_seconds: float = 300,
    ) -> "PersistentProcessSession":
        name = f"netsec-v3-{uuid.uuid4().hex[:20]}"
        command = self._container_command(
            ["/bin/sh"],
            cwd=cwd,
            env=None,
            name=name,
            interactive=True,
        )
        return PersistentProcessSession(
            command,
            timeout_seconds=timeout_seconds,
            output_limit=self.output_limit,
            marker_command=lambda marker: f"echo {marker}:$?",
            cleanup_command=[self.engine, "rm", "-f", name],
        ).start()

    def open_process(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 5,
        output_limit: int = 1_000_000,
    ) -> "InteractiveProcessSession":
        if not argv:
            raise ValueError("container argv must not be empty")
        name = f"netsec-v3-{uuid.uuid4().hex[:20]}"
        command = self._container_command(
            argv,
            cwd=cwd,
            env=env,
            name=name,
            interactive=True,
        )
        return InteractiveProcessSession(
            command,
            timeout_seconds=timeout_seconds,
            output_limit=output_limit,
            cleanup_command=[self.engine, "rm", "-f", name],
        ).start()


class PersistentProcessSession:
    """Long-lived process with serialized commands and marker-delimited reads."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 120,
        output_limit: int = 1_000_000,
        marker_command: Callable[[str], str] | None = None,
        cleanup_command: Sequence[str] | None = None,
    ) -> None:
        self.argv = list(argv)
        self.cwd = cwd
        self.env = dict(env or {})
        self.timeout_seconds = timeout_seconds
        self.output_limit = max(1, int(output_limit))
        self.marker_command = marker_command or (lambda marker: marker)
        self.cleanup_command = list(cleanup_command or ())
        self._process: subprocess.Popen[bytes] | None = None
        self._chunks: queue.Queue[bytes | None] = queue.Queue(maxsize=512)
        self._lock = threading.RLock()
        self._stream_truncated = False
        self.last_exit_code = 0
        self.last_output_truncated = False

    def start(self) -> PersistentProcessSession:
        if self._process is not None:
            return self
        self._process = subprocess.Popen(
            self.argv,
            cwd=self.cwd,
            env={**inherited_process_environment(), **self.env},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=os.name != "nt",
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            ),
        )
        assert self._process.stdout is not None
        threading.Thread(target=self._reader, daemon=True).start()
        return self

    def _reader(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            self._put_chunk(None)
            return
        stream = process.stdout
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                self._put_chunk(bytes(chunk))
        finally:
            self._put_chunk(None)

    def _put_chunk(self, chunk: bytes | None) -> None:
        while True:
            try:
                self._chunks.put_nowait(chunk)
                return
            except queue.Full:
                self._stream_truncated = True
                try:
                    self._chunks.get_nowait()
                except queue.Empty:
                    continue

    def run_line(
        self,
        line: str,
        *,
        timeout_seconds: float | None = None,
    ) -> str:
        if self._process is None or self._process.stdin is None:
            self.start()
        assert self._process is not None and self._process.stdin is not None
        self._stream_truncated = False
        self.last_output_truncated = False
        marker = f"__NVS_DONE_{uuid.uuid4().hex}__"
        command = f"{line}\n{self.marker_command(marker)}\n".encode("utf-8")
        with self._lock:
            self._process.stdin.write(command)
            self._process.stdin.flush()
            configured_timeout = float(self.timeout_seconds)
            if timeout_seconds is not None and float(timeout_seconds) > 0:
                configured_timeout = min(configured_timeout, float(timeout_seconds))
            timeout = remaining_timeout_seconds(configured_timeout)
            started = time.monotonic()
            marker_bytes = marker.encode("utf-8")
            pending = bytearray()
            output = bytearray()
            truncated = False
            while True:
                try:
                    remaining = timeout - (time.monotonic() - started)
                    if remaining <= 0:
                        raise queue.Empty
                    item = self._chunks.get(timeout=remaining)
                except queue.Empty as exc:
                    truncated = self._append_bounded(output, pending) or truncated
                    self.last_output_truncated = bool(
                        truncated or self._stream_truncated
                    )
                    partial = output.decode("utf-8", errors="replace").replace(
                        "\r\n", "\n"
                    ).strip("\n")
                    self.close()
                    raise ToolTimeoutError(
                        "persistent process timed out",
                        stdout=partial,
                        stdout_truncated=self.last_output_truncated,
                    ) from exc
                if item is None:
                    raise RuntimeError("persistent process exited")
                pending.extend(item)
                marker_index = pending.find(marker_bytes)
                if marker_index >= 0:
                    newline_index = pending.find(b"\n", marker_index)
                    if newline_index >= 0:
                        truncated = self._append_bounded(
                            output, pending[:marker_index]
                        ) or truncated
                        marker_tail = pending[
                            marker_index + len(marker_bytes) : newline_index
                        ].strip()
                        if not marker_tail.startswith(b":"):
                            self.last_exit_code = 0
                            self.last_output_truncated = bool(
                                truncated or self._stream_truncated
                            )
                            break
                        try:
                            self.last_exit_code = int(
                                marker_tail[1:].decode("ascii")
                            )
                        except (UnicodeDecodeError, ValueError):
                            self.last_exit_code = 1
                        self.last_output_truncated = bool(
                            truncated or self._stream_truncated
                        )
                        break
                keep = min(len(marker_bytes), len(pending))
                if len(pending) > self.output_limit + len(marker_bytes) + 4096:
                    flush_end = max(0, len(pending) - keep)
                    truncated = self._append_bounded(
                        output, pending[:flush_end]
                    ) or truncated
                    pending = bytearray(pending[flush_end:])
            return (
                output.decode("utf-8", errors="replace")
                .replace("\r\n", "\n")
                .strip("\n")
            )

    def _append_bounded(self, output: bytearray, chunk: bytes | bytearray) -> bool:
        if not chunk:
            return False
        if len(output) >= self.output_limit:
            return True
        remaining = self.output_limit - len(output)
        bounded = chunk[:remaining]
        output.extend(bounded)
        return len(chunk) > len(bounded)

    def close(self) -> None:
        process = self._process
        self._process = None
        if process is not None:
            LocalProcessRunner._kill_tree(process)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
        if self.cleanup_command:
            subprocess.run(
                self.cleanup_command,
                capture_output=True,
                check=False,
            )
            self.cleanup_command = []


class InteractiveProcessSession:
    """Byte-oriented long-lived process for interactive exploit/debug sessions."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 5,
        output_limit: int = 1_000_000,
        cleanup_command: Sequence[str] | None = None,
    ) -> None:
        self.argv = [str(item) for item in argv]
        self.cwd = cwd
        self.env = dict(env or {})
        self.timeout_seconds = float(timeout_seconds)
        self.output_limit = int(output_limit)
        self.cleanup_command = list(cleanup_command or ())
        self._process: subprocess.Popen[bytes] | None = None
        self._chunks: queue.Queue[bytes | None] = queue.Queue(maxsize=256)
        self._eof = False
        self._lock = threading.RLock()

    def start(self) -> "InteractiveProcessSession":
        if self._process is not None:
            return self
        self._eof = False
        self._process = subprocess.Popen(
            self.argv,
            cwd=self.cwd,
            env={**inherited_process_environment(), **self.env},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
            start_new_session=os.name != "nt",
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            ),
        )
        assert self._process.stdout is not None
        threading.Thread(target=self._reader, daemon=True).start()
        return self

    def _reader(self) -> None:
        process = self._process
        if process is None or process.stdout is None:
            self._chunks.put(None)
            return
        reader = getattr(process.stdout, "read1", process.stdout.read)
        try:
            while True:
                chunk = reader(4096)
                if not chunk:
                    break
                self._put_chunk(bytes(chunk))
        finally:
            self._eof = True
            self._put_chunk(None)

    def _put_chunk(self, chunk: bytes | None) -> None:
        while True:
            try:
                self._chunks.put_nowait(chunk)
                return
            except queue.Full:
                try:
                    self._chunks.get_nowait()
                except queue.Empty:
                    continue

    @property
    def alive(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def send(self, data: bytes | str, *, newline: bool = False) -> int:
        process = self._process
        if process is None or process.stdin is None:
            raise RuntimeError("interactive process is not running")
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if newline:
            payload += b"\n"
        with self._lock:
            process.stdin.write(payload)
            process.stdin.flush()
        return len(payload)

    def receive(self, timeout_seconds: float | None = None) -> bytes:
        timeout = remaining_timeout_seconds(
            self.timeout_seconds
            if timeout_seconds is None
            else float(timeout_seconds)
        )
        output = bytearray()
        try:
            first = self._chunks.get(timeout=max(0.001, timeout))
        except queue.Empty:
            return b""
        if first is None:
            return b""
        output.extend(first)
        while len(output) < self.output_limit:
            try:
                chunk = self._chunks.get_nowait()
            except queue.Empty:
                break
            if chunk is None:
                break
            remaining = self.output_limit - len(output)
            output.extend(chunk[:remaining])
        return bytes(output)

    def close(self) -> None:
        process = self._process
        self._process = None
        if process is not None:
            LocalProcessRunner._kill_tree(process)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
        if self.cleanup_command:
            subprocess.run(
                self.cleanup_command,
                capture_output=True,
                check=False,
            )
            self.cleanup_command = []


class PersistentShellSession(PersistentProcessSession):
    """Persistent interactive shell with an echo-based command marker."""

    def __init__(
        self,
        argv: Sequence[str] | None = None,
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_seconds: float = 120,
        output_limit: int = 1_000_000,
    ) -> None:
        shell_argv = list(argv or ())
        if not shell_argv:
            shell_argv = (
                [os.environ.get("COMSPEC", "cmd.exe"), "/Q", "/K"]
                if os.name == "nt"
                else ["/bin/sh"]
            )
        super().__init__(
            shell_argv,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            output_limit=output_limit,
            marker_command=lambda marker: (
                f"echo {marker}:%ERRORLEVEL%"
                if os.name == "nt"
                else f"echo {marker}:$?"
            ),
        )


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    body_truncated: bool = False

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


HttpTransport = Callable[..., Mapping[str, Any]]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _response_headers(headers: Any) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for name, value in headers.items():
        key = str(name)
        text = str(value)
        if key.casefold() == "set-cookie" and key in normalized:
            normalized[key] = f"{normalized[key]}\n{text}"
        else:
            normalized[key] = text
    return normalized


def _request_authority(url: str) -> tuple[str, int | None, int | None]:
    candidate = str(url).strip()
    parsed = urlsplit(candidate if "://" in candidate else "//" + candidate)
    host = (parsed.hostname or "").casefold()
    if not host or parsed.username or parsed.password:
        raise CapabilityArgumentError("request URL must contain a single authority")
    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise CapabilityArgumentError("request URL contains an invalid port") from exc
    scheme = parsed.scheme.casefold()
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return host, explicit_port if explicit_port is not None else default_port, default_port


def _host_header_authority(
    value: str,
    default_port: int | None,
) -> tuple[str, int | None] | None:
    raw = str(value).strip()
    if (
        not raw
        or any(character.isspace() for character in raw)
        or any(character in raw for character in "/\\@,?#")
    ):
        return None
    parsed = urlsplit("//" + raw)
    if (
        not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    return parsed.hostname.casefold(), default_port if port is None else port


def _validate_authority_header(
    url: str,
    headers: Mapping[str, str] | None,
) -> None:
    host_headers = [
        value
        for name, value in dict(headers or {}).items()
        if str(name).casefold() == "host"
    ]
    if not host_headers:
        return
    if len(host_headers) > 1:
        raise CapabilityArgumentError(
            "request must not contain multiple Host headers"
        )
    expected_host, expected_port, default_port = _request_authority(url)
    for value in host_headers:
        supplied = _host_header_authority(str(value), default_port)
        if supplied != (expected_host, expected_port):
            raise CapabilityArgumentError(
                "Host header must match the authorized request URL authority"
            )


def _urllib_transport(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30,
) -> Mapping[str, Any]:
    timeout = remaining_timeout_seconds(timeout)
    request = Request(url, data=body, headers=dict(headers or {}), method=method)
    try:
        response = build_opener_with_address_fallback(_NoRedirect()).open(
            request,
            timeout=timeout,
        )
    except HTTPError as exc:
        try:
            body_bytes, truncated = _read_bounded_response(exc)
        finally:
            exc.close()
        return {
            "status": exc.code,
            "headers": _response_headers(exc.headers),
            "body": body_bytes,
            "body_truncated": truncated,
            "url": url,
        }
    with response:
        body_bytes, truncated = _read_bounded_response(response)
        return {
            "status": response.status,
            "headers": _response_headers(response.headers),
            "body": body_bytes,
            "body_truncated": truncated,
            "url": response.geturl(),
        }


def _read_bounded_response(
    response: Any,
    *,
    limit: int = 8 * 1024 * 1024,
) -> tuple[bytes, bool]:
    try:
        content = bytes(response.read(limit + 1))
    except TypeError as exc:
        raise ValueError(
            "HTTP response stream must support bounded reads"
        ) from exc
    return content[:limit], len(content) > limit


class HttpAdapter:
    def __init__(self, *, transport: HttpTransport | None = None) -> None:
        self.transport = transport or _urllib_transport

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 30,
    ) -> HttpResponse:
        _validate_authority_header(url, headers)
        raw = self.transport(
            method,
            url,
            headers=headers,
            body=body,
            timeout=timeout,
        )
        return HttpResponse(
            status=int(raw.get("status") or 0),
            headers={str(k): str(v) for k, v in dict(raw.get("headers") or {}).items()},
            body=bytes(raw.get("body") or b""),
            url=str(raw.get("url") or url),
            body_truncated=bool(raw.get("body_truncated", False)),
        )


class BrowserDriverPort(Protocol):
    def execute(self, operation: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class BrowserResult:
    status: str
    summary: str
    artifact: ArtifactRef | None = None
    artifact_bytes: bytes = b""
    target: str = ""
    payload: dict[str, Any] = field(default_factory=dict)


class BrowserAdapter:
    def __init__(self, driver: BrowserDriverPort) -> None:
        self.driver = driver

    def execute(self, operation: str, arguments: Mapping[str, Any]) -> BrowserResult:
        raw = self.driver.execute(operation, arguments)
        artifact = (
            ArtifactRef.model_validate(raw["artifact"])
            if isinstance(raw.get("artifact"), Mapping)
            else None
        )
        return BrowserResult(
            status=str(raw.get("status") or "unknown"),
            summary=str(raw.get("summary") or ""),
            artifact=artifact,
            artifact_bytes=bytes(raw.get("artifact_bytes") or b""),
            target=str(raw.get("target") or arguments.get("url") or ""),
            payload=dict(raw.get("payload") or {}),
        )


def probe_playwright_runtime(
    *,
    headless: bool = True,
    timeout_ms: int = 30_000,
    executable_path: str = "",
) -> dict[str, Any]:
    """Launch and close Chromium to verify that the browser runtime is usable."""

    if importlib.util.find_spec("playwright") is None:
        return {
            "status": "unavailable",
            "provider": "playwright_local",
            "detail": "Playwright Python package is not installed",
        }
    playwright: Any = None
    browser: Any = None
    try:
        from playwright.sync_api import sync_playwright

        playwright = sync_playwright().start()
        launch_options: dict[str, Any] = {
            "headless": bool(headless),
            "timeout": max(1, int(timeout_ms)),
        }
        if executable_path:
            launch_options["executable_path"] = str(executable_path)
        browser = playwright.chromium.launch(**launch_options)
        return {
            "status": "available",
            "provider": "playwright_local",
            "detail": "Playwright Chromium launched and closed successfully",
        }
    except Exception as exc:  # noqa: BLE001 - readiness must return structured status
        return {
            "status": "unavailable",
            "provider": "playwright_local",
            "detail": f"Playwright browser probe failed: {type(exc).__name__}: {exc}"[:800],
        }
    finally:
        if browser is not None:
            try:
                browser.close()
            except Exception:  # noqa: BLE001 - best-effort probe cleanup
                pass
        if playwright is not None:
            try:
                playwright.stop()
            except Exception:  # noqa: BLE001 - best-effort probe cleanup
                pass


class PlaywrightBrowserDriver:
    """Serialized Playwright sessions with cross-step cookie/page state."""

    def __init__(
        self,
        *,
        headless: bool = True,
        timeout_ms: int = 30_000,
        executable_path: str = "",
        request_guard: Callable[[str], bool] | None = None,
    ) -> None:
        self.headless = bool(headless)
        self.timeout_ms = int(timeout_ms)
        self.executable_path = str(executable_path or "").strip()
        self.request_guard = request_guard
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="runtime-v3-browser",
        )
        self._playwright: Any = None
        self._sessions: dict[str, dict[str, Any]] = {}
        self._closed = False

    def execute(
        self,
        operation: str,
        arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        if self._closed:
            raise RuntimeError("browser driver is closed")
        return self._executor.submit(
            self._execute_sync,
            operation,
            arguments,
        ).result()

    def probe(self) -> dict[str, Any]:
        """Verify the local browser executable without opening a durable session."""

        if self._closed:
            return {
                "status": "unavailable",
                "provider": "playwright_local",
                "detail": "browser driver is closed",
            }
        return self._executor.submit(self._probe_sync).result()

    def _probe_sync(self) -> dict[str, Any]:
        if self._playwright is None:
            return probe_playwright_runtime(
                headless=self.headless,
                timeout_ms=self.timeout_ms,
                executable_path=self.executable_path,
            )
        browser: Any = None
        try:
            launch_options: dict[str, Any] = {
                "headless": self.headless,
                "timeout": max(1, self.timeout_ms),
            }
            if self.executable_path:
                launch_options["executable_path"] = self.executable_path
            browser = self._playwright.chromium.launch(**launch_options)
            return {
                "status": "available",
                "provider": "playwright_local",
                "detail": "Playwright Chromium launched and closed successfully",
            }
        except Exception as exc:  # noqa: BLE001 - readiness must return structured status
            return {
                "status": "unavailable",
                "provider": "playwright_local",
                "detail": f"Playwright browser probe failed: {type(exc).__name__}: {exc}"[:800],
            }
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:  # noqa: BLE001 - best-effort probe cleanup
                    pass

    def cookies_for_url(self, session_id: str, url: str) -> dict[str, str]:
        """Return browser cookie values for internal HTTP-session bridging only."""

        def collect() -> dict[str, str]:
            session = self._sessions.get(str(session_id))
            if session is None or not url:
                return {}
            try:
                cookies = session["context"].cookies([str(url)])
            except Exception:  # noqa: BLE001 - internal bridge degrades to no cookies
                return {}
            return {
                str(item.get("name") or ""): str(item.get("value") or "")
                for item in cookies
                if str(item.get("name") or "")
            }

        return self._executor.submit(collect).result()

    def _execute_sync(
        self,
        operation: str,
        arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        if os.name == "nt":
            import asyncio

            asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
        session_id = str(
            arguments.get("session_id")
            or arguments.get("_task_id")
            or "default"
        )
        if operation == "close":
            existed = self.close_session(session_id)
            return {
                "status": "ok" if existed else "unknown",
                "summary": (
                    "browser session closed"
                    if existed
                    else "no browser session was open"
                ),
                "target": "",
                "session_id": session_id,
                "artifact_bytes": b"",
                "payload": {"closed": existed},
            }
        if operation == "list":
            return {
                "status": "ok",
                "summary": f"{len(self._sessions)} browser session(s)",
                "target": "",
                "session_id": session_id,
                "artifact_bytes": b"",
                "payload": {"session_count": len(self._sessions)},
            }
        url = str(arguments.get("url") or "")
        session = self._sessions.get(session_id)
        if session is None and not (
            operation == "create"
            or (
                url
                and operation in {"navigate", "goto", "inspect", "dom", "content"}
            )
        ):
            return {
                "status": "error",
                "summary": (
                    "browser session is unavailable; recreate it "
                    "before interacting after pause, resume or restart"
                ),
                "target": "",
                "session_id": session_id,
                "artifact_bytes": b"",
                "payload": {"session_missing": True},
            }
        if self._playwright is None:
            from playwright.sync_api import sync_playwright

            self._playwright = sync_playwright().start()
        if session is None:
            launch_options: dict[str, Any] = {"headless": self.headless}
            if self.executable_path:
                launch_options["executable_path"] = self.executable_path
            browser = self._playwright.chromium.launch(**launch_options)
            context = browser.new_context()
            if self.request_guard is not None:
                context.route("**/*", self._route_request)
                route_websocket = getattr(context, "route_web_socket", None)
                if not callable(route_websocket):
                    context.close()
                    browser.close()
                    self._playwright.stop()
                    self._playwright = None
                    raise RuntimeError(
                        "scoped browser execution requires WebSocket interception"
                    )
                route_websocket("**/*", self._route_web_socket)
            page = context.new_page()
            page.set_default_timeout(self.timeout_ms)
            session = {
                "browser": browser,
                "context": context,
                "page": page,
            }
            self._sessions[session_id] = session
        page = session["page"]
        remaining_ms = max(
            1,
            int(remaining_timeout_seconds(self.timeout_ms / 1000) * 1000),
        )
        page.set_default_timeout(remaining_ms)
        page.set_default_navigation_timeout(remaining_ms)
        navigation_url = url or "about:blank"
        if operation in {
            "create",
            "navigate",
            "goto",
            "inspect",
            "dom",
            "content",
        } and url:
            page.goto(navigation_url, wait_until="domcontentloaded")
        artifact_bytes = b""
        payload: dict[str, Any] = {}
        if operation in {"create", "navigate", "goto", "inspect", "dom", "content"}:
            artifact_bytes = page.content().encode("utf-8")
        elif operation == "screenshot":
            artifact_bytes = page.screenshot(full_page=True)
        elif operation == "evaluate":
            artifact_bytes = str(
                page.evaluate(
                    str(arguments.get("expression") or "document.body.innerText")
                )
            ).encode("utf-8")
        elif operation == "click":
            page.locator(str(arguments.get("selector") or "body")).click()
            artifact_bytes = page.content().encode("utf-8")
        elif operation == "fill":
            page.locator(str(arguments.get("selector") or "body")).fill(
                str(arguments.get("value") or "")
            )
            artifact_bytes = page.content().encode("utf-8")
        elif operation == "press":
            page.locator(str(arguments.get("selector") or "body")).press(
                str(arguments.get("key") or "Enter")
            )
            artifact_bytes = page.content().encode("utf-8")
        elif operation == "wait":
            selector = str(arguments.get("selector") or "")
            if selector:
                page.wait_for_selector(selector)
            else:
                page.wait_for_load_state("networkidle")
            artifact_bytes = page.content().encode("utf-8")
        elif operation not in {"create", "navigate", "goto"}:
            raise ValueError(f"unsupported browser operation: {operation}")
        payload["cookie_names"] = sorted(
            {
                str(item.get("name") or "")
                for item in session["context"].cookies()
                if str(item.get("name") or "")
            }
        )
        return {
            "status": "ok",
            "summary": f"browser {operation}: {page.url}",
            "target": page.url,
            "session_id": session_id,
            "artifact_bytes": artifact_bytes,
            "payload": payload,
        }

    def _route_request(self, route: Any) -> None:
        try:
            url = str(route.request.url)
            allowed = (
                self.request_guard(url)
                if self.request_guard is not None
                else True
            )
        except Exception:
            allowed = False
        if allowed:
            route.continue_()
        else:
            route.abort("blockedbyclient")

    def _route_web_socket(self, route: Any) -> None:
        try:
            url = str(route.url)
            allowed = (
                self.request_guard(url)
                if self.request_guard is not None
                else True
            )
        except Exception:
            allowed = False
        if allowed:
            route.connect_to_server()
        else:
            route.close(code=1008, reason="blocked by scope")

    def close_session(self, session_id: str) -> bool:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return False
        try:
            session["context"].close()
        finally:
            session["browser"].close()
        return True

    def close_all(self) -> None:
        if self._closed:
            return
        try:
            self._executor.submit(self._close_all_sync).result(timeout=10)
        finally:
            self._closed = True
            self._executor.shutdown(wait=False, cancel_futures=True)

    def _close_all_sync(self) -> None:
        for session_id in tuple(self._sessions):
            self.close_session(session_id)
        if self._playwright is not None:
            self._playwright.stop()
            self._playwright = None


class McpClientPort(Protocol):
    def call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        timeout: int,
    ) -> Mapping[str, Any]: ...


@dataclass(frozen=True)
class McpResult:
    status: str
    summary: str
    payload: dict[str, Any]
    untrusted: bool = True


class McpBridge:
    def __init__(self, client: McpClientPort) -> None:
        self.client = client

    def call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        timeout: int,
    ) -> McpResult:
        raw = self.client.call(tool_name, arguments, timeout)
        content = raw.get("content")
        return McpResult(
            status=str(raw.get("status") or "unknown"),
            summary=str(content or raw.get("summary") or ""),
            payload=dict(raw),
            untrusted=True,
        )
