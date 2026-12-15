from __future__ import annotations

import os
import posixpath
import queue
import shlex
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from netsec_runtime_v3_contracts import ArtifactRef

from .errors import ToolTimeoutError


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


class LocalProcessRunner:
    def __init__(self, *, timeout_seconds: float = 120, output_limit: int = 1_000_000) -> None:
        self.timeout_seconds = timeout_seconds
        self.output_limit = output_limit

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
    ) -> ProcessResult:
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
        process = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env={**os.environ, **(env or {})},
            stdin=subprocess.PIPE if input_text is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=os.name != "nt",
            creationflags=creationflags,
        )
        try:
            stdout, stderr = process.communicate(
                input=input_text,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            self._kill_tree(process)
            raise ToolTimeoutError("local process timed out") from exc
        return ProcessResult(
            exit_code=int(process.returncode or 0),
            stdout=stdout[: self.output_limit],
            stderr=stderr[: self.output_limit],
        )

    def open_shell(
        self,
        *,
        cwd: str | None = None,
        timeout_seconds: float | None = None,
    ) -> "PersistentShellSession":
        return PersistentShellSession(
            cwd=cwd,
            timeout_seconds=float(
                self.timeout_seconds if timeout_seconds is None else timeout_seconds
            ),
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
            env=env,
            timeout_seconds=timeout_seconds,
            output_limit=int(output_limit or self.output_limit),
        ).start()

    @staticmethod
    def _kill_tree(process: subprocess.Popen[str]) -> None:
        if process.poll() is not None:
            return
        if os.name == "nt":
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
        workspace: str | Path | None = None,
        remote_workspace: str = "/workspace",
        timeout_seconds: float = 120,
        runner: LocalProcessRunner | None = None,
    ) -> None:
        if not host.strip():
            raise ValueError("SSH host is required")
        if not known_hosts_file.strip():
            raise ValueError("SSH known_hosts_file is required")
        self.host = host.strip()
        self.user = user.strip()
        self.port = int(port)
        self.known_hosts_file = known_hosts_file.strip()
        self.identity_file = identity_file.strip()
        self.workspace = Path(workspace).resolve() if workspace else None
        self.remote_workspace = "/" + str(remote_workspace).strip().strip("/")
        if self.remote_workspace == "/":
            raise ValueError("remote workspace must not be root")
        self.runner = runner or LocalProcessRunner(
            timeout_seconds=timeout_seconds
        )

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

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
    ) -> ProcessResult:
        remote = shlex.join([str(item) for item in argv])
        remote_cwd = self._remote_cwd(cwd)
        if remote_cwd:
            remote = f"cd -- {shlex.quote(remote_cwd)} && {remote}"
        command = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-p",
            str(self.port),
        ]
        if self.identity_file:
            command.extend(("-i", self.identity_file))
        command.extend(("--", f"{self.user}@{self.host}" if self.user else self.host, remote))
        return self.runner.run(
            command,
            env=env,
            input_text=input_text,
        )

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
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-p",
            str(self.port),
        ]
        if self.identity_file:
            command.extend(("-i", self.identity_file))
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
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-p",
            str(self.port),
        ]
        if self.identity_file:
            command.extend(("-i", self.identity_file))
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
    ) -> ProcessResult:
        if not argv:
            raise ValueError("container argv must not be empty")
        return self.runner.run(
            self._container_command(argv, cwd=cwd, env=env),
            input_text=input_text,
        )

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
        marker_command: Callable[[str], str] | None = None,
        cleanup_command: Sequence[str] | None = None,
    ) -> None:
        self.argv = list(argv)
        self.cwd = cwd
        self.env = dict(env or {})
        self.timeout_seconds = timeout_seconds
        self.marker_command = marker_command or (lambda marker: marker)
        self.cleanup_command = list(cleanup_command or ())
        self._process: subprocess.Popen[str] | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._lock = threading.RLock()
        self.last_exit_code = 0

    def start(self) -> PersistentProcessSession:
        if self._process is not None:
            return self
        self._process = subprocess.Popen(
            self.argv,
            cwd=self.cwd,
            env={**os.environ, **self.env},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert self._process.stdout is not None
        threading.Thread(target=self._reader, daemon=True).start()
        return self

    def _reader(self) -> None:
        assert self._process is not None and self._process.stdout is not None
        for line in self._process.stdout:
            self._lines.put(line.rstrip("\r\n"))
        self._lines.put(None)

    def run_line(self, line: str) -> str:
        if self._process is None or self._process.stdin is None:
            self.start()
        assert self._process is not None and self._process.stdin is not None
        marker = f"__NVS_DONE_{uuid.uuid4().hex}__"
        command = f"{line}\n{self.marker_command(marker)}\n"
        with self._lock:
            self._process.stdin.write(command)
            self._process.stdin.flush()
            output: list[str] = []
            while True:
                try:
                    item = self._lines.get(timeout=self.timeout_seconds)
                except queue.Empty as exc:
                    self.close()
                    raise ToolTimeoutError("persistent process timed out") from exc
                if item is None:
                    raise RuntimeError("persistent process exited")
                marker_index = item.find(marker)
                if marker_index >= 0:
                    marker_tail = item[marker_index + len(marker) :]
                    if not marker_tail.startswith(":"):
                        self.last_exit_code = 0
                        break
                    try:
                        self.last_exit_code = int(marker_tail.split(":", 1)[1])
                    except (TypeError, ValueError):
                        self.last_exit_code = 1
                    break
                output.append(item)
        return "\n".join(output)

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
        self._chunks: queue.Queue[bytes | None] = queue.Queue()
        self._eof = False
        self._lock = threading.RLock()

    def start(self) -> "InteractiveProcessSession":
        if self._process is not None:
            return self
        self._eof = False
        self._process = subprocess.Popen(
            self.argv,
            cwd=self.cwd,
            env={**os.environ, **self.env},
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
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
                self._chunks.put(bytes(chunk))
        finally:
            self._eof = True
            self._chunks.put(None)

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
        timeout = (
            self.timeout_seconds
            if timeout_seconds is None
            else float(timeout_seconds)
        )
        output = bytearray()
        try:
            first = self._chunks.get(timeout=max(0.0, timeout))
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


def _urllib_transport(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30,
) -> Mapping[str, Any]:
    request = Request(url, data=body, headers=dict(headers or {}), method=method)
    try:
        response = build_opener(_NoRedirect()).open(request, timeout=timeout)
    except HTTPError as exc:
        return {
            "status": exc.code,
            "headers": _response_headers(exc.headers),
            "body": exc.read(),
            "url": url,
        }
    with response:
        return {
            "status": response.status,
            "headers": _response_headers(response.headers),
            "body": response.read(),
            "url": response.geturl(),
        }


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


class PlaywrightBrowserDriver:
    """Serialized Playwright sessions with cross-step cookie/page state."""

    def __init__(self, *, headless: bool = True, timeout_ms: int = 30_000) -> None:
        self.headless = bool(headless)
        self.timeout_ms = int(timeout_ms)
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
                "summary": f"browser session {session_id} closed",
                "target": "",
                "session_id": session_id,
                "artifact_bytes": b"",
            }
        if operation == "list":
            return {
                "status": "ok",
                "summary": f"{len(self._sessions)} browser session(s)",
                "target": "",
                "session_id": session_id,
                "artifact_bytes": b"",
                "payload": {"sessions": sorted(self._sessions)},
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
                    f"browser session {session_id} is unavailable; recreate it "
                    "before interacting after pause, resume or restart"
                ),
                "target": "",
                "session_id": session_id,
                "artifact_bytes": b"",
                "payload": {"session_id": session_id, "session_missing": True},
            }
        if self._playwright is None:
            from playwright.sync_api import sync_playwright

            self._playwright = sync_playwright().start()
        if session is None:
            browser = self._playwright.chromium.launch(headless=self.headless)
            context = browser.new_context()
            page = context.new_page()
            page.set_default_timeout(self.timeout_ms)
            session = {
                "browser": browser,
                "context": context,
                "page": page,
            }
            self._sessions[session_id] = session
        page = session["page"]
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
        payload["cookies"] = session["context"].cookies()
        payload["session_id"] = session_id
        return {
            "status": "ok",
            "summary": f"browser {operation}: {page.url}",
            "target": page.url,
            "session_id": session_id,
            "artifact_bytes": artifact_bytes,
            "payload": payload,
        }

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
