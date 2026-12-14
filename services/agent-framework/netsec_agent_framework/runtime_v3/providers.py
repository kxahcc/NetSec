from __future__ import annotations

import os
import queue
import shlex
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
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
        self.runner = runner or LocalProcessRunner(
            timeout_seconds=timeout_seconds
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
        if cwd:
            remote = f"cd -- {shlex.quote(cwd)} && {remote}"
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
    ) -> None:
        self.argv = list(argv)
        self.cwd = cwd
        self.env = dict(env or {})
        self.timeout_seconds = timeout_seconds
        self.marker_command = marker_command or (lambda marker: marker)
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
        if process is None:
            return
        LocalProcessRunner._kill_tree(process)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()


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
