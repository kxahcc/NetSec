"""Persistent SSH browser worker client for Runtime V3 browser capabilities."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from agent.kernel.errors import ToolTimeoutError
from agent.providers.value_transport import (
    decode_transport_value,
    encode_transport_value,
)


RESULT_MARKER = "NETSEC_REMOTE_BROWSER_RESULT="
SCHEMA_VERSION = "netsec.runtime_v3_remote_browser/1"
_SAFE_PROCESS_ENVIRONMENT_KEYS = frozenset(
    {
        "HOME",
        "PATH",
        "SSH_AUTH_SOCK",
        "SYSTEMROOT",
        "USERPROFILE",
        "WINDIR",
    }
)


class RemoteBrowserChannel(Protocol):
    def request(
        self,
        payload: Mapping[str, Any],
        *,
        timeout_seconds: float,
    ) -> Mapping[str, Any]: ...

    def close(self) -> None: ...


class _RemoteBrowserError(RuntimeError):
    def __init__(self, error_code: str, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.error_code = str(error_code or "tool_crashed")
        self.detail = str(detail or "")


class LocalProcessBrowserChannel:
    """Line-delimited JSON channel over one long-lived SSH worker process."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        output_limit: int = 64_000,
    ) -> None:
        if not command:
            raise ValueError("remote browser worker command must not be empty")
        environment = {
            key: value
            for key, value in os.environ.items()
            if key.upper() in _SAFE_PROCESS_ENVIRONMENT_KEYS
        }
        self._output_limit = max(1024, int(output_limit))
        self._responses: queue.Queue[Mapping[str, Any] | None] = queue.Queue()
        self._lock = threading.RLock()
        self._closed = False
        self._stderr_tail = ""
        self._process = subprocess.Popen(
            [str(item) for item in command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=environment,
            start_new_session=os.name != "nt",
            creationflags=(
                subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            ),
        )
        threading.Thread(
            target=self._read_stdout,
            name="runtime-v3-remote-browser-stdout",
            daemon=True,
        ).start()
        threading.Thread(
            target=self._read_stderr,
            name="runtime-v3-remote-browser-stderr",
            daemon=True,
        ).start()

    def _read_stdout(self) -> None:
        stream = self._process.stdout
        if stream is None:
            self._responses.put(None)
            return
        try:
            for raw_line in stream:
                if not raw_line.startswith(RESULT_MARKER):
                    continue
                encoded = raw_line[len(RESULT_MARKER) :].strip()
                try:
                    payload = json.loads(encoded)
                except json.JSONDecodeError as exc:
                    self._responses.put(
                        {
                            "ok": False,
                            "error": {
                                "error_code": "tool_crashed",
                                "message": "remote browser worker returned invalid JSON",
                                "detail": str(exc)[:800],
                            },
                        }
                    )
                    continue
                if isinstance(payload, Mapping):
                    self._responses.put(payload)
                else:
                    self._responses.put(
                        {
                            "ok": False,
                            "error": {
                                "error_code": "tool_crashed",
                                "message": "remote browser worker returned a non-object response",
                            },
                        }
                    )
        finally:
            self._responses.put(None)

    def _read_stderr(self) -> None:
        stream = self._process.stderr
        if stream is None:
            return
        for chunk in stream:
            if not chunk:
                continue
            combined = (self._stderr_tail + chunk)[-self._output_limit :]
            self._stderr_tail = combined

    def request(
        self,
        payload: Mapping[str, Any],
        *,
        timeout_seconds: float,
    ) -> Mapping[str, Any]:
        with self._lock:
            if self._closed or self._process.poll() is not None:
                raise _RemoteBrowserError(
                    "transport_error",
                    "remote browser worker is not running",
                    self._stderr_tail[-1200:],
                )
            assert self._process.stdin is not None
            try:
                self._process.stdin.write(
                    json.dumps(
                        dict(payload),
                        ensure_ascii=False,
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                self._process.stdin.flush()
            except (BrokenPipeError, OSError) as exc:
                self.close()
                raise _RemoteBrowserError(
                    "transport_error",
                    f"remote browser worker transport failed: {type(exc).__name__}",
                    self._stderr_tail[-1200:],
                ) from exc
            try:
                response = self._responses.get(timeout=max(0.1, timeout_seconds))
            except queue.Empty as exc:
                self.close()
                raise ToolTimeoutError("remote browser operation timed out") from exc
            if response is None:
                exit_code = self._process.poll()
                self.close()
                raise _RemoteBrowserError(
                    "transport_error",
                    "remote browser worker exited without a response"
                    + (f" (exit_code={exit_code})" if exit_code is not None else ""),
                    self._stderr_tail[-1200:],
                )
            return response

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            process = self._process
        try:
            if process.stdin is not None:
                process.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        except OSError:
            pass


def _default_channel_factory(
    runner: Any,
    python_binary: str,
) -> Callable[[], RemoteBrowserChannel]:
    def start() -> RemoteBrowserChannel:
        builder = getattr(runner, "service_command", None)
        if not callable(builder):
            raise _RemoteBrowserError(
                "transport_error",
                "selected process runner cannot open a persistent SSH service channel",
            )
        command = builder(
            [python_binary, "-m", "agent.providers.remote_browser_worker"],
            cwd=str(getattr(runner, "remote_workspace", "") or "") or None,
        )
        try:
            return LocalProcessBrowserChannel(command)
        except OSError as exc:
            raise _RemoteBrowserError(
                "transport_error",
                f"remote browser worker could not start: {type(exc).__name__}",
                str(exc)[:800],
            ) from exc

    return start


class RemotePlaywrightBrowserDriver:
    """Browser driver whose Playwright sessions remain inside a selected SSH VM."""

    def __init__(
        self,
        *,
        runner: Any,
        python_binary: str = "python3",
        headless: bool = True,
        timeout_ms: int = 30_000,
        scope_targets: Sequence[str] | None = None,
        channel_factory: Callable[[], RemoteBrowserChannel] | None = None,
    ) -> None:
        self.runner = runner
        self.python_binary = str(python_binary or "python3").strip()
        self.headless = bool(headless)
        self.timeout_ms = max(1, int(timeout_ms))
        self.scope_targets = (
            None
            if scope_targets is None
            else tuple(str(item) for item in scope_targets)
        )
        self._channel_factory = channel_factory or _default_channel_factory(
            runner,
            self.python_binary,
        )
        self._channel: RemoteBrowserChannel | None = None
        self._lock = threading.RLock()
        self._closed = False

    @staticmethod
    def _error_result(
        *,
        error_code: str,
        summary: str,
        detail: str = "",
    ) -> dict[str, Any]:
        return {
            "kind": "browser_capability_error",
            "status": "blocked" if error_code == "browser_unavailable" else "error",
            "error_code": error_code,
            "retryable": error_code in {"timeout", "transport_error"},
            "summary": summary[:4000],
            "target": "",
            "artifact_bytes": b"",
            "payload": {
                "transport": "ssh_remote",
                "remote_browser_worker": True,
                **({"detail": detail[:1200]} if detail else {}),
            },
        }

    def _request_timeout(self) -> float:
        return max(10.0, self.timeout_ms / 1000.0 + 15.0)

    def _ensure_channel(self) -> RemoteBrowserChannel:
        if self._closed:
            raise _RemoteBrowserError("browser_unavailable", "browser driver is closed")
        if self._channel is not None:
            return self._channel
        channel = self._channel_factory()
        configured = channel.request(
            {
                "schema_version": SCHEMA_VERSION,
                "op": "configure",
                "headless": self.headless,
                "timeout_ms": self.timeout_ms,
                "scope_guard": self.scope_targets is not None,
                "scope_targets": list(self.scope_targets or ()),
            },
            timeout_seconds=self._request_timeout(),
        )
        if configured.get("ok") is not True:
            error = configured.get("error") if isinstance(configured.get("error"), Mapping) else {}
            channel.close()
            raise _RemoteBrowserError(
                str(error.get("error_code") or "transport_error"),
                str(error.get("message") or "remote browser worker configuration failed"),
                str(error.get("detail") or ""),
            )
        self._channel = channel
        return channel

    def _exchange(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        with self._lock:
            channel = self._ensure_channel()
            return channel.request(payload, timeout_seconds=self._request_timeout())

    def execute(
        self,
        operation: str,
        arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        try:
            response = self._exchange(
                {
                    "schema_version": SCHEMA_VERSION,
                    "op": "execute",
                    "operation": str(operation),
                    "arguments": encode_transport_value(dict(arguments)),
                }
            )
        except ToolTimeoutError:
            raise
        except _RemoteBrowserError as exc:
            return self._error_result(
                error_code=exc.error_code,
                summary=str(exc),
                detail=exc.detail,
            )
        if response.get("ok") is not True:
            error = response.get("error") if isinstance(response.get("error"), Mapping) else {}
            return self._error_result(
                error_code=str(error.get("error_code") or "tool_crashed"),
                summary=str(error.get("message") or "remote browser operation failed"),
                detail=str(error.get("detail") or ""),
            )
        result = decode_transport_value(response.get("result"))
        if not isinstance(result, Mapping):
            return self._error_result(
                error_code="tool_crashed",
                summary="remote browser worker returned a non-object observation",
            )
        return dict(result)

    def cookies_for_url(self, session_id: str, url: str) -> dict[str, str]:
        try:
            response = self._exchange(
                {
                    "schema_version": SCHEMA_VERSION,
                    "op": "cookies_for_url",
                    "session_id": str(session_id),
                    "url": str(url),
                }
            )
        except (ToolTimeoutError, _RemoteBrowserError):
            return {}
        if response.get("ok") is not True:
            return {}
        result = decode_transport_value(response.get("result"))
        if not isinstance(result, Mapping):
            return {}
        return {
            str(name): str(value)
            for name, value in result.items()
            if str(name)
        }

    def probe(self) -> dict[str, Any]:
        try:
            response = self._exchange(
                {
                    "schema_version": SCHEMA_VERSION,
                    "op": "probe",
                }
            )
        except ToolTimeoutError as exc:
            return {
                "status": "unavailable",
                "provider": "playwright_remote_worker",
                "detail": str(exc) or "remote browser probe timed out",
            }
        except _RemoteBrowserError as exc:
            return {
                "status": "unavailable",
                "provider": "playwright_remote_worker",
                "detail": f"{exc}: {exc.detail}".strip(": ")[:800],
            }
        if response.get("ok") is not True:
            error = response.get("error") if isinstance(response.get("error"), Mapping) else {}
            return {
                "status": "unavailable",
                "provider": "playwright_remote_worker",
                "detail": str(
                    error.get("message") or "remote browser probe failed"
                )[:800],
            }
        result = decode_transport_value(response.get("result"))
        if not isinstance(result, Mapping):
            return {
                "status": "unavailable",
                "provider": "playwright_remote_worker",
                "detail": "remote browser probe returned a non-object result",
            }
        return {
            **dict(result),
            "provider": "playwright_remote_worker",
        }

    def close_all(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            channel = self._channel
            self._channel = None
        if channel is None:
            return
        try:
            channel.request(
                {
                    "schema_version": SCHEMA_VERSION,
                    "op": "shutdown",
                },
                timeout_seconds=5.0,
            )
        except (ToolTimeoutError, _RemoteBrowserError, OSError, ValueError):
            pass
        finally:
            channel.close()


__all__ = [
    "LocalProcessBrowserChannel",
    "RESULT_MARKER",
    "RemoteBrowserChannel",
    "RemotePlaywrightBrowserDriver",
    "SCHEMA_VERSION",
]
