"""Persistent Playwright worker executed inside the selected SSH VM."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Mapping
from typing import Any

from agent.kernel.errors import ToolTimeoutError
from agent.providers.providers import (
    PlaywrightBrowserDriver,
    probe_playwright_runtime,
)
from agent.providers.remote_browser import RESULT_MARKER, SCHEMA_VERSION
from agent.runtime.scope import ScopeEnvelope
from agent.providers.value_transport import (
    decode_transport_value,
    encode_transport_value,
)


def _write_result(payload: Mapping[str, Any]) -> None:
    print(
        RESULT_MARKER
        + json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":")),
        flush=True,
    )


def _error_envelope(
    *,
    error_code: str,
    message: str,
    detail: str = "",
) -> dict[str, Any]:
    return {
        "ok": False,
        "schema_version": SCHEMA_VERSION,
        "error": {
            "error_code": error_code,
            "message": message[:4000],
            **({"detail": detail[-1200:]} if detail else {}),
        },
    }


class RemoteBrowserWorkerProcessor:
    """Stateful protocol processor kept separate from stdio for regression tests."""

    def __init__(
        self,
        *,
        driver_factory: Callable[..., PlaywrightBrowserDriver] = PlaywrightBrowserDriver,
        probe_factory: Callable[..., Mapping[str, Any]] = probe_playwright_runtime,
    ) -> None:
        self._driver_factory = driver_factory
        self._probe_factory = probe_factory
        self._configured = False
        self.headless = True
        self.timeout_ms = 30_000
        self.executable_path = ""
        self.scope_targets: tuple[str, ...] | None = None
        self._driver: Any = None
        self._shutdown = False

    def _ensure_driver(self) -> Any:
        if self._driver is None:
            request_guard = None
            if self.scope_targets is not None:
                scope = ScopeEnvelope(self.scope_targets)

                def request_guard(url: str) -> bool:
                    return (
                        str(url).casefold().startswith(("about:", "data:", "blob:"))
                        or scope.authorize(str(url)).allowed
                    )

            self._driver = self._driver_factory(
                headless=self.headless,
                timeout_ms=self.timeout_ms,
                executable_path=self.executable_path,
                request_guard=request_guard,
            )
        return self._driver

    def handle(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if request.get("schema_version") != SCHEMA_VERSION:
            return _error_envelope(
                error_code="invalid_argument",
                message="unsupported remote browser request schema",
            )
        operation = str(request.get("op") or "").strip()
        if operation == "configure":
            if self._configured:
                return _error_envelope(
                    error_code="invalid_argument",
                    message="remote browser worker is already configured",
                )
            try:
                headless = request.get("headless")
                timeout_ms = int(request.get("timeout_ms") or 30_000)
                executable_path = str(request.get("executable_path") or "").strip()
                scope_guard = request.get("scope_guard")
                raw_targets = request.get("scope_targets") or ()
                if not isinstance(headless, bool):
                    raise ValueError("headless must be boolean")
                if timeout_ms <= 0:
                    raise ValueError("timeout_ms must be positive")
                if any(char in executable_path for char in "\x00\r\n") or executable_path.startswith("-"):
                    raise ValueError("executable_path must be a plain executable path")
                if not isinstance(scope_guard, bool):
                    raise ValueError("scope_guard must be boolean")
                if not isinstance(raw_targets, (list, tuple)):
                    raise ValueError("scope_targets must be an array")
                parsed_targets = tuple(str(item) for item in raw_targets)
                if scope_guard:
                    ScopeEnvelope(parsed_targets)
                self.headless = headless
                self.timeout_ms = timeout_ms
                self.executable_path = executable_path
                self.scope_targets = parsed_targets if scope_guard else None
                self._configured = True
            except (TypeError, ValueError) as exc:
                return _error_envelope(
                    error_code="invalid_argument",
                    message=f"invalid remote browser configuration: {exc}",
                )
            return {
                "ok": True,
                "schema_version": SCHEMA_VERSION,
                "result": {
                    "configured": True,
                    "scope_guard": self.scope_targets is not None,
                },
            }
        if not self._configured:
            return _error_envelope(
                error_code="invalid_argument",
                message="remote browser worker must be configured first",
            )
        if operation == "shutdown":
            if self._driver is not None:
                try:
                    self._driver.close_all()
                finally:
                    self._driver = None
            self._shutdown = True
            return {
                "ok": True,
                "schema_version": SCHEMA_VERSION,
                "result": {"closed": True},
            }
        if operation == "probe":
            try:
                if self._driver is not None and callable(
                    getattr(self._driver, "probe", None)
                ):
                    result = self._driver.probe()
                else:
                    result = self._probe_factory(
                        headless=self.headless,
                        timeout_ms=self.timeout_ms,
                        executable_path=self.executable_path,
                    )
            except Exception as exc:  # noqa: BLE001 - worker boundary
                result = {
                    "status": "unavailable",
                    "provider": "playwright_remote_worker",
                    "detail": f"Playwright probe failed: {type(exc).__name__}: {exc}"[:800],
                }
            return {
                "ok": True,
                "schema_version": SCHEMA_VERSION,
                "result": encode_transport_value(result),
            }
        try:
            if operation == "execute":
                browser_operation = str(request.get("operation") or "")
                arguments = decode_transport_value(request.get("arguments") or {})
                if not isinstance(arguments, dict):
                    raise ValueError("browser arguments must be an object")
                result = self._ensure_driver().execute(
                    browser_operation,
                    arguments,
                )
            elif operation == "cookies_for_url":
                result = self._ensure_driver().cookies_for_url(
                    str(request.get("session_id") or ""),
                    str(request.get("url") or ""),
                )
            else:
                return _error_envelope(
                    error_code="invalid_argument",
                    message=f"unsupported remote browser worker operation: {operation}",
                )
        except ModuleNotFoundError as exc:
            return _error_envelope(
                error_code="browser_unavailable",
                message=f"remote Playwright dependency is unavailable: {exc}",
                detail=str(exc),
            )
        except ToolTimeoutError as exc:
            return _error_envelope(
                error_code="timeout",
                message=str(exc) or "remote browser operation timed out",
            )
        except ValueError as exc:
            return _error_envelope(
                error_code="invalid_argument",
                message=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - worker boundary
            return _error_envelope(
                error_code="tool_crashed",
                message=f"remote browser operation failed: {type(exc).__name__}: {exc}",
            )
        return {
            "ok": True,
            "schema_version": SCHEMA_VERSION,
            "result": encode_transport_value(result),
        }

    def close(self) -> None:
        if self._driver is not None:
            try:
                self._driver.close_all()
            finally:
                self._driver = None

    @property
    def should_exit(self) -> bool:
        return self._shutdown


def main() -> int:
    processor = RemoteBrowserWorkerProcessor()
    for raw_line in sys.stdin:
        try:
            request = json.loads(raw_line)
            if not isinstance(request, Mapping):
                raise ValueError("request must be an object")
            response = processor.handle(request)
        except Exception as exc:  # noqa: BLE001 - malformed stdin is structured
            response = _error_envelope(
                error_code="invalid_argument",
                message=f"invalid remote browser request: {type(exc).__name__}: {exc}",
            )
        _write_result(response)
        if processor.should_exit:
            break
    processor.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
