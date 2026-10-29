"""Minimal client for the Burp Suite Professional REST API.

Burp is exposed to the Agent as analysis/debugging tooling: run a passive or
active scan on an approved URL, poll scan progress, and pull issues. The
runtime never assumes Burp is present; every call degrades to a clear
dependency error that the Agent can surface as a repair action.
"""

import json
from typing import Any

import httpx

from .cancellable_http import CancellableHTTPCancelled, cancellable_http_request


class BurpError(RuntimeError):
    pass


class BurpCancelled(BurpError):
    pass


class BurpClient:
    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:1337",
        api_key: str = "",
        timeout_seconds: int = 30,
        cancellation: Any | None = None,
    ) -> None:
        self.base_url = str(base_url or "http://127.0.0.1:1337").rstrip("/")
        self.api_key = str(api_key or "")
        self.timeout_seconds = max(5, int(timeout_seconds or 30))
        self.cancellation = cancellation

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            response = cancellable_http_request(
                method=method,
                url=url,
                headers=headers,
                content=body,
                timeout_seconds=self.timeout_seconds,
                cancellation=self.cancellation,
            )
        except CancellableHTTPCancelled as exc:
            raise BurpCancelled(str(exc)) from exc
        except httpx.TimeoutException as exc:
            raise BurpError(f"Burp REST API timed out after {self.timeout_seconds}s") from exc
        except httpx.HTTPError as exc:
            raise BurpError(f"Burp REST API unreachable at {self.base_url}: {exc}") from exc
        raw = response.content.decode("utf-8", errors="replace")
        if response.status_code >= 400:
            raise BurpError(f"Burp REST API HTTP {response.status_code}: {raw[:300]}")
        try:
            return json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return {"raw": raw[:2000]}

    def status(self) -> dict[str, Any]:
        return self._request("GET", "/burp/status")

    def active_scan(self, urls: list[str], scan_configurations: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return self._request(
            "POST",
            "/burp/scanner/scans/active",
            {
                "urls": list(urls),
                "scan_configurations": list(scan_configurations or []),
            },
        )

    def scan_status(self, scan_id: str) -> dict[str, Any]:
        return self._request("GET", f"/burp/scanner/scans/{scan_id}")

    def issues(self, scan_id: str) -> dict[str, Any]:
        return self._request("GET", f"/burp/scanner/scans/{scan_id}/issues")
