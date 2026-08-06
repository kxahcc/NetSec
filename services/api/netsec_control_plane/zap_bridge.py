"""OWASP ZAP bridge (M5 web-testing tool surface).

ZAP runs as a local daemon exposing its REST/JSON API.  The bridge maps the
platform's request vocabulary (status / spider / active-scan / scan-status /
findings) to ZAP API calls, with a duck-typed HTTP client so tests can use a
deterministic stub.  All ZAP traffic is scoped by the control plane before it
is issued.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ZapScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    url: str = Field(min_length=1, max_length=2048)
    max_depth: int = Field(default=2, ge=0, le=10)
    reason: str = Field(default="", max_length=1200)


class ZapStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    scan_id: str = Field(min_length=1, max_length=120)
    kind: str = Field(default="spider", pattern="^(spider|ascan)$")
    reason: str = Field(default="", max_length=1200)


class ZapFindingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    base_url: str = Field(default="", max_length=2048)
    reason: str = Field(default="", max_length=1200)


class ZapApiClient:
    """Minimal ZAP JSON API client (duck-typed client for tests)."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:8080",
        api_key: str = "",
        timeout_seconds: int = 60,
        client: Any = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self._client = client

    def _client_or_default(self) -> Any:
        if self._client is not None:
            return self._client
        import httpx

        return httpx.Client(timeout=self.timeout_seconds)

    def status(self) -> dict[str, Any]:
        return self._get_json("/JSON/core/view/version/")

    def spider(self, url: str, *, max_depth: int = 2) -> dict[str, Any]:
        return self._get_json(
            "/JSON/spider/action/scan/",
            params={"url": url, "maxChildren": max(0, min(10, int(max_depth)))},
        )

    def active_scan(self, url: str, *, recurse: bool = True, in_scope_only: bool = True) -> dict[str, Any]:
        return self._get_json(
            "/JSON/ascan/action/scan/",
            params={
                "url": url,
                "recurse": str(recurse).lower(),
                "inScopeOnly": str(in_scope_only).lower(),
            },
        )

    def scan_status(self, scan_id: str, *, kind: str = "spider") -> dict[str, Any]:
        if kind == "ascan":
            return self._get_json(
                "/JSON/ascan/view/status/",
                params={"scanId": scan_id},
            )
        return self._get_json(
            "/JSON/spider/view/status/",
            params={"scanId": scan_id},
        )

    def findings(self, *, base_url: str = "") -> dict[str, Any]:
        params = {"baseurl": base_url} if base_url else {}
        return self._get_json("/JSON/core/view/alerts/", params=params)

    def _get_json(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        client = self._client_or_default()
        try:
            response = client.get(f"{self.base_url}{path}", params=query)
            payload = response.json()
        except Exception as exc:  # noqa: BLE001 - ZAP availability errors are observable
            return {
                "ok": False,
                "error_type": type(exc).__name__,
                "error": f"{type(exc).__name__}: {str(exc)[:400]}",
            }
        if not isinstance(payload, dict):
            return {"ok": False, "error": "unexpected_zap_response"}
        return {"ok": True, **payload}


def zap_scan_id(payload: dict[str, Any], *, kind: str = "spider") -> str:
    """Extract scan id from ZAP action response."""

    for key in (f"{kind}ScanId", "scanId", "scan_id"):
        value = payload.get(key)
        if value is not None:
            return str(value)
    return ""


def zap_status_percent(payload: dict[str, Any], *, kind: str = "spider") -> int:
    """Extract scan progress percentage."""

    key = "status" if kind == "spider" else "status"
    try:
        return max(0, min(100, int(payload.get(key, 0))))
    except (TypeError, ValueError):
        return 0


def normalize_zap_alerts(payload: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    """Normalize ZAP alerts into candidate findings (bounded)."""

    alerts = payload.get("alerts") if isinstance(payload, dict) else None
    if not isinstance(alerts, list):
        return ()
    normalized: list[dict[str, Any]] = []
    for alert in alerts[:100]:
        if not isinstance(alert, dict):
            continue
        normalized.append(
            {
                "alert_id": str(alert.get("id") or ""),
                "name": str(alert.get("name") or ""),
                "risk": str(alert.get("risk") or "Unknown"),
                "confidence": str(alert.get("confidence") or "Unknown"),
                "url": str(alert.get("url") or ""),
                "description": str(alert.get("description") or "")[:500],
                "evidence": str(alert.get("evidence") or "")[:500],
                "source": "zap",
            }
        )
    return tuple(normalized)


def wait_hint(payload: dict[str, Any], *, kind: str = "spider") -> int:
    """Recommended poll interval in seconds based on scan state."""

    percent = zap_status_percent(payload, kind=kind)
    if percent >= 100:
        return 0
    return 3 if percent < 50 else 5
