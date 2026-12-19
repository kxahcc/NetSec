from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.core.config import apply_runtime_environment, load_app_config  # noqa: E402
from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_control_plane.zap_bridge import (  # noqa: E402
    ZapApiClient,
    normalize_zap_alerts,
    wait_hint,
    zap_scan_id,
    zap_status_percent,
)


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def json(self) -> dict:
        return self._payload


class _FakeClient:
    def __init__(self, responses: dict[str, dict]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict]] = []

    def get(self, url: str, *, params: dict | None = None) -> _FakeResponse:
        self.calls.append((url, params or {}))
        for path, payload in self.responses.items():
            if path in url:
                return _FakeResponse(payload)
        return _FakeResponse({"ok": False, "error": "not_found"})


def test_zap_client_maps_endpoints_and_api_key() -> None:
    fake = _FakeClient(
        {
            "/JSON/core/view/version/": {"version": "2.16.0"},
            "/JSON/spider/action/scan/": {"scanId": "42"},
            "/JSON/ascan/action/scan/": {"scanId": "7"},
            "/JSON/spider/view/status/": {"status": "60"},
            "/JSON/core/view/alerts/": {"alerts": [{"id": "1", "name": "SQL Injection", "risk": "High"}]},
        }
    )
    client = ZapApiClient(api_key="key123", client=fake)
    assert client.status()["version"] == "2.16.0"
    assert zap_scan_id(client.spider("https://app.test/")) == "42"
    assert zap_scan_id(client.active_scan("https://app.test/"), kind="ascan") == "7"
    status = client.scan_status("42", kind="spider")
    assert zap_status_percent(status, kind="spider") == 60
    assert wait_hint(status, kind="spider") == 5
    assert wait_hint({"status": "40"}, kind="spider") == 3
    findings = client.findings(base_url="https://app.test/")
    alerts = normalize_zap_alerts(findings)
    assert alerts[0]["name"] == "SQL Injection"
    assert alerts[0]["source"] == "zap"
    url, params = fake.calls[0]
    assert params["apikey"] == "key123"


def test_zap_config_parsing_and_env(tmp_path: Path) -> None:
    config_path = tmp_path / "zap-test.yaml"
    config_path.write_text(
        (
            "integrations:\n"
            "  zap:\n"
            "    enabled: true\n"
            "    base_url: http://127.0.0.1:18080\n"
            "    api_key_env: NETSEC_ZAP_TEST_KEY\n"
        ),
        encoding="utf-8",
    )
    app_config = load_app_config(config_path)
    zap = app_config.integrations.zap
    assert zap.enabled is True
    assert zap.base_url == "http://127.0.0.1:18080"
    assert zap.api_key_env == "NETSEC_ZAP_TEST_KEY"
    applied = apply_runtime_environment(app_config)
    assert applied.get("NETSEC_ZAP_ENABLED") == "1"
    assert applied.get("NETSEC_ZAP_BASE_URL") == "http://127.0.0.1:18080"


def test_zap_tools_registered_in_registry() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    for tool_id in (
        "zap_status",
        "zap_spider",
        "zap_active_scan",
        "zap_scan_status",
        "zap_findings",
    ):
        tool = registry.get(tool_id)
        assert tool is not None, tool_id
        assert tool.input_schema is not None, tool_id
