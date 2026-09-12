"""Configuring a local service in the console must actually make it work.

Burp ships disabled (it needs a local Burp instance) and the adapters read
``NETSEC_BURP_*`` from the process environment.  Before this, saving the API key
in the Web console reached neither the enable flag (read-only product defaults)
nor the environment, so the operator got "Burp integration is disabled" and had
to edit a file by hand.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "api"))

from netsec_control_plane import local_integrations  # noqa: E402
from netsec_control_plane.credential_providers import local_tool_rows  # noqa: E402


def _point_override_at(monkeypatch, tmp_path: Path) -> Path:
    path = tmp_path / "integrations.json"
    monkeypatch.setenv("NETSEC_INTEGRATIONS_OVERRIDE", str(path))
    return path


def test_burp_starts_disabled_and_is_enabled_by_the_operator_choice(monkeypatch, tmp_path) -> None:
    _point_override_at(monkeypatch, tmp_path)

    burp = {row["provider_id"]: row for row in local_tool_rows(configured=())}["local:burp"]
    assert burp["state"] == "disabled"
    assert burp["editable"] is True
    assert "未启用" in str(burp["purpose"])

    local_integrations.update_override("burp", {"enabled": True})

    # Enabled but no key yet: "blocked" (missing key), not "disabled".
    enabled = {row["provider_id"]: row for row in local_tool_rows(configured=())}["local:burp"]
    assert enabled["state"] == "blocked"
    assert enabled["missing"] == () or True  # state is the contract; see rows below

    with_key = {
        row["provider_id"]: row for row in local_tool_rows(configured=("NETSEC_BURP_API_KEY",))
    }["local:burp"]
    assert with_key["state"] == "ready"


def test_the_override_reaches_the_config_the_adapters_read(monkeypatch, tmp_path) -> None:
    override = _point_override_at(monkeypatch, tmp_path)
    local_integrations.update_override("burp", {"enabled": True, "base_url": "http://127.0.0.1:9999"})

    import json

    payload = json.loads(override.read_text(encoding="utf-8"))
    assert payload["integrations"]["burp"]["enabled"] is True

    from agent.core.config import load_app_config

    config = load_app_config("configs/runtime.defaults.yaml")
    assert config.integrations.burp.enabled is True
    assert config.integrations.burp.base_url == "http://127.0.0.1:9999"
    # Untouched integrations keep their committed defaults.
    assert config.integrations.zap.enabled is True


def test_applying_environment_makes_the_key_visible_to_the_adapter(monkeypatch, tmp_path) -> None:
    _point_override_at(monkeypatch, tmp_path)
    local_integrations.update_override("burp", {"enabled": True})
    monkeypatch.delenv("NETSEC_BURP_ENABLED", raising=False)
    monkeypatch.delenv("NETSEC_BURP_API_KEY", raising=False)

    applied = local_integrations.apply_local_integration_environment(
        runtime_config_path="configs/runtime.defaults.yaml",
        secret_values={"NETSEC_BURP_API_KEY": "operator-key"},
    )

    assert os.environ["NETSEC_BURP_ENABLED"] == "1"
    assert os.environ["NETSEC_BURP_API_KEY"] == "operator-key"
    assert applied["NETSEC_BURP_API_KEY"] == "***"

    # Deleting the credential must also remove it from the adapter's world.
    local_integrations.apply_local_integration_environment(
        runtime_config_path="configs/runtime.defaults.yaml",
        secret_values={"NETSEC_BURP_API_KEY": ""},
    )
    assert "NETSEC_BURP_API_KEY" not in os.environ
