from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))


def test_auto_retention_does_not_scan_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    from netsec_control_plane import app as app_module

    calls: list[dict[str, object]] = []

    def recorded_retention(*args: object, **kwargs: object) -> dict[str, object]:
        calls.append({"args": args, "kwargs": kwargs})
        return {}

    monkeypatch.delenv("NETSEC_AUTO_RETENTION", raising=False)
    monkeypatch.setattr(app_module, "run_retention", recorded_retention)
    state = {"last_run": 0.0}

    app_module._maybe_run_auto_retention(active_store=None, _retention_state=state)

    assert calls == []
    assert state == {"last_run": 0.0}


def test_enabled_auto_retention_respects_cooldown(monkeypatch: pytest.MonkeyPatch) -> None:
    from netsec_control_plane import app as app_module

    calls: list[dict[str, object]] = []

    def recorded_retention(*args: object, **kwargs: object) -> dict[str, object]:
        calls.append({"args": args, "kwargs": kwargs})
        return {}

    monkeypatch.setenv("NETSEC_AUTO_RETENTION", "true")
    monkeypatch.setattr(app_module, "run_retention", recorded_retention)
    state = {"last_run": 0.0}

    app_module._maybe_run_auto_retention(active_store=None, _retention_state=state)
    first_last_run = state["last_run"]
    app_module._maybe_run_auto_retention(active_store=None, _retention_state=state)

    assert len(calls) == 1
    assert state["last_run"] == first_last_run
