from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane import app as app_module  # noqa: E402


class _Store:
    def __init__(self) -> None:
        self.events: list[dict] = []

    def list_host_runs(self, _engagement_id: str):
        return ()

    def list_events(self, _engagement_id: str):
        return ()


def test_empty_model_output_is_deferred_not_completed(monkeypatch) -> None:
    emitted: list[str] = []

    monkeypatch.setattr(
        app_module,
        "_load_report_language",
        lambda: "zh-CN",
    )
    monkeypatch.setattr(
        app_module,
        "_benchmark_proof_submission",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_dossier",
        lambda *args, **kwargs: {},
    )
    monkeypatch.setattr(
        app_module,
        "current_engagement_report",
        lambda *args, **kwargs: SimpleNamespace(),
    )
    monkeypatch.setattr(
        app_module,
        "_report_writer_full_markdown",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("model unavailable")),
    )
    monkeypatch.setattr(
        app_module,
        "current_mission_projection",
        lambda *args, **kwargs: SimpleNamespace(missions=()),
    )
    monkeypatch.setattr(
        app_module,
        "emit_control_plane_event",
        lambda *args, event_type, **kwargs: emitted.append(str(event_type)),
    )

    runtime = SimpleNamespace(
        active_store=_Store(),
        active_model_config_store=SimpleNamespace(
            get_role_status=lambda _role: SimpleNamespace(
                configured=True,
                provider="test",
                base_url="",
                api_path="/chat/completions",
                model="test-model",
                auth_env="",
                backend="litellm",
                max_output_tokens=8192,
            ),
            secret_environment=lambda: {},
        ),
        active_channel_journal_store=SimpleNamespace(),
        active_settings=SimpleNamespace(),
        active_subagent_fanout_policy=None,
        report_writer_single_flight_guard=SimpleNamespace(),
    )

    original_build_provider = app_module.build_provider
    monkeypatch.setattr(app_module, "build_provider", lambda _config: SimpleNamespace())
    try:
        result = app_module._run_report_writer(
            "eng-report-empty",
            runtime=runtime,
            include_missions=False,
        )
    finally:
        monkeypatch.setattr(app_module, "build_provider", original_build_provider)

    assert result["status"] == "deferred"
    assert result["blockers"] == ["report_writer_model_body_missing"]
    assert emitted[-1] == "agent_runtime.report_writer_deferred"
    assert "agent_runtime.report_writer_completed" not in emitted
