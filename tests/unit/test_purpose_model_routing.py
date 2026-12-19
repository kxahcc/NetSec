from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
for relative in ("packages/contracts", "services/control_plane", "services/control_plane"):
    path = str(ROOT / relative)
    if path not in sys.path:
        sys.path.insert(0, path)

from netsec_control_plane import app_helpers  # noqa: E402


def test_reasoning_purposes_use_their_configured_agent_roles(monkeypatch) -> None:
    calls: list[str] = []

    def fake_builder(_store, **kwargs):
        calls.append(str(kwargs.get("role_name") or ""))
        return lambda _prompt, _schema: {}

    monkeypatch.setattr(
        app_helpers,
        "_build_llm_intake_router_from_model_config",
        fake_builder,
    )
    store = object()

    app_helpers._build_llm_hypothesis_proposer_from_model_config(store)
    app_helpers._build_llm_obligation_experiment_from_model_config(store)
    app_helpers._build_llm_obligation_verdict_from_model_config(store)
    app_helpers._build_llm_obligation_selector_from_model_config(store)

    assert calls == [
        "web_asset_intelligence",
        "web_asset_intelligence",
        "evidence_judge",
        "supervisor",
    ]
