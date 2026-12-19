from __future__ import annotations

import os
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import netsec_control_plane.app_helpers as app_helpers  # noqa: E402
from agent.llm.base import LLMResult, LLMStreamChunk  # noqa: E402


class _ModelStore:
    def get_role_status(self, _role: str):
        return SimpleNamespace(
            configured=True,
            model="deepseek-flash",
            auth_env="DEEPSEEK_API_KEY",
            provider="deepseek_official",
            backend="litellm",
            base_url="https://api.deepseek.com",
            api_path="/chat/completions",
            temperature=0.1,
        )

    def effective_environment(self):
        return {"DEEPSEEK_API_KEY": "runtime-secret"}


class _Provider:
    def __init__(self) -> None:
        assert os.environ.get("DEEPSEEK_API_KEY") == "runtime-secret"

    def chat_stream(self, **_kwargs):
        assert os.environ.get("DEEPSEEK_API_KEY") == "runtime-secret"
        yield LLMStreamChunk(
            content='{"intent":"web_surface_assessment","confidence":0.9}',
            done=True,
        )


class _ChatOnlyProvider:
    def __init__(self) -> None:
        assert os.environ.get("DEEPSEEK_API_KEY") == "runtime-secret"

    def chat(self, **_kwargs):
        assert os.environ.get("DEEPSEEK_API_KEY") == "runtime-secret"
        return LLMResult(
            raw={},
            message={
                "role": "assistant",
                "content": '{"intent":"direct_host_pentest_review","confidence":0.9}',
            },
            tool_calls=(),
            usage={},
        )


def test_streamed_intake_router_is_built_inside_the_runtime_secret_environment(monkeypatch) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setattr(app_helpers, "build_provider", lambda _config: _Provider())
    router = app_helpers._build_llm_intake_router_from_model_config(
        _ModelStore(),
        stream_id="intake-stream",
        stream_store={},
        stream_lock=threading.Lock(),
    )

    assert router is not None
    result = router("Assess https://example.test/", {"type": "object"})

    assert result["intent"] == "web_surface_assessment"
    assert "DEEPSEEK_API_KEY" not in os.environ


def test_non_streamed_intake_router_uses_the_same_runtime_secret_environment(monkeypatch) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setattr(app_helpers, "build_provider", lambda _config: _ChatOnlyProvider())
    router = app_helpers._build_llm_intake_router_from_model_config(_ModelStore())

    assert router is not None
    result = router("Assess 127.0.0.1:9100", {"type": "object"})

    assert result["intent"] == "direct_host_pentest_review"
    assert "DEEPSEEK_API_KEY" not in os.environ
