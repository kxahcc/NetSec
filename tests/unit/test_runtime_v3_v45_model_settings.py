from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "execution"))

from agent.runtime import RuntimeV3SQLiteStore  # noqa: E402
from agent.providers.llm.base import LLMResult  # noqa: E402
from agent.providers.llm.fallback import llm_route_metadata  # noqa: E402
from netsec_control_plane.runtime_v3_execution import (  # noqa: E402
    RuntimeV3RunRequest,
    RuntimeV3RunManager,
    _freeze_model_binding,
)
from netsec_control_plane.runtime_v3_model_runtime import (  # noqa: E402
    OpenAICompatibleModelCall,
)
from netsec_control_plane.runtime_v3_verification import ModelBackedJudge  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionKind,
    Claim,
    ModelVisibleContext,
)
from tests.unit.runtime_v3_control_plane_support import runtime_v3_client  # noqa: E402


def _native_tool_result(name: str, arguments: str) -> SimpleNamespace:
    call = {
        "id": "call_fixture",
        "type": "function",
        "function": {"name": name, "arguments": arguments},
    }
    return SimpleNamespace(
        message={"content": "", "tool_calls": [call]},
        tool_calls=(call,),
        usage={},
    )


def test_role_model_settings_freeze_and_reach_provider_config(
    tmp_path: Path,
    monkeypatch,
) -> None:
    status = SimpleNamespace(
        configured=True,
        provider="fixture-provider",
        model="fixture-model",
        base_url="https://provider.test",
        api_path="/chat/completions",
        auth_env="FIXTURE_KEY",
        backend="auto",
        max_context_tokens=360_000,
        context_window_tokens=1_000_000,
        max_output_tokens=4_096,
        reasoning_effort="high",
        temperature=0.35,
        per_run_token_budget=123_456,
        max_tool_calls=42,
    )
    binding = _freeze_model_binding(status, role="planner")
    assert binding["max_context_tokens"] == 360_000
    assert binding["context_window_tokens"] == 1_000_000
    assert binding["max_output_tokens"] == 4_096
    assert binding["reasoning_effort"] == "high"
    assert binding["temperature"] == 0.35
    assert binding["per_run_token_budget"] == 123_456
    assert binding["max_tool_calls"] == 42

    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: status,
        secret_provider=lambda: {},
    )
    captured: list[object] = []
    import agent.providers.llm.factory as llm_factory

    monkeypatch.setattr(
        llm_factory,
        "build_provider",
        lambda config: captured.append(config) or SimpleNamespace(),
    )
    manager._provider_from_binding(
        binding,
        reasoning_effort=binding["reasoning_effort"],
    )
    assert len(captured) == 1
    config = captured[0]
    assert config.max_output_tokens == 4_096
    assert config.reasoning_effort == "high"
    manager.store.close()


def test_provider_native_call_uses_configured_role_temperature() -> None:
    captured: dict[str, object] = {}

    class Provider:
        def chat(self, messages, **kwargs):
            del messages
            captured.update(kwargs)
            return _native_tool_result("finish", '{"message":"done"}')

    call = OpenAICompatibleModelCall(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-model",
        temperature=0.65,
    )
    action = call(
        ModelVisibleContext(
            run_id="run-temperature",
            step=1,
            objective="Finish the fixture.",
            task_type="general",
            allowed_actions=(ActionKind.FINISH,),
        ),
        (),
    )
    assert action["kind"] == "finish"
    assert captured["temperature"] == 0.65


def test_model_backed_judge_uses_configured_role_temperature() -> None:
    captured: dict[str, object] = {}

    class Provider:
        def chat(self, messages, **kwargs):
            del messages
            captured.update(kwargs)
            return SimpleNamespace(
                message={"content": '{"status":"accepted","reason":"ok"}'},
                usage={},
            )

    judge = ModelBackedJudge(
        Provider(),
        provider_identity="fixture-provider",
        model_identity="fixture-judge",
        temperature=0.25,
    )
    decision = judge.judge(
        Claim(
            claim_id="claim-1",
            run_id="run-1",
            step=1,
            summary="fixture claim",
            evidence_refs=("evidence-1",),
        ),
        ({"evidence_id": "evidence-1", "summary": "fixture evidence"},),
    )
    assert decision.status == "accepted"
    assert captured["temperature"] == 0.25


def test_role_fallback_chain_is_frozen_and_used_at_runtime(
    tmp_path: Path,
    monkeypatch,
) -> None:
    primary = SimpleNamespace(
        configured=True,
        provider="primary-provider",
        model="primary-model",
        base_url="https://primary.test",
        api_path="/chat/completions",
        auth_env="PRIMARY_KEY",
        backend="auto",
        max_output_tokens=2_048,
        reasoning_effort="medium",
        temperature=0.2,
    )
    fallback = SimpleNamespace(
        configured=True,
        provider="fallback-provider",
        model="fallback-model",
        base_url="https://fallback.test",
        api_path="/chat/completions",
        auth_env="FALLBACK_KEY",
        backend="auto",
    )
    primary.fallback_chain = (fallback,)
    binding = _freeze_model_binding(primary, role="planner")
    assert [item["model"] for item in binding["fallback_chain"]] == [
        "fallback-model"
    ]

    manager = RuntimeV3RunManager(
        store=RuntimeV3SQLiteStore(tmp_path / "runtime.sqlite3"),
        artifact_directory=tmp_path / "artifacts",
        workspace_directory=tmp_path / "workspace",
        model_status_provider=lambda _role: primary,
        secret_provider=lambda: {},
    )

    class FailingProvider:
        def chat(self, **_kwargs):
            raise RuntimeError("primary unavailable")

    class WorkingProvider:
        def chat(self, **_kwargs):
            return LLMResult(
                raw={"ok": True},
                message={"content": "ok"},
                tool_calls=(),
            )

    import agent.providers.llm.factory as llm_factory

    monkeypatch.setattr(
        llm_factory,
        "build_provider",
        lambda config: (
            FailingProvider()
            if config.model == "primary-model"
            else WorkingProvider()
        ),
    )
    provider, _identity, _model = manager._provider_from_binding(
        binding,
        reasoning_effort="medium",
    )
    result = provider.chat(
        [{"role": "user", "content": "hello"}],
        temperature=binding["temperature"],
    )
    metadata = llm_route_metadata(result)
    assert metadata["fallback_used"] is True
    assert metadata["provider"] == "fallback-provider"
    assert metadata["model"] == "fallback-model"
    manager.store.close()


def test_model_provider_api_global_budgets_reach_frozen_run_manifest(
    tmp_path: Path,
) -> None:
    client = runtime_v3_client(tmp_path)
    try:
        updated = client.put(
            "/model-provider",
            json={
                "global_uncached_token_budget": 123_456,
                "global_cost_budget_usd": 1.25,
                "global_tool_call_budget": 7,
                "actor_id": "operator",
            },
        )
        assert updated.status_code == 200, updated.text
        status = updated.json()["model_provider"]
        assert status["global_uncached_token_budget"] == 123_456
        assert status["global_cost_budget_usd"] == 1.25
        assert status["global_tool_call_budget"] == 7

        surface = client.app.state.runtime_v3_product_surface
        task = surface.manager._task_for(
            "v3-api-budget",
            RuntimeV3RunRequest(
                project_id="project-budget",
                objective="Freeze API-configured model budgets.",
                target="",
                task_type="general",
                metadata={"project_id": "project-budget"},
                max_steps=4,
            ),
        )
        manifest = task.metadata["execution_budget"]
        assert manifest["run_limits"] == {
            "max_uncached_tokens": 123_456,
            "max_cost_usd": 1.25,
            "max_tool_calls": 7,
        }
    finally:
        client.close()
