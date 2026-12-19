from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge"))

from netsec_control_plane.model_config import (  # noqa: E402
    LocalModelConfigStore,
    ModelProviderDefaults,
    ModelProviderUpdate,
    model_provider_capability,
    model_provider_capability_catalog,
    model_defaults_from_env,
    resolve_model_provider_status,
)


@contextmanager
def workspace_temp_dir(prefix: str) -> Iterator[Path]:
    root = Path(__file__).resolve().parents[2] / "artifacts" / "test-temp" / f"{prefix}-{uuid4().hex}"
    root.mkdir(parents=True, exist_ok=False)
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_model_defaults_can_be_loaded_from_environment_without_exposing_secret() -> None:
    defaults = model_defaults_from_env(
        {
            "NETSEC_V2_LLM_PROVIDER": "ollama",
            "NETSEC_V2_LLM_BACKEND": "litellm",
            "NETSEC_V2_LLM_MODEL": "llama3.1",
            "NETSEC_V2_LLM_BASE_URL": "http://127.0.0.1:11434",
            "NETSEC_V2_LLM_AUTH_ENV": "OLLAMA_API_KEY",
        }
    )
    status = resolve_model_provider_status(defaults, environ={})

    assert defaults.provider == "ollama"
    assert defaults.backend == "litellm"
    assert status.configured is True
    assert status.resolved_backend == "litellm"
    assert "API_KEY_VALUE" not in status.model_dump_json()


def test_resolve_provider_backend_auto_prefers_direct_for_openai_compatible(monkeypatch) -> None:
    from netsec_control_plane.model_config import resolve_provider_backend

    monkeypatch.setattr("netsec_control_plane.model_config.litellm_available", lambda: True)

    assert resolve_provider_backend(provider="deepseek_official", backend="auto") == "openai_compatible"
    assert resolve_provider_backend(provider="qwen", backend="auto") == "openai_compatible"
    assert resolve_provider_backend(provider="ollama", backend="auto") == "ollama"
    assert resolve_provider_backend(provider="anthropic", backend="auto") == "litellm"
    assert resolve_provider_backend(provider="deepseek_official", backend="litellm") == "litellm"


def test_local_model_config_store_writes_non_secret_config_and_secret_env() -> None:
    with workspace_temp_dir("model-config-write") as temp_dir:
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )

        status = store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                backend="litellm",
                model="gpt-compatible",
                base_url="https://models.example.test",
                api_path="/v1/chat/completions",
                auth_env="MODEL_API_KEY",
                api_key="super-secret-value",
                actor_id="operator",
            )
        )

        config_text = store.config_path.read_text(encoding="utf-8")
        secret_text = store.secret_path.read_text(encoding="utf-8")
        assert status.provider == "openai_compatible"
        assert status.backend == "litellm"
        assert status.resolved_backend == "litellm"
        assert status.configured is True
        assert status.secret_configured_by == "runtime_secret_file"
        assert "super-secret-value" not in config_text
        assert "MODEL_API_KEY" in config_text
        assert "super-secret-value" in secret_text
        assert store.effective_environment()["MODEL_API_KEY"] == "super-secret-value"
        assert "super-secret-value" not in status.model_dump_json()


def test_local_model_config_store_can_clear_saved_key() -> None:
    with workspace_temp_dir("model-config-clear") as temp_dir:
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        store.update(ModelProviderUpdate(auth_env="DEEPSEEK_API_KEY", api_key="secret", actor_id="operator"))

        status = store.update(ModelProviderUpdate(clear_api_key=True, actor_id="operator"))

        assert status.configured is False
        assert not store.secret_path.exists()


def test_model_provider_capability_catalog_exposes_backend_and_presets() -> None:
    defaults = ModelProviderDefaults(
        provider="openai_compatible",
        backend="litellm",
        model="agentic-model",
        base_url="https://models.example.test",
        api_path="/v1/chat/completions",
        auth_env="MODEL_API_KEY",
    )
    status = resolve_model_provider_status(defaults, environ={"MODEL_API_KEY": "secret"})
    capability = model_provider_capability(status)
    catalog = model_provider_capability_catalog(status)

    assert capability.provider == "openai_compatible"
    assert capability.backend == "litellm"
    assert capability.resolved_backend == "litellm"
    assert capability.litellm_model == "openai/agentic-model"
    assert capability.api_base_hint == "https://models.example.test/v1"
    assert capability.custom_llm_provider == "openai"
    assert capability.supports_tool_calling is True
    assert {preset.provider for preset in catalog.presets} >= {
        "openai",
        "anthropic",
        "deepseek_official",
        "dashscope",
        "openrouter",
        "ollama",
        "vllm",
    }


def test_deepseek_capability_declares_prompt_cache_support() -> None:
    status = resolve_model_provider_status(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-v4-flash",
            base_url="https://api.deepseek.com",
            auth_env="DEEPSEEK_API_KEY",
        ),
        environ={"DEEPSEEK_API_KEY": "secret"},
    )

    assert model_provider_capability(status).supports_prompt_cache is True


def test_model_window_bounded_role_budget_scales_with_model_window() -> None:
    from netsec_control_plane.model_config import _model_window_bounded_role_budget

    context, output, budget, calls = _model_window_bounded_role_budget(
        max_context_tokens=131072,
        max_output_tokens=4096,
        per_run_token_budget=700000,
        max_tool_calls=160,
        window_tokens=131072,
    )
    assert context == 117964  # 90% of a 128k window: a physical cap
    assert output == 4096  # explicit role cap respected, never above the model cap
    assert budget == 700000  # operator intent, not raised to a window multiple
    assert calls == 160  # the per-role tool cap is the one that runs

    untouched = _model_window_bounded_role_budget(
        max_context_tokens=131072,
        max_output_tokens=4096,
        per_run_token_budget=700000,
        max_tool_calls=160,
        window_tokens=None,
    )
    assert untouched == (131072, 4096, 700000, 160)

    # Unset values are the only case that falls back to the model window.
    small_context, small_output, small_budget, small_calls = _model_window_bounded_role_budget(
        max_context_tokens=None,
        max_output_tokens=None,
        per_run_token_budget=None,
        max_tool_calls=None,
        window_tokens=32768,
    )
    assert small_context == 29491
    assert small_output == 8192
    assert small_budget == 64_000  # floor: two full-context requests, min 64k
    assert small_calls == 64


def test_explicit_role_budgets_are_never_silently_raised() -> None:
    """Regression: ``max(configured, derived)`` used to replace every value.

    All eight roles resolved to 256 tool calls and a >=1.31M per-claim token
    budget while Settings kept displaying 16/24/32/48/160/256 and 250k-1.5M.
    The persistent run-agent ceiling is 3x the per-claim value, so the same
    silent override inflated it by the same factor -- the guard against long
    runaway runs was weaker than the configuration claimed.
    """

    from netsec_control_plane.model_config import (
        ModelProviderDefaults,
        default_role_profile,
        resolve_role_model_provider_status,
    )

    defaults = ModelProviderDefaults(
        provider="deepseek_official",
        backend="litellm",
        model="deepseek-v4-flash",
        base_url="https://api.deepseek.com",
        auth_env="DEEPSEEK_API_KEY",
    )
    environ = {"DEEPSEEK_API_KEY": "secret"}
    roles = (
        "supervisor",
        "web_asset_intelligence",
        "host_pentest",
        "knowledge",
        "skill_distiller",
        "skill_reviewer",
        "evidence_judge",
        "report_writer",
    )

    effective_tool_caps: set[int | None] = set()
    for role in roles:
        profile = default_role_profile(role)
        status = resolve_role_model_provider_status(defaults, profile, environ=environ)
        assert status.max_tool_calls == profile.max_tool_calls, role
        assert status.per_run_token_budget == profile.per_run_token_budget, role
        effective_tool_caps.add(status.max_tool_calls)

    # The dead-key symptom was every role collapsing onto one number.
    assert len(effective_tool_caps) > 1


def test_zero_tool_cap_means_uncapped_and_none_means_model_default() -> None:
    from netsec_control_plane.model_config import _model_window_bounded_role_budget

    def calls(max_tool_calls: int | None) -> int | None:
        return _model_window_bounded_role_budget(
            max_context_tokens=None,
            max_output_tokens=None,
            per_run_token_budget=None,
            max_tool_calls=max_tool_calls,
            window_tokens=131072,
        )[3]

    assert calls(None) == 256  # 131072 // 512, floored at 64
    assert calls(0) == 0  # explicit "no per-claim cap"
    assert calls(24) == 24


def test_role_provider_status_budget_follows_model_window() -> None:
    from netsec_control_plane.model_config import (
        default_role_profile,
        resolve_role_model_provider_status,
    )

    status = resolve_role_model_provider_status(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-v4-flash",
            base_url="https://api.deepseek.com",
            auth_env="DEEPSEEK_API_KEY",
        ),
        default_role_profile("web_asset_intelligence"),
        environ={"DEEPSEEK_API_KEY": "secret"},
    )

    assert status.context_window_tokens == 131072
    assert status.max_context_tokens == 98304  # the explicit Stage 1 cap, under the window
    assert status.max_output_tokens == 8192
    assert status.per_run_token_budget == 700000
    assert status.max_tool_calls == 160


def test_deepseek_flash_opens_host_context_to_one_million() -> None:
    from netsec_control_plane.model_config import (
        default_role_profile,
        resolve_role_model_provider_status,
    )

    status = resolve_role_model_provider_status(
        ModelProviderDefaults(
            provider="deepseek_official",
            backend="litellm",
            model="deepseek-flash",
            base_url="https://api.deepseek.com",
            auth_env="DEEPSEEK_API_KEY",
        ),
        default_role_profile("host_pentest"),
        environ={"DEEPSEEK_API_KEY": "secret"},
    )

    assert status.context_window_tokens == 1_000_000
    assert status.max_context_tokens == 900_000


def test_evidence_judge_has_reasoning_output_headroom() -> None:
    """A judge result must survive reasoning models that spend hidden tokens."""

    from netsec_control_plane.model_config import default_role_profile

    profile = default_role_profile("evidence_judge")
    assert profile.max_output_tokens >= 16_384
    assert profile.reasoning_effort == "low"
    assert default_role_profile("report_writer").reasoning_effort == "high"
    assert default_role_profile("report_writer").max_output_tokens >= 16384


def test_host_pentest_keeps_room_for_multichannel_verdict_contracts() -> None:
    from netsec_control_plane.model_config import default_role_profile

    profile = default_role_profile("host_pentest")

    assert profile.max_output_tokens >= 12288


def test_legacy_inherited_budget_snapshot_follows_current_default() -> None:
    """Old config files must not freeze role budgets at obsolete defaults."""

    from netsec_control_plane.model_config import (
        ModelProviderDefaults,
        default_role_profile,
        resolve_role_model_provider_status,
    )

    defaults = ModelProviderDefaults(
        provider="zhipu",
        backend="auto",
        model="glm-5.3-flash",
        base_url="https://open.bigmodel.cn/api/paas/v4",
        auth_env="ZHIPUAI_API_KEY",
    )
    legacy = default_role_profile("evidence_judge").model_copy(
        update={"max_output_tokens": 2048}
    )

    inherited = resolve_role_model_provider_status(
        defaults,
        legacy,
        environ={"ZHIPUAI_API_KEY": "secret"},
    )
    custom = resolve_role_model_provider_status(
        defaults,
        legacy.model_copy(update={"inherit_budget_default": False}),
        environ={"ZHIPUAI_API_KEY": "secret"},
    )

    assert inherited.max_output_tokens == 16_384
    assert custom.max_output_tokens == 2048

def test_model_provider_tenant_override_is_isolated(tmp_path) -> None:
    """A tenant override must live in its own file, be visible only to that
    owner, and reset cleanly back to the global default."""
    from netsec_control_plane.model_config import (
        LocalModelConfigStore,
        ModelProviderDefaults,
        ModelProviderUpdate,
    )

    with TemporaryDirectory() as td:
        root = Path(td)
        global_cfg = root / "global.json"
        global_sec = root / "global.env"
        global_cfg.write_text(json.dumps({
            "schema_version": "netsec-v2-model-provider/1",
            "provider": "deepseek_official",
            "backend": "auto",
            "model": "deepseek-v4-pro",
            "base_url": "https://api.deepseek.com",
            "api_path": "/chat/completions",
            "auth_env": "DEEPSEEK_API_KEY",
            "role_profiles": {},
            "updated_by": "system",
        }, ensure_ascii=False), encoding="utf-8")
        defaults = ModelProviderDefaults(provider="deepseek_official", backend="auto", model="deepseek-v4-pro", base_url="https://api.deepseek.com", api_path="/chat/completions", auth_env="DEEPSEEK_API_KEY")

        store = LocalModelConfigStore(defaults, config_path=global_cfg, secret_path=global_sec)
        status_global = store.get_status()
        assert status_global.inherit_default is True

        # tenant writes its own override
        updated = store.update(ModelProviderUpdate(provider="openai", model="gpt-5.6-terra", base_url="https://api.openai.com/v1", api_path="/chat/completions", auth_env="OPENAI_API_KEY", actor_id="user-1"), owner="user-1")
        assert updated.inherit_default is False
        assert updated.owner_user_id == "user-1"
        assert updated.provider == "openai"
        # global untouched
        assert store.get_status().provider == "deepseek_official"
        # tenant file exists
        cfg_path = root / "model-provider" / "user-1.json"
        assert cfg_path.exists()

        # reset back to inherit
        reset = store.update(ModelProviderUpdate(inherit_default=True, actor_id="user-1"), owner="user-1")
        assert reset.inherit_default is True
        assert reset.provider == "deepseek_official"
        assert not cfg_path.exists()


def test_update_coerces_null_budget_fields_to_zero() -> None:
    with workspace_temp_dir("model-budget-null") as temp_dir:
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        status = store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="gpt-compatible",
                auth_env="MODEL_API_KEY",
                global_uncached_token_budget=None,
                global_cost_budget_usd=None,
                actor_id="operator",
            )
        )
        doc = store.get_config_document()
        assert status.global_uncached_token_budget == 0
        assert status.global_cost_budget_usd == 0.0
        assert doc.global_uncached_token_budget == 0
        assert doc.global_cost_budget_usd == 0.0


def test_put_model_provider_partial_body_preserves_base_url() -> None:
    """A partial PUT (only budget fields) must not null out base_url/api_path.

    The route previously did ``body.model_dump()`` which expanded unset fields
    to None and marked them "set", so ``update()`` treated ``base_url=None`` as
    an explicit clear.  This wiped the DeepSeek endpoint and broke every model
    call with ``unknown url type: '/chat/completions'``.
    """
    from fastapi.testclient import TestClient

    from netsec_control_plane import InMemoryControlPlaneStore, create_app

    with workspace_temp_dir("model-partial-put") as temp_dir:
        model_store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            environ={},
        )
        model_store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="compatible-model",
                base_url="https://models.example.test",
                api_path="/v1/chat/completions",
                auth_env="MODEL_API_KEY",
                actor_id="operator",
            )
        )
        client = TestClient(
            create_app(store=InMemoryControlPlaneStore(), model_config_store=model_store)
        )
        response = client.put(
            "/model-provider",
            json={
                "global_uncached_token_budget": 1000000,
                "global_cost_budget_usd": 1.5,
                "actor_id": "operator",
            },
        )
        assert response.status_code == 200
        status = client.get("/model-provider").json()["model_provider"]
        assert status["base_url"] == "https://models.example.test"
        assert status["api_path"] == "/v1/chat/completions"
        assert status["global_cost_budget_usd"] == 1.5
        client.close()


def test_write_secret_mirrors_to_dotenv_when_encrypted_store_active() -> None:
    """The Agent worker loads the key from the plaintext dotenv, so a key saved
    into the encrypted store must also be mirrored to that dotenv.  Otherwise
    the encrypted store and the worker diverge and the worker keeps sending a
    stale key (the H17 401 root cause)."""
    from netsec_control_plane.secret_store import SecretStore

    with workspace_temp_dir("model-secret-mirror") as temp_dir:
        secret_store = SecretStore(temp_dir / "encrypted-secrets")
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=temp_dir / "secrets" / "model-provider.env",
            secret_store=secret_store,
            environ={},
        )
        store.update(
            ModelProviderUpdate(
                provider="openai_compatible",
                model="compatible-model",
                auth_env="MODEL_API_KEY",
                api_key="sk-new-secret-key",
                actor_id="operator",
            )
        )
        # Encrypted store holds the new key.
        assert secret_store.get_secret("MODEL_API_KEY") == "sk-new-secret-key"
        # The dotenv mirror is also updated so the worker sees the same key.
        from netsec_control_plane.model_config import _parse_dotenv

        dotenv = _parse_dotenv((temp_dir / "secrets" / "model-provider.env").read_text(encoding="utf-8"))
        assert dotenv.get("MODEL_API_KEY") == "sk-new-secret-key"


def test_secret_environment_uses_newer_dotenv_when_vault_is_stale() -> None:
    """A manual or legacy dotenv update must not be shadowed by an older vault.

    The inverse generation order must still let the encrypted store win, so a
    successful API write can never be overwritten by a stale mirror.
    """
    from netsec_control_plane.secret_store import SecretStore

    with workspace_temp_dir("model-secret-generation") as temp_dir:
        secret_store = SecretStore(temp_dir / "encrypted-secrets")
        secret_path = temp_dir / "secrets" / "model-provider.env"
        store = LocalModelConfigStore(
            ModelProviderDefaults(),
            config_path=temp_dir / "config" / "model-provider.json",
            secret_path=secret_path,
            secret_store=secret_store,
            environ={},
        )

        secret_store.set_secret("MODEL_API_KEY", "sk-old-vault")
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        secret_path.write_text("MODEL_API_KEY=sk-new-dotenv\n", encoding="utf-8")
        os.utime(secret_path, (2_000_000_000, 2_000_000_000))
        assert store.secret_environment()["MODEL_API_KEY"] == "sk-new-dotenv"

        secret_path.write_text("MODEL_API_KEY=sk-stale-dotenv\n", encoding="utf-8")
        os.utime(secret_path, (1, 1))
        secret_store.set_secret("MODEL_API_KEY", "sk-new-vault")
        assert store.secret_environment()["MODEL_API_KEY"] == "sk-new-vault"
