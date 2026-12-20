from __future__ import annotations

import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "knowledge"))
sys.path.insert(0, str(ROOT / "services" / "skills"))
sys.path.insert(0, str(ROOT / "services" / "execution"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from agent.providers.llm.reasoning import normalize_reasoning_effort  # noqa: E402
from agent.providers.llm.token_count import estimate_token_count  # noqa: E402
from netsec_control_plane.model_catalog import model_catalog, model_catalog_entry  # noqa: E402
from netsec_control_plane.model_config import (  # noqa: E402
    ModelProviderStatus,
    ModelRoleProfileUpdate,
    model_provider_capability,
    resolve_provider_backend,
)


def test_default_model_catalog_exposes_context_price_cache_and_reasoning() -> None:
    entry = model_catalog_entry("deepseek_official", "deepseek-flash")

    assert entry is not None
    assert entry.context_window_tokens == 1_000_000
    assert entry.max_output_tokens == 393_216
    assert entry.input_cost_per_million == 0.3
    assert entry.output_cost_per_million == 1.2
    assert entry.cache_read_cost_per_million == 0.006
    assert entry.supports_reasoning is True
    assert "medium" in entry.reasoning_effort_options


def test_catalog_lists_provider_models_from_litellm_metadata() -> None:
    response = model_catalog("openai", query="gpt-5.6", limit=50)

    names = {entry.model for entry in response.models}
    assert "gpt-5.6-terra" in names
    assert response.provider == "openai"
    assert response.total >= 1
    assert any(entry.metadata_source for entry in response.models)


def test_custom_compatible_provider_does_not_invent_provider_catalog() -> None:
    response = model_catalog("openai_compatible", limit=50)

    assert response.models == ()
    assert response.reasoning_effort_options


@pytest.mark.parametrize("effort", ["none", "minimal", "low", "medium", "high", "xhigh", "max"])
def test_reasoning_effort_levels_are_normalized(effort: str) -> None:
    assert normalize_reasoning_effort(f" {effort.upper()} ") == effort


def test_invalid_reasoning_effort_is_rejected() -> None:
    with pytest.raises(ValueError, match="reasoning_effort"):
        normalize_reasoning_effort("ultra-secret-invalid")
    with pytest.raises(ValueError, match="reasoning_effort"):
        ModelRoleProfileUpdate(
            inherit_default=False,
            provider="deepseek_official",
            model="deepseek-flash",
            reasoning_effort="invalid",
        )


def test_provider_capability_consumes_catalog_metadata() -> None:
    status = ModelProviderStatus(
        provider="deepseek_official",
        backend="auto",
        resolved_backend=resolve_provider_backend(
            provider="deepseek_official",
            backend="auto",
        ),
        model="deepseek-flash",
        base_url="https://api.deepseek.com",
        api_path="/chat/completions",
        auth_env="DEEPSEEK_API_KEY",
        configured=True,
        source="test",
    )

    capability = model_provider_capability(status)

    assert capability.resolved_backend == "litellm"
    assert capability.context_window_tokens == 1_000_000
    assert capability.input_cost_per_million == 0.3
    assert capability.supports_reasoning is True
    assert capability.recommended_backend == "litellm"
    assert "medium" in capability.reasoning_effort_options


def test_token_counter_handles_unicode_and_structured_values() -> None:
    chinese = estimate_token_count(
        {"summary": "确认目标存在可复现的访问控制缺陷"},
        provider="deepseek_official",
        model="deepseek-flash",
    )
    english = estimate_token_count(
        "confirmed reproducible access control defect",
        provider="deepseek_official",
        model="deepseek-flash",
    )

    assert chinese > 0
    assert english > 0
