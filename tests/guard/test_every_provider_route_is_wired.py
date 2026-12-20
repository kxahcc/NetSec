"""Every provider preset must route, connect and carry a cost family.

Measured 2026-10-24: the Zhipu preset answered `LLM Provider NOT provided` because the
installed LiteLLM (1.93) has no native `zhipu` provider while the preset forced the
LiteLLM backend and carried no endpoint.  The same shape would break any future
provider, so the guard reads the presets and fails loudly when one is added without:

* a route the installed LiteLLM knows, or the OpenAI passthrough with an endpoint;
* an endpoint whenever the direct client may serve this provider;
* a cost family in the reviewed pricing baseline, so switching providers never
  silently falls back to the document default price.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "packages" / "contracts"))

from agent.providers.llm.litellm_provider import (  # noqa: E402
    _litellm_provider_prefixes,
    litellm_custom_provider,
    litellm_model_name,
    provider_prefers_direct_client,
)
from netsec_control_plane.model_config import provider_presets  # noqa: E402

PRICING = json.loads((ROOT / "configs" / "shared" / "model-pricing.json").read_text(encoding="utf-8"))
FAMILIES = {str(key).lower() for key in (PRICING.get("provider_family") or {})}
#: Providers served by a local runtime that needs no remote endpoint.
LOCAL_PROVIDERS = {"ollama", "local", "local_ollama", "lmstudio", "vllm", "openai_compatible"}


def test_every_preset_routes_through_the_installed_litellm() -> None:
    known = _litellm_provider_prefixes()
    unrouted: list[str] = []
    for preset in provider_presets():
        name = litellm_model_name(preset.provider, "probe-model")
        prefix = name.split("/", 1)[0] if "/" in name else ""
        if prefix and prefix not in known and not litellm_custom_provider(preset.provider):
            unrouted.append(f"{preset.provider} -> {name}")
    assert unrouted == [], f"no LiteLLM route for: {unrouted}"


def test_every_preset_the_direct_client_may_serve_has_an_endpoint() -> None:
    missing: list[str] = []
    for preset in provider_presets():
        if preset.provider in LOCAL_PROVIDERS:
            continue
        if provider_prefers_direct_client(preset.provider) and not preset.default_base_url:
            missing.append(preset.provider)
    assert missing == [], f"direct client has no endpoint for: {missing}"


def test_every_preset_carries_a_cost_family() -> None:
    missing = [
        preset.provider
        for preset in provider_presets()
        if preset.provider.lower() not in FAMILIES
    ]
    assert missing == [], (
        f"providers without a reviewed cost family (cost would fall to the document "
        f"default): {missing}"
    )


def test_the_guard_is_not_vacuous() -> None:
    """Deleting one endpoint from the baseline must turn the guards red."""

    presets = provider_presets()
    assert any(preset.provider == "zhipu" for preset in presets), "zhipu preset disappeared"
    assert "zhipu" in FAMILIES, "zhipu cost family disappeared"
    assert any(
        preset.provider == "zhipu" and preset.default_base_url for preset in presets
    ), "zhipu endpoint disappeared"
