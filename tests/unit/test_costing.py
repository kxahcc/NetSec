from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

import pytest


def _write_pricing(path, models, family=None, default=None):
    import json as _json

    path.write_text(
        _json.dumps(
            {
                "schema_version": "netsec.model_pricing/1",
                "default": default or {"input": 1.0, "output": 3.0, "cache_hit": 0.1},
                "provider_family": family or {},
                "models": models,
            }
        ),
        encoding="utf-8",
    )


def test_estimate_llm_cost_explicit_catalog_price_overrides_litellm(monkeypatch, tmp_path) -> None:
    """An operator-reviewed catalog price is authoritative even when the
    bundled LiteLLM map knows the model with an older snapshot price."""
    import litellm

    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "true")
    pricing = tmp_path / "model-pricing.json"
    _write_pricing(
        pricing,
        {
            "deepseek-v4-flash": {"input": 0.44, "output": 1.32, "cache_hit": 0.014, "status": "current"},
        },
        family={"deepseek": {"input": 0.44, "output": 1.32, "cache_hit": 0.014}},
    )
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(pricing))
    from netsec_control_plane.costing import estimate_llm_cost

    entry = dict(litellm.model_cost.get("deepseek-v4-flash") or {})
    entry.update(
        {
            "input_cost_per_token": 0.14 / 1_000_000,
            "output_cost_per_token": 0.28 / 1_000_000,
            "cache_read_input_token_cost": 0.014 / 1_000_000,
        }
    )
    monkeypatch.setitem(litellm.model_cost, "deepseek-v4-flash", entry)
    litellm_input = float(entry["input_cost_per_token"]) * 1_000_000
    assert abs(litellm_input - 0.14) < 1e-9  # simulated upstream snapshot has the old price

    cost = estimate_llm_cost(
        "deepseek_official",
        "deepseek-v4-flash",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
        cached_tokens=0,
    )
    assert cost == round(0.44 + 1.32, 6)

    cost_cached = estimate_llm_cost(
        "deepseek_official",
        "deepseek-v4-flash",
        prompt_tokens=1_000_000,
        completion_tokens=0,
        cached_tokens=1_000_000,
    )
    assert cost_cached == round(0.014, 6)

    cost_partial = estimate_llm_cost(
        "deepseek_official",
        "deepseek-v4-flash",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
        cached_tokens=400_000,
    )
    assert cost_partial == round(0.6 * 0.44 + 0.4 * 0.014 + 1.32, 6)


def test_bare_route_entry_does_not_shadow_explicit_model_price(monkeypatch, tmp_path) -> None:
    """A bare picker entry with a route-prefixed key must not override an
    operator-reviewed explicit price under the bare model key."""
    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "true")
    pricing = tmp_path / "model-pricing.json"
    _write_pricing(
        pricing,
        {
            "acme-fake-model": {"input": 2.0, "output": 12.0, "cache_hit": 0.2, "status": "current"},
            "openrouter/acme-fake-model": {"family": "openrouter", "status": "current"},
        },
        family={"openrouter": {"input": 1.0, "output": 3.0, "cache_hit": 0.1}},
    )
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(pricing))
    from netsec_control_plane.costing import estimate_llm_cost

    cost = estimate_llm_cost("openai", "acme-fake-model", 1_000_000, 1_000_000, 0)
    assert cost == round(2.0 + 12.0, 6)

    cost_route = estimate_llm_cost("openrouter", "openrouter/acme-fake-model", 1_000_000, 1_000_000, 0)
    assert cost_route == round(1.0 + 3.0, 6)


def test_estimate_llm_cost_uses_litellm_rates_with_cache_discount(monkeypatch, tmp_path) -> None:
    """Models without an explicit catalog price fall back to LiteLLM's map."""
    import litellm

    monkeypatch.setenv("LITELLM_LOCAL_MODEL_COST_MAP", "true")
    pricing = tmp_path / "model-pricing.json"
    _write_pricing(pricing, {}, family={"deepseek": {"input": 0.44, "output": 1.32, "cache_hit": 0.014}})
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(pricing))
    from netsec_control_plane.costing import estimate_llm_cost

    entry = litellm.model_cost["deepseek-v4-flash"]
    input_rate = float(entry["input_cost_per_token"]) * 1_000_000
    output_rate = float(entry["output_cost_per_token"]) * 1_000_000
    cache_rate = float(entry["cache_read_input_token_cost"]) * 1_000_000

    cost = estimate_llm_cost(
        "deepseek_official",
        "deepseek-v4-flash",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
        cached_tokens=0,
    )
    assert cost == round(input_rate + output_rate, 6)

    cost_cached = estimate_llm_cost(
        "deepseek_official",
        "deepseek-v4-flash",
        prompt_tokens=1_000_000,
        completion_tokens=0,
        cached_tokens=1_000_000,
    )
    assert cost_cached == round(cache_rate, 6)

    cost_partial = estimate_llm_cost(
        "deepseek_official",
        "deepseek-v4-flash",
        prompt_tokens=1_000_000,
        completion_tokens=1_000_000,
        cached_tokens=400_000,
    )
    assert cost_partial == round(0.6 * input_rate + 0.4 * cache_rate + output_rate, 6)


def test_estimate_llm_cost_falls_back_to_family_and_default() -> None:
    from netsec_control_plane.costing import estimate_llm_cost

    # family fallback for an unknown openai model
    cost = estimate_llm_cost("openai", "unknown-openai-model", 1_000_000, 1_000_000)
    assert cost == round(2.50 + 10.00, 6)

    # default fallback for unknown provider/model
    cost = estimate_llm_cost("some-vendor", "some-model", 1_000_000, 1_000_000)
    assert cost == round(1.00 + 3.00, 6)


def test_model_pricing_override_file_merges_for_unknown_models(monkeypatch, tmp_path) -> None:
    import json as _json
    from netsec_control_plane.costing import estimate_llm_cost

    pricing = tmp_path / "model-pricing.json"
    pricing.write_text(
        _json.dumps(
            {
                "schema_version": "netsec.model_pricing/1",
                "default": {"input": 1.0, "output": 3.0, "cache_hit": 0.1},
                "provider_family": {"deepseek": {"input": 0.27, "output": 1.10, "cache_hit": 0.07}},
                "models": {
                    "custom-vendor-model": {"input": 0.14, "output": 0.28, "cache_hit": 0.003}
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(pricing))
    # custom-vendor-model is not in LiteLLM's map, so the reviewed config wins
    cost = estimate_llm_cost("custom-vendor", "custom-vendor-model", 1_000_000, 1_000_000)
    assert cost == round(0.14 + 0.28, 6)

    # missing file fails fast instead of silently falling back to defaults
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(tmp_path / "missing.json"))
    with pytest.raises(FileNotFoundError):
        estimate_llm_cost("custom-vendor", "custom-vendor-model", 1_000_000, 1_000_000)


def test_bare_catalog_entry_uses_family_and_case_insensitive_lookup(monkeypatch, tmp_path) -> None:
    """A picker-only entry without explicit rates must not fall to the
    document default: it inherits the provider family, and mixed-case model
    names resolve case-insensitively."""
    import json as _json
    from netsec_control_plane.costing import estimate_llm_cost

    pricing = tmp_path / "model-pricing.json"
    pricing.write_text(
        _json.dumps(
            {
                "schema_version": "netsec.model_pricing/1",
                "default": {"input": 1.0, "output": 3.0, "cache_hit": 0.1},
                "provider_family": {
                    "dashscope": {"input": 0.4, "output": 1.6, "cache_hit": 0.04},
                    "siliconflow": {"input": 0.3, "output": 1.2, "cache_hit": 0.03},
                },
                "models": {
                    "vendor-family-model": {"family": "dashscope", "status": "current"},
                    "Vendor-X/MixedCase-Model": {"family": "siliconflow", "status": "current"},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(pricing))
    cost = estimate_llm_cost("dashscope", "vendor-family-model", 1_000_000, 1_000_000)
    assert cost == round(0.4 + 1.6, 6)
    cost_silicon = estimate_llm_cost("siliconflow", "Vendor-X/MixedCase-Model", 1_000_000, 1_000_000)
    assert cost_silicon == round(0.3 + 1.2, 6)


def test_archived_model_rates_still_resolve_for_historical_calls(monkeypatch, tmp_path) -> None:
    """Retired models moved out of the active catalog must still attribute
    costs for past runs via the archive file."""
    import json as _json
    from netsec_control_plane.costing import estimate_llm_cost

    main = tmp_path / "model-pricing.json"
    main.write_text(
        _json.dumps(
            {
                "schema_version": "netsec.model_pricing/1",
                "default": {"input": 1.0, "output": 3.0, "cache_hit": 0.1},
                "provider_family": {"openai": {"input": 2.5, "output": 10.0, "cache_hit": 1.25}},
                "models": {
                    "gpt-5.6-terra": {"input": 2.5, "output": 15.0, "cache_hit": 0.25, "status": "current"}
                },
            }
        ),
        encoding="utf-8",
    )
    archive = tmp_path / "model-pricing-archive.json"
    archive.write_text(
        _json.dumps(
            {
                "schema_version": "netsec.model_pricing_archive/1",
                "models": {
                    "archived-vendor-model": {"input": 0.55, "output": 2.19, "cache_hit": 0.14, "status": "retired"}
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(main))
    monkeypatch.setenv("NETSEC_MODEL_PRICING_ARCHIVE_PATH", str(archive))
    cost = estimate_llm_cost("openai", "archived-vendor-model", 1_000_000, 1_000_000)
    assert cost == round(0.55 + 2.19, 6)


def test_deepseek_peak_offpeak_rate_selection(monkeypatch, tmp_path) -> None:
    from datetime import datetime, timezone

    pricing = tmp_path / "model-pricing.json"
    _write_pricing(
        pricing,
        {
            "deepseek-v4-flash": {
                "input": 0.44,
                "output": 1.32,
                "cache_hit": 0.014,
                "off_peak": {"input": 0.22, "output": 0.66, "cache_hit": 0.007},
                "status": "current",
            }
        },
    )
    monkeypatch.setenv("NETSEC_MODEL_PRICING_PATH", str(pricing))
    from netsec_control_plane.costing import _deepseek_peak, estimate_llm_cost

    # Beijing 10:00 == UTC 02:00 (weekday peak window 09:00-12:00).
    peak_ts = datetime(2026, 9, 8, 2, 0, tzinfo=timezone.utc)
    assert _deepseek_peak(peak_ts) is True

    # Beijing 22:00 == UTC 14:00 (off-peak).
    off_ts = datetime(2026, 9, 8, 14, 0, tzinfo=timezone.utc)
    assert _deepseek_peak(off_ts) is False

    peak_cost = estimate_llm_cost(
        "deepseek_official", "deepseek-v4-flash", 1_000_000, 0, timestamp=peak_ts
    )
    off_cost = estimate_llm_cost(
        "deepseek_official", "deepseek-v4-flash", 1_000_000, 0, timestamp=off_ts
    )
    assert peak_cost == pytest.approx(0.44)
    assert off_cost == pytest.approx(0.22)
