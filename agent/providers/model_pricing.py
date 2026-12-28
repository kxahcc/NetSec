"""Reviewed model pricing shared by headless and control-plane cost accounting.

The baseline file is owned by the repository and may be overridden through
``NETSEC_MODEL_PRICING_PATH`` or ``runtime/config/model-pricing.json``.  This
module deliberately has no LiteLLM dependency: the portable Runtime V3 bundle
can calculate bounded costs without importing the full product dependency set.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from netsec_runtime_v3_contracts import discover_project_root


_PROJECT_ROOT = discover_project_root(Path(__file__))


def load_model_pricing() -> dict[str, Any]:
    override = os.environ.get("NETSEC_MODEL_PRICING_PATH")
    path = (
        Path(override).expanduser()
        if override
        else _PROJECT_ROOT / "configs" / "shared" / "model-pricing.json"
    )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise FileNotFoundError(
            f"model pricing file missing at {path}; set NETSEC_MODEL_PRICING_PATH"
        ) from exc
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"model pricing file {path} is not valid JSON: {exc}") from exc
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != "netsec.model_pricing/1"
    ):
        raise ValueError(
            "model pricing file must declare schema_version netsec.model_pricing/1"
        )
    runtime_override = _PROJECT_ROOT / "runtime" / "config" / "model-pricing.json"
    if runtime_override.is_file():
        try:
            overlay = json.loads(runtime_override.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            overlay = {}
        if isinstance(overlay, dict):
            payload = _deep_merge_pricing(payload, overlay)
    return _merge_pricing_archive(payload)


def _merge_pricing_archive(payload: dict[str, Any]) -> dict[str, Any]:
    override = os.environ.get("NETSEC_MODEL_PRICING_ARCHIVE_PATH")
    archive_path = (
        Path(override).expanduser()
        if override
        else _PROJECT_ROOT / "configs" / "shared" / "model-pricing-archive.json"
    )
    try:
        archive = json.loads(archive_path.read_text(encoding="utf-8"))
    except OSError:
        return payload
    if not isinstance(archive, dict):
        raise ValueError("model pricing archive must contain a JSON object")
    if archive.get("schema_version") != "netsec.model_pricing_archive/1":
        raise ValueError(
            "model pricing archive must declare schema_version netsec.model_pricing_archive/1"
        )
    models = archive.get("models")
    target = payload.get("models")
    if not isinstance(models, dict) or not isinstance(target, dict):
        raise ValueError("model pricing archive and baseline must declare models objects")
    for name, entry in models.items():
        if name not in target and isinstance(entry, dict):
            target[name] = entry
    return payload


def _deep_merge_pricing(
    base: dict[str, Any],
    override: dict[str, Any],
) -> dict[str, Any]:
    merged = dict(base)
    for key in ("default", "provider_family", "models"):
        if not isinstance(override.get(key), dict):
            continue
        target = dict(merged.get(key) or {})
        for name, value in override[key].items():
            if isinstance(value, dict) and isinstance(target.get(name), dict):
                target[name] = {**target[name], **value}
            else:
                target[name] = value
        merged[key] = target
    return merged


def rate(rates: Mapping[str, Any], key: str, default: float) -> float:
    """Return a configured USD-per-million-token rate."""

    if key in rates and rates[key] is not None:
        try:
            return float(rates[key])
        except (TypeError, ValueError):
            return default
    return default


def deepseek_peak(timestamp: datetime | None) -> bool:
    """Return whether DeepSeek first-party peak pricing applies.

    Peak is Beijing 09:00-12:00 and 14:00-18:00 on weekdays.  A missing
    timestamp is treated as peak so hard-budget planning never under-estimates.
    """

    if timestamp is None:
        return True
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    beijing = timestamp.astimezone(timezone(timedelta(hours=8)))
    if beijing.weekday() >= 5:
        return False
    hour = beijing.hour
    return (9 <= hour < 12) or (14 <= hour < 18)


def layered_rates(
    default: Mapping[str, Any],
    family: Mapping[str, Any],
    model: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Merge rate layers with precedence model > provider family > default."""

    merged: dict[str, Any] = {}
    for layer in (default, family, model):
        if isinstance(layer, Mapping):
            merged.update(layer)
    return merged


def has_explicit_pricing(entry: Mapping[str, Any] | None) -> bool:
    if not isinstance(entry, Mapping):
        return False
    return any(entry.get(key) is not None for key in ("input", "output", "cache_hit"))


def _config_rate_resolution(
    pricing: Mapping[str, Any],
    provider: str,
    model: str,
) -> tuple[dict[str, Any], str, bool]:

    raw_models = pricing.get("models")
    models = raw_models if isinstance(raw_models, Mapping) else {}
    raw_families = pricing.get("provider_family")
    families = raw_families if isinstance(raw_families, Mapping) else {}
    raw_default = pricing.get("default")
    default = raw_default if isinstance(raw_default, Mapping) else {}

    provider_key = str(provider or "").strip().lower()
    model_key = str(model or "").strip().lower()
    route_key = f"{provider_key}/{model_key}"

    family: dict[str, Any] = {}
    for key, candidate in families.items():
        key_text = str(key or "").lower()
        if key_text == provider_key or (key_text and key_text in provider_key):
            if isinstance(candidate, Mapping):
                family = dict(candidate)
            break

    models_lower = {
        str(key).lower(): value
        for key, value in models.items()
        if isinstance(value, Mapping)
    }
    best_entry: dict[str, Any] | None = None
    best_explicit = False
    for key, candidate in models_lower.items():
        exact = key == route_key or key == model_key
        prefix = key.startswith(route_key + ":") or key.startswith(model_key + ":")
        if not (exact or prefix):
            continue
        explicit = has_explicit_pricing(candidate)
        if explicit and not best_explicit:
            best_entry, best_explicit = dict(candidate), True
        elif best_entry is None:
            best_entry = dict(candidate)
    if best_explicit and best_entry is not None:
        return layered_rates(default, family, best_entry), "model", True
    if family:
        return layered_rates(default, family), "provider_family", False
    if best_entry is not None:
        return layered_rates(default, family, best_entry), "default", False
    return dict(default), "default", False


def config_rates(
    pricing: Mapping[str, Any],
    provider: str,
    model: str,
) -> tuple[dict[str, Any], bool]:
    """Resolve reviewed pricing layers and report whether a model price was explicit."""

    configured, _source, explicit = _config_rate_resolution(pricing, provider, model)
    return configured, explicit


def resolved_reviewed_rates(
    provider: str,
    model: str,
    *,
    pricing: Mapping[str, Any] | None = None,
    timestamp: datetime | None = None,
) -> tuple[dict[str, float], str]:
    """Return resolved USD/1M rates and their provenance."""

    document = dict(pricing) if pricing is not None else load_model_pricing()
    configured, source, _explicit = _config_rate_resolution(document, provider, model)
    default_raw = document.get("default")
    default = default_raw if isinstance(default_raw, Mapping) else {}
    rates = dict(configured)
    off_peak = rates.get("off_peak")
    if isinstance(off_peak, Mapping) and not deepseek_peak(timestamp):
        rates = {
            **{key: value for key, value in rates.items() if key != "off_peak"},
            **dict(off_peak),
        }

    input_value = rate(rates, "input", rate(default, "input", 1.0))
    output_value = rate(rates, "output", rate(default, "output", 3.0))
    cache_value = rate(rates, "cache_hit", rate(default, "cache_hit", input_value))
    return (
        {
            "input": input_value,
            "output": output_value,
            "cache_hit": cache_value,
        },
        source,
    )


def estimate_reviewed_cost(
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    cached_tokens: int = 0,
    *,
    pricing: Mapping[str, Any] | None = None,
    timestamp: datetime | None = None,
) -> float:
    """Estimate one model call using only the reviewed local pricing document."""

    rates, _source = resolved_reviewed_rates(
        provider,
        model,
        pricing=pricing,
        timestamp=timestamp,
    )
    prompt = max(0, int(prompt_tokens or 0))
    completion = max(0, int(completion_tokens or 0))
    cached = max(0, min(int(cached_tokens or 0), prompt))
    uncached = prompt - cached
    return round(
        (
            uncached * rates["input"]
            + cached * rates["cache_hit"]
            + completion * rates["output"]
        )
        / 1_000_000,
        6,
    )


__all__ = [
    "config_rates",
    "deepseek_peak",
    "estimate_reviewed_cost",
    "has_explicit_pricing",
    "layered_rates",
    "load_model_pricing",
    "rate",
    "resolved_reviewed_rates",
]
