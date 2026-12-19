from __future__ import annotations

import json
import time
import urllib.request
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin


PROBE_CACHE_TTL_SECONDS = 300.0
_PROBE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def probe_provider_capabilities(
    status: dict[str, Any],
    *,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Probe an OpenAI-compatible provider's /models endpoint (G65).

    Returns a capability snapshot including available model ids and, when the
    server exposes context windows, the model's window size. Results are
    cached per provider/model/base_url for ``PROBE_CACHE_TTL_SECONDS``.
    """

    provider = str(status.get("provider") or "")
    model = str(status.get("model") or "")
    base_url = str(status.get("base_url") or "").rstrip("/")
    api_path = str(status.get("api_path") or "/chat/completions")
    cache_key = f"{provider}|{model}|{base_url}|{api_path}"
    cached = _PROBE_CACHE.get(cache_key)
    if cached is not None and time.monotonic() - cached[0] < PROBE_CACHE_TTL_SECONDS:
        return cached[1]
    snapshot = {
        "probed": False,
        "source": "static",
        "provider": provider,
        "model": model,
        "models": (),
        "context_window_tokens": None,
        "supports_tool_calling": _static_supports_tool_calling(provider),
        "supports_json_mode": _static_supports_tool_calling(provider),
        "error": "",
    }
    if not base_url or "openai" not in provider.lower() and "compatible" not in provider.lower():
        _PROBE_CACHE[cache_key] = (time.monotonic(), snapshot)
        return snapshot
    for suffix in ("/models", "/v1/models"):
        url = urljoin(f"{base_url}/", suffix.lstrip("/"))
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8", errors="replace"))
        except (HTTPError, URLError, OSError, ValueError):
            continue
        models = _extract_model_ids(payload)
        if not models:
            continue
        snapshot.update(
            {
                "probed": True,
                "source": "models_api",
                "models": tuple(models),
                "context_window_tokens": _model_context_window(model, payload),
                "supports_tool_calling": _infer_tool_calling(provider, model),
                "supports_json_mode": _infer_json_mode(provider, model),
            }
        )
        break
    _PROBE_CACHE[cache_key] = (time.monotonic(), snapshot)
    return snapshot


def clear_provider_capability_cache() -> None:
    _PROBE_CACHE.clear()


def _extract_model_ids(payload: Any) -> tuple[str, ...]:
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, list):
        return tuple(
            str(item.get("id") or "")
            for item in data
            if isinstance(item, dict) and str(item.get("id") or "").strip()
        )
    models = payload.get("models") if isinstance(payload, dict) else None
    if isinstance(models, list):
        return tuple(
            str(item.get("id") or item.get("name") or "")
            for item in models
            if isinstance(item, dict) and str(item.get("id") or item.get("name") or "").strip()
        )
    return ()


def _model_context_window(model: str, payload: Any) -> int | None:
    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict) or str(item.get("id") or "") != model:
                continue
            for key in ("context_window", "context_length", "max_context_tokens", "max_model_len"):
                value = item.get(key)
                if isinstance(value, int) and value > 0:
                    return value
    return None


def _static_supports_tool_calling(provider: str) -> bool:
    normalized = str(provider or "").lower()
    return normalized not in {"fixture", "recorded", "recorded_replay"}


def _infer_tool_calling(provider: str, model: str) -> bool:
    normalized = f"{provider} {model}".lower()
    if any(token in normalized for token in ("nano", "tiny", "1b", "3b", "7b", "small", "mini")):
        return False
    return _static_supports_tool_calling(provider)


def _infer_json_mode(provider: str, model: str) -> bool:
    return _infer_tool_calling(provider, model)
