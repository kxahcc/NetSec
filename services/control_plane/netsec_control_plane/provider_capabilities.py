from __future__ import annotations

import json
import hashlib
import os
import time
import urllib.request
from collections.abc import Mapping
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin


PROBE_CACHE_TTL_SECONDS = 300.0
_PROBE_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def probe_provider_capabilities(
    status: dict[str, Any],
    *,
    timeout_seconds: float = 5.0,
    environ: Mapping[str, str] | None = None,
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
    env = environ if environ is not None else os.environ
    auth_env = str(status.get("auth_env") or "")
    auth_value = str(env.get(auth_env) or "") if auth_env else ""
    auth_fingerprint = (
        hashlib.sha256(auth_value.encode("utf-8")).hexdigest()[:16]
        if auth_value
        else ""
    )
    cache_key = f"{provider}|{model}|{base_url}|{api_path}|{auth_fingerprint}"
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
    if not base_url or not _models_endpoint_likely_supported(provider):
        _PROBE_CACHE[cache_key] = (time.monotonic(), snapshot)
        return snapshot
    for suffix in ("/models", "/v1/models"):
        url = urljoin(f"{base_url}/", suffix.lstrip("/"))
        try:
            headers = {"Accept": "application/json"}
            if auth_value:
                headers["Authorization"] = f"Bearer {auth_value}"
            req = urllib.request.Request(url, headers=headers, method="GET")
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


def _models_endpoint_likely_supported(provider: str) -> bool:
    normalized = str(provider or "").strip().lower().replace("-", "_")
    # Native protocols such as Anthropic/Gemini/Bedrock use different auth
    # headers or model discovery APIs; LiteLLM's bundled model metadata covers
    # their known models without ad-hoc vendor HTTP parsing here.
    excluded = {
        "anthropic",
        "claude",
        "google",
        "google_gemini",
        "gemini",
        "bedrock",
        "aws_bedrock",
        "replicate",
        "cohere",
    }
    if normalized in excluded:
        return False
    return True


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
