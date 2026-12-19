from __future__ import annotations

import json
import time
import urllib.request
from typing import Any
from urllib.error import HTTPError, URLError


DEFAULT_LOCAL_MODEL_PORTS = (11434, 1234, 8000, 8080, 5000, 3000, 4000, 11435)


def discover_local_openai_compatible_endpoints(
    *,
    ports: tuple[int, ...] = DEFAULT_LOCAL_MODEL_PORTS,
    timeout_seconds: float = 2.0,
) -> tuple[dict[str, Any], ...]:
    """Probe common local OpenAI-compatible endpoints (G68).

    Returns entries with base_url, available model ids and a provider hint so
    the Web console can suggest a ready-to-use route instead of forcing the
    operator to type vLLM/LM Studio endpoints by hand.
    """

    found: list[dict[str, Any]] = []
    for port in ports:
        base_url = f"http://127.0.0.1:{port}"
        url = f"{base_url}/v1/models"
        payload: Any = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(url, timeout=timeout_seconds) as response:
                    payload = json.loads(
                        response.read().decode("utf-8", errors="replace")
                    )
                break
            except (HTTPError, ValueError):
                payload = None
                break
            except (URLError, OSError):
                if attempt < 2:
                    time.sleep(0.05)
                    continue
                payload = None
        if payload is None:
            continue
        models = _extract_models(payload)
        if not models:
            continue
        found.append(
            {
                "base_url": base_url,
                "api_path": "/chat/completions",
                "port": port,
                "provider_hint": "ollama" if port == 11434 else "openai_compatible",
                "model_count": len(models),
                "models": models,
                "suggestion": (
                    f"Local OpenAI-compatible endpoint found on 127.0.0.1:{port}; "
                    "set a role profile to this base_url and pick one of the listed models."
                ),
            }
        )
    return tuple(found)


def _extract_models(payload: Any) -> tuple[str, ...]:
    if not isinstance(payload, dict):
        return ()
    data = payload.get("data")
    if isinstance(data, list):
        return tuple(
            str(item.get("id") or "")
            for item in data
            if isinstance(item, dict) and str(item.get("id") or "").strip()
        )
    models = payload.get("models")
    if isinstance(models, list):
        return tuple(
            str(item.get("id") or item.get("name") or "")
            for item in models
            if isinstance(item, dict) and str(item.get("id") or item.get("name") or "").strip()
        )
    return ()
