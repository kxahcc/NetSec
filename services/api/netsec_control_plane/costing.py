from __future__ import annotations


# USD per 1M tokens (prompt/completion). Values are approximate list prices
# used for attribution dashboards, not billing. Local/self-hosted routes are
# zero-cost by default; operators can adjust rates later through config.
_RATES: dict[str, tuple[float, float]] = {
    "default": (1.00, 3.00),
    "deepseek": (0.27, 1.10),
    "deepseek_official": (0.27, 1.10),
    "openai": (2.50, 10.00),
    "gpt": (2.50, 10.00),
    "anthropic": (3.00, 15.00),
    "claude": (3.00, 15.00),
    "google": (1.25, 5.00),
    "gemini": (1.25, 5.00),
    "ollama": (0.0, 0.0),
    "local": (0.0, 0.0),
    "vllm": (0.0, 0.0),
    "lmstudio": (0.0, 0.0),
    "recorded_replay": (0.0, 0.0),
    "fixture": (0.0, 0.0),
    "dry_run": (0.0, 0.0),
}


def estimate_llm_cost(
    provider: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
) -> float:
    """Estimate USD cost for one model call using provider-family rates."""

    normalized = str(provider or "").strip().lower()
    rates = _RATES.get(normalized)
    if rates is None:
        rates = next(
            (candidate for key, candidate in _RATES.items() if key != "default" and key in normalized),
            _RATES["default"],
        )
    prompt_rate, completion_rate = rates
    cost = (max(0, int(prompt_tokens or 0)) * prompt_rate + max(0, int(completion_tokens or 0)) * completion_rate) / 1_000_000
    return round(cost, 6)
