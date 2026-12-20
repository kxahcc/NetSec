"""LLM provider configuration value object."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class LLMConfig:
    provider: str
    base_url: str
    api_path: str
    model: str
    auth_env: str
    backend: str = "auto"
    max_output_tokens: int | None = None
    reasoning_effort: str | None = None
    timeout_seconds: float | None = None
    max_retries: int | None = None
    local_fallback: dict[str, Any] = field(default_factory=dict)

