from __future__ import annotations

import re
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any


SECRET_EXACT_KEYS = {
    "api_key",
    "apikey",
    "auth_token",
    "access_token",
    "refresh_token",
    "session_token",
    "rpc_token",
    "msf_rpc_token",
    "authorization",
    "bearer",
    "password",
    "password_ref",
    "passwd",
    "secret",
    "secret_ref",
    "token",
    "credential",
}

SECRET_KEY_SUFFIXES = (
    "_api_key",
    "_apikey",
    "_auth_token",
    "_access_token",
    "_refresh_token",
    "_session_token",
    "_rpc_token",
    "_password",
    "_password_ref",
    "_passwd",
    "_secret",
    "_secret_ref",
    "_credential",
)


def redact_secrets(value: Any) -> Any:
    if is_dataclass(value):
        return redact_secrets(asdict(value))
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if _looks_secret_key(key_text):
                redacted[key_text] = "[REDACTED]"
            else:
                redacted[key_text] = redact_secrets(item)
        return redacted
    if isinstance(value, (list, tuple, set)):
        return [redact_secrets(item) for item in value]
    if hasattr(value, "value") and isinstance(getattr(value, "value"), str):
        return getattr(value, "value")
    if isinstance(value, str):
        return redact_text(value)
    return value


def _looks_secret_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return normalized in SECRET_EXACT_KEYS or normalized.endswith(SECRET_KEY_SUFFIXES)


def redact_text(text: str) -> str:
    text = re.sub(r"Bearer\s+[A-Za-z0-9._~+/=-]{12,}", "Bearer [REDACTED]", text, flags=re.IGNORECASE)
    text = re.sub(r"\bsk-[A-Za-z0-9_\-]{8,}\b", "sk-[REDACTED]", text)
    text = re.sub(
        r"(?i)(api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|password|passwd)\s*[:=]\s*['\"]?[^'\"\s,}]+",
        r"\1=[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)(\btoken\b\s*[:=]\s*['\"]?)[^'\"\s,}]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)((?:b)?['\"]token['\"]\s*:\s*(?:b)?['\"])[^'\"]+(['\"])", r"\1[REDACTED]\2", text)
    return text
