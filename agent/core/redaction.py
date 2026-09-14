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
    "hash",
    "hashes",
    "ntlm_hash",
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
    "_hash",
    "_hashes",
    "_ntlm_hash",
)

# Integrity and traceability digests are public metadata, not credentials.
# Keep this allowlist explicit so generic credential fields such as
# password_hash/token_hash remain redacted while evidence and checkpoint
# references stay usable by recovery, report and resource-read flows.
NON_SECRET_INTEGRITY_KEYS = {
    "artifact_hash",
    "artifact_hashes",
    "body_hash",
    "content_hash",
    "context_hash",
    "file_hash",
    "input_hash",
    "manifest_hash",
    "message_hash",
    "metadata_hash",
    "output_hash",
    "snapshot_hashes",
    "source_hash",
    "tool_runtime_manifest_hash",
    "tool_manifest_hashes",
}

ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
ANSI_OSC_RE = re.compile(r"\x1b\][^\x07]*(?:\x07|\x1b\\)")
ANSI_ESCAPED_CSI_RE = re.compile(r"(?:\\x1b|\\u001b|\\033)\[[0-?]*[ -/]*[@-~]", re.IGNORECASE)
ANSI_ESCAPED_OSC_RE = re.compile(r"(?:\\x1b|\\u001b|\\033)\][^\x07]*(?:\x07|(?:\\x1b|\\u001b|\\033)\\)", re.IGNORECASE)
ANSI_ORPHAN_CSI_RE = re.compile(r"\[(?:\d{1,3}(?:;\d{1,3})*)?[mKJG]")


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
    if normalized in NON_SECRET_INTEGRITY_KEYS or normalized.endswith("_sha256"):
        return False
    return normalized in SECRET_EXACT_KEYS or normalized.endswith(SECRET_KEY_SUFFIXES)


def redact_text(text: str) -> str:
    text = strip_ansi_control(text)
    text = re.sub(r"Bearer\s+[A-Za-z0-9._~+/=-]{12,}", "Bearer [REDACTED]", text, flags=re.IGNORECASE)
    text = re.sub(r"\bsk-[A-Za-z0-9_\-]{8,}\b", "sk-[REDACTED]", text)
    text = re.sub(
        r"(?i)(api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|password|passwd)\s*[:=]\s*['\"]?[^'\"\s,}]+",
        r"\1=[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)((?:\"|')?(?:api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|password|passwd|secret|token)(?:\"|')?\s*:\s*(?:\"|'))[^\"']+((?:\"|'))",
        r"\1[REDACTED]\2",
        text,
    )
    text = re.sub(r"(?i)(\btoken\b\s*[:=]\s*['\"]?)[^'\"\s,}]+", r"\1[REDACTED]", text)
    text = re.sub(r"(?i)((?:b)?['\"]token['\"]\s*:\s*(?:b)?['\"])[^'\"]+(['\"])", r"\1[REDACTED]\2", text)
    # A session cookie is as sensitive as a token and travels inside a command
    # line or a header dump: keep the header name so the evidence stays
    # readable, drop the value.
    text = re.sub(
        r"(?i)\b(cookie|set-cookie)(\s*[:=]\s*)['\"]?[^'\"\r\n]+",
        r"\1\2[REDACTED]",
        text,
    )
    # ``curl -b 'name=value'`` carries the same credential without a header.
    # A bare ``-b jar.txt`` is a filename and stays readable.
    text = re.sub(
        r"(?i)(--cookie|-b)(\s+)(?=['\"]?[^\s'\"]+=)['\"]?[^\s'\"]+",
        r"\1\2[REDACTED]",
        text,
    )
    return text


def strip_ansi_control(text: str) -> str:
    """Remove terminal color/control codes before evidence enters prompts or UI."""

    cleaned = str(text or "")
    cleaned = ANSI_OSC_RE.sub("", cleaned)
    cleaned = ANSI_CSI_RE.sub("", cleaned)
    cleaned = ANSI_ESCAPED_OSC_RE.sub("", cleaned)
    cleaned = ANSI_ESCAPED_CSI_RE.sub("", cleaned)
    cleaned = ANSI_ORPHAN_CSI_RE.sub("", cleaned)
    return cleaned
