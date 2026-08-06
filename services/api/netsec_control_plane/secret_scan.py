"""Exposed-source secret scanning (self-built tool surface).

When the agent pulls exposed source (.git, backups, configs), it can scan the
downloaded artifacts for credential material before reuse: AWS keys, GitHub
tokens, private keys, generic API keys and JWT material.  Matches are
redacted in reports; the scan never writes secret values into evidence.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


SECRET_SCAN_SCHEMA_VERSION = "netsec.secret_scan/1"
MAX_ARTIFACT_BYTES = 500_000


class SecretMatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    secret_type: str
    artifact_uri: str
    line: int = 0
    preview: str = Field(default="", max_length=200)
    redacted: bool = True


class SecretScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    artifact_uri: str = Field(default="", max_length=2000)
    path: str = Field(default="", max_length=2000)
    reason: str = Field(default="", max_length=1200)


class SecretScanResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SECRET_SCAN_SCHEMA_VERSION
    matches: tuple[SecretMatch, ...] = Field(default_factory=tuple)
    count: int = 0


_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("aws_secret", re.compile(r"(?i)aws(.{0,20})['\"][0-9a-zA-Z/+]{40}['\"]")),
    ("github_token", re.compile(r"gh[pousr]_[0-9A-Za-z]{20,}")),
    ("gitlab_token", re.compile(r"glpat-[0-9A-Za-z_-]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic_api_key", re.compile(r"(?i)(api[_-]?key|apikey|secret|token)\s*[=:]\s*['\"][0-9A-Za-z_\-]{12,}['\"]")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("password_in_url", re.compile(r"(?i)(password|passwd|pwd|secret)=[^&\s]{6,}")),
)


def scan_text_for_secrets(text: str, *, artifact_uri: str = "") -> tuple[SecretMatch, ...]:
    """Find credential-like patterns in text; previews are redacted."""

    matches: list[SecretMatch] = []
    for secret_type, pattern in _PATTERNS:
        for found in pattern.finditer(text):
            start = max(0, found.start() - 40)
            preview = text[start : found.end() + 40]
            preview = re.sub(pattern, "<redacted>", preview)
            line = text.count("\n", 0, found.start()) + 1
            matches.append(
                SecretMatch(
                    secret_type=secret_type,
                    artifact_uri=artifact_uri,
                    line=line,
                    preview=preview.replace("\n", " ")[:200],
                )
            )
            if len(matches) >= 200:
                return tuple(matches)
    return tuple(matches)


def scan_artifact_path(path: str) -> tuple[SecretMatch, ...]:
    """Scan a file/directory under allowed roots (artifacts or tmp)."""

    raw = (path or "").strip()
    if not raw:
        return ()
    target = Path(raw).expanduser()
    resolved = str(target.resolve()).replace("\\", "/")
    segments = {part for part in resolved.split("/") if part}
    if "artifacts" not in segments and "tmp" not in segments:
        return ()
    if target.is_file():
        return _scan_file(target)
    if target.is_dir():
        matches: list[SecretMatch] = []
        for candidate in target.rglob("*"):
            if not candidate.is_file():
                continue
            if candidate.stat().st_size > MAX_ARTIFACT_BYTES:
                continue
            matches.extend(_scan_file(candidate))
            if len(matches) >= 200:
                break
        return tuple(matches)
    return ()


def _scan_file(path: Path) -> tuple[SecretMatch, ...]:
    try:
        data = path.read_bytes()[:MAX_ARTIFACT_BYTES]
        text = data.decode("utf-8", errors="replace")
    except OSError:
        return ()
    return scan_text_for_secrets(text, artifact_uri=str(path))
