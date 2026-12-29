"""Semantic download names for runtime artifacts."""

from __future__ import annotations

import re
from typing import Any


_ARTIFACT_MEDIA_SUFFIXES = {
    "application/json": ".json",
    "application/pdf": ".pdf",
    "application/x-ndjson": ".jsonl",
    "application/xml": ".xml",
    "application/zip": ".zip",
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "text/csv": ".csv",
    "text/html": ".html",
    "text/markdown": ".md",
    "text/plain": ".txt",
    "text/xml": ".xml",
}


def artifact_download_filename(artifact: Any) -> str:
    raw = "".join(
        character if character.isascii() and character.isalnum() else "-"
        for character in str(getattr(artifact, "summary", "") or "").casefold()
    )
    slug = re.sub(r"-+", "-", raw).strip("-")[:48].strip("-") or "artifact"
    media_type = (
        str(getattr(artifact, "media_type", "") or "")
        .split(";", 1)[0]
        .strip()
        .lower()
    )
    suffix = _ARTIFACT_MEDIA_SUFFIXES.get(media_type, ".bin")
    digest = str(getattr(artifact, "sha256", "") or "")[:12] or "unverified"
    return f"{slug}-{digest}{suffix}"


__all__ = ["artifact_download_filename"]
