from __future__ import annotations

import os
import time
from collections.abc import Mapping, Sequence
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator


class KnowledgeRerankerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["disabled", "tei", "http_cross_encoder"] = "disabled"
    model: str = "BAAI/bge-reranker-v2-m3"
    base_url: str = "http://127.0.0.1:8081"
    api_path: str = "/rerank"
    auth_env: str | None = None
    top_n: int = Field(default=24, ge=1, le=100)
    timeout_seconds: float = Field(default=20.0, ge=1.0, le=120.0)

    @field_validator("auth_env", mode="before")
    @classmethod
    def blank_to_none(cls, value: object) -> str | None:
        normalized = str(value or "").strip()
        return normalized or None


class KnowledgeReranker(Protocol):
    name: str

    def rerank(self, query: str, documents: Sequence[str]) -> tuple[float | None, ...]: ...


class HttpCrossEncoderReranker:
    name = "http_cross_encoder"

    def __init__(
        self,
        *,
        model: str,
        base_url: str,
        api_path: str = "/rerank",
        auth_env: str | None = None,
        environ: Mapping[str, str] | None = None,
        top_n: int = 24,
        timeout_seconds: float = 20.0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_path = "/" + api_path.strip("/")
        self.auth_env = auth_env
        self.environ = environ if environ is not None else os.environ
        self.top_n = max(1, int(top_n))
        self.timeout_seconds = float(timeout_seconds)
        self._last_health_check = 0.0
        self._last_available = False
        self._health_cache_seconds = 30.0

    def available(self) -> bool:
        """Cheap, cached reachability probe so search can skip reranking fast."""

        now = time.monotonic()
        if now - self._last_health_check < self._health_cache_seconds:
            return self._last_available
        ok = False
        try:
            with httpx.Client(timeout=1.5) as client:
                client.get(f"{self.base_url}/health")
                ok = True
        except Exception:  # noqa: BLE001 - availability is best-effort.
            ok = False
        self._last_health_check = now
        self._last_available = ok
        return ok

    def rerank(self, query: str, documents: Sequence[str]) -> tuple[float | None, ...]:
        if not documents:
            return ()
        headers = {"Content-Type": "application/json"}
        if self.auth_env:
            token = self.environ.get(self.auth_env)
            if not token:
                raise RuntimeError(f"reranker auth env {self.auth_env} is not configured")
            headers["Authorization"] = f"Bearer {token}"
        with httpx.Client(timeout=self.timeout_seconds) as client:
            response = client.post(
                f"{self.base_url}{self.api_path}",
                json={
                    "model": self.model,
                    "query": query,
                    "texts": list(documents),
                    "documents": list(documents),
                    "top_n": min(self.top_n, len(documents)),
                },
                headers=headers,
            )
            response.raise_for_status()
            payload = response.json()
        return _parse_rerank_response(payload, expected_count=len(documents))


class TeiReranker(HttpCrossEncoderReranker):
    """Hugging Face Text Embeddings Inference reranker client.

    TEI has a strict ``/rerank`` request contract.  Keeping it as an explicit
    provider prevents generic cross-encoder fields such as ``model``,
    ``documents`` and ``top_n`` from being rejected by the managed local
    service.
    """

    name = "tei"

    def rerank(self, query: str, documents: Sequence[str]) -> tuple[float | None, ...]:
        if not documents:
            return ()
        headers = {"Content-Type": "application/json"}
        if self.auth_env:
            token = self.environ.get(self.auth_env)
            if not token:
                raise RuntimeError(f"reranker auth env {self.auth_env} is not configured")
            headers["Authorization"] = f"Bearer {token}"
        with httpx.Client(timeout=self.timeout_seconds) as client:
            response = client.post(
                f"{self.base_url}{self.api_path}",
                json={
                    "query": query,
                    "texts": list(documents),
                    "truncate": True,
                },
                headers=headers,
            )
            response.raise_for_status()
            payload = response.json()
        return _parse_rerank_response(payload, expected_count=len(documents))


def reranker_from_config(
    config: KnowledgeRerankerConfig,
    *,
    environ: Mapping[str, str] | None = None,
) -> KnowledgeReranker | None:
    if config.provider == "disabled":
        return None
    reranker_class = TeiReranker if config.provider == "tei" else HttpCrossEncoderReranker
    return reranker_class(
        model=config.model,
        base_url=config.base_url,
        api_path=config.api_path,
        auth_env=config.auth_env,
        environ=environ,
        top_n=config.top_n,
        timeout_seconds=config.timeout_seconds,
    )


def _parse_rerank_response(payload: Any, *, expected_count: int) -> tuple[float | None, ...]:
    rows = payload.get("results") if isinstance(payload, dict) else payload
    if not isinstance(rows, list) and isinstance(payload, dict):
        rows = payload.get("data")
    if not isinstance(rows, list):
        raise RuntimeError("reranker response must contain results[] or data[]")
    scores: list[float | None] = [None] * expected_count
    for fallback_index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        index = int(row.get("index", fallback_index))
        if index < 0 or index >= expected_count:
            continue
        raw_score = row.get("relevance_score", row.get("score"))
        if raw_score is not None:
            scores[index] = float(raw_score)
    if not any(score is not None for score in scores):
        raise RuntimeError("reranker response did not contain any usable scores")
    return tuple(scores)
