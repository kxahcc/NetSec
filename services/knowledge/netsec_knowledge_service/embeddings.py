from __future__ import annotations

import hashlib
import math
import os
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator


class KnowledgeEmbeddingConfig(BaseModel):
    """Configuration for the Knowledge embedding layer.

    `disabled` keeps alpha installs dependency-light. `hash` is a deterministic offline/test backend. Real deployments
    should use `ollama` with a local model such as bge-m3, or an `openai_compatible` endpoint.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["disabled", "hash", "ollama", "openai_compatible"] = "disabled"
    model: str = Field(default="bge-m3", min_length=1)
    base_url: str | None = "http://127.0.0.1:11434"
    api_path: str | None = None
    auth_env: str | None = None
    dimension: int = Field(default=1024, ge=8, le=8192)
    batch_size: int = Field(default=8, ge=1, le=256)
    timeout_seconds: float = Field(default=180.0, ge=1.0, le=300.0)
    max_retries: int = Field(default=2, ge=0, le=5)
    normalize: bool = True

    @field_validator("base_url", "api_path", "auth_env", mode="before")
    @classmethod
    def blank_to_none(cls, value: object) -> str | None:
        if value is None:
            return None
        stripped = str(value).strip()
        return stripped or None


class KnowledgeEmbeddingProvider(Protocol):
    provider_name: str
    model: str
    dimension: int

    def embed_texts(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]: ...


@dataclass(frozen=True)
class EmbeddingBatch:
    offset: int
    vectors: tuple[tuple[float, ...], ...]


class EmbeddingBatchError(RuntimeError):
    """Identify the smallest embedding batch that could not be processed."""

    def __init__(self, *, offset: int, batch_size: int, cause: Exception) -> None:
        self.offset = offset
        self.batch_size = batch_size
        self.cause = cause
        super().__init__(f"embedding batch failed at offset {offset} (size={batch_size}): {cause}")


@dataclass(frozen=True)
class HashEmbeddingProvider:
    """Deterministic feature-hash embedding for offline tests and degraded Kali installs.

    It is not a semantic model, but it exercises the same storage, batching and similarity paths as a real embedding
    provider. Production retrieval should prefer Ollama/OpenAI-compatible embeddings.
    """

    dimension: int = 1024
    model: str = "hash-feature-v1"
    provider_name: str = "hash"
    normalize: bool = True

    def embed_texts(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        return tuple(_feature_hash_embedding(text, dimension=self.dimension, normalize=self.normalize) for text in texts)


class OpenAICompatibleEmbeddingProvider:
    provider_name = "openai_compatible"

    def __init__(
        self,
        *,
        model: str,
        base_url: str,
        api_path: str = "/v1/embeddings",
        auth_env: str | None = None,
        environ: Mapping[str, str] | None = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        normalize: bool = True,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_path = "/" + api_path.strip("/")
        self.auth_env = auth_env
        self.environ = environ if environ is not None else os.environ
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.normalize = normalize
        self.dimension = 0

    def embed_texts(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        if not texts:
            return ()
        headers = {"Content-Type": "application/json"}
        if self.auth_env:
            api_key = self.environ.get(self.auth_env)
            if not api_key:
                raise RuntimeError(f"embedding auth env {self.auth_env} is not configured")
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {"model": self.model, "input": list(texts)}
        response = _post_json_with_retries(
            f"{self.base_url}{self.api_path}",
            payload,
            headers=headers,
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
        )
        vectors = _parse_openai_embeddings(response, expected_count=len(texts), normalize=self.normalize)
        self.dimension = len(vectors[0]) if vectors else 0
        return vectors


class OllamaEmbeddingProvider:
    provider_name = "ollama"

    def __init__(
        self,
        *,
        model: str = "bge-m3",
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        normalize: bool = True,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.normalize = normalize
        self.dimension = 0

    def embed_texts(self, texts: Sequence[str]) -> tuple[tuple[float, ...], ...]:
        if not texts:
            return ()
        response = _post_json_with_retries(
            f"{self.base_url}/api/embed",
            {"model": self.model, "input": list(texts)},
            headers={"Content-Type": "application/json"},
            timeout_seconds=self.timeout_seconds,
            max_retries=self.max_retries,
        )
        vectors = _parse_ollama_embed(response, expected_count=len(texts), normalize=self.normalize)
        self.dimension = len(vectors[0]) if vectors else 0
        return vectors


def embedding_provider_from_config(
    config: KnowledgeEmbeddingConfig,
    *,
    environ: Mapping[str, str] | None = None,
) -> KnowledgeEmbeddingProvider | None:
    if config.provider == "disabled":
        return None
    if config.provider == "hash":
        return HashEmbeddingProvider(dimension=config.dimension, normalize=config.normalize)
    if config.provider == "ollama":
        return OllamaEmbeddingProvider(
            model=config.model,
            base_url=config.base_url or "http://127.0.0.1:11434",
            timeout_seconds=config.timeout_seconds,
            max_retries=config.max_retries,
            normalize=config.normalize,
        )
    if config.provider == "openai_compatible":
        return OpenAICompatibleEmbeddingProvider(
            model=config.model,
            base_url=config.base_url or "",
            api_path=config.api_path or "/v1/embeddings",
            auth_env=config.auth_env,
            environ=environ,
            timeout_seconds=config.timeout_seconds,
            max_retries=config.max_retries,
            normalize=config.normalize,
        )
    raise ValueError(f"unsupported embedding provider {config.provider!r}")


def batched_embeddings(
    provider: KnowledgeEmbeddingProvider,
    texts: Sequence[str],
    *,
    batch_size: int = 32,
) -> tuple[tuple[float, ...], ...]:
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    vectors = [
        vector
        for batch in iter_batched_embeddings(provider, texts, batch_size=batch_size)
        for vector in batch.vectors
    ]
    if len(vectors) != len(texts):
        raise RuntimeError(f"embedding provider returned {len(vectors)} vector(s) for {len(texts)} text(s)")
    dimensions = {len(vector) for vector in vectors}
    if len(dimensions) > 1:
        raise RuntimeError(f"embedding provider returned inconsistent dimensions: {sorted(dimensions)}")
    return tuple(vectors)


def iter_batched_embeddings(
    provider: KnowledgeEmbeddingProvider,
    texts: Sequence[str],
    *,
    batch_size: int = 32,
) -> Iterator[EmbeddingBatch]:
    """Yield validated vectors while adaptively reducing batches that time out.

    Successful sub-batches are yielded before later work begins, allowing the
    caller to persist progress. A failed single item is reported with its exact
    offset so the next index run can resume from committed vectors.
    """

    if batch_size <= 0:
        raise ValueError("batch_size must be positive")
    expected_dimension: int | None = None
    for offset in range(0, len(texts), batch_size):
        batch = tuple(texts[offset : offset + batch_size])
        for embedded in _embed_adaptive(provider, batch, offset=offset):
            dimensions = {len(vector) for vector in embedded.vectors}
            if len(dimensions) > 1:
                raise RuntimeError(f"embedding provider returned inconsistent dimensions: {sorted(dimensions)}")
            dimension = next(iter(dimensions), 0)
            if expected_dimension is None:
                expected_dimension = dimension
            elif dimension != expected_dimension:
                raise RuntimeError(f"embedding provider dimension changed from {expected_dimension} to {dimension}")
            yield embedded


def _embed_adaptive(
    provider: KnowledgeEmbeddingProvider,
    texts: tuple[str, ...],
    *,
    offset: int,
) -> Iterator[EmbeddingBatch]:
    try:
        vectors = provider.embed_texts(texts)
        if len(vectors) != len(texts):
            raise RuntimeError(f"embedding provider returned {len(vectors)} vector(s) for {len(texts)} text(s)")
        yield EmbeddingBatch(offset=offset, vectors=vectors)
        return
    except Exception as exc:
        if len(texts) <= 1:
            raise EmbeddingBatchError(offset=offset, batch_size=len(texts), cause=exc) from exc
    midpoint = len(texts) // 2
    yield from _embed_adaptive(provider, texts[:midpoint], offset=offset)
    yield from _embed_adaptive(provider, texts[midpoint:], offset=offset + midpoint)


def cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    if len(left) != len(right) or not left:
        return 0.0
    numerator = sum(float(a) * float(b) for a, b in zip(left, right, strict=True))
    left_norm = math.sqrt(sum(float(value) * float(value) for value in left))
    right_norm = math.sqrt(sum(float(value) * float(value) for value in right))
    if not left_norm or not right_norm:
        return 0.0
    return numerator / (left_norm * right_norm)


def _feature_hash_embedding(text: str, *, dimension: int, normalize: bool) -> tuple[float, ...]:
    vector = [0.0 for _ in range(dimension)]
    for token in _tokens(text):
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=16).digest()
        index = int.from_bytes(digest[:8], "big") % dimension
        sign = 1.0 if digest[8] % 2 == 0 else -1.0
        weight = 1.0 + (digest[9] % 7) / 10.0
        vector[index] += sign * weight
    if normalize:
        norm = math.sqrt(sum(value * value for value in vector))
        if norm:
            vector = [value / norm for value in vector]
    return tuple(vector)


def _tokens(text: str) -> tuple[str, ...]:
    cleaned = []
    current = []
    for char in text.lower():
        if char.isalnum() or char in {"_", "-", ".", "/", ":"}:
            current.append(char)
            continue
        if current:
            cleaned.append("".join(current))
            current = []
    if current:
        cleaned.append("".join(current))
    return tuple(token for token in cleaned if len(token) > 1)


def _post_json_with_retries(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str],
    timeout_seconds: float,
    max_retries: int,
) -> dict[str, Any]:
    last_error: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                response = client.post(url, json=payload, headers=headers)
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise RuntimeError("embedding provider returned a non-object JSON response")
                return data
        except Exception as exc:  # pragma: no cover - network path is integration-tested outside unit tests.
            last_error = exc
            if attempt >= max_retries:
                break
            time.sleep(min(2.0, 0.25 * (2**attempt)))
    raise RuntimeError(f"embedding provider request failed: {last_error}") from last_error


def _parse_openai_embeddings(
    payload: dict[str, Any],
    *,
    expected_count: int,
    normalize: bool,
) -> tuple[tuple[float, ...], ...]:
    data = payload.get("data")
    if not isinstance(data, list):
        raise RuntimeError("OpenAI-compatible embedding response is missing data[]")
    sorted_items = sorted(data, key=lambda item: int(item.get("index", 0)) if isinstance(item, dict) else 0)
    vectors = tuple(_coerce_vector(item.get("embedding"), normalize=normalize) for item in sorted_items if isinstance(item, dict))
    if len(vectors) != expected_count:
        raise RuntimeError(f"expected {expected_count} embedding(s), got {len(vectors)}")
    return vectors


def _parse_ollama_embed(
    payload: dict[str, Any],
    *,
    expected_count: int,
    normalize: bool,
) -> tuple[tuple[float, ...], ...]:
    raw = payload.get("embeddings")
    if isinstance(raw, list) and raw and isinstance(raw[0], list):
        vectors = tuple(_coerce_vector(item, normalize=normalize) for item in raw)
    elif isinstance(raw, list):
        vectors = (_coerce_vector(raw, normalize=normalize),)
    else:
        raise RuntimeError("Ollama embedding response is missing embeddings")
    if len(vectors) != expected_count:
        raise RuntimeError(f"expected {expected_count} embedding(s), got {len(vectors)}")
    return vectors


def _coerce_vector(value: Any, *, normalize: bool) -> tuple[float, ...]:
    if not isinstance(value, list) or not value:
        raise RuntimeError("embedding vector must be a non-empty list")
    vector = tuple(float(item) for item in value)
    if not normalize:
        return vector
    norm = math.sqrt(sum(item * item for item in vector))
    if not norm:
        return vector
    return tuple(item / norm for item in vector)
