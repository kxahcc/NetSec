"""Bounded declarative catalog discovery for benchmark suites."""

from __future__ import annotations

import json
import math
import os
import re
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.providers.providers import HttpAdapter


BENCHMARK_CATALOG_SNAPSHOT_SCHEMA_VERSION = (
    "netsec.runtime_v3_benchmark_catalog_snapshot/1"
)
_SAFE_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_ENV_PLACEHOLDER = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
_RETRYABLE_HTTP_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class HttpRetryPolicy(_Frozen):
    max_attempts: int = Field(default=3, ge=1, le=8)
    timeout_seconds: float = Field(
        default=30.0,
        ge=1.0,
        le=300.0,
        allow_inf_nan=False,
    )
    backoff_seconds: float = Field(
        default=0.5,
        ge=0.0,
        le=30.0,
        allow_inf_nan=False,
    )


class BenchmarkCatalogSpec(_Frozen):
    url: str = Field(default="", max_length=4000)
    path: str = Field(default="", max_length=1000)
    method: Literal["GET", "POST"] = "GET"
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict)
    items_path: str = Field(default="", max_length=500)
    id_path: str = Field(default="id", min_length=1, max_length=500)
    title_path: str = Field(default="", max_length=500)
    description_path: str = Field(default="", max_length=500)
    fields: dict[str, str] = Field(default_factory=dict)
    completion_field: str = Field(default="", max_length=80)
    score_field: str = Field(default="", max_length=80)
    max_score_field: str = Field(default="", max_length=80)
    retry: HttpRetryPolicy = Field(default_factory=HttpRetryPolicy)

    @model_validator(mode="after")
    def validate_source(self) -> BenchmarkCatalogSpec:
        if bool(self.url.strip()) == bool(self.path.strip()):
            raise ValueError("benchmark catalog requires exactly one of url or path")
        if self.path:
            path = Path(self.path)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(
                    "benchmark catalog path must stay under the suite directory"
                )
        if any("\n" in key or "\r" in key for key in self.headers):
            raise ValueError("benchmark catalog header names must be single-line")
        if any("\n" in value or "\r" in value for value in self.headers.values()):
            raise ValueError("benchmark catalog header values must be single-line")
        if self.body and self.method != "POST":
            raise ValueError("benchmark catalog body requires method POST")
        for key, path in self.fields.items():
            if not _SAFE_FIELD.fullmatch(key):
                raise ValueError(f"unsafe benchmark catalog field name: {key!r}")
            if not path.strip():
                raise ValueError(f"benchmark catalog field {key!r} has an empty path")
        for label, field_name in (
            ("completion_field", self.completion_field),
            ("score_field", self.score_field),
            ("max_score_field", self.max_score_field),
        ):
            if field_name and field_name not in self.fields:
                raise ValueError(
                    f"benchmark catalog {label} must name a configured field"
                )
        return self


class BenchmarkCatalogItem(_Frozen):
    challenge_id: str = Field(min_length=1, max_length=160)
    title: str = Field(default="", max_length=500)
    description: str = Field(default="", max_length=4000)
    fields: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class BenchmarkCatalogSnapshot(_Frozen):
    schema_version: Literal[
        "netsec.runtime_v3_benchmark_catalog_snapshot/1"
    ] = BENCHMARK_CATALOG_SNAPSHOT_SCHEMA_VERSION
    items: tuple[BenchmarkCatalogItem, ...] = Field(default_factory=tuple)


def _env_value(name: str, environment: Mapping[str, str] | None) -> str:
    value = (
        environment.get(name)
        if environment is not None
        else None
    ) or os.environ.get(name)
    if not value:
        raise ValueError(f"required environment variable is missing: {name}")
    return value


def resolve_environment_placeholders(
    value: Any,
    *,
    environment: Mapping[str, str] | None = None,
) -> Any:
    """Resolve operator-authored ${ENV:NAME} placeholders at call time."""

    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            return _env_value(name, environment)

        return _ENV_PLACEHOLDER.sub(replace, value)
    if isinstance(value, Mapping):
        return {
            str(key): resolve_environment_placeholders(
                item,
                environment=environment,
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            resolve_environment_placeholders(item, environment=environment)
            for item in value
        ]
    if isinstance(value, tuple):
        return tuple(
            resolve_environment_placeholders(item, environment=environment)
            for item in value
        )
    return value


def _build_http_url(url: str, query: Mapping[str, str] | None = None) -> str:
    resolved = str(url or "").strip()
    parts = urlsplit(resolved)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise ValueError("HTTP endpoint requires an http or https URL")
    if parts.username is not None or parts.password is not None:
        raise ValueError("HTTP endpoint must not contain embedded credentials")
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    for key, value in (query or {}).items():
        pairs.append((str(key), str(value)))
    return urlunsplit(
        (
            parts.scheme,
            parts.netloc,
            parts.path,
            urlencode(pairs),
            parts.fragment,
        )
    )


def request_with_retries(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    query: Mapping[str, str] | None = None,
    json_body: Mapping[str, Any] | None = None,
    retry: HttpRetryPolicy | None = None,
    transport: Any | None = None,
    environment: Mapping[str, str] | None = None,
) -> tuple[Any, int]:
    """Perform a bounded operator-configured HTTP request without loopback on errors."""

    policy = retry or HttpRetryPolicy()
    resolved_headers = {
        str(key): str(value)
        for key, value in resolve_environment_placeholders(
            dict(headers or {}),
            environment=environment,
        ).items()
    }
    resolved_url = str(
        resolve_environment_placeholders(url, environment=environment) or ""
    )
    final_url = _build_http_url(resolved_url, query)
    body: bytes | None = None
    if json_body is not None:
        body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        if not any(key.casefold() == "content-type" for key in resolved_headers):
            resolved_headers["Content-Type"] = "application/json"
    adapter = HttpAdapter(transport=transport)
    last_error: Exception | None = None
    last_status = 0
    for attempt in range(1, policy.max_attempts + 1):
        try:
            response = adapter.request(
                method,
                final_url,
                headers=resolved_headers,
                body=body,
                timeout=policy.timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001 - operator HTTP boundary
            last_error = exc
            response = None
        else:
            last_error = None
            last_status = response.status
            if response.status not in _RETRYABLE_HTTP_STATUSES:
                return response, attempt
        if attempt < policy.max_attempts:
            time.sleep(policy.backoff_seconds)
    if last_error is not None:
        raise ValueError(
            f"benchmark HTTP request failed after {policy.max_attempts} attempts "
            f"({type(last_error).__name__})"
        ) from last_error
    raise ValueError(
        f"benchmark HTTP request returned HTTP {last_status} after "
        f"{policy.max_attempts} attempts"
    )


def lookup_json_path(value: Any, path: str) -> Any:
    current = value
    for part in (item for item in str(path or "").split(".") if item):
        if isinstance(current, Mapping):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            if index >= len(current):
                return None
            current = current[index]
        else:
            return None
    return current


def _scalar(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return value[:2000]
    if isinstance(value, (Mapping, list, tuple)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        return text[:2000]
    return str(value)[:2000]


def _decode_catalog_document(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix.casefold() in {".json"}:
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("benchmark catalog file is not valid JSON") from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError("benchmark catalog file is not valid YAML") from exc


def _parse_catalog_items(
    spec: BenchmarkCatalogSpec,
    payload: Any,
) -> tuple[BenchmarkCatalogItem, ...]:
    raw_items = (
        lookup_json_path(payload, spec.items_path)
        if spec.items_path
        else payload
    )
    if not isinstance(raw_items, list):
        raise ValueError("benchmark catalog items must decode to a JSON array")
    if len(raw_items) > 256:
        raise ValueError("benchmark catalog contains more than 256 challenges")
    items: list[BenchmarkCatalogItem] = []
    seen: set[str] = set()
    for raw in raw_items:
        if not isinstance(raw, Mapping):
            raise ValueError("benchmark catalog item must be an object")
        raw_id = lookup_json_path(raw, spec.id_path)
        challenge_id = str(raw_id or "").strip()
        if not challenge_id:
            raise ValueError("benchmark catalog item is missing its challenge id")
        if len(challenge_id) > 160:
            raise ValueError("benchmark catalog challenge id exceeds 160 characters")
        if challenge_id in seen:
            raise ValueError(f"duplicate benchmark challenge id: {challenge_id}")
        seen.add(challenge_id)
        raw_title = (
            lookup_json_path(raw, spec.title_path) if spec.title_path else ""
        )
        title = str(raw_title or challenge_id).strip()[:500]
        raw_description = (
            lookup_json_path(raw, spec.description_path)
            if spec.description_path
            else ""
        )
        description = str(raw_description or "").strip()[:4000]
        fields = {
            key: _scalar(lookup_json_path(raw, path))
            for key, path in spec.fields.items()
        }
        items.append(
            BenchmarkCatalogItem(
                challenge_id=challenge_id,
                title=title,
                description=description,
                fields=fields,
            )
        )
    if not items:
        raise ValueError("benchmark catalog contains no challenges")
    return tuple(items)


def fetch_benchmark_catalog(
    spec: BenchmarkCatalogSpec,
    base_dir: str | Path,
    *,
    transport: Any | None = None,
    environment: Mapping[str, str] | None = None,
) -> tuple[BenchmarkCatalogItem, ...]:
    if spec.path:
        base = Path(base_dir).expanduser().resolve()
        path = (base / spec.path).expanduser().resolve()
        if not path.is_relative_to(base) or not path.is_file():
            raise ValueError(
                "benchmark catalog path is not an authorized suite-local file"
            )
        return _parse_catalog_items(spec, _decode_catalog_document(path))
    response, _attempts = request_with_retries(
        spec.method,
        spec.url,
        headers=spec.headers,
        json_body=spec.body or None,
        retry=spec.retry,
        transport=transport,
        environment=environment,
    )
    if not 200 <= int(response.status) < 300:
        raise ValueError(
            f"benchmark catalog request returned HTTP {int(response.status)}"
        )
    try:
        payload = json.loads(bytes(response.body).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("benchmark catalog response is not valid JSON") from exc
    return _parse_catalog_items(spec, payload)


__all__ = [
    "BENCHMARK_CATALOG_SNAPSHOT_SCHEMA_VERSION",
    "BenchmarkCatalogItem",
    "BenchmarkCatalogSnapshot",
    "BenchmarkCatalogSpec",
    "HttpRetryPolicy",
    "fetch_benchmark_catalog",
    "lookup_json_path",
    "request_with_retries",
    "resolve_environment_placeholders",
]
