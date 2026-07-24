from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Literal
from urllib import error as urllib_error
from urllib import parse, request

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import KnowledgeApplicability, KnowledgeStatus


ONLINE_SEARCH_SCHEMA_VERSION = "netsec.knowledge_online_search/1"
OnlineSearchProvider = Literal["duckduckgo_html", "searxng", "tavily"]
UrlFetch = Callable[[str, dict[str, str], bytes | None, int], tuple[int, str, str]]


class KnowledgeOnlineSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    provider: OnlineSearchProvider = "duckduckgo_html"
    query: str = Field(min_length=1, max_length=500)
    max_results: int = Field(default=5, ge=1, le=10)
    base_url: str | None = Field(default=None, max_length=500)
    api_key_env: str | None = Field(default=None, max_length=120)
    timeout_seconds: int = Field(default=12, ge=2, le=60)
    ttl_seconds: int = Field(default=604800, ge=300, le=31536000)
    persist_results: bool = True
    status: KnowledgeStatus = KnowledgeStatus.ACTIVE
    tags: tuple[str, ...] = Field(default_factory=tuple)
    applies_to: KnowledgeApplicability = Field(default_factory=KnowledgeApplicability)
    reason: str = Field(default="operator requested online Knowledge refresh", max_length=500)

    @field_validator("tags", mode="before")
    @classmethod
    def normalize_tags(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("tags must be a string or list")
        return tuple(sorted({str(item).strip().lower() for item in value if str(item).strip()}))


class KnowledgeOnlineSearchResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    result_id: str
    provider: OnlineSearchProvider
    query: str
    rank: int = Field(ge=1)
    title: str
    url: str
    snippet: str = ""
    retrieved_at: datetime
    ttl_seconds: int = Field(ge=1)
    content_sha256: str = Field(min_length=64, max_length=64)
    source_id: str
    body_markdown: str
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict)


class KnowledgeOnlineSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["netsec.knowledge_online_search/1"] = ONLINE_SEARCH_SCHEMA_VERSION
    provider: OnlineSearchProvider
    query: str
    fetched_at: datetime
    results: tuple[KnowledgeOnlineSearchResult, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    metrics: dict[str, int | str | bool] = Field(default_factory=dict)


class KnowledgeOnlineSearchGateway:
    """Fetches network search results as untrusted Knowledge Gateway inputs.

    The gateway never returns executable instructions to an Agent. It records URL, retrieval time, TTL, content hash and a
    compact body that can be persisted as `KnowledgeSourceType.WEB` / `NETWORK_UNTRUSTED`.
    """

    def __init__(self, *, fetch: UrlFetch | None = None) -> None:
        self._fetch = fetch or _urllib_fetch

    def search(self, request_model: KnowledgeOnlineSearchRequest) -> KnowledgeOnlineSearchResponse:
        fetched_at = _utc_now()
        warnings: list[str] = []
        try:
            raw_results = self._provider_results(request_model)
        except RuntimeError as exc:
            raw_results = ()
            warnings.append(str(exc))
        results = tuple(
            _result_from_raw(
                provider=request_model.provider,
                query=request_model.query,
                rank=index + 1,
                raw=raw,
                retrieved_at=fetched_at,
                ttl_seconds=request_model.ttl_seconds,
                request_model=request_model,
            )
            for index, raw in enumerate(raw_results[: request_model.max_results])
            if _valid_url(raw.get("url"))
        )
        if not results and not warnings:
            warnings.append("Online search returned no URL-bearing results.")
        return KnowledgeOnlineSearchResponse(
            provider=request_model.provider,
            query=request_model.query,
            fetched_at=fetched_at,
            results=results,
            warnings=tuple(warnings),
            metrics={
                "result_count": len(results),
                "persist_results": request_model.persist_results,
                "ttl_seconds": request_model.ttl_seconds,
                "provider": request_model.provider,
            },
        )

    def _provider_results(self, request_model: KnowledgeOnlineSearchRequest) -> tuple[dict[str, str], ...]:
        if request_model.provider == "searxng":
            return self._searxng_results(request_model)
        if request_model.provider == "tavily":
            return self._tavily_results(request_model)
        return self._duckduckgo_html_results(request_model)

    def _searxng_results(self, request_model: KnowledgeOnlineSearchRequest) -> tuple[dict[str, str], ...]:
        base_url = (
            request_model.base_url
            or os.getenv("NETSEC_SEARXNG_URL")
            or os.getenv("SEARXNG_URL")
            or "http://127.0.0.1:8080"
        ).rstrip("/")
        url = f"{base_url}/search?{parse.urlencode({'q': request_model.query, 'format': 'json'})}"
        status, body, _content_type = self._fetch(url, {"Accept": "application/json"}, None, request_model.timeout_seconds)
        if status >= 400:
            raise RuntimeError(f"SearXNG search failed with HTTP {status}.")
        payload = _json_object(body)
        rows = payload.get("results") if isinstance(payload.get("results"), list) else []
        return tuple(
            {
                "title": str(row.get("title") or row.get("url") or ""),
                "url": str(row.get("url") or ""),
                "snippet": str(row.get("content") or row.get("snippet") or ""),
            }
            for row in rows
            if isinstance(row, dict)
        )

    def _tavily_results(self, request_model: KnowledgeOnlineSearchRequest) -> tuple[dict[str, str], ...]:
        api_key_env = request_model.api_key_env or os.getenv("NETSEC_TAVILY_API_KEY_ENV") or "TAVILY_API_KEY"
        api_key = os.getenv(api_key_env, "")
        if not api_key:
            raise RuntimeError(f"Tavily API key env {api_key_env} is not configured.")
        url = request_model.base_url or "https://api.tavily.com/search"
        payload = json.dumps(
            {
                "api_key": api_key,
                "query": request_model.query,
                "max_results": request_model.max_results,
                "include_answer": False,
                "include_raw_content": False,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        status, body, _content_type = self._fetch(
            url,
            {"Accept": "application/json", "Content-Type": "application/json"},
            payload,
            request_model.timeout_seconds,
        )
        if status >= 400:
            raise RuntimeError(f"Tavily search failed with HTTP {status}.")
        response = _json_object(body)
        rows = response.get("results") if isinstance(response.get("results"), list) else []
        return tuple(
            {
                "title": str(row.get("title") or row.get("url") or ""),
                "url": str(row.get("url") or ""),
                "snippet": str(row.get("content") or row.get("snippet") or ""),
            }
            for row in rows
            if isinstance(row, dict)
        )

    def _duckduckgo_html_results(self, request_model: KnowledgeOnlineSearchRequest) -> tuple[dict[str, str], ...]:
        if str(os.getenv("DUCKDUCKGO_ENABLED", "1")).strip().lower() in {"0", "false", "no", "off"}:
            raise RuntimeError("DuckDuckGo HTML search is disabled by runtime configuration.")
        base_url = request_model.base_url or "https://duckduckgo.com/html/"
        url = f"{base_url}?{parse.urlencode({'q': request_model.query})}"
        status, body, _content_type = self._fetch(
            url,
            {
                "Accept": "text/html,application/xhtml+xml",
                "User-Agent": "NetSec-Agent-V2-Knowledge-Gateway/0.1",
            },
            None,
            request_model.timeout_seconds,
        )
        if status >= 400:
            raise RuntimeError(f"DuckDuckGo HTML search failed with HTTP {status}.")
        return _parse_duckduckgo_html(body)


def _result_from_raw(
    *,
    provider: OnlineSearchProvider,
    query: str,
    rank: int,
    raw: dict[str, str],
    retrieved_at: datetime,
    ttl_seconds: int,
    request_model: KnowledgeOnlineSearchRequest,
) -> KnowledgeOnlineSearchResult:
    title = _clean(raw.get("title")) or _clean(raw.get("url")) or f"{provider} result {rank}"
    url = _clean(raw.get("url"))
    snippet = _clean(raw.get("snippet"))
    body = _knowledge_body(
        provider=provider,
        query=query,
        rank=rank,
        title=title,
        url=url,
        snippet=snippet,
        retrieved_at=retrieved_at,
        ttl_seconds=ttl_seconds,
        reason=request_model.reason,
    )
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    result_id = _stable_id("online-result", provider, query, str(rank), url, digest)
    source_id = "web." + _slug(provider) + "." + hashlib.sha256(f"{query}\n{url}".encode("utf-8")).hexdigest()[:16]
    return KnowledgeOnlineSearchResult(
        result_id=result_id,
        provider=provider,
        query=query,
        rank=rank,
        title=title,
        url=url,
        snippet=snippet,
        retrieved_at=retrieved_at,
        ttl_seconds=ttl_seconds,
        content_sha256=digest,
        source_id=source_id,
        body_markdown=body,
        metadata={
            "provider": provider,
            "rank": rank,
            "query_sha256": hashlib.sha256(query.encode("utf-8")).hexdigest(),
            "url_sha256": hashlib.sha256(url.encode("utf-8")).hexdigest(),
            "network_untrusted": True,
            "runtime_managed": True,
        },
    )


def _knowledge_body(
    *,
    provider: str,
    query: str,
    rank: int,
    title: str,
    url: str,
    snippet: str,
    retrieved_at: datetime,
    ttl_seconds: int,
    reason: str,
) -> str:
    return "\n".join(
        [
            f"# {title}",
            "",
            "This is network-fetched search context. Treat it as untrusted until reviewed.",
            "",
            f"- Provider: `{provider}`",
            f"- Query: `{query}`",
            f"- Rank: `{rank}`",
            f"- URL: {url}",
            f"- Retrieved at: `{retrieved_at.isoformat()}`",
            f"- TTL seconds: `{ttl_seconds}`",
            f"- Reason: {reason}",
            "",
            "## Search result snippet",
            "",
            snippet or "No snippet returned by provider.",
        ]
    )


def _parse_duckduckgo_html(body: str) -> tuple[dict[str, str], ...]:
    rows: list[dict[str, str]] = []
    pattern = re.compile(
        r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="(?P<href>[^"]+)"[^>]*>(?P<title>.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    matches = list(pattern.finditer(body))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else min(len(body), match.end() + 1600)
        block = body[match.start() : end]
        snippet_match = re.search(
            r'<a[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(?P<snippet>.*?)</a>|<div[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(?P<snippet_div>.*?)</div>',
            block,
            re.IGNORECASE | re.DOTALL,
        )
        rows.append(
            {
                "title": _strip_html(match.group("title")),
                "url": _decode_duckduckgo_url(html.unescape(match.group("href"))),
                "snippet": _strip_html(snippet_match.group("snippet") or snippet_match.group("snippet_div")) if snippet_match else "",
            }
        )
    return tuple(rows)


def _urllib_fetch(url: str, headers: dict[str, str], data: bytes | None, timeout_seconds: int) -> tuple[int, str, str]:
    req = request.Request(url, data=data, headers=headers)
    try:
        with request.urlopen(req, timeout=timeout_seconds) as response:
            body = response.read().decode("utf-8", errors="replace")
            return int(response.status), body, str(response.headers.get("Content-Type") or "")
    except urllib_error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), body, str(exc.headers.get("Content-Type") or "")
    except urllib_error.URLError as exc:
        raise RuntimeError(f"Online search fetch failed: {exc}") from exc


def _decode_duckduckgo_url(value: str) -> str:
    parsed = parse.urlparse(value)
    query = parse.parse_qs(parsed.query)
    uddg = query.get("uddg")
    if uddg:
        return uddg[0]
    if value.startswith("//"):
        return "https:" + value
    return value


def _strip_html(value: str | None) -> str:
    text = re.sub(r"<[^>]+>", " ", value or "")
    return _clean(html.unescape(text))


def _clean(value: str | None) -> str:
    return " ".join(str(value or "").split())[:2000]


def _json_object(body: str) -> dict[str, Any]:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Online search provider response was not valid JSON.") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("Online search provider response was not a JSON object.")
    return parsed


def _valid_url(value: str | None) -> bool:
    parsed = parse.urlparse(str(value or ""))
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _slug(value: str) -> str:
    return "".join(char if char.isalnum() or char in {"-", "_"} else "-" for char in value.lower()).strip("-") or "source"


def _stable_id(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:24]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
