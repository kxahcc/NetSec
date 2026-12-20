from __future__ import annotations

import hashlib
import html
import os
import re
from datetime import datetime, timezone
from typing import Callable, Literal
from urllib import error as urllib_error
from urllib import parse, request

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import KnowledgeApplicability, KnowledgeStatus


ONLINE_SEARCH_SCHEMA_VERSION = "netsec.knowledge_online_search/1"
OnlineSearchProvider = Literal["direct_http"]
UrlFetch = Callable[[str, dict[str, str], bytes | None, int], tuple[int, str, str]]


class KnowledgeOnlineSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    query: str = Field(min_length=1, max_length=1000)
    max_results: int = Field(default=5, ge=1, le=10)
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
    """Fetches network pages as untrusted Knowledge Gateway inputs.

    Runtime V3 knowledge indexing does not require search-engine API keys. The gateway uses direct HTTP:
    explicit URLs are fetched directly, while free-text queries are resolved
    through a normal HTML search results page. The gateway records URL,
    retrieval time, TTL, content hash and a compact body that can be persisted as
    `KnowledgeSourceType.WEB` / `NETWORK_UNTRUSTED`.
    """

    def __init__(self, *, fetch: UrlFetch | None = None) -> None:
        self._fetch = fetch or _urllib_fetch

    def search(self, request_model: KnowledgeOnlineSearchRequest) -> KnowledgeOnlineSearchResponse:
        fetched_at = _utc_now()
        warnings: list[str] = []
        try:
            raw_results = self._direct_http_results(request_model)
        except RuntimeError as exc:
            raw_results = ()
            warnings.append(str(exc))
        results = tuple(
            _result_from_raw(
                provider="direct_http",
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
            warnings.append("Direct HTTP networking returned no URL-bearing results.")
        return KnowledgeOnlineSearchResponse(
            provider="direct_http",
            query=request_model.query,
            fetched_at=fetched_at,
            results=results,
            warnings=tuple(warnings),
            metrics={
                "result_count": len(results),
                "persist_results": request_model.persist_results,
                "ttl_seconds": request_model.ttl_seconds,
                "provider": "direct_http",
            },
        )

    def _direct_http_results(self, request_model: KnowledgeOnlineSearchRequest) -> tuple[dict[str, str], ...]:
        urls = _extract_urls(request_model.query)
        if urls:
            return tuple(self._fetch_page_result(url, request_model, rank=index + 1) for index, url in enumerate(urls[: request_model.max_results]))
        return self._html_search_page_results(request_model)

    def _fetch_page_result(
        self,
        url: str,
        request_model: KnowledgeOnlineSearchRequest,
        *,
        rank: int,
    ) -> dict[str, str]:
        status, body, content_type = self._fetch(
            url,
            {
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
                "User-Agent": "NetSec-Agent-V3-DirectHTTP/0.1",
            },
            None,
            request_model.timeout_seconds,
        )
        if status >= 400:
            raise RuntimeError(f"Direct HTTP fetch failed with HTTP {status} for {url}.")
        title, snippet = _page_title_and_excerpt(body, content_type=content_type)
        return {
            "title": title or url,
            "url": url,
            "snippet": snippet,
            "fetch_mode": "url_fetch",
            "http_status": str(status),
            "content_type": content_type,
            "rank": str(rank),
        }

    def _html_search_page_results(self, request_model: KnowledgeOnlineSearchRequest) -> tuple[dict[str, str], ...]:
        candidates = [
            os.getenv("NETSEC_HTML_SEARCH_URL", "").strip(),
            "https://www.bing.com/search",
            "https://duckduckgo.com/html/",
        ]
        candidates = [base for base in candidates if base]
        headers = {
            "Accept": "text/html,application/xhtml+xml",
                "User-Agent": "NetSec-Agent-V3-Knowledge-Gateway/0.1",
            "Accept-Language": "en-US,en;q=0.9",
        }
        errors: list[str] = []
        for base_url in candidates:
            url = f"{base_url}?{parse.urlencode({'q': request_model.query})}"
            try:
                status, body, _content_type = self._fetch(
                    url,
                    headers,
                    None,
                    request_model.timeout_seconds,
                )
            except RuntimeError as exc:
                errors.append(f"{base_url}: {exc}")
                continue
            if status >= 400:
                errors.append(f"{base_url}: HTTP {status}")
                continue
            rows = _parse_bing_results(body) if "bing.com" in base_url else _parse_html_search_results(body)
            if rows:
                return tuple({**row, "fetch_mode": "html_search"} for row in rows)
            errors.append(f"{base_url}: no parseable results")
        raise RuntimeError("HTML search failed on all providers: " + "; ".join(errors))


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
            "fetch_mode": raw.get("fetch_mode") or "direct_http",
            "http_status": raw.get("http_status") or "",
            "content_type": raw.get("content_type") or "",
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
            "This is direct-HTTP network context. Treat it as untrusted until reviewed.",
            "",
            f"- Provider: `{provider}`",
            f"- Query: `{query}`",
            f"- Rank: `{rank}`",
            f"- URL: {url}",
            f"- Retrieved at: `{retrieved_at.isoformat()}`",
            f"- TTL seconds: `{ttl_seconds}`",
            f"- Reason: {reason}",
            "",
            "## Extracted page/search text",
            "",
            snippet or "No text was extracted from the fetched page.",
        ]
    )


def _parse_html_search_results(body: str) -> tuple[dict[str, str], ...]:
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
                "url": _decode_html_search_url(html.unescape(match.group("href"))),
                "snippet": _strip_html(snippet_match.group("snippet") or snippet_match.group("snippet_div")) if snippet_match else "",
            }
        )
    return tuple(rows)


def _parse_bing_results(body: str) -> tuple[dict[str, str], ...]:
    rows: list[dict[str, str]] = []
    blocks = re.findall(
        r'<li[^>]+class="[^"]*b_algo[^"]*"[^>]*>(.*?)</li>',
        body,
        re.IGNORECASE | re.DOTALL,
    )
    for block in blocks:
        link = re.search(
            r'<a[^>]+href="(?P<href>https?://[^"]+)"',
            block,
            re.IGNORECASE | re.DOTALL,
        )
        if not link:
            continue
        h2 = re.search(r'<h2[^>]*>(?P<title>.*?)</h2>', block, re.IGNORECASE | re.DOTALL)
        snippet_match = re.search(
            r'<p[^>]*>(?P<snippet>.*?)</p>',
            block,
            re.IGNORECASE | re.DOTALL,
        )
        rows.append(
            {
                "title": _strip_html(h2.group("title")) if h2 else _strip_html(block)[:200],
                "url": _decode_html_search_url(html.unescape(link.group("href"))),
                "snippet": _strip_html(snippet_match.group("snippet")) if snippet_match else "",
            }
        )
    deduped: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for row in rows:
        if row["url"] in seen_urls:
            continue
        seen_urls.add(row["url"])
        deduped.append(row)
    return tuple(deduped)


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
        raise RuntimeError(f"Direct HTTP fetch failed: {exc}") from exc


def _decode_html_search_url(value: str) -> str:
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


def _extract_urls(value: str) -> tuple[str, ...]:
    urls: list[str] = []
    for match in re.finditer(r"https?://[^\s<>'\")]+", value, flags=re.IGNORECASE):
        candidate = match.group(0).rstrip(".,;:!?)】」》")
        if _valid_url(candidate):
            urls.append(candidate)
    return tuple(dict.fromkeys(urls))


def _page_title_and_excerpt(body: str, *, content_type: str) -> tuple[str, str]:
    if "html" not in content_type.lower():
        return "", _clean(body)
    title_match = re.search(r"<title[^>]*>(?P<title>.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    title = _strip_html(title_match.group("title")) if title_match else ""
    scrubbed = re.sub(r"(?is)<(script|style|noscript|svg|template)[^>]*>.*?</\1>", " ", body)
    text = _strip_html(scrubbed)
    links = _extract_anchor_links(body)
    if links:
        link_text = "\n".join(f"- {label}: {url}" if label else f"- {url}" for label, url in links[:20])
        text = f"{text}\n\n## Extracted links\n{link_text}"
    return title, _clean(text)


def _extract_anchor_links(body: str) -> tuple[tuple[str, str], ...]:
    links: list[tuple[str, str]] = []
    for match in re.finditer(r'<a[^>]+href="(?P<href>[^"]+)"[^>]*>(?P<label>.*?)</a>', body, re.IGNORECASE | re.DOTALL):
        href = html.unescape(match.group("href"))
        if not _valid_url(href):
            continue
        links.append((_strip_html(match.group("label"))[:160], href))
    return tuple(dict.fromkeys(links))


def _clean(value: str | None) -> str:
    return " ".join(str(value or "").split())[:4000]


def _valid_url(value: str | None) -> bool:
    parsed = parse.urlparse(str(value or ""))
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _slug(value: str) -> str:
    return "".join(char if char.isalnum() or char in {"-", "_"} else "-" for char in value.lower()).strip("-") or "source"


def _stable_id(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:24]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)
