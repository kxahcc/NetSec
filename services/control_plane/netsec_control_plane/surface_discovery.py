"""Deterministically inventory attack surfaces observed by Host tools.

The Host Agent is allowed to choose what to test and which vulnerability class
to hypothesise.  It must not have to remember to transcribe every link and form
from a page into a coverage ledger.  This module turns target-bound tool output
into two small inventories:

* reachable, same-origin endpoints (navigation and API routes);
* input units (query parameters and form fields), using the same parser as the
  Stage-1 surface agent.

The result is evidence, not a verdict.  A discovered endpoint still has to be
requested (or explicitly dispositioned) and every input unit still has to be
reviewed by the model.  Target-specific vocabulary, payloads and vulnerability
classes are deliberately absent.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qs, unquote, urljoin, urlparse, urlunparse

from netsec_v2_contracts.surface_identity import (
    is_placeholder_surface_endpoint,
    non_surface_endpoint_reason,
)
from netsec_web_intel_agent.surface_inputs import (
    MAX_HTML_PARSE_CHARS,
    build_input_inventory,
)

MAX_DISCOVERED_ENDPOINTS = 256
MAX_DISCOVERED_INPUTS = 200
MAX_ARTIFACT_BYTES = MAX_HTML_PARSE_CHARS

_STATIC_SUFFIXES = (
    ".css",
    ".js",
    ".mjs",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp4",
    ".webm",
)
_IGNORED_SCHEMES = frozenset({"data", "javascript", "mailto", "tel", "blob"})
_URL_RE = re.compile(r"https?://[^\s'\"<>(){}\[\],;|\\]+", re.IGNORECASE)
_QUOTED_ROUTE_RE = re.compile(
    r"""[\"']((?:\.?\.?/)[A-Za-z0-9_~!$&()*+,;=:@%?./-]{1,300})[\"']"""
)
_LOCAL_ARTIFACT_PATH_RE = re.compile(
    r"^/(?:home|Users)/[^/]+/(?:netsec|\.codex|\.local|AppData)/",
    re.IGNORECASE,
)
_LOCAL_FILESYSTEM_PREFIXES = (
    "/usr/",
    "/bin/",
    "/sbin/",
    "/tmp/",
    "/var/",
    "/root/",
)
_LOCAL_ARTIFACT_MARKERS = (
    "/artifacts/runs/",
    "/runtime/host-runs/",
    "/runtime/evidence/",
    "/knowledge/objects/",
)
_LOCATION_HEADER_RE = re.compile(r"(?im)^location:\s*([^\r\n]+)\s*$")
_UNSAFE_ROUTE_MARKERS = (
    "<",
    ">",
    "{{",
    "}}",
    "${",
    "%s",
    "%d",
    "%v",
    "${",
)
_ABSOLUTE_HTTP_RE = re.compile(r"^https?://", re.IGNORECASE)
_SUCCESS_STATUSES = frozenset({"success", "succeeded", "completed", "ok"})
_NON_INPUT_CONTROL_TYPES = frozenset({"submit", "button", "image", "reset"})
_SESSION_END_PATH_NAMES = frozenset({"logout", "signout", "logoff", "sign-out", "log-out"})
_AGGREGATE_MULTI_REQUEST_TOOLS = frozenset(
    {"http_state_change_workflow", "http_replay_workflow"}
)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.action: str = ""

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        values = {str(key).lower(): str(value or "") for key, value in attrs}
        for key in ("href", "src"):
            value = values.get(key, "").strip()
            if value:
                self.links.append(value)
        if tag.lower() == "form" and not self.action:
            self.action = values.get("action", "").strip()
            if self.action:
                self.links.append(self.action)


def _origin(value: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlparse(str(value or "").strip())
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme.lower(), parsed.hostname.lower(), int(port)


def _same_origin(left: str, right: str) -> bool:
    return bool(_origin(left) and _origin(left) == _origin(right))


def _canonical_endpoint(value: str, *, base_url: str = "") -> str:
    text = str(value or "").strip().strip("\"'")
    # Tool summaries often carry JSON-encoded HTML (``\\\"``/``\\/``).  Decode
    # the transport escaping before URL parsing so quote fragments never become
    # same-origin endpoints or form-field names.
    text = text.replace('\\"', '"').replace("\\/", "/").strip("\"'")
    if not text:
        return ""
    if any(marker in text for marker in _UNSAFE_ROUTE_MARKERS):
        return ""
    if any(marker in text for marker in ("\\", "%22", '""', "''")):
        return ""
    if text.startswith("//"):
        scheme = urlparse(base_url).scheme or "http"
        text = f"{scheme}:{text}"
    if base_url:
        text = urljoin(base_url, text)
    try:
        parsed = urlparse(text)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))


def _is_local_artifact_reference(value: str) -> bool:
    """Reject control-plane filesystem paths that appear inside tool plumbing.

    Shell results often include absolute artifact paths such as
    ``/home/kali/netsec/artifacts/runs/...``.  Resolving those against the
    target turns local storage into fake same-origin endpoints and corrupts the
    coverage ledger.  They are evidence handles, never target URLs.
    """

    text = str(value or "").strip().strip("\"'").replace("\\/", "/")
    parsed = urlparse(text)
    path = parsed.path if parsed.scheme in {"http", "https"} else text
    if not path.startswith("/"):
        return False
    if path.startswith(_LOCAL_FILESYSTEM_PREFIXES):
        return True
    if _LOCAL_ARTIFACT_PATH_RE.match(path):
        return True
    return any(marker in path for marker in _LOCAL_ARTIFACT_MARKERS)


def _is_static_path(value: str) -> bool:
    try:
        path = urlparse(value).path.lower().rstrip("/")
    except ValueError:
        return True
    return bool(path and path.endswith(_STATIC_SUFFIXES))


def _ends_session(value: str) -> bool:
    try:
        name = urlparse(value).path.rstrip("/").rsplit("/", 1)[-1].lower()
        name = name.rsplit(".", 1)[0]
    except ValueError:
        return True
    return name in _SESSION_END_PATH_NAMES


def _is_placeholder_route(value: str) -> bool:
    """Reject unresolved template tokens emitted as relative links or srcs."""

    return is_placeholder_surface_endpoint(str(value or ""))


def _iter_strings(value: Any, *, depth: int = 0) -> Iterable[str]:
    if depth > 5:
        return
    if isinstance(value, str):
        if value:
            yield value
        return
    if isinstance(value, Mapping):
        for nested in value.values():
            yield from _iter_strings(nested, depth=depth + 1)
        return
    if isinstance(value, (list, tuple)):
        for nested in value:
            yield from _iter_strings(nested, depth=depth + 1)


def _request_url(arguments: Mapping[str, Any]) -> str:
    for key in ("url", "target", "endpoint", "uri"):
        value = str(arguments.get(key) or "").strip()
        if value.startswith(("http://", "https://")):
            return value
    for stage in ("change", "rollback", "readback"):
        nested = arguments.get(stage)
        if isinstance(nested, Mapping):
            found = _request_url(nested)
            if found:
                return found
    return ""


def _request_controlled_strings(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Strings sent to the target that must never become discovered surface.

    A reflected payload that contains ``https://target/...`` is evidence about
    the input, not a new target endpoint. Only inspect values the caller put
    into the request; ordinary response links remain valid discoveries.
    """

    collected: list[str] = []
    url = _request_url(arguments)
    if url:
        try:
            parsed = urlparse(url)
            for values in parse_qs(parsed.query, keep_blank_values=True).values():
                collected.extend(values)
        except ValueError:
            pass
    for key in (
        "data",
        "body",
        "json",
        "form",
        "fields",
        "payload",
        "headers",
        "cookies",
    ):
        value = arguments.get(key)
        for item in _iter_strings(value):
            collected.append(item)
    return tuple(
        dict.fromkeys(
            item.strip()
            for item in collected
            if len(item.strip()) >= 6
        )
    )


def _controlled_route_tokens(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Return bounded request values that may be reflected as route segments."""

    collected: list[str] = []
    url = _request_url(arguments)
    if url:
        try:
            for values in parse_qs(
                urlparse(url).query,
                keep_blank_values=True,
            ).values():
                collected.extend(values)
        except ValueError:
            pass
    for key in ("body", "data"):
        value = arguments.get(key)
        if isinstance(value, str):
            try:
                for values in parse_qs(
                    value,
                    keep_blank_values=True,
                ).values():
                    collected.extend(values)
            except ValueError:
                pass
    for key in ("json", "form", "fields", "payload"):
        collected.extend(_iter_strings(arguments.get(key)))
    return tuple(
        dict.fromkeys(
            item.strip()
            for item in collected
            if item.strip() and len(item.strip()) <= 200
        )
    )


def _endpoint_contains_controlled_segment(
    endpoint: str,
    document_base: str,
    controlled: tuple[str, ...],
) -> bool:
    tokens = {
        unquote(value).strip().casefold().strip("/")
        for value in controlled
        if unquote(value).strip().strip("/")
    }
    if not tokens:
        return False
    endpoint_path = unquote(urlparse(endpoint).path or "/").casefold().rstrip("/")
    base_path = unquote(urlparse(document_base).path or "/").casefold().rstrip("/")
    return any(
        endpoint_path == f"{base_path}/{token}".rstrip("/")
        for token in tokens
    )


def _endpoint_duplicates_relative_base(
    endpoint: str,
    document_base: str,
) -> bool:
    """Reject a relative link resolved beneath a page path that it repeats."""

    endpoint_path = unquote(urlparse(endpoint).path or "/").casefold().rstrip("/")
    base_path = unquote(urlparse(document_base).path or "/").casefold().rstrip("/")
    base_parts = [part for part in base_path.split("/") if part]
    endpoint_parts = [part for part in endpoint_path.split("/") if part]
    if (
        len(endpoint_parts) >= 2
        and base_parts
        and endpoint_parts[0] == endpoint_parts[1] == base_parts[0]
    ):
        # Some forms publish ``vulnerabilities/child`` from a no-slash module
        # URL. URL joining correctly produces ``vulnerabilities/vulnerabilities``;
        # for an observed application menu that is a base-resolution defect, not
        # a new route beneath the current module.
        return True
    if not endpoint_path.startswith(f"{base_path}/") or not base_parts:
        return False
    suffix_parts = [
        part
        for part in endpoint_path[len(base_path) + 1 :].split("/")
        if part
    ]
    return bool(suffix_parts and suffix_parts[0] == base_parts[0])


def _is_request_echo(candidate: str, controlled: tuple[str, ...]) -> bool:
    candidate_key = candidate.casefold().rstrip("/")
    for value in controlled:
        value_key = value.casefold().replace("\\/", "/").rstrip("/")
        if candidate_key and candidate_key in value_key:
            return True
    return False


def _accepts_relative_routes(tool_id: str) -> bool:
    """Only HTTP/browser/document tools may interpret relative link text.

    Shell output routinely contains executable paths, temporary files and printf
    placeholders.  Resolving those against the target origin invents endpoints
    such as ``/usr/bin/bash`` or ``/%s``.  An absolute same-origin URL in shell
    output is still useful reconnaissance and remains accepted.
    """

    return tool_id not in {
        "kali_bash_exec",
        "kali_shell",
        "shell",
        *_AGGREGATE_MULTI_REQUEST_TOOLS,
    }


def _effective_document_url(result: Mapping[str, Any], request_url: str) -> str:
    """Return the page URL after redirects, not merely the requested URL.

    ``curl_http_probe`` records a redirect chain in its response summary but
    keeps the original request in ``request_arguments``.  Parsing a redirected
    login form relative to the protected route (for example
    ``/vulnerabilities/sqli/`` plus ``Location: ../../login.php``) inventively
    assigns the login fields to the SQLi endpoint.  Follow the recorded
    Location headers before using the URL as an HTML base.
    """

    payload = result.get("payload") if isinstance(result.get("payload"), Mapping) else {}
    current = ""
    for source in (result, payload):
        for key in ("final_url", "effective_url"):
            value = str(source.get(key) or "").strip()
            if _origin(value):
                current = value
                break
        if current:
            break
    current = current or request_url
    summary = str(result.get("summary") or "")
    for match in _LOCATION_HEADER_RE.finditer(summary):
        location = str(match.group(1) or "").strip().strip("\"'")
        if not location or urlparse(location).scheme.lower() in _IGNORED_SCHEMES:
            continue
        candidate = urljoin(current, location)
        if _origin(candidate):
            current = candidate
    return current


def _artifact_text(
    result: Mapping[str, Any],
    read_bytes: Callable[[str], bytes | None] | None,
) -> str:
    if read_bytes is None:
        return ""
    refs = result.get("artifact_refs")
    candidates: list[str] = []
    if isinstance(refs, Mapping):
        candidates.extend(str(value or "") for value in refs.values())
    for record in result.get("evidence_records") or ():
        if isinstance(record, Mapping):
            candidates.append(str(record.get("artifact_uri") or ""))
    chunks: list[str] = []
    remaining = MAX_ARTIFACT_BYTES
    for uri in dict.fromkeys(item for item in candidates if item):
        if remaining <= 0:
            break
        payload = read_bytes(uri)
        if not payload:
            continue
        chunk = payload[:remaining].decode("utf-8", errors="replace")
        if chunk:
            chunks.append(chunk)
            remaining -= len(chunk.encode("utf-8", errors="ignore"))
    return "\n".join(chunks)


def discover_surface_observations(
    result: Mapping[str, Any],
    *,
    target: str,
    read_bytes: Callable[[str], bytes | None] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Extract same-origin endpoints and inputs from one successful tool result."""

    if str(result.get("status") or "").strip().lower() not in _SUCCESS_STATUSES:
        return {"discovered_endpoints": [], "discovered_input_points": []}
    arguments = (
        result.get("request_arguments")
        if isinstance(result.get("request_arguments"), Mapping)
        else {}
    )
    request_url = _request_url(arguments)
    base_url = _effective_document_url(result, request_url) or str(target or "")
    if not _origin(base_url):
        return {"discovered_endpoints": [], "discovered_input_points": []}

    text_parts = list(_iter_strings(result.get("summary")))
    text_parts.extend(_iter_strings(result.get("payload")))
    artifact_text = _artifact_text(result, read_bytes)
    if artifact_text:
        text_parts.append(artifact_text)
    text = "\n".join(text_parts)[: MAX_ARTIFACT_BYTES * 2]
    if not text:
        return {"discovered_endpoints": [], "discovered_input_points": []}
    text = text.replace('\\"', '"').replace("\\/", "/")

    controlled = _request_controlled_strings(arguments)
    controlled_route_tokens = _controlled_route_tokens(arguments)
    tool_id = str(result.get("tool_id") or "")
    accepts_relative = _accepts_relative_routes(tool_id)
    endpoints_by_url: dict[str, dict[str, Any]] = {}
    absolute_input_urls: list[str] = []
    absolute_inventory_urls: list[str] = [request_url] if request_url else []
    source_ref = str(
        (result.get("evidence_refs") or [""])[0]
        or result.get("envelope_id")
        or result.get("call_id")
        or request_url
    )

    def _collect_document_links(
        document_text: str,
        document_base: str,
        *,
        allow_relative: bool = accepts_relative,
    ) -> None:
        parser = _LinkParser()
        try:
            parser.feed(document_text)
        except Exception:  # noqa: BLE001 - malformed target HTML is still an observation
            pass
        raw_links = [
            *((str(value), True) for value in parser.links if str(value)),
            *((str(value), False) for value in (_URL_RE.findall(document_text) or ())),
            *((str(value), False) for value in (_QUOTED_ROUTE_RE.findall(document_text) or ())),
        ]
        for raw, structured in raw_links:
            text_value = str(raw or "").strip().strip("\"'").rstrip(".,:;")
            if not allow_relative and not _ABSOLUTE_HTTP_RE.match(text_value):
                continue
            if any(marker in text_value for marker in (*_UNSAFE_ROUTE_MARKERS, "...")):
                continue
            if _is_local_artifact_reference(text_value):
                continue
            parsed = urlparse(text_value)
            if parsed.scheme.lower() in _IGNORED_SCHEMES:
                continue
            endpoint = _canonical_endpoint(text_value, base_url=document_base)
            if (
                not endpoint
                or not _same_origin(endpoint, target)
                or _is_static_path(endpoint)
                or _is_placeholder_route(endpoint)
                or non_surface_endpoint_reason(endpoint)
                or _endpoint_contains_controlled_segment(
                    endpoint,
                    document_base,
                    controlled_route_tokens,
                )
                or _endpoint_duplicates_relative_base(endpoint, document_base)
                or _ends_session(endpoint)
                or (not structured and _is_request_echo(text_value, controlled))
            ):
                continue
            absolute = urljoin(document_base, text_value)
            absolute_inventory_urls.append(absolute)
            if urlparse(absolute).query:
                absolute_input_urls.append(absolute)
            endpoints_by_url.setdefault(
                endpoint,
                {
                    "endpoint": endpoint,
                    "method": "GET",
                    "source_ref": source_ref,
                    "tool_id": tool_id,
                },
            )

    _collect_document_links(text, base_url)
    nested_documents: list[tuple[str, str]] = []
    nested_responses: list[tuple[str, str]] = []
    payload = result.get("payload") if isinstance(result.get("payload"), Mapping) else {}
    for phase in (
        "baseline",
        "change",
        "post_change_readback",
        "rollback",
        "readback",
    ):
        stage_request = arguments.get(phase)
        stage_snapshot = payload.get(phase)
        if not isinstance(stage_request, Mapping) and not isinstance(stage_snapshot, Mapping):
            continue
        stage_request = stage_request if isinstance(stage_request, Mapping) else {}
        stage_snapshot = stage_snapshot if isinstance(stage_snapshot, Mapping) else {}
        stage_url = str(stage_request.get("url") or stage_snapshot.get("url") or "").strip()
        if not stage_url or not _origin(stage_url):
            continue
        stage_text = "\n".join(_iter_strings(stage_snapshot))[:MAX_ARTIFACT_BYTES]
        if not stage_text:
            continue
        _collect_document_links(stage_text, stage_url, allow_relative=True)
        if "<form" in stage_text.casefold():
            nested_documents.append((stage_url, stage_text))
        if "set-cookie:" in stage_text.casefold():
            nested_responses.append((stage_url, stage_text))
    # A resource artifact may contain HTML from any page the run visited.  When
    # the read itself carries no HTTP request URL, resolving an empty or ``#``
    # form action against the engagement root falsely assigns every form field
    # to that root page.  Measured on r42: upload and XSS fields were recorded as
    # login.php inputs because a full authenticated page was read as an artifact.
    # Keep link extraction, but only parse a document as a form source when the
    # tool result identifies the actual HTTP page that produced those bytes.
    document_url = base_url if request_url and _origin(base_url) else ""
    if tool_id in _AGGREGATE_MULTI_REQUEST_TOOLS:
        # These tools merge change/readback/rollback responses into one result
        # without per-stage document URLs.  Binding all extracted forms to the
        # first request was how r61 invented ``/vulnerabilities/csrf/login.php``.
        document_url = ""
    browser_forms = payload.get("forms") if isinstance(payload, Mapping) else None
    browser_forms = browser_forms if isinstance(browser_forms, list) else []
    inventory = build_input_inventory(
        urls=tuple(dict.fromkeys((*absolute_input_urls, *absolute_inventory_urls))),
        documents=tuple(
            dict.fromkeys(
                (
                    *(((document_url, text),) if document_url and "<form" in text.lower() else ()),
                    *nested_documents,
                )
            )
        ),
        raw_responses=tuple(
            dict.fromkeys(
                (
                    *(((document_url or base_url, text),) if "set-cookie:" in text.lower() else ()),
                    *nested_responses,
                )
            )
        ),
        form_snapshots=((document_url, browser_forms),)
        if document_url and browser_forms
        else (),
        source_ref=source_ref,
    )
    inputs: list[dict[str, Any]] = []
    seen_inputs: set[tuple[str, str, str, str]] = set()
    for item in inventory:
        input_name = str(item.name or "").strip().strip("\"'")
        if (
            not item.endpoint
            or not input_name
            or any(marker in input_name for marker in ("\\", '"', "'"))
            or not _same_origin(item.endpoint, target)
            or non_surface_endpoint_reason(item.endpoint)
            or item.declared_type.strip().lower() in _NON_INPUT_CONTROL_TYPES
        ):
            continue
        key = item.unit_key
        if key in seen_inputs:
            continue
        seen_inputs.add(key)
        inputs.append(
            {
                "endpoint": item.endpoint,
                "method": item.method.upper(),
                "location": item.location,
                "name": input_name,
                "declared_type": item.declared_type,
                "required": item.required,
                "is_token": item.is_token,
                "sample": item.sample,
                "source_ref": item.source_ref or source_ref,
                "tool_id": str(result.get("tool_id") or ""),
            }
        )
        if len(inputs) >= MAX_DISCOVERED_INPUTS:
            break

    endpoints = list(endpoints_by_url.values())[:MAX_DISCOVERED_ENDPOINTS]
    return {
        "discovered_endpoints": endpoints,
        "discovered_input_points": inputs,
    }


def attach_surface_observations(
    result: Mapping[str, Any],
    *,
    target: str,
    read_bytes: Callable[[str], bytes | None] | None = None,
) -> dict[str, Any]:
    """Return a result copy with deterministic surface inventory fields."""

    enriched = dict(result)
    enriched.update(
        discover_surface_observations(
            result,
            target=target,
            read_bytes=read_bytes,
        )
    )
    return enriched
