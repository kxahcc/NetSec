"""Web traffic journal, request templates (Repeater) and differential fuzzing (Intruder).

The Agent already records HTTP-facing tool results as exchanges; this module
adds the Burp-shaped primitives on top of that trail:

- ``ExchangeIntelligence`` projects each exchange into structured facts
  (parameters, cookies, auth markers, WAF markers, tech hints, insertion
  points) so the model can read semantics instead of raw dumps.
- ``HttpRequestTemplate`` is a reusable request (Repeater) that can be edited
  and replayed inside the authorized scope.
- ``IntruderRun`` fuzzes one insertion point with a payload set and evaluates
  each response against match conditions: status, length, regex, time window
  and boolean differential against the baseline.

Execution is bounded (payload/timeout limits) and every replay/fuzz response
is projected back into the exchange history, so the audit trail and channel
journal stay complete.
"""

from __future__ import annotations

import json
import ipaddress
import re
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError


WEB_TRAFFIC_SCHEMA_VERSION = "netsec.web_traffic/1"
DEFAULT_INTRUDER_MAX_PAYLOADS = 200
DEFAULT_INTRUDER_TIMEOUT_SECONDS = 15
MAX_RESPONSE_PREVIEW_CHARS = 800
MAX_RESPONSE_CAPTURE_CHARS = 12_000

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]


class ExchangeIntelligence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    params: dict[str, list[str]] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    auth_markers: tuple[str, ...] = Field(default_factory=tuple)
    waf_markers: tuple[str, ...] = Field(default_factory=tuple)
    tech_hints: tuple[str, ...] = Field(default_factory=tuple)
    insertion_points: tuple[str, ...] = Field(default_factory=tuple)
    response_status: int | None = None
    response_length: int | None = None


class HttpRequestTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str
    engagement_id: str
    source_exchange_id: str = Field(default="", max_length=200)
    label: str = Field(default="", max_length=300)
    method: HttpMethod = "GET"
    url: str = Field(min_length=1, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    query_params: dict[str, list[str]] = Field(default_factory=dict)
    body: str = Field(default="", max_length=200_000)
    body_type: Literal["none", "raw", "form", "json"] = "none"
    cookies: dict[str, str] = Field(default_factory=dict)
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ReplayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    template_id: str = Field(min_length=1, max_length=200)
    method: HttpMethod | None = None
    headers_override: dict[str, str] = Field(default_factory=dict)
    query_params_override: dict[str, list[str]] = Field(default_factory=dict)
    body_override: str | None = None
    assert_contains: tuple[str, ...] = Field(default_factory=tuple)
    timeout_seconds: int = Field(default=15, ge=1, le=60)


class ReplayResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exchange_id: str = ""
    template_id: str
    method: str
    url: str
    response_status: int | None = None
    response_length: int | None = None
    duration_ms: int = 0
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_preview: str = Field(default="", max_length=MAX_RESPONSE_PREVIEW_CHARS)
    assertion_results: dict[str, bool] = Field(default_factory=dict)
    error: str = ""


class IntruderMatchCondition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status_codes: tuple[int, ...] = Field(default_factory=tuple)
    length_min: int | None = Field(default=None, ge=0)
    length_max: int | None = Field(default=None, ge=0)
    regex: str = Field(default="", max_length=2000)
    time_ratio_gt: float | None = Field(default=None, gt=0.0)
    boolean_diff: bool = False
    length_delta_threshold: int = Field(default=50, ge=0)


class IntruderRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="agent_worker", min_length=1, max_length=120)
    template_id: str = Field(min_length=1, max_length=200)
    insertion_point: str = Field(min_length=1, max_length=200)
    payloads: tuple[str, ...] = Field(min_length=1, max_length=DEFAULT_INTRUDER_MAX_PAYLOADS)
    match_conditions: IntruderMatchCondition = Field(default_factory=IntruderMatchCondition)
    timeout_seconds: int = Field(default=DEFAULT_INTRUDER_TIMEOUT_SECONDS, ge=1, le=60)


class IntruderPayloadResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    index: int
    payload: str
    status: Literal["completed", "error", "timeout"] = "completed"
    response_status: int | None = None
    response_length: int | None = None
    duration_ms: int = 0
    matched: bool = False
    match_flags: tuple[str, ...] = Field(default_factory=tuple)
    response_preview: str = Field(default="", max_length=MAX_RESPONSE_PREVIEW_CHARS)
    error: str = Field(default="", max_length=500)


class IntruderRun(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    engagement_id: str
    template_id: str
    insertion_point: str
    status: Literal["pending", "running", "completed", "failed"] = "pending"
    baseline: dict[str, Any] = Field(default_factory=dict)
    results: tuple[IntruderPayloadResult, ...] = Field(default_factory=tuple)
    summary: str = Field(default="", max_length=1200)
    created_by: str = "operator"
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None


class TemplateCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_id: str = Field(default="operator", min_length=1, max_length=120)
    source_exchange_id: str = Field(default="", max_length=200)
    label: str = Field(default="", max_length=300)
    method: HttpMethod = "GET"
    url: str = Field(min_length=1, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    query_params: dict[str, list[str]] = Field(default_factory=dict)
    body: str = Field(default="", max_length=200_000)
    body_type: Literal["none", "raw", "form", "json"] = "none"
    cookies: dict[str, str] = Field(default_factory=dict)


class TemplateListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = WEB_TRAFFIC_SCHEMA_VERSION
    engagement_id: str
    templates: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class IntruderListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = WEB_TRAFFIC_SCHEMA_VERSION
    engagement_id: str
    runs: tuple[dict[str, Any], ...] = Field(default_factory=tuple)
    count: int = 0


class WebTrafficStore:
    """Persisted request templates and intruder runs (JSON, thread-safe)."""

    def __init__(self, path: str | Path = "runtime/state/web-traffic.json") -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def create_template(self, engagement_id: str, request: TemplateCreateRequest) -> HttpRequestTemplate:
        headers = dict(request.headers or {})
        if not any(key.lower() == "content-type" for key in headers):
            if request.body_type == "form":
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            elif request.body_type == "json":
                headers["Content-Type"] = "application/json"
        record = HttpRequestTemplate(
            template_id=f"template_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            source_exchange_id=request.source_exchange_id.strip(),
            label=request.label.strip(),
            method=request.method,
            url=request.url.strip(),
            headers=headers,
            query_params={key: list(values) for key, values in (request.query_params or {}).items()},
            body=request.body,
            body_type=request.body_type,
            cookies=dict(request.cookies or {}),
            created_by=request.actor_id,
        )
        with self._lock:
            document = self._read()
            rows = list(document.templates)
            rows.append(record)
            self._write(document.model_copy(update={"templates": tuple(rows)}))
        return record

    def get_template(self, engagement_id: str, template_id: str) -> HttpRequestTemplate | None:
        return next(
            (
                row
                for row in self._read().templates
                if row.engagement_id == engagement_id and row.template_id == template_id
            ),
            None,
        )

    def list_templates(self, engagement_id: str) -> tuple[HttpRequestTemplate, ...]:
        return tuple(
            row for row in self._read().templates if row.engagement_id == engagement_id
        )

    def create_run(self, engagement_id: str, request: IntruderRequest) -> IntruderRun:
        run = IntruderRun(
            run_id=f"intruder_{uuid4().hex[:16]}",
            engagement_id=engagement_id,
            template_id=request.template_id,
            insertion_point=request.insertion_point,
            status="running",
            created_by=request.actor_id,
        )
        with self._lock:
            document = self._read()
            rows = list(document.runs)
            rows.append(run)
            self._write(document.model_copy(update={"runs": tuple(rows)}))
        return run

    def finish_run(
        self,
        run: IntruderRun,
        *,
        baseline: dict[str, Any],
        results: tuple[IntruderPayloadResult, ...],
        status: Literal["completed", "failed"],
        summary: str = "",
    ) -> IntruderRun:
        completed = run.model_copy(
            update={
                "status": status,
                "baseline": baseline,
                "results": results,
                "summary": summary[:1200],
                "completed_at": datetime.now(timezone.utc),
            }
        )
        with self._lock:
            document = self._read()
            rows = list(document.runs)
            index = next(
                (
                    i
                    for i, row in enumerate(rows)
                    if row.engagement_id == run.engagement_id and row.run_id == run.run_id
                ),
                None,
            )
            if index is None:
                rows.append(completed)
            else:
                rows[index] = completed
            self._write(document.model_copy(update={"runs": tuple(rows)}))
        return completed

    def get_run(self, engagement_id: str, run_id: str) -> IntruderRun | None:
        return next(
            (
                row
                for row in self._read().runs
                if row.engagement_id == engagement_id and row.run_id == run_id
            ),
            None,
        )

    def list_runs(self, engagement_id: str) -> tuple[IntruderRun, ...]:
        return tuple(
            sorted(
                (row for row in self._read().runs if row.engagement_id == engagement_id),
                key=lambda item: item.created_at,
                reverse=True,
            )
        )

    def _read(self) -> Any:
        if not self.path.is_file():
            return _Document(templates=(), runs=())
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return _Document(templates=(), runs=())
        try:
            return _Document.model_validate(payload)
        except ValidationError:
            return _Document(templates=(), runs=())

    def _write(self, document: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f"{self.path.suffix}.tmp")
        temporary.write_text(
            json.dumps(document.model_dump(mode="json"), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        temporary.replace(self.path)


def intelligence_from_request(
    *,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str = "",
    response_status: int | None = None,
    response_length: int | None = None,
    summary: str = "",
    failure_category: str = "",
) -> ExchangeIntelligence:
    """Project a request/response into structured facts for the Agent."""

    headers = headers or {}
    parsed = urllib.parse.urlparse(url)
    params: dict[str, list[str]] = {}
    for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        params.setdefault(key, []).append(value)
    body_type = "none"
    if body.strip():
        if parsed.path.endswith((".json",)) or (headers.get("content-type") or "").startswith("application/json"):
            body_type = "json"
            try:
                payload = json.loads(body)
                if isinstance(payload, dict):
                    for key, value in payload.items():
                        params.setdefault(key, []).append(str(value))
            except (ValueError, TypeError):
                body_type = "raw"
        else:
            body_type = "form"
            for key, value in urllib.parse.parse_qsl(body, keep_blank_values=True):
                params.setdefault(key, []).append(value)
    cookies = _cookies_from_header(headers.get("cookie") or headers.get("Cookie") or "")
    auth_markers = tuple(
        marker
        for marker in ("login", "signin", "auth", "session", "jwt", "token", "oauth", "password")
        if marker in url.lower() or marker in (headers.get("authorization") or "").lower()
    )
    waf_text = f"{summary} {failure_category}".lower()
    waf_markers = tuple(
        marker
        for marker in (
            "challenge",
            "captcha",
            "waf",
            "cloudflare",
            "akamai",
            "ruiyin",
            "river security",
            "js challenge",
        )
        if marker in waf_text
    )
    tech_hints = tuple(
        hint
        for hint in ("nginx", "apache", "iis", "php", "java", "spring", "tomcat", "node", "python", "flask", "django", "wordpress", "next.js", "react")
        if hint in f"{summary} {json.dumps(headers, ensure_ascii=False)}".lower()
    )
    insertion_points = tuple(
        f"{'query' if body_type == 'none' else body_type}:{key}"
        for key in params
    )
    return ExchangeIntelligence(
        params=params,
        cookies=cookies,
        auth_markers=auth_markers,
        waf_markers=waf_markers,
        tech_hints=tech_hints,
        insertion_points=insertion_points,
        response_status=response_status,
        response_length=response_length,
    )


def build_request(
    template: HttpRequestTemplate,
    *,
    payload: str | None = None,
    insertion_point: str = "",
) -> tuple[str, dict[str, str], dict[str, list[str]], str]:
    """Build ``(url, headers, query_params, body)`` with one payload substituted."""

    url = template.url
    headers = dict(template.headers or {})
    query_params = {key: list(values) for key, values in (template.query_params or {}).items()}
    body = template.body
    body_type = template.body_type
    if template.cookies:
        # ``cookies`` is a first-class field on the stored request.  Dropping it
        # here silently converted authenticated replays into fresh anonymous
        # sessions, so a CSRF/state-change workflow could return HTTP 200 from
        # the login page and be mistaken for success.
        cookie_key = next(
            (key for key in headers if key.lower() == "cookie"),
            "Cookie",
        )
        existing = str(headers.pop(cookie_key, "") or "")
        cookie_values: dict[str, str] = {}
        for segment in existing.split(";"):
            name, separator, _value = segment.strip().partition("=")
            if name and separator:
                cookie_values[name] = segment.strip()
        for name, value in template.cookies.items():
            cookie_values[str(name)] = f"{name}={value}"
        if cookie_values:
            headers["Cookie"] = "; ".join(cookie_values.values())
    if payload is None or not insertion_point:
        return url, headers, query_params, body
    kind, _, key = insertion_point.partition(":")
    if kind == "query" and key:
        if key in query_params:
            query_params[key] = [payload]
        else:
            query_params[key] = [payload]
    elif (kind == "form" or (kind == "body" and body_type == "form")) and key:
        encoded = urllib.parse.parse_qsl(body, keep_blank_values=True)
        replaced = False
        rebuilt: list[tuple[str, str]] = []
        for name, value in encoded:
            if name == key and not replaced:
                rebuilt.append((name, payload))
                replaced = True
            elif value == "§":
                rebuilt.append((name, payload))
            else:
                rebuilt.append((name, value))
        if not replaced:
            rebuilt.append((key, payload))
        body = urllib.parse.urlencode(rebuilt)
    elif (kind == "json" or (kind == "body" and body_type == "json")) and key:
        try:
            parsed = json.loads(body) if body.strip() else {}
        except ValueError:
            parsed = {}
        target: dict[str, Any] = parsed if isinstance(parsed, dict) else {}
        cursor = target
        parts = key.split(".")
        for part in parts[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[parts[-1]] = payload
        body = json.dumps(target, ensure_ascii=False)
    elif kind == "header" and key:
        headers[key] = payload
    elif kind == "body":
        if "{payload}" in body:
            body = body.replace("{payload}", payload)
        elif "§" in body:
            body = body.replace("§", payload)
        else:
            body = payload
    elif kind == "path":
        url = url.replace("{payload}", urllib.parse.quote(payload, safe=""))
    return url, headers, query_params, body


def run_intruder(
    template: HttpRequestTemplate,
    *,
    insertion_point: str,
    payloads: tuple[str, ...],
    match_conditions: IntruderMatchCondition,
    client: Any,
    timeout_seconds: int = DEFAULT_INTRUDER_TIMEOUT_SECONDS,
    headers_override: dict[str, str] | None = None,
) -> tuple[dict[str, Any], tuple[IntruderPayloadResult, ...], str]:
    """Execute an intruder run and evaluate differential match conditions."""

    baseline_url, baseline_headers, baseline_params, baseline_body = build_request(template)
    if headers_override is not None:
        baseline_headers = dict(headers_override)
    baseline = _send_request(
        client,
        method=template.method,
        url=baseline_url,
        headers=baseline_headers,
        params=baseline_params,
        body=baseline_body,
        timeout_seconds=timeout_seconds,
    )
    baseline_status = baseline.get("response_status")
    baseline_length = baseline.get("response_length")
    baseline_duration = max(50, baseline.get("duration_ms") or 0)
    baseline_text = baseline.get("response_preview") or ""
    baseline_regex_hit = bool(match_conditions.regex and re.search(match_conditions.regex, baseline_text))
    results: list[IntruderPayloadResult] = []
    for index, payload in enumerate(payloads[:DEFAULT_INTRUDER_MAX_PAYLOADS]):
        url, headers, params, body = build_request(
            template,
            payload=payload,
            insertion_point=insertion_point,
        )
        if headers_override is not None:
            headers = {**dict(headers_override), **headers}
        response = _send_request(
            client,
            method=template.method,
            url=url,
            headers=headers,
            params=params,
            body=body,
            timeout_seconds=timeout_seconds,
        )
        flags: list[str] = []
        status = response.get("response_status")
        length = response.get("response_length")
        duration = response.get("duration_ms") or 0
        text = response.get("response_preview") or ""
        preview = _bounded_response_preview(
            text,
            focus_regex=match_conditions.regex,
        )
        error = str(response.get("error") or "")
        if response.get("status") in {"error", "timeout"}:
            results.append(
                IntruderPayloadResult(
                    index=index,
                    payload=payload,
                    status=response["status"],  # type: ignore[arg-type]
                    duration_ms=duration,
                    response_preview=preview,
                    error=error[:500],
                )
            )
            continue
        if match_conditions.status_codes and status in match_conditions.status_codes:
            flags.append("status")
        if (
            match_conditions.length_min is not None
            and match_conditions.length_max is not None
            and length is not None
            and match_conditions.length_min <= length <= match_conditions.length_max
        ):
            flags.append("length")
        if match_conditions.regex and re.search(match_conditions.regex, text):
            flags.append("regex")
        if (
            match_conditions.time_ratio_gt is not None
            and duration > baseline_duration * match_conditions.time_ratio_gt
        ):
            flags.append("time")
        if match_conditions.boolean_diff:
            length_diff = (
                abs((length or 0) - (baseline_length or 0))
                if length is not None and baseline_length is not None
                else 0
            )
            regex_hit = bool(match_conditions.regex and re.search(match_conditions.regex, text))
            if (
                (status != baseline_status)
                or length_diff >= match_conditions.length_delta_threshold
                or regex_hit != baseline_regex_hit
            ):
                flags.append("boolean_diff")
        results.append(
            IntruderPayloadResult(
                index=index,
                payload=payload,
                status="completed",
                response_status=status,
                response_length=length,
                duration_ms=duration,
                matched=bool(flags),
                match_flags=tuple(flags),
                response_preview=preview,
            )
        )
    matched_count = sum(1 for result in results if result.matched)
    summary = f"{len(results)} payloads, {matched_count} matched"
    baseline_payload = {
        "response_status": baseline_status,
        "response_length": baseline_length,
        "duration_ms": baseline_duration,
    }
    return baseline_payload, tuple(results), summary


def _bounded_response_preview(
    text: str,
    *,
    limit: int = MAX_RESPONSE_PREVIEW_CHARS,
    focus_regex: str = "",
) -> str:
    """Keep head, tail and the matched evidence region in a bounded preview."""

    value = str(text or "")
    if len(value) <= limit:
        return value
    marker = "\n...[middle omitted]...\n"
    focus = ""
    if focus_regex:
        try:
            match = re.search(focus_regex, value)
        except re.error:
            match = None
        if match is not None:
            focus = value[
                max(0, match.start() - 120): min(len(value), match.end() + 220)
            ]
    if not focus:
        head = max(0, (limit - len(marker)) // 2)
        tail = max(0, limit - len(marker) - head)
        return f"{value[:head]}{marker}{value[-tail:]}"
    remaining = max(0, limit - len(marker) * 2 - len(focus))
    head = remaining // 2
    tail = remaining - head
    return (
        f"{value[:head]}{marker}{focus}{marker}{value[-tail:]}"
    )[:limit]


def url_allowed_by_scope(
    url: str,
    *,
    allowed_roots: tuple[str, ...],
    denied_patterns: tuple[str, ...],
    proof_channels: tuple[str, ...] = (),
) -> bool:
    """Scope guard for control-plane executed web traffic.

    ``proof_channels`` are operator-authorized proof/verification endpoints
    (e.g. a benchmark evaluator's upload service). A request whose host
    exactly matches a declared proof channel is allowed so the agent can
    submit machine-verifiable impact proof without opening the rest of that
    host to scanning.
    """

    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower().strip()
    if not host:
        return False
    if any(re.search(pattern, url, flags=re.IGNORECASE) for pattern in denied_patterns):
        return False
    url_path = (parsed.path or "/") or "/"
    for channel in proof_channels:
        channel_text = channel.strip()
        if not channel_text:
            continue
        channel_parsed = urllib.parse.urlparse(channel_text)
        channel_host = (channel_parsed.hostname or channel_text).lower().strip(".")
        channel_path = channel_parsed.path or "/"
        if not channel_path.startswith("/"):
            channel_path = "/" + channel_path
        if host == channel_host and (
            channel_path == "/"
            or url_path == channel_path
            or url_path.startswith(channel_path.rstrip("/") + "/")
        ):
            return True
    root_hosts = []
    for root in allowed_roots:
        root_text = root.strip()
        if not root_text:
            continue
        # A full URL contains slashes for its path, so it must be classified
        # before the CIDR form.  The previous order sent every URL root through
        # ip_network(), failed, and skipped it entirely.
        if "://" in root_text:
            root_text = urllib.parse.urlparse(root_text).hostname or root_text
        elif "/" in root_text:
            try:
                network = ipaddress.ip_network(root_text, strict=False)
                address = ipaddress.ip_address(host)
            except ValueError:
                continue
            if address in network:
                return True
            continue
        root_hosts.append(root_text.lower().strip("."))
    return any(host == root_host or host.endswith("." + root_host) for root_host in root_hosts if root_host)


def _send_request(
    client: Any,
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    params: dict[str, list[str]],
    body: str,
    timeout_seconds: int,
) -> dict[str, Any]:
    last_error: BaseException | None = None
    for attempt in (1, 2):
        started = _monotonic_ms()
        try:
            response = client.request(
                method,
                url,
                headers=headers or None,
                params={key: values[0] if len(values) == 1 else values for key, values in params.items()} or None,
                content=body if body else None,
                timeout=timeout_seconds,
                follow_redirects=True,
            )
            duration = _monotonic_ms() - started
            preview = response.text[:MAX_RESPONSE_CAPTURE_CHARS]
            return {
                "status": "completed",
                "response_status": response.status_code,
                "response_length": len(response.content),
                "duration_ms": duration,
                "response_preview": preview,
                "error": "",
            }
        except Exception as exc:  # noqa: BLE001 - network/timeout errors are per-payload results
            last_error = exc
            # A single retry for transient connection-level failures is safe
            # for both local harnesses and real targets; response/timeout
            # errors are returned immediately as payload results.
            if attempt == 1 and "onnect" in type(exc).__name__:
                time.sleep(0.2)
                continue
            duration = _monotonic_ms() - started
            return {
                "status": "timeout" if "timeout" in type(exc).__name__.lower() else "error",
                "response_status": None,
                "response_length": None,
                "duration_ms": duration,
                "response_preview": "",
                "error": f"{type(exc).__name__}: {str(exc)[:400]}",
            }
    duration = _monotonic_ms() - 0
    return {
        "status": "error",
        "response_status": None,
        "response_length": None,
        "duration_ms": duration,
        "response_preview": "",
        "error": f"{type(last_error).__name__}: {str(last_error)[:400]}" if last_error else "request failed",
    }


def _cookies_from_header(value: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in value.split(";"):
        name, _, cookie_value = part.strip().partition("=")
        if name and cookie_value:
            cookies[name.strip()] = cookie_value.strip()
    return cookies


def _monotonic_ms() -> int:
    return round(time.monotonic() * 1000)


class _Document(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = WEB_TRAFFIC_SCHEMA_VERSION
    templates: tuple[HttpRequestTemplate, ...] = Field(default_factory=tuple)
    runs: tuple[IntruderRun, ...] = Field(default_factory=tuple)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
