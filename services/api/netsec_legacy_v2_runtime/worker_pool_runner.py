from __future__ import annotations

import json
import os
import random
import socket
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from datetime import datetime, timezone
from typing import Any, Callable, Protocol
from http.client import responses
from urllib import request as urllib_request
from urllib.error import HTTPError, URLError
from urllib.parse import quote

from tenacity import Retrying, retry_if_exception, stop_after_attempt
import httpx

from agent.integrations.cancellable_http import CancellableHTTPCancelled, cancellable_http_request


class JsonHttpClient(Protocol):
    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        ...

    def put_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        ...

    def get_json(self, path: str) -> dict[str, Any]:
        ...


@dataclass(frozen=True)
class WorkerPoolRunnerConfig:
    control_plane_url: str
    engagement_id: str
    actor_id: str = "worker_pool_runner"
    runner_id: str = ""
    force: bool = False
    interval_seconds: float = 10.0
    max_ticks: int = 1
    stop_on_skipped: bool = True
    heartbeat_enabled: bool = True
    reason: str = "external worker-pool runner tick"


@dataclass(frozen=True)
class WorkerPoolRunnerSummary:
    engagement_id: str
    control_plane_url: str
    runner_id: str
    tick_count: int
    executed_count: int
    skipped_count: int
    heartbeat_count: int
    interrupted: bool
    stop_reason: str
    last_tick_id: str
    last_skipped_reason: str
    last_desired_state: str
    last_loop_id: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "control_plane_url": self.control_plane_url,
            "runner_id": self.runner_id,
            "tick_count": self.tick_count,
            "executed_count": self.executed_count,
            "skipped_count": self.skipped_count,
            "heartbeat_count": self.heartbeat_count,
            "interrupted": self.interrupted,
            "stop_reason": self.stop_reason,
            "last_tick_id": self.last_tick_id,
            "last_skipped_reason": self.last_skipped_reason,
            "last_desired_state": self.last_desired_state,
            "last_loop_id": self.last_loop_id,
        }


class UrlLibJsonHttpClient:
    def __init__(
        self,
        base_url: str,
        *,
        timeout_seconds: float = 30.0,
        max_retries: int = 3,
        backoff_base_seconds: float = 0.5,
        backoff_max_seconds: float = 8.0,
        bearer_token: str | None = None,
        cancellation: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, int(max_retries))
        self.backoff_base_seconds = backoff_base_seconds
        self.backoff_max_seconds = backoff_max_seconds
        self.bearer_token = bearer_token
        self.cancellation = cancellation

    def _headers(self) -> dict[str, str]:
        headers = {}
        if self.bearer_token:
            headers["Authorization"] = (
                self.bearer_token if self.bearer_token.lower().startswith("bearer ") else f"Bearer {self.bearer_token}"
            )
        return headers

    def _raise_with_body(self, exc: HTTPError, url: str) -> None:
        """Re-raise an HTTP error carrying the server response body.

        urllib's HTTPError loses the body, so a control-plane 400/422 leaves
        only "Bad Request" in worker failure reports.  Reading the body here
        makes the actual validation error visible to failure attribution and
        the operator without changing the exception type or its .code.
        """

        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")[:800]
        except Exception:
            body = ""
        message = f"{exc.reason}: {body}" if body else str(exc.reason)
        raise HTTPError(url, exc.code, message, exc.hdrs, exc.fp) from exc

    def post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib_request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={**{"Content-Type": "application/json"}, **self._headers()},
            method="POST",
        )
        return self._request_with_retry(req)

    def put_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        req = urllib_request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={**{"Content-Type": "application/json"}, **self._headers()},
            method="PUT",
        )
        return self._request_with_retry(req)

    def get_json(self, path: str) -> dict[str, Any]:
        req = urllib_request.Request(f"{self.base_url}{path}", headers=self._headers(), method="GET")
        return self._request_with_retry(req)

    def post_json_with_budget(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
    ) -> dict[str, Any]:
        """``post_json`` with this call's own time and retry budget.

        Some endpoints are not "requests" in the transient-failure sense: an authoritative
        graph advance keeps executing server-side after the client gives up, so a retry
        multiplies the work instead of recovering from it.  Measured live on 2026-09-21:
        three advance call sites x up to four attempts each, every attempt a hung in-process
        advance, across a dozen engagements -- the server saturated itself repeating work the
        client had already abandoned.  A caller that knows its call is long uses this form.
        """

        body = json.dumps(payload).encode("utf-8")
        req = urllib_request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={**{"Content-Type": "application/json"}, **self._headers()},
            method="POST",
        )
        return self._request_with_retry(
            req, timeout_seconds=timeout_seconds, max_retries=max_retries
        )

    def _request_with_retry(
        self,
        req: urllib_request.Request,
        *,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
    ) -> dict[str, Any]:
        """Issue one HTTP request with exponential backoff + jitter (G50).

        Retryable conditions are transient server errors (HTTP 408/429/5xx)
        and transport-level failures (timeout, connection reset, DNS). Client
        errors such as 400/403/404/422 are never retried because retrying
        would only amplify the same invalid request.
        """

        timeout = self.timeout_seconds if timeout_seconds is None else float(timeout_seconds)
        retry_ceiling = self.max_retries if max_retries is None else max(0, int(max_retries))
        def _attempt() -> dict[str, Any]:
            try:
                response = cancellable_http_request(
                    method=req.get_method(),
                    url=req.full_url,
                    headers=dict(req.headers),
                    content=req.data,
                    timeout_seconds=timeout,
                    cancellation=self.cancellation,
                )
            except HTTPError as exc:
                if not _retryable_http_error(exc.code):
                    self._raise_with_body(exc, req.full_url)
                raise
            if response.status_code >= 400:
                body = response.content.decode("utf-8", errors="replace")[:800]
                reason = responses.get(response.status_code, "HTTP Error")
                if body:
                    reason = f"{reason}: {body}"
                raise HTTPError(
                    req.full_url,
                    response.status_code,
                    reason,
                    getattr(response, "headers", None),
                    None,
                )
            return json.loads(response.content.decode("utf-8"))

        retryer = Retrying(
            sleep=time.sleep,
            stop=stop_after_attempt(retry_ceiling + 1),
            retry=retry_if_exception(_retryable_request_exception),
            wait=_wait_for_http_retry(
                base=self.backoff_base_seconds,
                cap=self.backoff_max_seconds,
            ),
            reraise=True,
        )
        return retryer(_attempt)


@dataclass(frozen=True)
class StopRequestedCancellation:
    stop_requested: Callable[[], bool]

    @property
    def cancelled(self) -> bool:
        return bool(self.stop_requested())

    @property
    def reason(self) -> str:
        return "runner_stop_requested"


def _retryable_http_error(code: int) -> bool:
    return code in {408, 429} or 500 <= code <= 599

def _retryable_request_exception(exc: BaseException) -> bool:
    if isinstance(exc, CancellableHTTPCancelled):
        return False
    if isinstance(exc, HTTPError):
        return _retryable_http_error(exc.code)
    return isinstance(exc, (URLError, TimeoutError, ConnectionError, OSError, httpx.HTTPError))


def _retry_after_seconds(exc: BaseException | None) -> float | None:
    headers = getattr(exc, "headers", None) or getattr(exc, "hdrs", None)
    if headers is None or not hasattr(headers, "get"):
        return None
    raw = str(headers.get("Retry-After") or "").strip()
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass
    try:
        retry_at = parsedate_to_datetime(raw)
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=timezone.utc)
        return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _wait_for_http_retry(*, base: float, cap: float) -> Callable[[Any], float]:
    def _wait(state: Any) -> float:
        exc = state.outcome.exception() if state.outcome is not None else None
        retry_after = _retry_after_seconds(exc)
        if retry_after is not None:
            return min(retry_after, max(60.0, float(cap)))
        return _backoff_delay(int(state.attempt_number), base=base, cap=cap)

    return _wait


def _backoff_delay(
    attempt: int,
    *,
    base: float,
    cap: float,
    jitter_floor: float = 0.8,
    jitter_ceiling: float = 1.2,
) -> float:
    """Exponential delay with jitter: base * 2^(attempt-1), capped."""

    delay = min(cap, base * (2 ** max(0, attempt - 1)))
    factor = random.uniform(jitter_floor, jitter_ceiling)
    return round(delay * factor, 3)


def run_worker_pool_runner(
    config: WorkerPoolRunnerConfig,
    *,
    client: JsonHttpClient | None = None,
    sleeper: Any = time.sleep,
    stop_requested: Any = lambda: False,
) -> WorkerPoolRunnerSummary:
    if not config.engagement_id.strip():
        raise ValueError("engagement_id is required")
    if config.max_ticks < 0:
        raise ValueError("max_ticks must be >= 0; use 0 for continuous mode")
    if config.interval_seconds < 0:
        raise ValueError("interval_seconds must be >= 0")
    http = client or UrlLibJsonHttpClient(
        config.control_plane_url,
        cancellation=StopRequestedCancellation(stop_requested),
    )
    engagement = quote(config.engagement_id, safe="")
    tick_path = f"/engagements/{engagement}/agent-runtime/worker-pool:tick"
    status_path = f"/engagements/{engagement}/agent-runtime/worker-pool"
    heartbeat_path = f"/engagements/{engagement}/agent-runtime/worker-pool/runner-heartbeat"
    runner_id = config.runner_id.strip() or _default_runner_id()
    hostname = socket.gethostname()
    process_id = os.getpid()
    started_at = datetime.now(timezone.utc).isoformat()
    tick_count = 0
    executed_count = 0
    skipped_count = 0
    heartbeat_count = 0
    last_tick_id = ""
    last_skipped_reason = ""
    last_desired_state = ""
    last_loop_id = ""
    interrupted = False
    stop_reason = ""
    try:
        if config.heartbeat_enabled:
            _post_runner_heartbeat(
                http,
                heartbeat_path,
                config,
                runner_id=runner_id,
                hostname=hostname,
                process_id=process_id,
                started_at=started_at,
                status="starting",
                tick_count=tick_count,
                executed_count=executed_count,
                skipped_count=skipped_count,
                last_tick_id=last_tick_id,
                last_loop_id=last_loop_id,
                last_skipped_reason=last_skipped_reason,
                message="worker-pool runner starting",
            )
            heartbeat_count += 1
        while config.max_ticks == 0 or tick_count < config.max_ticks:
            if stop_requested():
                stop_reason = "stop_requested"
                break
            tick = http.post_json(
                tick_path,
                {
                    "actor_id": config.actor_id,
                    "force": config.force,
                    "reason": config.reason,
                },
            )
            tick_count += 1
            last_tick_id = str(tick.get("tick_id") or "")
            if bool(tick.get("executed")):
                executed_count += 1
                loop = tick.get("loop") if isinstance(tick.get("loop"), dict) else {}
                last_loop_id = str(loop.get("loop_id") or "")
            else:
                skipped_count += 1
                last_skipped_reason = str(tick.get("skipped_reason") or "")
                if config.stop_on_skipped:
                    status = tick.get("status") if isinstance(tick.get("status"), dict) else {}
                    last_desired_state = str(status.get("desired_state") or "")
                    stop_reason = last_skipped_reason or "tick_skipped"
                    break
            status = tick.get("status") if isinstance(tick.get("status"), dict) else {}
            last_desired_state = str(status.get("desired_state") or "")
            if config.heartbeat_enabled:
                _post_runner_heartbeat(
                    http,
                    heartbeat_path,
                    config,
                    runner_id=runner_id,
                    hostname=hostname,
                    process_id=process_id,
                    started_at=started_at,
                    status="running",
                    tick_count=tick_count,
                    executed_count=executed_count,
                    skipped_count=skipped_count,
                    last_tick_id=last_tick_id,
                    last_loop_id=last_loop_id,
                    last_skipped_reason=last_skipped_reason,
                    message="worker-pool runner tick completed",
                )
                heartbeat_count += 1
            if config.max_ticks != 0 and tick_count >= config.max_ticks:
                stop_reason = "max_ticks_reached"
                break
            if config.interval_seconds:
                sleeper(config.interval_seconds)
    except KeyboardInterrupt:
        interrupted = True
        stop_reason = "operator_interrupt"
        if config.heartbeat_enabled:
            _post_runner_heartbeat(
                http,
                heartbeat_path,
                config,
                runner_id=runner_id,
                hostname=hostname,
                process_id=process_id,
                started_at=started_at,
                status="stopping",
                tick_count=tick_count,
                executed_count=executed_count,
                skipped_count=skipped_count,
                last_tick_id=last_tick_id,
                last_loop_id=last_loop_id,
                last_skipped_reason=last_skipped_reason,
                message="worker-pool runner stopping after operator interrupt",
            )
            heartbeat_count += 1
    if not last_desired_state:
        status = http.get_json(status_path)
        last_desired_state = str(status.get("desired_state") or "")
    if not stop_reason:
        stop_reason = "max_ticks_reached" if config.max_ticks != 0 else "stop_requested"
    if config.heartbeat_enabled:
        _post_runner_heartbeat(
            http,
            heartbeat_path,
            config,
            runner_id=runner_id,
            hostname=hostname,
            process_id=process_id,
            started_at=started_at,
            status="stopped",
            tick_count=tick_count,
            executed_count=executed_count,
            skipped_count=skipped_count,
            last_tick_id=last_tick_id,
            last_loop_id=last_loop_id,
            last_skipped_reason=last_skipped_reason,
            message=f"worker-pool runner stopped: {stop_reason}",
        )
        heartbeat_count += 1
    return WorkerPoolRunnerSummary(
        engagement_id=config.engagement_id,
        control_plane_url=config.control_plane_url.rstrip("/"),
        runner_id=runner_id,
        tick_count=tick_count,
        executed_count=executed_count,
        skipped_count=skipped_count,
        heartbeat_count=heartbeat_count,
        interrupted=interrupted,
        stop_reason=stop_reason,
        last_tick_id=last_tick_id,
        last_skipped_reason=last_skipped_reason,
        last_desired_state=last_desired_state,
        last_loop_id=last_loop_id,
    )


def _default_runner_id() -> str:
    safe_host = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "-" for ch in socket.gethostname())
    return f"{safe_host}-{os.getpid()}"


def _post_runner_heartbeat(
    client: JsonHttpClient,
    path: str,
    config: WorkerPoolRunnerConfig,
    *,
    runner_id: str,
    hostname: str,
    process_id: int,
    started_at: str,
    status: str,
    tick_count: int,
    executed_count: int,
    skipped_count: int,
    last_tick_id: str,
    last_loop_id: str,
    last_skipped_reason: str,
    message: str,
) -> dict[str, Any]:
    return client.post_json(
        path,
        {
            "runner_id": runner_id,
            "actor_id": config.actor_id,
            "status": status,
            "hostname": hostname,
            "process_id": process_id,
            "started_at": started_at,
            "tick_count": tick_count,
            "executed_count": executed_count,
            "skipped_count": skipped_count,
            "last_tick_id": last_tick_id,
            "last_loop_id": last_loop_id,
            "last_skipped_reason": last_skipped_reason,
            "interval_seconds": config.interval_seconds,
            "max_ticks": config.max_ticks,
            "force": config.force,
            "version": "v2-alpha",
            "message": message,
        },
    )
