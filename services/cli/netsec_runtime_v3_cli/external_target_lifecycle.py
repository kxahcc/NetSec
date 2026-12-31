"""Declarative platform-owned lifecycle for external dynamic targets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agent.providers.providers import HttpAdapter
from agent.runtime import ScopeEnvelope
from netsec_runtime_v3_contracts import TaskSpec

from .headless_config import ExternalTargetHttpRequest, ExternalTargetLifecycleSpec


EXTERNAL_TARGET_HANDLE_SCHEMA_VERSION = "netsec.runtime_v3_external_target_handle/1"
EXTERNAL_TARGET_STATE_SCHEMA_VERSION = "netsec.runtime_v3_external_target_state/1"
EXTERNAL_TARGET_WORKSPACE_SCHEMA_VERSION = (
    "netsec.runtime_v3_workspace_target_state/1"
)
_ENV_PLACEHOLDER = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
_VALUE_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


class ExternalTargetLifecycleError(RuntimeError):
    """The platform could not prove a safe external target transition."""


@dataclass(frozen=True)
class ExternalTargetMaterialization:
    task: TaskSpec
    handle: dict[str, Any]
    provisioned: bool
    generation: int
    endpoints: tuple[str, ...]


@dataclass(frozen=True)
class _ReconcileResult:
    state: str
    endpoints: tuple[str, ...] = ()
    http_status: int = 0
    reason: str = ""


def _lookup_path(value: Any, path: str) -> Any:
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


def _render_value(value: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            key = match.group(1)
            if key not in replacements:
                raise ExternalTargetLifecycleError(
                    f"unknown external target template placeholder: {key}"
                )
            return replacements[key]

        return _VALUE_PLACEHOLDER.sub(replace, value)
    if isinstance(value, Mapping):
        return {
            str(key): _render_value(item, replacements)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_render_value(item, replacements) for item in value]
    return value


def _resolve_env(value: Any, secrets: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            resolved = secrets.get(name) or os.environ.get(name)
            if not resolved:
                raise ExternalTargetLifecycleError(
                    f"required external target environment variable is missing: {name}"
                )
            return resolved

        return _ENV_PLACEHOLDER.sub(replace, value)
    if isinstance(value, Mapping):
        return {
            str(key): _resolve_env(item, secrets)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_resolve_env(item, secrets) for item in value]
    return value


def _with_query(url: str, query: Mapping[str, Any]) -> str:
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    pairs.extend((str(key), str(value)) for key, value in query.items())
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), ""))


def _decode_json(response_body: bytes) -> Any:
    try:
        return json.loads(response_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExternalTargetLifecycleError(
            "external target response is not JSON"
        ) from exc


def _normalized_tokens(values: Sequence[str]) -> set[str]:
    return {str(value).strip().casefold() for value in values if str(value).strip()}


def _valid_endpoints(value: Any, *, max_endpoints: int) -> tuple[str, ...]:
    if value is None:
        return ()
    raw_items = value if isinstance(value, (list, tuple)) else (value,)
    if len(raw_items) > max_endpoints:
        raise ExternalTargetLifecycleError("external target returned too many endpoints")
    endpoints: list[str] = []
    for item in raw_items:
        text = str(item or "").strip()
        if not text:
            continue
        if len(text) > 500 or any(character.isspace() for character in text):
            raise ExternalTargetLifecycleError(
                "external target returned an invalid endpoint"
            )
        if text not in endpoints:
            endpoints.append(text)
    return tuple(endpoints)


def _atomic_json_write(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


class ExternalHttpTargetManager:
    """Reconcile, start, stop and reset one externally managed target."""

    def __init__(
        self,
        spec: ExternalTargetLifecycleSpec,
        *,
        secrets: Mapping[str, str] | None = None,
        transport: Any | None = None,
        sleeper: Callable[[float], None] = time.sleep,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.spec = spec
        self.secrets = dict(secrets or {})
        self.http = HttpAdapter(transport=transport)
        self._sleep = sleeper
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    @property
    def supports_reset(self) -> bool:
        return self.spec.reset is not None

    def probe_health(
        self,
        *,
        run_id: str,
        task: TaskSpec,
        state_path: Path,
    ) -> dict[str, Any]:
        """Reconcile a bound target against the platform before target actions."""

        target_key = str(
            task.metadata.get(self.spec.target_key_field) or ""
        ).strip()
        if not target_key:
            return {
                "healthy": False,
                "reason": "external target key is missing",
                "remote_state": "unknown",
                "endpoint_matches": False,
            }
        try:
            control_scope, control_sha = self._control_context(run_id, target_key)
            previous = self._load_state(
                Path(state_path),
                run_id=run_id,
                target_key=target_key,
                control_sha=control_sha,
            )
        except (OSError, ExternalTargetLifecycleError) as exc:
            return {
                "healthy": False,
                "reason": f"external target state unavailable: {exc}",
                "remote_state": "unknown",
                "endpoint_matches": False,
            }
        if previous is None:
            return {
                "healthy": False,
                "reason": "external target state file is missing",
                "remote_state": "unknown",
                "endpoint_matches": False,
            }
        expected_state = str(previous.get("state") or "unknown")
        expected_generation = self._generation(previous)
        try:
            expected_endpoints = _valid_endpoints(
                previous.get("endpoints") or (),
                max_endpoints=self.spec.max_endpoints,
            )
        except ExternalTargetLifecycleError as exc:
            return {
                "healthy": False,
                "reason": str(exc),
                "remote_state": "unknown",
                "endpoint_matches": False,
                "expected_generation": expected_generation,
            }
        if expected_state != "ready":
            return {
                "healthy": False,
                "reason": f"bound target is not ready locally: {expected_state}",
                "remote_state": "unknown",
                "endpoint_matches": False,
                "expected_generation": expected_generation,
            }
        reconciled = _ReconcileResult(state="unknown", reason="status not queried")
        attempts = max(1, int(self.spec.retry.max_attempts))
        for attempt in range(attempts):
            reconciled = self._reconcile_once(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            if reconciled.state != "unknown":
                break
            if attempt + 1 < attempts and self.spec.retry.backoff_seconds > 0:
                self._sleep(float(self.spec.retry.backoff_seconds))
        if reconciled.state == "ready":
            matches = tuple(reconciled.endpoints) == expected_endpoints
            return {
                "healthy": matches,
                "reason": (
                    "verified_ready"
                    if matches
                    else "platform endpoint drifted from the bound generation"
                ),
                "remote_state": reconciled.state,
                "endpoint_matches": matches,
                "expected_generation": expected_generation,
            }
        reason = {
            "inactive": "platform reports the bound target inactive",
            "missing": "platform no longer reports the bound target",
            "pending": "platform reports the bound target pending",
        }.get(reconciled.state, reconciled.reason or "platform state unknown")
        return {
            "healthy": False,
            "reason": reason,
            "remote_state": reconciled.state,
            "endpoint_matches": False,
            "expected_generation": expected_generation,
        }

    def materialize(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        workspace: Path,
        state_path: Path,
        target_scope_targets: Sequence[str],
        allow_reprovision: bool = False,
        minimum_generation: int = 0,
    ) -> ExternalTargetMaterialization:
        target_key = str(task.metadata.get(self.spec.target_key_field) or "").strip()
        if not target_key:
            raise ExternalTargetLifecycleError(
                "external target requires task metadata field "
                + self.spec.target_key_field
            )
        control_scope, control_sha = self._control_context(run_id, target_key)
        target_scope = self._target_scope(task, target_scope_targets)
        previous = self._load_state(
            state_path,
            run_id=run_id,
            target_key=target_key,
            control_sha=control_sha,
        )
        if minimum_generation < 0:
            raise ExternalTargetLifecycleError(
                "external target minimum generation must not be negative"
            )
        if previous is None:
            if minimum_generation > 0:
                if not allow_reprovision:
                    raise ExternalTargetLifecycleError(
                        "external target state is missing for a resumed Run "
                        "without verified disposal"
                    )
                reconciled = self._reconcile_once(
                    target_key,
                    run_id=run_id,
                    control_scope=control_scope,
                )
                if reconciled.state not in {"inactive", "missing"}:
                    raise ExternalTargetLifecycleError(
                        "external target state is missing but the platform "
                        f"reports {reconciled.state}; refusing to start a new generation"
                    )
                generation = minimum_generation + 1
            else:
                generation = 1
            endpoints = self._start_and_wait(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            provisioned = True
        else:
            if self._generation(previous) < minimum_generation:
                raise ExternalTargetLifecycleError(
                    "external target state generation is older than the "
                    "persisted Run target generation"
                )
            generation, endpoints, provisioned = self._resume_or_reuse(
                previous,
                target_key=target_key,
                run_id=run_id,
                control_scope=control_scope,
                allow_reprovision=allow_reprovision,
            )
        self._validate_endpoints(endpoints, target_scope)
        handle = self._handle(
            task=task,
            run_id=run_id,
            target_key=target_key,
            control_sha=control_sha,
            generation=generation,
            endpoints=endpoints,
        )
        self._write_state_files(
            state_path=state_path,
            workspace=workspace,
            run_id=run_id,
            target_key=target_key,
            control_sha=control_sha,
            generation=generation,
            state="ready",
            endpoints=endpoints,
            cleanup_verified=False,
        )
        return ExternalTargetMaterialization(
            task=task,
            handle=handle,
            provisioned=provisioned,
            generation=generation,
            endpoints=endpoints,
        )

    def dispose(
        self,
        *,
        run_id: str,
        target_key: str,
        state_path: Path,
        workspace: Path,
    ) -> dict[str, Any]:
        raw_state = self._read_state_file(state_path)
        if raw_state is None:
            return self._proof(
                run_id=run_id,
                target_key=target_key,
                generation=1,
                cleanup_verified=False,
                stop_confirmed=False,
                reconcile_state="state_missing",
                errors=["external target state is missing; disposal cannot be verified"],
            )
        control_scope, control_sha = self._control_context(run_id, target_key)
        previous = self._load_state(
            state_path,
            run_id=run_id,
            target_key=target_key,
            control_sha=control_sha,
        )
        assert previous is not None
        generation = self._generation(previous)
        if previous.get("state") == "stopped" and previous.get("cleanup_verified") is True:
            reconciled = self._reconcile_once(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            if reconciled.state == "inactive":
                self._clear_workspace_endpoints(
                    workspace, state="stopped", generation=generation
                )
                return self._proof(
                    run_id=run_id,
                    target_key=target_key,
                    generation=generation,
                    cleanup_verified=True,
                    stop_confirmed=True,
                    reconcile_state="stopped",
                    errors=[],
                )
        verified, stop_confirmed, reconcile_state, errors = self._stop_and_confirm(
            target_key,
            run_id=run_id,
            control_scope=control_scope,
        )
        self._write_state_files(
            state_path=state_path,
            workspace=workspace,
            run_id=run_id,
            target_key=target_key,
            control_sha=control_sha,
            generation=generation,
            state="stopped" if verified else "unknown",
            endpoints=() if verified else tuple(previous.get("endpoints") or ()),
            cleanup_verified=verified,
        )
        return self._proof(
            run_id=run_id,
            target_key=target_key,
            generation=generation,
            cleanup_verified=verified,
            stop_confirmed=stop_confirmed,
            reconcile_state=reconcile_state,
            errors=errors,
        )

    def reset(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        workspace: Path,
        state_path: Path,
        target_scope_targets: Sequence[str],
    ) -> ExternalTargetMaterialization:
        target_key = str(task.metadata.get(self.spec.target_key_field) or "").strip()
        if not target_key:
            raise ExternalTargetLifecycleError(
                "external target reset requires a target key"
            )
        if self.spec.reset is None:
            raise ExternalTargetLifecycleError(
                "external target lifecycle does not declare a reset contract"
            )
        errors: list[str] = []
        for attempt in range(1, self.spec.reset.max_attempts + 1):
            disposed = self.dispose(
                run_id=run_id,
                target_key=target_key,
                state_path=state_path,
                workspace=workspace,
            )
            if disposed.get("cleanup_verified") is not True:
                raise ExternalTargetLifecycleError(
                    "external target reset blocked: disposal is unverified"
                )
            try:
                return self.materialize(
                    task=task,
                    run_id=run_id,
                    workspace=workspace,
                    state_path=state_path,
                    target_scope_targets=target_scope_targets,
                    allow_reprovision=True,
                )
            except ExternalTargetLifecycleError as exc:
                errors.append(f"reset attempt {attempt}: {exc}")
                if attempt >= self.spec.reset.max_attempts:
                    raise ExternalTargetLifecycleError(
                        "external target reset failed after bounded attempts: "
                        + "; ".join(errors[-3:])
                    ) from exc
                self._sleep(self.spec.retry.backoff_seconds)
        raise AssertionError("bounded external target reset loop must terminate")

    def _resume_or_reuse(
        self,
        previous: Mapping[str, Any],
        *,
        target_key: str,
        run_id: str,
        control_scope: ScopeEnvelope,
        allow_reprovision: bool,
    ) -> tuple[int, tuple[str, ...], bool]:
        generation = self._generation(previous)
        state_value = str(previous.get("state") or "unknown")
        previous_endpoints = _valid_endpoints(
            previous.get("endpoints"),
            max_endpoints=self.spec.max_endpoints,
        )
        reconciled = self._reconcile_once(
            target_key,
            run_id=run_id,
            control_scope=control_scope,
        )
        if reconciled.state == "pending":
            reconciled = self._wait_for_ready(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
                initial_endpoints=(),
            )
        if reconciled.state == "ready" and reconciled.endpoints:
            if state_value == "ready" and reconciled.endpoints == previous_endpoints:
                return generation, reconciled.endpoints, False
            raise ExternalTargetLifecycleError(
                "external target changed unexpectedly while resuming the same Run"
            )
        if reconciled.state in {"inactive", "missing"}:
            if allow_reprovision:
                endpoints = self._start_and_wait(
                    target_key,
                    run_id=run_id,
                    control_scope=control_scope,
                )
                return generation + 1, endpoints, True
            raise ExternalTargetLifecycleError(
                "resumed external target is not ready and no verified disposal exists"
            )
        raise ExternalTargetLifecycleError(
            "external target lifecycle is unknown; refusing to bind a new endpoint"
        )

    def _start_and_wait(
        self,
        target_key: str,
        *,
        run_id: str,
        control_scope: ScopeEnvelope,
    ) -> tuple[str, ...]:
        errors: list[str] = []
        for attempt in range(1, self.spec.retry.max_attempts + 1):
            response, transport_error = self._send(
                self.spec.start.request,
                target_key=target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            fallback_endpoints: tuple[str, ...] = ()
            start_accepted = False
            retryable_failure = False
            if (
                response is not None
                and response.status in self.spec.start.request.accepted_http_statuses
            ):
                start_accepted = True
                decoded = _decode_json(response.body)
                fallback_endpoints = _valid_endpoints(
                    _lookup_path(decoded, self.spec.start.response_endpoint_path),
                    max_endpoints=self.spec.max_endpoints,
                )
            elif (
                response is not None
                and response.status not in self.spec.retry.retryable_http_statuses
            ):
                raise ExternalTargetLifecycleError(
                    f"external target start returned HTTP {response.status}"
                )
            elif transport_error is not None:
                errors.append(f"start attempt {attempt}: {transport_error}")
                retryable_failure = True
            else:
                errors.append(f"start attempt {attempt}: HTTP {response.status}")
                retryable_failure = True
            if start_accepted:
                try:
                    ready = self._wait_for_ready(
                        target_key,
                        run_id=run_id,
                        control_scope=control_scope,
                        initial_endpoints=fallback_endpoints,
                    )
                except ExternalTargetLifecycleError as exc:
                    errors.append(f"start attempt {attempt}: {exc}")
                    if (
                        not self.spec.start.idempotent
                        or attempt >= self.spec.retry.max_attempts
                    ):
                        raise
                    self._sleep(self.spec.retry.backoff_seconds)
                    continue
                if ready.state == "ready":
                    return ready.endpoints
            reconciled = self._reconcile_once(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            if reconciled.state in {"ready", "pending"}:
                ready = self._wait_for_ready(
                    target_key,
                    run_id=run_id,
                    control_scope=control_scope,
                    initial_endpoints=fallback_endpoints,
                )
                if ready.state == "ready":
                    return ready.endpoints
            can_retry = (
                attempt < self.spec.retry.max_attempts
                and retryable_failure
                and (
                    self.spec.start.idempotent
                    or reconciled.state == "inactive"
                )
            )
            if can_retry:
                self._sleep(self.spec.retry.backoff_seconds)
                continue
            detail = (
                errors[-1]
                if errors
                else reconciled.reason or reconciled.state
            )
            raise ExternalTargetLifecycleError(
                "external target did not reach verified ready state: " + detail
            )
        raise ExternalTargetLifecycleError(
            "external target did not become ready after bounded start/reconcile: "
            + "; ".join(errors[-3:])
        )

    def _wait_for_ready(
        self,
        target_key: str,
        *,
        run_id: str,
        control_scope: ScopeEnvelope,
        initial_endpoints: tuple[str, ...],
    ) -> _ReconcileResult:
        deadline = time.monotonic() + self.spec.ready_timeout_seconds
        while True:
            reconciled = self._reconcile_once(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            if reconciled.state == "ready":
                endpoints = reconciled.endpoints or initial_endpoints
                if not endpoints:
                    raise ExternalTargetLifecycleError(
                        "external target reported ready without endpoints"
                    )
                return _ReconcileResult(
                    state="ready",
                    endpoints=endpoints,
                    http_status=reconciled.http_status,
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ExternalTargetLifecycleError(
                    f"external target did not become ready: {reconciled.state}"
                )
            self._sleep(
                min(max(0.0, self.spec.poll_interval_seconds), remaining)
            )

    def _stop_and_confirm(
        self,
        target_key: str,
        *,
        run_id: str,
        control_scope: ScopeEnvelope,
    ) -> tuple[bool, bool, str, list[str]]:
        errors: list[str] = []
        stop_confirmed = False
        for attempt in range(1, self.spec.retry.max_attempts + 1):
            response, transport_error = self._send(
                self.spec.stop.request,
                target_key=target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            request_retryable = False
            if (
                response is not None
                and response.status in self.spec.stop.request.accepted_http_statuses
            ):
                decoded = _decode_json(response.body)
                closed_value = _lookup_path(decoded, self.spec.stop.closed_path)
                stop_confirmed = stop_confirmed or (
                    str(closed_value).strip().casefold()
                    in _normalized_tokens(self.spec.stop.closed_values)
                )
                request_retryable = True
            elif (
                response is not None
                and response.status not in self.spec.retry.retryable_http_statuses
            ):
                errors.append(f"stop attempt {attempt}: HTTP {response.status}")
            elif transport_error is not None:
                errors.append(f"stop attempt {attempt}: {transport_error}")
                request_retryable = True
            else:
                errors.append(f"stop attempt {attempt}: HTTP {response.status}")
                request_retryable = True
            reconciled = self._reconcile_once(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            if reconciled.state == "inactive":
                return True, stop_confirmed, "inactive", errors
            if reconciled.state == "pending" and self._wait_for_stopped(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            ):
                return True, stop_confirmed, "inactive", errors
            if (
                request_retryable
                and self.spec.stop.idempotent
                and attempt < self.spec.retry.max_attempts
            ):
                self._sleep(self.spec.retry.backoff_seconds)
                continue
            break
        return False, stop_confirmed, "unknown", errors

    def _wait_for_stopped(
        self,
        target_key: str,
        *,
        run_id: str,
        control_scope: ScopeEnvelope,
    ) -> bool:
        deadline = time.monotonic() + self.spec.ready_timeout_seconds
        while True:
            reconciled = self._reconcile_once(
                target_key,
                run_id=run_id,
                control_scope=control_scope,
            )
            if reconciled.state == "inactive":
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._sleep(
                min(max(0.0, self.spec.poll_interval_seconds), remaining)
            )

    def _reconcile_once(
        self,
        target_key: str,
        *,
        run_id: str,
        control_scope: ScopeEnvelope,
    ) -> _ReconcileResult:
        response, transport_error = self._send(
            self.spec.status.request,
            target_key=target_key,
            run_id=run_id,
            control_scope=control_scope,
        )
        if transport_error is not None or response is None:
            return _ReconcileResult(
                state="unknown",
                reason=transport_error or "status request unavailable",
            )
        if response.status not in self.spec.status.request.accepted_http_statuses:
            return _ReconcileResult(
                state="unknown",
                http_status=response.status,
                reason=f"status HTTP {response.status}",
            )
        try:
            decoded = _decode_json(response.body)
        except ExternalTargetLifecycleError as exc:
            return _ReconcileResult(
                state="unknown",
                http_status=response.status,
                reason=str(exc),
            )
        items = (
            _lookup_path(decoded, self.spec.status.items_path)
            if self.spec.status.items_path
            else decoded
        )
        if not isinstance(items, list):
            return _ReconcileResult(
                state="unknown",
                http_status=response.status,
                reason="external target status did not return an array",
            )
        if len(items) > self.spec.max_list_items:
            return _ReconcileResult(
                state="unknown",
                http_status=response.status,
                reason="external target status list exceeded the bound",
            )
        matches: list[Mapping[str, Any]] = []
        for item in items:
            if not isinstance(item, Mapping):
                continue
            if (
                str(_lookup_path(item, self.spec.status.key_path) or "").strip()
                == target_key
            ):
                matches.append(item)
        if len(matches) > 1:
            return _ReconcileResult(
                state="unknown",
                http_status=response.status,
                reason="external target status returned duplicate entries for the target key",
            )
        if not matches:
            return _ReconcileResult(state="missing", http_status=response.status)
        matched = matches[0]
        endpoints = _valid_endpoints(
            _lookup_path(matched, self.spec.status.endpoint_path),
            max_endpoints=self.spec.max_endpoints,
        )
        raw_state = str(
            _lookup_path(matched, self.spec.status.state_path) or ""
        ).strip().casefold()
        if raw_state in _normalized_tokens(self.spec.status.ready_values):
            if not endpoints:
                return _ReconcileResult(
                    state="unknown",
                    http_status=response.status,
                    reason="external target reported ready without endpoints",
                )
            return _ReconcileResult(
                state="ready",
                endpoints=endpoints,
                http_status=response.status,
            )
        if raw_state in _normalized_tokens(self.spec.status.pending_values):
            return _ReconcileResult(state="pending", http_status=response.status)
        if raw_state in _normalized_tokens(self.spec.status.inactive_values):
            return _ReconcileResult(state="inactive", http_status=response.status)
        return _ReconcileResult(
            state="unknown",
            http_status=response.status,
            reason=f"external target reported unknown state: {raw_state or '<empty>'}",
        )

    def _send(
        self,
        request_spec: ExternalTargetHttpRequest,
        *,
        target_key: str,
        run_id: str,
        control_scope: ScopeEnvelope,
    ) -> tuple[Any | None, str | None]:
        replacements = {"target_key": target_key, "run_id": run_id}
        rendered = _render_value(request_spec.model_dump(mode="json"), replacements)
        resolved = _resolve_env(rendered, self.secrets)
        url = _with_query(str(resolved["url"]), resolved.get("query") or {})
        if not control_scope.authorize(url).allowed:
            raise ExternalTargetLifecycleError(
                "external target control URL is outside its declared scope"
            )
        headers = {
            str(key): str(value)
            for key, value in dict(resolved.get("headers") or {}).items()
        }
        body_payload = resolved.get("body") or {}
        body = (
            json.dumps(body_payload, ensure_ascii=False).encode("utf-8")
            if body_payload
            else None
        )
        if body is not None and not any(
            key.casefold() == "content-type" for key in headers
        ):
            headers["Content-Type"] = "application/json"
        try:
            response = self.http.request(
                str(resolved.get("method") or request_spec.method),
                url,
                headers=headers,
                body=body,
                timeout=float(
                    resolved.get("timeout_seconds") or request_spec.timeout_seconds
                ),
            )
            return response, None
        except Exception as exc:  # noqa: BLE001 - transport failure is reconciled
            return (
                None,
                f"{type(exc).__name__}: external target transport request failed",
            )

    def _control_context(
        self,
        run_id: str,
        target_key: str,
    ) -> tuple[ScopeEnvelope, str]:
        resolved_scope = tuple(
            str(_resolve_env(item, self.secrets))
            for item in self.spec.control_scope
        )
        scope = ScopeEnvelope(resolved_scope)
        digest = hashlib.sha256(
            json.dumps(
                {
                    "spec": self.spec.model_dump(mode="json"),
                    "control_scope": list(resolved_scope),
                    "run_id": run_id,
                    "target_key": target_key,
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return scope, digest

    def _target_scope(self, task: TaskSpec, configured_targets: Sequence[str]) -> ScopeEnvelope:
        targets = (
            self.spec.target_scope_targets
            or tuple(configured_targets)
            or tuple(
                str(item)
                for item in task.metadata.get("scope_targets", ())
                if str(item).strip()
            )
            or ((task.target,) if task.target.strip() else ())
        )
        if not targets:
            raise ExternalTargetLifecycleError(
                "external target lifecycle requires an authorized target scope"
            )
        return ScopeEnvelope(tuple(targets))

    def _validate_endpoints(
        self,
        endpoints: Sequence[str],
        target_scope: ScopeEnvelope,
    ) -> None:
        if not endpoints:
            raise ExternalTargetLifecycleError("external target returned no endpoints")
        for endpoint in endpoints:
            if not target_scope.authorize(endpoint).allowed:
                raise ExternalTargetLifecycleError(
                    "external target endpoint is outside the authorized target scope"
                )

    def _handle(
        self,
        *,
        task: TaskSpec,
        run_id: str,
        target_key: str,
        control_sha: str,
        generation: int,
        endpoints: Sequence[str],
    ) -> dict[str, Any]:
        return {
            "schema_version": EXTERNAL_TARGET_HANDLE_SCHEMA_VERSION,
            "lifecycle": "external_managed",
            "owner": "platform",
            "run_id": run_id,
            "adapter_id": task.adapter_id,
            "target_key": target_key,
            "control_sha256": control_sha,
            "generation": generation,
            "target": endpoints[0],
            "endpoints": list(endpoints),
            "ready_verified": True,
            "at": self._clock().isoformat(),
        }

    def _proof(
        self,
        *,
        run_id: str,
        target_key: str,
        generation: int,
        cleanup_verified: bool,
        stop_confirmed: bool,
        reconcile_state: str,
        errors: Sequence[str],
    ) -> dict[str, Any]:
        return {
            "schema_version": "netsec.runtime_v3_target_lifecycle_proof/1",
            "lifecycle": "external_managed",
            "owner": "platform",
            "run_id": run_id,
            "target_key": target_key,
            "generation": generation,
            "endpoints_invalidated": cleanup_verified,
            "stop_confirmed": stop_confirmed,
            "reconcile_state": reconcile_state,
            "cleanup_verified": cleanup_verified,
            "errors": list(errors)[-4:],
            "summary": (
                "platform stopped external target and reconciled it as inactive"
                if cleanup_verified
                else "platform could not verify external target disposal"
            ),
            "at": self._clock().isoformat(),
        }

    @staticmethod
    def _generation(state: Mapping[str, Any]) -> int:
        try:
            generation = int(state.get("generation") or 0)
        except (TypeError, ValueError) as exc:
            raise ExternalTargetLifecycleError(
                "external target state has invalid generation"
            ) from exc
        if generation < 1:
            raise ExternalTargetLifecycleError(
                "external target state has invalid generation"
            )
        return generation

    def _load_state(
        self,
        path: Path,
        *,
        run_id: str,
        target_key: str,
        control_sha: str,
    ) -> dict[str, Any] | None:
        state = self._read_state_file(path)
        if state is None:
            return None
        if (
            state.get("schema_version") != EXTERNAL_TARGET_STATE_SCHEMA_VERSION
            or state.get("lifecycle") != "external_managed"
            or state.get("owner") != "platform"
            or state.get("run_id") != run_id
            or state.get("target_key") != target_key
            or state.get("control_sha256") != control_sha
        ):
            raise ExternalTargetLifecycleError(
                "external target state does not match the frozen Run lifecycle contract"
            )
        self._generation(state)
        if state.get("endpoints") is not None:
            _valid_endpoints(
                state.get("endpoints"),
                max_endpoints=self.spec.max_endpoints,
            )
        return state

    @staticmethod
    def _read_state_file(path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ExternalTargetLifecycleError(
                "external target state file is unreadable"
            ) from exc
        if not isinstance(payload, dict):
            raise ExternalTargetLifecycleError("external target state file is invalid")
        return payload

    def _write_state_files(
        self,
        *,
        state_path: Path,
        workspace: Path,
        run_id: str,
        target_key: str,
        control_sha: str,
        generation: int,
        state: str,
        endpoints: Sequence[str],
        cleanup_verified: bool,
    ) -> None:
        timestamp = self._clock().isoformat()
        _atomic_json_write(
            state_path,
            {
                "schema_version": EXTERNAL_TARGET_STATE_SCHEMA_VERSION,
                "lifecycle": "external_managed",
                "owner": "platform",
                "run_id": run_id,
                "target_key": target_key,
                "control_sha256": control_sha,
                "generation": generation,
                "state": state,
                "endpoints": list(endpoints),
                "cleanup_verified": cleanup_verified,
                "updated_at": timestamp,
            },
        )
        _atomic_json_write(
            workspace / "target-state.json",
            {
                "schema_version": EXTERNAL_TARGET_WORKSPACE_SCHEMA_VERSION,
                "lifecycle": "external_managed",
                "generation": generation,
                "state": state,
                "endpoints": list(endpoints) if state == "ready" else [],
                "updated_at": timestamp,
            },
        )

    def _clear_workspace_endpoints(
        self,
        workspace: Path,
        *,
        state: str,
        generation: int,
    ) -> None:
        _atomic_json_write(
            workspace / "target-state.json",
            {
                "schema_version": EXTERNAL_TARGET_WORKSPACE_SCHEMA_VERSION,
                "lifecycle": "external_managed",
                "generation": generation,
                "state": state,
                "endpoints": [],
                "updated_at": self._clock().isoformat(),
            },
        )


__all__ = [
    "EXTERNAL_TARGET_HANDLE_SCHEMA_VERSION",
    "EXTERNAL_TARGET_STATE_SCHEMA_VERSION",
    "EXTERNAL_TARGET_WORKSPACE_SCHEMA_VERSION",
    "ExternalHttpTargetManager",
    "ExternalTargetLifecycleError",
    "ExternalTargetMaterialization",
]
