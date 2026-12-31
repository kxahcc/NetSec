"""Platform-owned, bounded benchmark hint capability."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    AgentAction,
    CapabilityDescriptor,
    CapabilityProviderKind,
    EffectClass,
    Observation,
    RunEventType,
    TaskSpec,
)

from .benchmark_catalog import (
    HttpRetryPolicy,
    request_with_retries,
    resolve_environment_placeholders,
)
from .headless_config import BenchmarkHintSpec


BENCHMARK_HINT_CAPABILITY_ID = "benchmark.hint"
_CHALLENGE_PLACEHOLDER = re.compile(r"\{\{\s*challenge_id\s*\}\}")


BENCHMARK_HINT_CAPABILITY = CapabilityDescriptor(
    capability_id=BENCHMARK_HINT_CAPABILITY_ID,
    domains=("benchmark", "platform"),
    description=(
        "Request one bounded hint from the benchmark platform for the current "
        "challenge. The platform resolves control credentials internally and "
        "never exposes them to the model. Hints may reduce the challenge score; "
        "use only when genuinely blocked."
    ),
    input_schema={
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    },
    output_kinds=("benchmark_hint",),
    effect_class=EffectClass.READ_ONLY,
    requires_scope=False,
    scope_type="none",
    provider_chain=(CapabilityProviderKind.PLATFORM_API,),
    risk="low",
    timeout_seconds=60,
    cost_class="free",
    metadata={"platform_owned": True, "bounded_hint": True},
)


def _render_challenge_id(value: Any, challenge_id: str) -> Any:
    if isinstance(value, str):
        return _CHALLENGE_PLACEHOLDER.sub(challenge_id, value)
    if isinstance(value, Mapping):
        return {
            str(key): _render_challenge_id(item, challenge_id)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_render_challenge_id(item, challenge_id) for item in value]
    if isinstance(value, tuple):
        return tuple(_render_challenge_id(item, challenge_id) for item in value)
    return value


class BenchmarkHintError(RuntimeError):
    """Structured hint endpoint failure with retry/authority semantics."""

    def __init__(
        self,
        message: str,
        *,
        http_status: int = 0,
        retryable: bool = True,
    ) -> None:
        super().__init__(message)
        self.http_status = int(http_status or 0)
        self.retryable = bool(retryable)


def _lookup_path_with_presence(value: Any, path: str) -> tuple[bool, Any]:
    current = value
    for part in (item for item in str(path or "").split(".") if item):
        if isinstance(current, Mapping):
            if part not in current:
                return False, None
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            if index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


class BenchmarkHintClient:
    """Resolve one challenge hint through an operator-declared endpoint."""

    def __init__(
        self,
        spec: BenchmarkHintSpec,
        *,
        secrets: Mapping[str, str] | None = None,
        transport: Any | None = None,
    ) -> None:
        self.spec = spec
        self.secrets = dict(secrets or {})
        self.transport = transport

    def request_hint(
        self,
        challenge_id: str,
    ) -> tuple[str, int, int]:
        request = self.spec.request
        try:
            resolved_url = str(
                resolve_environment_placeholders(
                    request.url,
                    environment=self.secrets,
                )
            )
            headers = {
                str(key): str(value)
                for key, value in resolve_environment_placeholders(
                    dict(request.headers),
                    environment=self.secrets,
                ).items()
            }
            query = _render_challenge_id(
                resolve_environment_placeholders(
                    dict(request.query),
                    environment=self.secrets,
                ),
                challenge_id,
            )
            body = _render_challenge_id(
                resolve_environment_placeholders(
                    dict(request.body),
                    environment=self.secrets,
                ),
                challenge_id,
            )
        except Exception as exc:  # noqa: BLE001 - missing operator config
            raise BenchmarkHintError(
                f"benchmark hint configuration is invalid: {exc}",
                retryable=False,
            ) from exc
        response, attempts = request_with_retries(
            request.method,
            resolved_url,
            headers=headers,
            query=query,
            json_body=body or None,
            retry=HttpRetryPolicy(
                max_attempts=self.spec.max_attempts,
                timeout_seconds=request.timeout_seconds,
                backoff_seconds=self.spec.backoff_seconds,
            ),
            transport=self.transport,
            environment=self.secrets,
        )
        if int(response.status) not in {
            int(code) for code in request.accepted_http_statuses
        }:
            status = int(response.status)
            raise BenchmarkHintError(
                f"benchmark hint endpoint returned HTTP {status}",
                http_status=status,
                retryable=status in {408, 425, 429, 500, 502, 503, 504},
            )
        if self.spec.response_text_path:
            try:
                decoded = json.loads(response.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BenchmarkHintError(
                    "benchmark hint response is not JSON",
                    http_status=int(response.status),
                    retryable=False,
                ) from exc
            present, value = _lookup_path_with_presence(
                decoded,
                self.spec.response_text_path,
            )
            if not present:
                raise BenchmarkHintError(
                    "benchmark hint response is missing the configured field",
                    http_status=int(response.status),
                    retryable=False,
                )
            if value is None:
                return "", int(response.status), attempts
            text = (
                value
                if isinstance(value, str)
                else json.dumps(value, ensure_ascii=False, sort_keys=True)
            )
        else:
            text = response.body.decode("utf-8", errors="replace")
        return text[:4000], int(response.status), attempts


class BenchmarkHintToolAdapter:
    """Expose benchmark.hint to the model while delegating all other tools."""

    def __init__(
        self,
        tools: Any,
        *,
        spec: BenchmarkHintSpec,
        secrets: Mapping[str, str] | None = None,
        transport: Any | None = None,
        event_store: Any,
        run_id: str,
        task: TaskSpec,
        base_capabilities: tuple[CapabilityDescriptor, ...] = (),
    ) -> None:
        self._tools = tools
        self._spec = spec
        self._client = BenchmarkHintClient(
            spec,
            secrets=secrets,
            transport=transport,
        )
        self._event_store = event_store
        self._run_id = run_id
        self._task = task
        self._base_capabilities = tuple(base_capabilities)
        self._issued = 0

    def __getattr__(self, name: str) -> Any:
        return getattr(self._tools, name)

    def capabilities_for_task(
        self,
        task: TaskSpec,
    ) -> tuple[CapabilityDescriptor, ...]:
        source = getattr(self._tools, "capabilities_for_task", None)
        capabilities = (
            tuple(source(task))
            if callable(source)
            else self._base_capabilities
        )
        if any(
            item.capability_id == BENCHMARK_HINT_CAPABILITY_ID
            for item in capabilities
        ):
            return capabilities
        return (*capabilities, BENCHMARK_HINT_CAPABILITY)

    def _recorded_started(self) -> int:
        try:
            events = self._event_store.events(self._run_id)
        except Exception:  # noqa: BLE001 - event store may be absent in tests
            return 0
        return sum(
            1
            for event in events
            if event.event_type is RunEventType.TOOL_STARTED
            and str(event.payload.get("capability_id") or "")
            == BENCHMARK_HINT_CAPABILITY_ID
        )

    def _used_before_current_call(self) -> int:
        recorded = self._recorded_started()
        from_events = max(0, recorded - 1) if recorded else 0
        return max(from_events, self._issued)

    def execute(
        self,
        run_id: str,
        step: int,
        action: AgentAction,
        task: TaskSpec,
    ) -> Observation:
        if action.tool_id != BENCHMARK_HINT_CAPABILITY_ID:
            return self._tools.execute(run_id, step, action, task)
        if action.arguments:
            return Observation(
                observation_id=f"obs-{run_id}-{step}-benchmark-hint-args",
                run_id=run_id,
                step=step,
                kind="benchmark_hint",
                status="error",
                error_code=ActionErrorCode.INVALID_ARGUMENT,
                retryable=False,
                source_capability=BENCHMARK_HINT_CAPABILITY_ID,
                trust_level="platform",
                summary="benchmark.hint does not accept arguments",
            )
        used_before = self._used_before_current_call()
        if used_before >= int(self._spec.max_hints):
            return Observation(
                observation_id=f"obs-{run_id}-{step}-benchmark-hint-limit",
                run_id=run_id,
                step=step,
                kind="benchmark_hint",
                status="blocked",
                error_code=ActionErrorCode.POLICY_BLOCKED,
                retryable=False,
                source_capability=BENCHMARK_HINT_CAPABILITY_ID,
                trust_level="platform",
                summary=(
                    "benchmark hint limit reached for this Run "
                    f"({self._spec.max_hints})"
                ),
                payload={
                    "hints_used": used_before,
                    "hints_remaining": 0,
                },
            )
        challenge_id = str(
            task.metadata.get("benchmark_challenge_id")
            or task.task_id
            or ""
        ).strip()
        try:
            text, http_status, attempts = self._client.request_hint(challenge_id)
        except Exception as exc:  # noqa: BLE001 - hint failure stays observable
            if isinstance(exc, BenchmarkHintError) and not exc.retryable:
                blocked = exc.http_status in {401, 402, 403, 404, 409}
                return Observation(
                    observation_id=(
                        f"obs-{run_id}-{step}-benchmark-hint-denied"
                    ),
                    run_id=run_id,
                    step=step,
                    kind="benchmark_hint",
                    status="blocked" if blocked else "error",
                    error_code=(
                        ActionErrorCode.POLICY_BLOCKED
                        if blocked
                        else ActionErrorCode.INVALID_ARGUMENT
                    ),
                    retryable=False,
                    source_capability=BENCHMARK_HINT_CAPABILITY_ID,
                    trust_level="platform",
                    summary=(
                        "benchmark hint request was refused by the platform: "
                        f"{exc}"
                    )[:4000],
                    payload={
                        "hints_used": used_before,
                        "hints_remaining": max(
                            0,
                            int(self._spec.max_hints) - used_before,
                        ),
                        "http_status": exc.http_status,
                        "retryable": False,
                    },
                )
            return Observation(
                observation_id=f"obs-{run_id}-{step}-benchmark-hint-error",
                run_id=run_id,
                step=step,
                kind="benchmark_hint",
                status="error",
                error_code=ActionErrorCode.TRANSPORT_ERROR,
                retryable=True,
                source_capability=BENCHMARK_HINT_CAPABILITY_ID,
                trust_level="platform",
                summary=(
                    "benchmark hint request failed: "
                    f"{type(exc).__name__}: {exc}"
                )[:4000],
                payload={
                    "hints_used": used_before,
                    "hints_remaining": max(
                        0,
                        int(self._spec.max_hints) - used_before,
                    ),
                },
            )
        self._issued = used_before + 1
        hint_available = bool(text.strip())
        return Observation(
            observation_id=f"obs-{run_id}-{step}-benchmark-hint",
            run_id=run_id,
            step=step,
            kind="benchmark_hint",
            status="ok",
            source_capability=BENCHMARK_HINT_CAPABILITY_ID,
            trust_level="platform",
            summary=(
                text
                if hint_available
                else "The benchmark platform returned no hint for this challenge."
            ),
            payload={
                "hints_used": self._issued,
                "hints_remaining": max(
                    0,
                    int(self._spec.max_hints) - self._issued,
                ),
                "http_status": http_status,
                "attempts": attempts,
                "hint_available": hint_available,
            },
        )


def attach_benchmark_hint_adapter(
    bundle: Any,
    *,
    spec: BenchmarkHintSpec | None,
    secrets: Mapping[str, str] | None,
    transport: Any | None,
    event_store: Any,
    run_id: str,
    task: TaskSpec,
) -> Any:
    if spec is None:
        return bundle
    capabilities = tuple(getattr(bundle, "capabilities", ()) or ())
    if not any(
        item.capability_id == BENCHMARK_HINT_CAPABILITY_ID
        for item in capabilities
    ):
        capabilities = (*capabilities, BENCHMARK_HINT_CAPABILITY)
    return replace(
        bundle,
        tools=BenchmarkHintToolAdapter(
            bundle.tools,
            spec=spec,
            secrets=secrets,
            transport=transport,
            event_store=event_store,
            run_id=run_id,
            task=task,
            base_capabilities=capabilities,
        ),
        capabilities=capabilities,
    )


__all__ = [
    "BENCHMARK_HINT_CAPABILITY",
    "BENCHMARK_HINT_CAPABILITY_ID",
    "BenchmarkHintClient",
    "BenchmarkHintToolAdapter",
    "attach_benchmark_hint_adapter",
]
