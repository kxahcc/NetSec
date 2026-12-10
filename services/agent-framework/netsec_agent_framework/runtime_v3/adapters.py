from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Callable

from netsec_runtime_v3_contracts import (
    AgentAction,
    EvaluatorFeedback,
    Observation,
    TaskAdapterSpec,
    TaskSpec,
)

from .providers import HttpAdapter
from .scope import ScopeEnvelope


EvaluatorTransport = Callable[..., Mapping[str, Any]]


def _render_template(value: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        rendered = value
        for key, replacement in replacements.items():
            rendered = rendered.replace("{{" + key + "}}", replacement)
        return rendered
    if isinstance(value, Mapping):
        return {
            key: _render_template(item, replacements)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_render_template(item, replacements) for item in value]
    if isinstance(value, tuple):
        return tuple(_render_template(item, replacements) for item in value)
    return value


def _path_get(value: Any, path: str, default: Any = None) -> Any:
    current = value
    for part in path.split("."):
        if not part:
            continue
        if isinstance(current, Mapping):
            current = current.get(part, default)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else default
        else:
            return default
    return current


class AdapterEvaluator:
    """Official evaluator compiled from a declarative adapter contract."""

    def __init__(
        self,
        spec: TaskAdapterSpec,
        *,
        transport: EvaluatorTransport | None = None,
    ) -> None:
        if spec.evaluator is None:
            raise ValueError("adapter does not declare an evaluator")
        self.spec = spec
        self.contract = spec.evaluator
        target = self.contract.submission.url
        scope = ScopeEnvelope(self.contract.scope_targets)
        authorization = scope.authorize(target)
        if not authorization.allowed:
            raise ValueError("evaluator submission URL is outside evaluator scope")
        self.http = HttpAdapter(transport=transport)

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        contract = self.contract
        replacements = {
            "solution": action.solution,
            "task_id": task.task_id,
            "adapter_id": task.adapter_id,
        }
        payload = _render_template(contract.submission.body_template, replacements)
        if not payload:
            payload = {"solution": action.solution, "task_id": task.task_id}
        try:
            response = self.http.request(
                contract.submission.method,
                contract.submission.url,
                headers=contract.submission.headers,
                body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                timeout=contract.submission.timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            return EvaluatorFeedback(
                status="unreachable",
                message=f"{type(exc).__name__}: {exc}",
            )
        try:
            decoded = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded = {}
        raw_status = _path_get(decoded, contract.response.status_path)
        if raw_status is not None and str(raw_status) in contract.response.accepted_values:
            normalized_status = "accepted"
        elif raw_status is not None and str(raw_status) in contract.response.pending_values:
            normalized_status = "pending"
        elif raw_status is not None and str(raw_status) in contract.response.rejected_values:
            normalized_status = "rejected"
        elif (
            raw_status is None
            and response.status in contract.response.accepted_http_statuses
        ):
            normalized_status = "accepted"
        else:
            normalized_status = "unknown"
        raw_score = _path_get(decoded, contract.response.score_path)
        score = float(raw_score) if isinstance(raw_score, (int, float)) else None
        return EvaluatorFeedback(
            status=normalized_status,
            message=str(
                _path_get(decoded, contract.response.message_path)
                or f"HTTP {response.status}"
            ),
            submission_id=str(
                _path_get(decoded, contract.response.submission_id_path) or ""
            ),
            score=score,
        )


class DeclarativeTaskAdapter:
    def __init__(
        self,
        spec: TaskAdapterSpec,
        *,
        transport: EvaluatorTransport | None = None,
    ) -> None:
        self.spec = spec
        self.transport = transport

    def compile_task(self, *, task_id: str) -> TaskSpec:
        return self.spec.compile_task(task_id=task_id)

    def evaluator_port(self) -> AdapterEvaluator | None:
        if self.spec.evaluator is None:
            return None
        return AdapterEvaluator(self.spec, transport=self.transport)


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, DeclarativeTaskAdapter] = {}

    def register(
        self,
        spec: TaskAdapterSpec,
        *,
        transport: EvaluatorTransport | None = None,
    ) -> None:
        self._adapters[spec.adapter_id] = DeclarativeTaskAdapter(
            spec,
            transport=transport,
        )

    def compile(self, adapter_id: str, *, task_id: str) -> TaskSpec:
        return self._adapters[adapter_id].compile_task(task_id=task_id)

    def spec(self, adapter_id: str) -> TaskAdapterSpec:
        return self._adapters[adapter_id].spec

    def evaluator(self, adapter_id: str) -> AdapterEvaluator | None:
        return self._adapters[adapter_id].evaluator_port()
