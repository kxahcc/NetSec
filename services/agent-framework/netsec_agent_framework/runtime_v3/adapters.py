from __future__ import annotations

import json
import time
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
        if self.contract.oracle is not None:
            oracle_authorization = scope.authorize(self.contract.oracle.url)
            if not oracle_authorization.allowed:
                raise ValueError("evaluator oracle URL is outside evaluator scope")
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
        if contract.submission.body_mode == "solution_json":
            try:
                payload = json.loads(action.solution)
            except json.JSONDecodeError as exc:
                return EvaluatorFeedback(
                    status="rejected",
                    message=f"solution is not valid JSON: {exc}",
                )
            if not isinstance(payload, dict):
                return EvaluatorFeedback(
                    status="rejected",
                    message="solution JSON must decode to an object",
                )
        else:
            payload = _render_template(
                contract.submission.body_template,
                replacements,
            )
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
        decoded = _decode_body(response.body)
        if response.status not in contract.response.accepted_http_statuses:
            return EvaluatorFeedback(
                status="rejected",
                message=str(
                    _path_get(decoded, contract.response.message_path)
                    or f"proof delivery HTTP {response.status}"
                ),
            )
        if contract.oracle is None:
            normalized_status = _classify_verdict(
                decoded,
                contract.response,
                http_status=response.status,
            )
            return _feedback_from_response(
                decoded,
                contract.response,
                status=normalized_status,
                fallback_message=f"HTTP {response.status}",
            )
        return self._poll_oracle(task=task)

    def _poll_oracle(self, *, task: TaskSpec) -> EvaluatorFeedback:
        contract = self.contract
        oracle = contract.oracle
        assert oracle is not None
        replacements = {"task_id": task.task_id, "adapter_id": task.adapter_id}
        body = _render_template(oracle.body_template, replacements)
        started = time.monotonic()
        last_feedback = EvaluatorFeedback(
            status="pending",
            message="official evaluator pending",
        )
        while True:
            elapsed = time.monotonic() - started
            remaining = oracle.max_wait_seconds - elapsed
            if remaining <= 0:
                return last_feedback.model_copy(
                    update={
                        "status": "pending",
                        "message": self._deadline_message(last_feedback.message),
                    }
                )
            try:
                response = self.http.request(
                    oracle.method,
                    oracle.url,
                    headers=oracle.headers,
                    body=(json.dumps(body, ensure_ascii=False).encode("utf-8") if body else None),
                    timeout=max(0.1, min(oracle.timeout_seconds, remaining)),
                )
            except Exception as exc:  # noqa: BLE001
                return EvaluatorFeedback(
                    status="unreachable",
                    message=f"official evaluator unavailable: {type(exc).__name__}: {exc}",
                )
            if response.status not in oracle.response.accepted_http_statuses:
                return EvaluatorFeedback(
                    status="unreachable",
                    message=f"official evaluator HTTP {response.status}",
                )
            decoded = _decode_body(response.body)
            status = _classify_verdict(
                decoded,
                oracle.response,
                http_status=response.status,
            )
            last_feedback = _feedback_from_response(
                decoded,
                oracle.response,
                status=status,
                fallback_message=f"official evaluator HTTP {response.status}",
            )
            if status in {"accepted", "rejected"}:
                return last_feedback
            if time.monotonic() - started >= oracle.max_wait_seconds:
                return last_feedback.model_copy(
                    update={
                        "status": "pending",
                        "message": self._deadline_message(last_feedback.message),
                    }
                )
            time.sleep(max(0.0, oracle.poll_interval_seconds))

    @staticmethod
    def _deadline_message(message: str) -> str:
        base = message.strip() or "official evaluator remained pending"
        return f"{base}; official evaluator deadline reached"


def _decode_body(body: bytes) -> dict[str, Any]:
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return dict(value) if isinstance(value, Mapping) else {}


def _classify_verdict(
    decoded: Mapping[str, Any],
    response_contract: Any,
    *,
    http_status: int,
) -> str:
    raw_status = _path_get(decoded, response_contract.status_path)
    if raw_status is not None:
        normalized = str(raw_status).strip().casefold()
        if normalized in {
            str(item).strip().casefold()
            for item in response_contract.accepted_values
        }:
            return "accepted"
        if normalized in {
            str(item).strip().casefold()
            for item in response_contract.pending_values
        }:
            return "pending"
        if normalized in {
            str(item).strip().casefold()
            for item in response_contract.rejected_values
        }:
            return "rejected"
    if (
        raw_status is None
        and response_contract.accept_http_status_when_status_missing
        and http_status in response_contract.accepted_http_statuses
    ):
        return "accepted"
    return "unknown"


def _feedback_from_response(
    decoded: Mapping[str, Any],
    response_contract: Any,
    *,
    status: str,
    fallback_message: str,
) -> EvaluatorFeedback:
    raw_score = _path_get(decoded, response_contract.score_path)
    score = float(raw_score) if isinstance(raw_score, (int, float)) else None
    return EvaluatorFeedback(
        status=status,
        message=str(
            _path_get(decoded, response_contract.message_path)
            or fallback_message
        ),
        submission_id=str(
            _path_get(decoded, response_contract.submission_id_path) or ""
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
        if spec.adapter_id in self._adapters:
            raise ValueError(f"duplicate runtime v3 adapter: {spec.adapter_id}")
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
