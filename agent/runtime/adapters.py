from __future__ import annotations

import base64
import json
import os
import re
import time
from collections.abc import Mapping
from typing import Any, Callable
from urllib.parse import urlencode

from netsec_runtime_v3_contracts import (
    AgentAction,
    EvaluatorFeedback,
    Observation,
    TaskAdapterSpec,
    TaskSpec,
)

from agent.providers.providers import HttpAdapter
from agent.runtime.scope import ScopeEnvelope


EvaluatorTransport = Callable[..., Mapping[str, Any]]
_ENV_PLACEHOLDER = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")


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


def _resolve_env_templates(value: Any) -> Any:
    """Resolve operator-authored ${ENV:NAME} placeholders at evaluator call time."""

    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            resolved = os.environ.get(name)
            if not resolved:
                raise ValueError(
                    "required evaluator credential environment variable is missing: "
                    + name
                )
            return resolved

        return _ENV_PLACEHOLDER.sub(replace, value)
    if isinstance(value, Mapping):
        return {
            key: _resolve_env_templates(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_resolve_env_templates(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_resolve_env_templates(item) for item in value)
    return value


def _path_get(value: Any, path: str, default: Any = None) -> Any:
    current = value
    parts = (
        [part.replace("~1", "/").replace("~0", "~") for part in path[1:].split("/")]
        if path.startswith("/")
        else path.split(".")
    )
    for part in parts:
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


def _header_get(headers: Mapping[str, Any], name: str) -> Any:
    normalized = name.strip().casefold()
    for key, value in headers.items():
        if str(key).strip().casefold() == normalized:
            return value
    return None


def _extract_value(
    decoded: Mapping[str, Any],
    text: str,
    headers: Mapping[str, Any],
    locator: str,
) -> Any:
    path = locator.strip()
    if not path:
        return None
    if path.casefold().startswith("header:"):
        return _header_get(headers, path.split(":", 1)[1])
    if path.casefold().startswith("regex:"):
        pattern = path.split(":", 1)[1]
        if not pattern or len(pattern) > 500:
            return None
        try:
            match = re.search(pattern, text)
        except re.error:
            return None
        return match.group(1) if match and match.groups() else match.group(0) if match else None
    return _path_get(decoded, path)


def _decode_response(body: bytes, decoder: str) -> tuple[dict[str, Any], str]:
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - body decode is an evaluator boundary
        text = ""
    if decoder == "text":
        return {}, text
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return {}, text
    return (dict(value), text) if isinstance(value, Mapping) else ({}, text)


def _multipart_body(fields: Mapping[str, Any], *, solution: str, field: str, filename: str) -> bytes:
    boundary = "netsec-runtime-v3-boundary"
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append(
            (
                f"--{boundary}\r\n"
                f"Content-Disposition: form-data; name=\"{name}\"\r\n\r\n"
                f"{json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list, tuple)) else str(value)}\r\n"
            ).encode("utf-8")
        )
    if field:
        chunks.append(
            (
                f"--{boundary}\r\n"
                f"Content-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
                "Content-Type: text/plain\r\n\r\n"
                f"{solution}\r\n"
            ).encode("utf-8")
        )
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks)


def _encode_submission_body(
    contract: Any,
    payload: Mapping[str, Any],
    *,
    solution: str,
) -> tuple[bytes, dict[str, str]]:
    headers = dict(contract.headers)
    mode = contract.body_mode
    if mode in {"template", "solution_json"}:
        return (
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            {"Content-Type": "application/json", **headers},
        )
    if mode == "form":
        return (
            urlencode({key: str(value) for key, value in payload.items()}).encode(
                "utf-8"
            ),
            {"Content-Type": "application/x-www-form-urlencoded", **headers},
        )
    if mode == "multipart":
        return (
            _multipart_body(
                payload,
                solution=solution,
                field=contract.solution_file_field,
                filename=contract.solution_filename,
            ),
            {
                "Content-Type": "multipart/form-data; boundary=netsec-runtime-v3-boundary",
                **headers,
            },
        )
    if mode == "raw_text":
        return (
            (contract.raw_body or solution).encode("utf-8"),
            {"Content-Type": contract.content_type or "text/plain", **headers},
        )
    if mode == "raw_bytes":
        try:
            body = base64.b64decode(contract.raw_body_base64 or solution, validate=True)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"invalid raw bytes submission: {exc}") from exc
        return (
            body,
            {"Content-Type": contract.content_type or "application/octet-stream", **headers},
        )
    raise ValueError(f"unsupported submission body mode: {mode}")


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

    def preflight(self) -> dict[str, object]:
        """Validate operator placeholders without sending a submission."""

        errors: list[str] = []
        fields = {
            "submission.headers": self.contract.submission.headers,
            "submission.body_template": self.contract.submission.body_template,
            "submission.raw_body": self.contract.submission.raw_body,
        }
        if self.contract.oracle is not None:
            fields.update(
                {
                    "oracle.headers": self.contract.oracle.headers,
                    "oracle.body_template": self.contract.oracle.body_template,
                }
            )
        for label, value in fields.items():
            try:
                _resolve_env_templates(value)
            except ValueError as exc:
                errors.append(f"{label}: {exc}")
        return {"passed": not errors, "errors": errors}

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
            "task_instance_id": str(
                task.metadata.get("task_instance_id") or task.task_id
            ),
            "adapter_id": task.adapter_id,
        }
        try:
            headers_template = _resolve_env_templates(contract.submission.headers)
            body_template = (
                _resolve_env_templates(contract.submission.body_template)
                if contract.submission.body_mode in {"template", "form", "multipart"}
                else contract.submission.body_template
            )
            raw_body_template = (
                _resolve_env_templates(contract.submission.raw_body)
                if contract.submission.body_mode in {"raw_text", "raw_bytes"}
                else contract.submission.raw_body
            )
        except ValueError as exc:
            return EvaluatorFeedback(status="unreachable", message=str(exc))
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
                body_template,
                replacements,
            )
            if not payload:
                payload = {"solution": action.solution, "task_id": task.task_id}
        try:
            encoding_contract = contract.submission.model_copy(
                update={
                    "headers": _render_template(
                        headers_template,
                        replacements,
                    ),
                    "raw_body": _render_template(
                        raw_body_template,
                        replacements,
                    ),
                }
            )
            request_body, request_headers = _encode_submission_body(
                encoding_contract,
                payload,
                solution=action.solution,
            )
        except ValueError as exc:
            return EvaluatorFeedback(status="rejected", message=str(exc))
        try:
            response = self.http.request(
                contract.submission.method,
                contract.submission.url,
                headers=request_headers,
                body=request_body,
                timeout=contract.submission.timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            return EvaluatorFeedback(
                status="unreachable",
                message=f"{type(exc).__name__}: {exc}",
            )
        decoded, response_text = _decode_response(
            response.body,
            contract.response.body_decoder,
        )
        if response.status not in contract.response.accepted_http_statuses:
            return EvaluatorFeedback(
                status="rejected",
                message=str(
                    _extract_value(
                        decoded,
                        response_text,
                        response.headers,
                        contract.response.message_path,
                    )
                    or f"proof delivery HTTP {response.status}"
                ),
            )
        if contract.oracle is None:
            normalized_status = _classify_verdict(
                decoded,
                response_text,
                response.headers,
                contract.response,
                http_status=response.status,
            )
            return _feedback_from_response(
                decoded,
                response_text,
                response.headers,
                contract.response,
                status=normalized_status,
                fallback_message=f"HTTP {response.status}",
            )
        return self._poll_oracle(task=task)

    def _poll_oracle(self, *, task: TaskSpec) -> EvaluatorFeedback:
        contract = self.contract
        oracle = contract.oracle
        assert oracle is not None
        replacements = {
            "task_id": task.task_id,
            "task_instance_id": str(
                task.metadata.get("task_instance_id") or task.task_id
            ),
            "adapter_id": task.adapter_id,
        }
        try:
            oracle_headers = _resolve_env_templates(oracle.headers)
            oracle_body_template = _resolve_env_templates(oracle.body_template)
        except ValueError as exc:
            return EvaluatorFeedback(status="unreachable", message=str(exc))
        body = _render_template(oracle_body_template, replacements)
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
                    headers=oracle_headers,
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
            decoded, response_text = _decode_response(
                response.body,
                oracle.response.body_decoder,
            )
            status = _classify_verdict(
                decoded,
                response_text,
                response.headers,
                oracle.response,
                http_status=response.status,
            )
            last_feedback = _feedback_from_response(
                decoded,
                response_text,
                response.headers,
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


def _classify_verdict(
    decoded: Mapping[str, Any],
    text: str,
    headers: Mapping[str, Any],
    response_contract: Any,
    *,
    http_status: int,
) -> str:
    raw_status = _extract_value(
        decoded,
        text,
        headers,
        response_contract.status_path,
    )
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
    text: str,
    headers: Mapping[str, Any],
    response_contract: Any,
    *,
    status: str,
    fallback_message: str,
) -> EvaluatorFeedback:
    raw_score = _extract_value(
        decoded,
        text,
        headers,
        response_contract.score_path,
    )
    try:
        score = float(raw_score) if raw_score is not None else None
    except (TypeError, ValueError):
        score = None
    return EvaluatorFeedback(
        status=status,
        message=str(
            _extract_value(
                decoded,
                text,
                headers,
                response_contract.message_path,
            )
            or fallback_message
        ),
        submission_id=str(
            _extract_value(
                decoded,
                text,
                headers,
                response_contract.submission_id_path,
            )
            or ""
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

    def compile_task(
        self,
        *,
        task_id: str,
        objective_override: str = "",
    ) -> TaskSpec:
        return self.spec.compile_task(
            task_id=task_id,
            objective_override=objective_override,
        )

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
        replace: bool = False,
    ) -> None:
        if spec.adapter_id in self._adapters and not replace:
            raise ValueError(f"duplicate runtime v3 adapter: {spec.adapter_id}")
        self._adapters[spec.adapter_id] = DeclarativeTaskAdapter(
            spec,
            transport=transport,
        )

    def compile(
        self,
        adapter_id: str,
        *,
        task_id: str,
        objective_override: str = "",
    ) -> TaskSpec:
        return self._adapters[adapter_id].compile_task(
            task_id=task_id,
            objective_override=objective_override,
        )

    def spec(self, adapter_id: str) -> TaskAdapterSpec:
        return self._adapters[adapter_id].spec

    def specs(self) -> tuple[TaskAdapterSpec, ...]:
        return tuple(
            self._adapters[adapter_id].spec
            for adapter_id in sorted(self._adapters)
        )

    def has(self, adapter_id: str) -> bool:
        return adapter_id in self._adapters

    def evaluator(self, adapter_id: str) -> AdapterEvaluator | None:
        return self._adapters[adapter_id].evaluator_port()

    def evaluator_for_task(self, task: TaskSpec) -> AdapterEvaluator | None:
        """Prefer the current adapter only when it matches the frozen snapshot."""

        raw = task.metadata.get("adapter_snapshot")
        if isinstance(raw, Mapping):
            try:
                frozen = TaskAdapterSpec.model_validate(raw)
            except ValueError:
                frozen = None
            if frozen is not None:
                current = self._adapters.get(task.adapter_id)
                if current is not None and current.spec == frozen:
                    return current.evaluator_port()
                return DeclarativeTaskAdapter(frozen).evaluator_port()
        current = self._adapters.get(task.adapter_id)
        return current.evaluator_port() if current is not None else None
