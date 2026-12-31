from __future__ import annotations

import base64
import json
import os
import re
import time
from collections.abc import Mapping
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from netsec_runtime_v3_contracts import (
    AgentAction,
    EvaluatorFeedback,
    EvaluatorReceipt,
    Observation,
    TaskAdapterSpec,
    TaskSpec,
)

from agent.providers.providers import HttpAdapter
from agent.runtime.scope import ScopeEnvelope


EvaluatorTransport = Callable[..., Mapping[str, Any]]
_ENV_PLACEHOLDER = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
_TEMPLATE_PLACEHOLDER = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}")


def _render_template(value: Any, replacements: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            key = match.group(1)
            return replacements[key] if key in replacements else match.group(0)

        return _TEMPLATE_PLACEHOLDER.sub(replace, value)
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


def _normalized_scalar(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if value == value and abs(value) != float("inf") else None
    if isinstance(value, str):
        return value[:1000]
    return None


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 1_000_000 else None
    if isinstance(value, float):
        if value < 0 or value > 1_000_000 or not value.is_integer():
            return None
        return int(value)
    if isinstance(value, str):
        try:
            parsed = int(value.strip())
        except ValueError:
            return None
        return parsed if 0 <= parsed <= 1_000_000 else None
    return None


def _task_replacements(task: TaskSpec, *, solution: str) -> dict[str, str]:
    challenge_id = str(
        task.metadata.get("benchmark_challenge_id")
        or task.metadata.get("challenge_id")
        or task.task_id
    )
    replacements = {
        "solution": solution,
        "task_id": task.task_id,
        "task_instance_id": str(
            task.metadata.get("task_instance_id") or task.task_id
        ),
        "adapter_id": task.adapter_id,
        "challenge_id": challenge_id,
        "unique_code": challenge_id,
    }
    catalog_fields = task.metadata.get("benchmark_catalog_fields")
    if isinstance(catalog_fields, Mapping):
        for raw_key, raw_value in catalog_fields.items():
            key = str(raw_key)
            if (
                not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key)
                or key in replacements
            ):
                continue
            scalar = _normalized_scalar(raw_value)
            if scalar is not None:
                replacements[key] = str(scalar)[:1000]
    return replacements


def _resolve_env_templates(
    value: Any,
    *,
    environment: Mapping[str, str] | None = None,
) -> Any:
    """Resolve operator-authored ${ENV:NAME} placeholders at evaluator call time."""

    if isinstance(value, str):

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            resolved = (
                environment.get(name)
                if environment is not None
                else None
            ) or os.environ.get(name)
            if not resolved:
                raise ValueError(
                    "required evaluator environment variable is missing: "
                    + name
                )
            return resolved

        return _ENV_PLACEHOLDER.sub(replace, value)
    if isinstance(value, Mapping):
        return {
            key: _resolve_env_templates(item, environment=environment)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _resolve_env_templates(item, environment=environment)
            for item in value
        ]
    if isinstance(value, tuple):
        return tuple(
            _resolve_env_templates(item, environment=environment)
            for item in value
        )
    return value


def _append_query(url: str, query: Mapping[str, Any] | None) -> str:
    if not query:
        return url
    parsed = urlsplit(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    pairs.extend((str(key), str(value)) for key, value in query.items())
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), "")
    )


def _truthy_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"true", "1", "yes", "completed", "complete"}:
            return True
        if normalized in {"false", "0", "no", "pending", "incomplete"}:
            return False
    return None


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
    if mode == "none":
        return b"", headers
    raise ValueError(f"unsupported submission body mode: {mode}")


class AdapterEvaluator:
    """Official evaluator compiled from a declarative adapter contract."""

    def __init__(
        self,
        spec: TaskAdapterSpec,
        *,
        transport: EvaluatorTransport | None = None,
        environment: Mapping[str, str] | None = None,
    ) -> None:
        if spec.evaluator is None:
            raise ValueError("adapter does not declare an evaluator")
        self.spec = spec
        contract = spec.evaluator
        self.environment = dict(environment or {})
        submission_url = str(
            _resolve_env_templates(
                contract.submission.url,
                environment=self.environment,
            )
        )
        scope_targets = tuple(
            str(item)
            for item in _resolve_env_templates(
                contract.scope_targets,
                environment=self.environment,
            )
        )
        oracle = (
            contract.oracle.model_copy(
                update={
                    "url": str(
                        _resolve_env_templates(
                            contract.oracle.url,
                            environment=self.environment,
                        )
                    )
                }
            )
            if contract.oracle is not None
            else None
        )
        reconcile = contract.reconcile
        resolved_reconcile = None
        if reconcile is not None:
            reconcile_url = str(
                _resolve_env_templates(
                    reconcile.url,
                    environment=self.environment,
                )
            )
            resolved_reconcile = reconcile.model_copy(
                update={
                    "url": reconcile_url,
                    "headers": {
                        str(key): str(value)
                        for key, value in _resolve_env_templates(
                            reconcile.headers,
                            environment=self.environment,
                        ).items()
                    },
                    "query": {
                        str(key): str(value)
                        for key, value in _resolve_env_templates(
                            reconcile.query,
                            environment=self.environment,
                        ).items()
                    },
                    "body_template": _resolve_env_templates(
                        reconcile.body_template,
                        environment=self.environment,
                    ),
                }
            )
        self.contract = contract.model_copy(
            update={
                "submission": contract.submission.model_copy(
                    update={"url": submission_url}
                ),
                "oracle": oracle,
                "scope_targets": scope_targets,
            }
        )
        self.reconcile = resolved_reconcile
        target = self.contract.submission.url
        scope = ScopeEnvelope(self.contract.scope_targets)
        authorization = scope.authorize(target)
        if not authorization.allowed:
            raise ValueError("evaluator submission URL is outside evaluator scope")
        if self.contract.oracle is not None:
            oracle_authorization = scope.authorize(self.contract.oracle.url)
            if not oracle_authorization.allowed:
                raise ValueError("evaluator oracle URL is outside evaluator scope")
        if self.reconcile is not None:
            reconcile_authorization = scope.authorize(self.reconcile.url)
            if not reconcile_authorization.allowed:
                raise ValueError(
                    "evaluator reconciliation URL is outside evaluator scope"
                )
        self.http = HttpAdapter(transport=transport)

    def preflight(self) -> dict[str, object]:
        """Validate operator placeholders without sending a submission."""

        errors: list[str] = []
        fields = {
            "submission.url": self.contract.submission.url,
            "scope_targets": self.contract.scope_targets,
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
        if self.reconcile is not None:
            fields.update(
                {
                    "reconcile.url": self.reconcile.url,
                    "reconcile.headers": self.reconcile.headers,
                    "reconcile.query": self.reconcile.query,
                }
            )
        for label, value in fields.items():
            try:
                _resolve_env_templates(
                    value,
                    environment=self.environment,
                )
            except ValueError as exc:
                errors.append(f"{label}: {exc}")
        return {"passed": not errors, "errors": errors}

    @staticmethod
    def _previous_evaluator_state(
        observations: tuple[Observation, ...],
    ) -> tuple[int | None, int | None, bool]:
        for observation in reversed(observations):
            if (
                observation.source_capability != "evaluator"
                and observation.kind != "evaluator"
            ):
                continue
            payload = observation.payload
            completion = str(payload.get("completion") or "")
            receipt = payload.get("receipt")
            completed: int | None = None
            total: int | None = None
            if isinstance(receipt, Mapping):
                completed = _positive_int(receipt.get("completed_count"))
                total = _positive_int(receipt.get("total_count"))
            return completed, total, completion == "complete"
        return None, None, False

    def _reconcile_feedback(
        self,
        *,
        task: TaskSpec,
        submitted_answer: str,
        observations: tuple[Observation, ...],
        duplicate: bool,
    ) -> EvaluatorFeedback | None:
        spec = self.reconcile
        if spec is None:
            return None
        replacements = _task_replacements(task, solution=submitted_answer)
        try:
            headers = _render_template(spec.headers, replacements)
            query = _render_template(spec.query, replacements)
            body_template = _render_template(spec.body_template, replacements)
            target_key = str(
                _render_template(spec.key_template, replacements)
            ).strip()
        except KeyError:
            return None
        if not target_key:
            return None
        url = _append_query(spec.url, query)
        body = (
            json.dumps(body_template, ensure_ascii=False).encode("utf-8")
            if spec.method == "POST" and body_template
            else None
        )
        if body is not None and not any(
            key.casefold() == "content-type" for key in headers
        ):
            headers = {**headers, "Content-Type": "application/json"}
        response = None
        for attempt in range(1, spec.max_attempts + 1):
            try:
                response = self.http.request(
                    spec.method,
                    url,
                    headers=headers,
                    body=body,
                    timeout=spec.timeout_seconds,
                )
            except Exception:  # noqa: BLE001 - reconciliation is best effort
                response = None
            if response is None or response.status in {
                408,
                425,
                429,
                500,
                502,
                503,
                504,
            }:
                if attempt < spec.max_attempts:
                    time.sleep(min(1.0, 0.05 * attempt))
                    continue
                return None
            break
        if response is None or not 200 <= response.status < 300:
            return None
        try:
            decoded = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        items = (
            _path_get(decoded, spec.items_path)
            if spec.items_path
            else decoded
        )
        if not isinstance(items, list):
            return None
        matches = [
            item
            for item in items
            if isinstance(item, Mapping)
            and str(_path_get(item, spec.key_path, "") or "").strip()
            == target_key
        ]
        if len(matches) != 1:
            return None
        current = matches[0]
        completion_flag = _truthy_flag(
            _path_get(current, spec.completion_path)
        )
        if completion_flag is None:
            return None
        completed_count: int | None = None
        total_count: int | None = None
        if spec.progress is not None:
            completed_count = _positive_int(
                _path_get(current, spec.progress.completed_path)
            )
            total_count = _positive_int(
                _path_get(current, spec.progress.total_path)
            )
            if (
                completed_count is None
                or total_count is None
                or total_count < 1
                or completed_count > total_count
            ):
                completed_count = None
                total_count = None
        previous_completed, _previous_total, previous_complete = (
            self._previous_evaluator_state(observations)
        )
        complete = bool(completion_flag) or (
            completed_count is not None
            and total_count is not None
            and completed_count >= total_count
        )
        gained_progress = bool(complete) or bool(
            completed_count is not None
            and (
                previous_completed is None
                or completed_count > previous_completed
            )
        )
        if not gained_progress and not duplicate:
            return EvaluatorFeedback(
                status="unknown",
                message=(
                    "official evaluator reconciliation shows no new confirmed "
                    "progress yet"
                ),
                receipt=EvaluatorReceipt(
                    evaluator_id=self.contract.evaluator_id,
                    disposition="unknown",
                    completion=(
                        "complete"
                        if previous_complete
                        else "partial"
                        if completed_count is not None
                        and total_count is not None
                        and 0 < completed_count < total_count
                        else "unknown"
                    ),
                    completed_count=completed_count,
                    total_count=total_count,
                    fields={"reconciled": True},
                ),
            )
        completion = (
            "complete"
            if complete
            else "partial"
            if completed_count is not None
            and total_count is not None
            and completed_count > 0
            else "unknown"
        )
        disposition = (
            "accepted"
            if complete
            else "duplicate"
            if duplicate
            else "accepted"
        )
        reconciled_fields: dict[str, Any] = {"reconciled": True}
        if duplicate:
            reconciled_fields["was_duplicate"] = True
        return EvaluatorFeedback(
            status="accepted",
            message=(
                "official evaluator state reconciled the ambiguous submission"
            ),
            receipt=EvaluatorReceipt(
                evaluator_id=self.contract.evaluator_id,
                disposition=disposition,
                completion=completion,
                accepted_answer=(
                    submitted_answer[:16000]
                    if submitted_answer.strip()
                    else ""
                ),
                completed_count=completed_count,
                total_count=total_count,
                fields=reconciled_fields,
            ),
        )

    def submit(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> EvaluatorFeedback:
        contract = self.contract
        replacements = _task_replacements(task, solution=action.solution)
        try:
            headers_template = _resolve_env_templates(
                contract.submission.headers,
                environment=self.environment,
            )
            query_template = _resolve_env_templates(
                contract.submission.query,
                environment=self.environment,
            )
            body_template = (
                _resolve_env_templates(
                    contract.submission.body_template,
                    environment=self.environment,
                )
                if contract.submission.body_mode in {"template", "form", "multipart"}
                else contract.submission.body_template
            )
            raw_body_template = (
                _resolve_env_templates(
                    contract.submission.raw_body,
                    environment=self.environment,
                )
                if contract.submission.body_mode in {"raw_text", "raw_bytes"}
                else contract.submission.raw_body
            )
        except ValueError as exc:
            return EvaluatorFeedback(status="unreachable", message=str(exc))
        if contract.submission.body_mode == "none":
            payload = {}
        elif contract.submission.body_mode == "solution_json":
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
                if contract.submission.body_mode != "none":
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
            request_query = _render_template(
                query_template,
                replacements,
            )
            request_url = _append_query(
                contract.submission.url,
                request_query,
            )
        except ValueError as exc:
            return EvaluatorFeedback(status="rejected", message=str(exc))
        try:
            response = self.http.request(
                contract.submission.method,
                request_url,
                headers=request_headers,
                body=request_body,
                timeout=contract.submission.timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            reconciled = self._reconcile_feedback(
                task=task,
                submitted_answer=action.solution,
                observations=observations,
                duplicate=False,
            )
            if reconciled is not None:
                return reconciled
            return EvaluatorFeedback(
                status="unreachable",
                message=f"{type(exc).__name__}: {exc}",
            )
        decoded, response_text = _decode_response(
            response.body,
            contract.response.body_decoder,
        )
        if _is_duplicate_response(
            decoded,
            response_text,
            response.headers,
            contract.response,
            http_status=response.status,
        ):
            fallback = _feedback_from_response(
                decoded,
                response_text,
                response.headers,
                contract.response,
                evaluator_id=contract.evaluator_id,
                status="accepted",
                disposition="duplicate",
                fallback_message="official evaluator reported a duplicate accepted submission",
                submitted_answer=action.solution,
            )
            return self._reconcile_feedback(
                task=task,
                submitted_answer=action.solution,
                observations=observations,
                duplicate=True,
            ) or fallback
        if response.status not in contract.response.accepted_http_statuses:
            fallback = _feedback_from_response(
                decoded,
                response_text,
                response.headers,
                contract.response,
                evaluator_id=contract.evaluator_id,
                status="unreachable",
                disposition="unreachable",
                fallback_message=f"proof delivery HTTP {response.status}",
                submitted_answer="",
            )
            return self._reconcile_feedback(
                task=task,
                submitted_answer=action.solution,
                observations=observations,
                duplicate=False,
            ) or fallback
        if contract.oracle is None:
            normalized_status = _classify_verdict(
                decoded,
                response_text,
                response.headers,
                contract.response,
                http_status=response.status,
            )
            fallback = _feedback_from_response(
                decoded,
                response_text,
                response.headers,
                contract.response,
                evaluator_id=contract.evaluator_id,
                status=normalized_status,
                fallback_message=f"HTTP {response.status}",
                submitted_answer=action.solution,
            )
            if normalized_status == "unknown" or (
                normalized_status == "accepted"
                and fallback.receipt is not None
                and fallback.receipt.completion == "unknown"
            ):
                return self._reconcile_feedback(
                    task=task,
                    submitted_answer=action.solution,
                    observations=observations,
                    duplicate=False,
                ) or fallback
            return fallback
        return self._poll_oracle(task=task)

    def _poll_oracle(self, *, task: TaskSpec) -> EvaluatorFeedback:
        contract = self.contract
        oracle = contract.oracle
        assert oracle is not None
        replacements = _task_replacements(task, solution="")
        try:
            oracle_headers = _resolve_env_templates(
                oracle.headers,
                environment=self.environment,
            )
            oracle_body_template = _resolve_env_templates(
                oracle.body_template,
                environment=self.environment,
            )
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
                evaluator_id=contract.evaluator_id,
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


def _is_duplicate_response(
    decoded: Mapping[str, Any],
    text: str,
    headers: Mapping[str, Any],
    response_contract: Any,
    *,
    http_status: int,
) -> bool:
    status_codes = tuple(response_contract.duplicate_http_statuses)
    values = {
        str(item).strip().casefold()
        for item in response_contract.duplicate_values
        if str(item).strip()
    }
    if not status_codes and not values:
        return False
    if status_codes and http_status not in status_codes:
        return False
    if not values:
        return bool(status_codes and http_status in status_codes)
    locator = response_contract.error_code_path or response_contract.status_path
    raw_code = _extract_value(decoded, text, headers, locator)
    return str(raw_code or "").strip().casefold() in values


def _receipt_completion(
    *,
    status: str,
    disposition: str,
    response_contract: Any,
    completed_count: int | None,
    total_count: int | None,
) -> str:
    if disposition == "duplicate":
        if (
            completed_count is not None
            and total_count is not None
            and 0 < completed_count < total_count
        ):
            return "partial"
        return "unknown"
    if completed_count is not None and total_count is not None:
        if status == "accepted" and disposition == "accepted":
            if completed_count >= total_count:
                return "complete"
            if completed_count > 0:
                return "partial"
            return "none"
        if status == "rejected":
            if 0 < completed_count < total_count:
                return "partial"
            return "none"
        if status == "pending":
            return "partial" if 0 < completed_count < total_count else "unknown"
        return "unknown"
    if response_contract.progress is not None:
        return "unknown"
    if status == "accepted" and disposition == "accepted":
        return "complete"
    if status == "rejected":
        return "none"
    return "unknown"


def _feedback_from_response(
    decoded: Mapping[str, Any],
    text: str,
    headers: Mapping[str, Any],
    response_contract: Any,
    *,
    evaluator_id: str,
    status: str,
    fallback_message: str,
    disposition: str = "",
    submitted_answer: str = "",
) -> EvaluatorFeedback:
    raw_score = _extract_value(
        decoded,
        text,
        headers,
        response_contract.score_path,
    )
    try:
        score = float(raw_score) if raw_score is not None else None
        if score is not None and (score != score or abs(score) == float("inf")):
            score = None
    except (TypeError, ValueError):
        score = None
    normalized_disposition = disposition or status
    completed_count: int | None = None
    total_count: int | None = None
    if response_contract.progress is not None:
        raw_completed = _extract_value(
            decoded,
            text,
            headers,
            response_contract.progress.completed_path,
        )
        raw_total = _extract_value(
            decoded,
            text,
            headers,
            response_contract.progress.total_path,
        )
        parsed_completed = _positive_int(raw_completed)
        parsed_total = _positive_int(raw_total)
        if (
            parsed_completed is not None
            and parsed_total is not None
            and parsed_total >= 1
            and parsed_completed <= parsed_total
        ):
            completed_count = parsed_completed
            total_count = parsed_total
    completion = _receipt_completion(
        status=status,
        disposition=normalized_disposition,
        response_contract=response_contract,
        completed_count=completed_count,
        total_count=total_count,
    )
    receipt_fields: dict[str, Any] = {}
    for key, path in response_contract.receipt_fields.items():
        value = _normalized_scalar(
            _extract_value(decoded, text, headers, path)
        )
        if value is not None:
            receipt_fields[key] = value
    accepted_answer = (
        submitted_answer[:16000]
        if status == "accepted" and normalized_disposition in {"accepted", "duplicate"}
        else ""
    )
    response_message = _extract_value(
        decoded,
        text,
        headers,
        response_contract.message_path,
    )
    message = str(response_message or fallback_message)
    if not response_message and status == "accepted":
        if normalized_disposition == "duplicate":
            message = "official evaluator reported a duplicate accepted submission"
        elif completion == "partial" and completed_count is not None and total_count is not None:
            message = (
                "official evaluator accepted the submission "
                f"({completed_count}/{total_count})"
            )
        elif completion == "complete":
            message = "official evaluator accepted the completed submission"
        elif completion == "unknown":
            message = "official evaluator accepted the submission; completion requires reconciliation"
    return EvaluatorFeedback(
        status=status,
        message=message,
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
        receipt=EvaluatorReceipt(
            evaluator_id=evaluator_id,
            disposition=normalized_disposition,  # type: ignore[arg-type]
            completion=completion,  # type: ignore[arg-type]
            accepted_answer=accepted_answer,
            completed_count=completed_count,
            total_count=total_count,
            fields=receipt_fields,
        ),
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
