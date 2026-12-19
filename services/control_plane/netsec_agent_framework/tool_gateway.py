from __future__ import annotations

import json
import hashlib
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import quote

from agent.core.models import ToolOutput
from agent.core.run_state import ToolObservation
from agent.core.tool_registry import ToolRegistry
from agent.core.tool_result_envelope import build_tool_result_envelope


class ExecutionCancelledError(RuntimeError):
    """Raised when a gateway operation must stop after cancellation."""


class ExecutionCancellation:
    """Thread-safe cancellation signal shared by graph, model and tool calls."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._reason = ""

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def cancel(self, reason: str = "execution_cancelled") -> None:
        self._reason = reason
        self._event.set()

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise ExecutionCancelledError(self.reason or "execution_cancelled")


@dataclass(frozen=True)
class ToolGatewayResult:
    """The one result contract native adapters and external MCP must share."""

    tool_id: str
    status: str
    payload: dict[str, Any] = field(default_factory=dict)
    artifact_refs: dict[str, str] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    request_arguments: dict[str, Any] = field(default_factory=dict)
    envelope: dict[str, Any] = field(default_factory=dict)
    evidence_records: tuple[dict[str, Any], ...] = ()
    error: str = ""

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> ToolGatewayResult:
        artifact_refs = value.get("artifact_refs") or {}
        evidence_refs = value.get("evidence_refs") or ()
        return cls(
            tool_id=str(value.get("tool_id") or ""),
            status=str(value.get("status") or "failed"),
            payload=dict(value.get("payload") or {}),
            artifact_refs=dict(artifact_refs) if isinstance(artifact_refs, dict) else {},
            evidence_refs=tuple(str(item) for item in evidence_refs),
            request_arguments=dict(value.get("request_arguments") or {}),
            envelope=dict(value.get("envelope") or {}),
            evidence_records=tuple(dict(item) for item in value.get("evidence_records") or ()),
            error=str(value.get("error") or ""),
        )


def canonical_external_mcp_resource_uri(
    *,
    tool_id: str,
    resource_uri: str,
) -> str:
    """Address one external MCP resource through the platform resource reader."""

    parts = tool_id.split(":", 2)
    if len(parts) != 3 or not parts[1] or not resource_uri:
        return ""
    server_id = quote(parts[1], safe="")
    if resource_uri.startswith(f"netsec://mcp/{server_id}/"):
        return resource_uri
    return f"netsec://mcp/{server_id}/{quote(resource_uri, safe='')}"


class ToolGateway(Protocol):
    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        """Execute one approved tool through the unified gateway contract."""


_STATE_CHANGE_PATH_TERMS = frozenset(
    {
        "create",
        "comments",
        "delete",
        "edit",
        "guestbook",
        "profile",
        "profile-update",
        "register",
        "reset",
        "settings",
        "update",
        "upload",
    }
)
_STATE_CHANGE_FIELD_TERMS = frozenset(
    {
        "change-password",
        "change_password",
        "password_conf",
        "password_new",
        "seclev_submit",
        "seclevel_submit",
        "security_level",
        "state-change",
        "state_change",
    }
)
_HTTP_WRITE_MARKERS = (
    "--body-data",
    "--data",
    "--data-binary",
    "--form",
    "--post-data",
    "--upload-file",
    "-F ",
    "-T ",
    "-d ",
    "requests.delete(",
    "requests.patch(",
    "requests.post(",
    "requests.put(",
)


def _contains_path_state_term(text: str) -> bool:
    return any(
        re.search(
            rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])",
            text,
        )
        for term in _STATE_CHANGE_PATH_TERMS
    )


def durable_mutation_signal(
    tool_id: str,
    arguments: Mapping[str, Any],
) -> str:
    """Classify a high-confidence durable target mutation.

    This is intentionally conservative: normal GETs, search POSTs,
    authentication and command-injection readback remain usable.  The signal
    routes explicit writes/uploads through a change/readback/rollback workflow,
    rather than banning low-level tooling generally.
    """

    tool = str(tool_id or "").strip()
    if not tool or tool == "http_state_change_workflow":
        return ""
    if bool(arguments.get("state_change")):
        return "explicit_state_change"
    text = json.dumps(arguments, ensure_ascii=False, sort_keys=True, default=str).lower()
    request_text = json.dumps(
        {
            key: value
            for key, value in arguments.items()
            if key not in {"reason", "comment", "operator_note", "headers"}
        },
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    ).lower()
    path_text = " ".join(
        str(arguments.get(key) or "")
        for key in ("url", "target", "endpoint", "uri", "url_template")
    ).lower()
    has_state_term = _contains_path_state_term(path_text) or any(
        term in request_text for term in _STATE_CHANGE_FIELD_TERMS
    )
    high_confidence_state_term = any(
        term in text
        for term in (
            "change_password",
            "password_conf",
            "password_new",
            "state-change",
            "state_change",
        )
    )
    method = str(
        arguments.get("method")
        or arguments.get("http_method")
        or arguments.get("request_method")
        or ""
    ).strip().upper()
    if tool in {
        "curl_http_probe",
        "http_replay",
        "http_intruder",
        "http_replay_workflow",
    }:
        # A query string on a GET is an observation, not a durable write.
        # Treating every /upload?... GET as a mutation produced cleanup debt
        # that no real rollback could ever close.  Explicit write markers or a
        # non-safe method still make the request mutating.
        base_write_payload = bool(
            method not in {"", "GET", "HEAD", "OPTIONS"}
            or arguments.get("body") not in (None, "")
            or any(marker.lower() in text for marker in _HTTP_WRITE_MARKERS)
        )
        high_confidence_write = base_write_payload or bool(
            arguments.get("query_params")
        ) or "?" in path_text
        if high_confidence_state_term and high_confidence_write:
            return "durable_state_term"
        if has_state_term and base_write_payload:
            return "durable_state_term"
        if method in {"PUT", "PATCH", "DELETE"} and any(
            marker.lower() in text for marker in _HTTP_WRITE_MARKERS
        ):
            return f"http_{method.lower()}_mutation"
    if tool == "browser_verify":
        write_action = bool(
            str(arguments.get("action") or "").strip().lower()
            in {"click", "submit", "fill_and_submit", "upload"}
            or arguments.get("body") not in (None, "")
        )
        if high_confidence_state_term or (has_state_term and write_action):
            return "browser_durable_state_term"
    if tool in {"kali_bash_exec", "local_shell_command"}:
        command = str(
            arguments.get("command")
            or arguments.get("cmd")
            or arguments.get("script")
            or ""
        ).lower()
        command_state_term = (
            has_state_term
            or _contains_path_state_term(command)
            or any(term in command for term in _STATE_CHANGE_FIELD_TERMS)
        )
        if command_state_term and any(
            marker.lower() in command for marker in _HTTP_WRITE_MARKERS
        ):
            return "shell_http_mutation"
        if re.search(
            r"\b(update|insert|delete|drop|alter)\b[\s\S]{0,120}\b(set|into|from|table)\b",
            command,
        ):
            return "shell_database_mutation"
    return ""


class PolicyViolationTracker:
    """Converge repeated deterministic tool-policy violations.

    A blocked tool result is already an observation the model can repair.  The
    problem is a bounded loop that keeps making equivalent policy-invalid calls:
    each one costs a model turn and sometimes a target request.  The tracker
    suppresses an exact repeated call before execution and, after the same
    deterministic reason repeats, replaces further blocked results with a
    structured correction payload.
    """

    _DETERMINISTIC_REASONS = frozenset(
        {
            "state_change_requires_rollback_workflow",
            "target_shell_requires_registered_tool",
            "l3_requires_session_aware_http_tools",
            "final_contract_tools_disabled",
            "cross_run_artifact_reference",
        }
    )

    def __init__(self, *, threshold: int = 2) -> None:
        self.threshold = max(1, int(threshold))
        self.occurrences: dict[str, int] = {}
        self._fingerprints: set[tuple[str, str]] = set()

    @staticmethod
    def _fingerprint(tool_id: str, arguments: dict[str, Any]) -> str:
        encoded = json.dumps(
            arguments,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def suppression_for(
        self,
        *,
        tool_id: str,
        arguments: dict[str, Any],
    ) -> ToolGatewayResult | None:
        if (tool_id, self._fingerprint(tool_id, arguments)) not in self._fingerprints:
            return None
        return ToolGatewayResult(
            tool_id=tool_id,
            status="policy_violation_repeat",
            payload={
                "error": "repeat_policy_violation_suppressed",
                "correction": (
                    "This exact call was already blocked by tool policy. Change the "
                    "tool or arguments according to the previous blocked_reason and "
                    "replacement_tools; do not repeat it."
                ),
            },
            request_arguments=dict(arguments),
            error="repeat_policy_violation_suppressed",
        )

    def record(
        self,
        result: ToolGatewayResult,
        *,
        arguments: dict[str, Any] | None = None,
    ) -> ToolGatewayResult | None:
        reason = str(result.payload.get("blocked_reason") or "").strip()
        if reason not in self._DETERMINISTIC_REASONS:
            return None
        fingerprint = self._fingerprint(
            result.tool_id,
            arguments if arguments is not None else result.request_arguments,
        )
        self._fingerprints.add((result.tool_id, fingerprint))
        count = self.occurrences.get(reason, 0) + 1
        self.occurrences[reason] = count
        if count < self.threshold:
            return None
        replacement_tools = [
            str(item)
            for item in result.payload.get("replacement_tools") or ()
            if str(item)
        ]
        return ToolGatewayResult(
            tool_id=result.tool_id,
            status="policy_violation_repeat",
            payload={
                "error": "deterministic_policy_violation_repeat",
                "blocked_reason": reason,
                "occurrences": count,
                "replacement_tools": replacement_tools,
                "original_payload": result.payload,
                "correction": (
                    "Stop making this class of call. Use a replacement tool and satisfy "
                    "its registered schema; the previous blocked observation remains available."
                ),
            },
            request_arguments=dict(result.request_arguments),
            error=f"policy_violation_repeat:{reason}",
        )


def validate_tool_arguments(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    registry: ToolRegistry,
) -> dict[str, Any]:
    """Validate arguments against the registry's provider-facing JSON schema.

    The registry is the single schema source. A mismatch must become a repairable
    gateway observation before an adapter or control-plane endpoint is called;
    this is the contract that turns ``roe_check``-style 422s into model feedback.
    """

    schema = registry.parameters_schema(tool_id)
    properties = schema.get("properties") if isinstance(schema, dict) else {}
    properties = properties if isinstance(properties, dict) else {}
    required = schema.get("required") if isinstance(schema, dict) else []
    required = required if isinstance(required, list) else []
    missing = [str(name) for name in required if name not in arguments]
    unknown = [str(name) for name in arguments if name not in properties]
    type_errors: list[str] = []
    for name, value in arguments.items():
        property_schema = properties.get(name)
        if not isinstance(property_schema, dict) or value is None:
            continue
        expected = str(property_schema.get("type") or "")
        valid = (
            (expected == "object" and isinstance(value, dict))
            or (expected == "array" and isinstance(value, list))
            or (expected == "integer" and isinstance(value, int) and not isinstance(value, bool))
            or (expected == "boolean" and isinstance(value, bool))
            or (expected == "string" and isinstance(value, str))
        )
        if expected and not valid:
            type_errors.append(f"{name}: expected {expected}, got {type(value).__name__}")
    if not missing and not unknown and not type_errors:
        return {}
    return {
        "error": "tool_arguments_invalid",
        "missing": missing,
        "unknown": unknown,
        "type_errors": type_errors,
        "required": [str(item) for item in required],
        "properties": sorted(str(item) for item in properties),
    }


def normalize_registered_json_arguments(
    *,
    tool_id: str,
    arguments: dict[str, Any],
    registry: ToolRegistry,
) -> dict[str, Any]:
    """Canonicalize structured values for registry fields declared as JSON text.

    Several CLI adapters expose a JSON payload through one string argument.  A
    provider may reasonably emit that payload as an object or array; rejecting
    it as ``expected string`` wastes a tool turn even though no semantic fact is
    missing.  Only fields whose registry semantic type says ``json`` and whose
    provider-facing schema is a string are serialized.  Native object/array
    schemas and every unrelated field keep their original type.
    """

    schema = registry.parameters_schema(tool_id)
    properties = schema.get("properties") if isinstance(schema, dict) else {}
    if not isinstance(properties, dict):
        return arguments
    normalized = dict(arguments)
    for name, value in arguments.items():
        property_schema = properties.get(name)
        if not isinstance(property_schema, dict):
            continue
        semantic_type = str(property_schema.get("x-semantic-type") or "")
        if (
            str(property_schema.get("type") or "") == "string"
            and "json" in semantic_type.lower()
            and isinstance(value, (dict, list))
        ):
            normalized[name] = json.dumps(
                value,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
    return normalized


def normalize_tool_runtime_result(
    result: Any,
    *,
    engagement_id: str = "",
    run_id: str = "",
    agent_role: str = "host_pentest",
    worker_kind: str = "host_tool_runtime",
    namespace: str | None = None,
    asset_id: str = "",
) -> ToolGatewayResult:
    """Normalize a Tool Runtime result and mint its canonical evidence identity."""

    output = getattr(result, "output", None)
    if output is None:
        return ToolGatewayResult(
            tool_id="",
            status="failed",
            error="tool_runtime_result_missing_output",
        )
    stdout = getattr(output, "stdout", "")
    payload: dict[str, Any] = {}
    if isinstance(stdout, str) and stdout.strip():
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = {}
        if isinstance(parsed, dict):
            payload = parsed
    request_arguments = dict(getattr(output, "request_arguments", {}) or {})
    for stage_name in ("change", "rollback", "readback"):
        stage_arguments = request_arguments.get(stage_name)
        if isinstance(stage_arguments, dict) and stage_arguments.get("url"):
            request_arguments.setdefault("url", str(stage_arguments["url"]))
            break
    if asset_id:
        request_arguments.setdefault("asset_id", asset_id)
    artifact_paths = tuple(str(item) for item in getattr(output, "artifact_paths", ()) or ())
    normalized_output = ToolOutput(
        tool_id=str(getattr(output, "tool_id") or ""),
        command=tuple(str(item) for item in getattr(output, "command", ()) or ()),
        status=str(getattr(output, "status") or ""),
        returncode=getattr(output, "returncode", None),
        stdout=str(stdout or ""),
        stderr=str(getattr(output, "stderr", "") or ""),
        started_at=str(getattr(output, "started_at", "") or ""),
        ended_at=str(getattr(output, "ended_at", "") or ""),
        artifact_paths=artifact_paths,
        parsed_findings=tuple(
            dict(item) for item in getattr(output, "parsed_findings", ()) or ()
        ),
        summary=str(getattr(output, "summary", "") or ""),
        request_arguments=request_arguments,
    )
    if normalized_output.summary and not payload.get("summary"):
        # Some tools return a prose HTTP response or a bare artifact read.
        # Their stdout is not JSON, but the runtime summary is still the
        # observation the Agent needs to decide its next action.
        payload["summary"] = normalized_output.summary
    observation = ToolObservation(
        tool_id=normalized_output.tool_id,
        status=normalized_output.status,
        command=list(normalized_output.command),
        returncode=normalized_output.returncode,
        summary=normalized_output.summary,
        parsed_findings=list(normalized_output.parsed_findings),
        observation_packet={
            "summary": normalized_output.summary,
            "key_facts": [],
            "worker_kind": worker_kind,
            "agent_role": agent_role,
            "information_source": "observation",
        },
        failure_category=None,
        artifact_paths=list(artifact_paths),
        request_arguments=request_arguments,
    )
    envelope = build_tool_result_envelope(
        normalized_output,
        observation,
        engagement_id=engagement_id or None,
        run_id=run_id or None,
        agent_role=agent_role,
        worker_kind=worker_kind,
        namespace=namespace,
    )
    envelope_payload = envelope.model_dump(mode="json")
    artifact_refs = {
        "workflow_stdout": artifact.artifact_uri
        for artifact in envelope.artifact_refs[:1]
        if artifact.artifact_uri
    }
    evidence_records = tuple(ref.model_dump(mode="json") for ref in envelope.evidence_refs)
    return ToolGatewayResult(
        tool_id=normalized_output.tool_id,
        status=normalized_output.status,
        payload=payload,
        artifact_refs=artifact_refs,
        evidence_refs=tuple(ref.evidence_id for ref in envelope.evidence_refs),
        request_arguments=request_arguments,
        envelope=envelope_payload,
        evidence_records=evidence_records,
        error=str(getattr(output, "stderr") or ""),
    )


class ToolRuntimeCallableGateway:
    """Adapt an existing Tool Runtime callable to the gateway contract."""

    def __init__(
        self,
        executor: Callable[[str, dict[str, Any]], Any],
        *,
        engagement_id: str = "",
        run_id: str = "",
        agent_role: str = "host_pentest",
        worker_kind: str = "host_tool_runtime",
        namespace: str | None = None,
        asset_id: str = "",
        registry: ToolRegistry | None = None,
        policy_tracker: PolicyViolationTracker | None = None,
        known_tool_ids: Iterable[str] | None = None,
    ) -> None:
        self.executor = executor
        self.engagement_id = engagement_id
        self.run_id = run_id
        self.agent_role = agent_role
        self.worker_kind = worker_kind
        self.namespace = namespace
        self.asset_id = asset_id
        self.registry = registry
        self.policy_tracker = policy_tracker or PolicyViolationTracker()
        self.known_tool_ids = (
            frozenset(str(item).strip() for item in known_tool_ids if str(item).strip())
            if known_tool_ids is not None
            else None
        )
        self.calls: list[dict[str, Any]] = []
        self.last_runtime_result: Any = None

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        started = time.perf_counter()
        self.last_runtime_result = None
        if self.registry is not None and self.registry.has(tool_id):
            arguments = normalize_registered_json_arguments(
                tool_id=tool_id,
                arguments=arguments,
                registry=self.registry,
            )
        suppressed = self.policy_tracker.suppression_for(
            tool_id=tool_id,
            arguments=arguments,
        )
        if suppressed is not None:
            self.calls.append(self._trace(suppressed, started))
            return suppressed
        if self.known_tool_ids is not None and tool_id not in self.known_tool_ids:
            result = ToolGatewayResult(
                tool_id=tool_id,
                status="unknown_tool",
                payload={
                    "error": "unknown_tool",
                    "correction": "Use a tool id present in the current function tool payload.",
                },
                request_arguments=dict(arguments),
                error=f"unknown_tool:{tool_id}",
            )
            self.calls.append(self._trace(result, started))
            return result
        registry_has_tool = bool(
            self.registry is not None and self.registry.has(tool_id)
        )
        if registry_has_tool:
            invalid = validate_tool_arguments(
                tool_id=tool_id,
                arguments=arguments,
                registry=self.registry,
            )
            if invalid:
                result = ToolGatewayResult(
                    tool_id=tool_id,
                    status="invalid_arguments",
                    payload=invalid,
                    request_arguments=dict(arguments),
                    error="tool_arguments_invalid",
                )
                self.calls.append(self._trace(result, started))
                return result
        try:
            runtime_result = self.executor(tool_id, arguments)
        except ExecutionCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - a bad tool is an observation, not a run stop.
            result = ToolGatewayResult(
                tool_id=tool_id,
                status="failed",
                payload={
                    "error": "tool_execution_failed",
                    "error_type": type(exc).__name__,
                    "message": str(exc)[:1200],
                },
                request_arguments=dict(arguments),
                error=f"{type(exc).__name__}: {exc}"[:1200],
            )
            self.calls.append(self._trace(result, started))
            return result
        self.last_runtime_result = runtime_result
        result = normalize_tool_runtime_result(
            runtime_result,
            engagement_id=self.engagement_id,
            run_id=self.run_id,
            agent_role=self.agent_role,
            worker_kind=self.worker_kind,
            namespace=self.namespace,
            asset_id=self.asset_id,
        )
        policy_correction = self.policy_tracker.record(result, arguments=arguments)
        if policy_correction is not None:
            self.last_runtime_result = None
            self.calls.append(self._trace(policy_correction, started))
            return policy_correction
        self.calls.append(self._trace(result, started))
        return result

    def _trace(self, result: ToolGatewayResult, started: float) -> dict[str, Any]:
        return {
            "tool_id": result.tool_id,
            "status": result.status,
            "duration_ms": round((time.perf_counter() - started) * 1000),
            "engagement_id": self.engagement_id,
            "run_id": self.run_id,
            "agent_role": self.agent_role,
            "worker_kind": self.worker_kind,
            "information_source": "native_tool_runtime",
            "envelope_id": result.envelope.get("envelope_id") or "",
            "evidence_count": len(result.evidence_records),
        }


class CancellableToolGateway:
    """Check cancellation before and after the wrapped gateway call."""

    def __init__(self, *, gateway: ToolGateway, cancellation: ExecutionCancellation) -> None:
        self.gateway = gateway
        self.cancellation = cancellation

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        self.cancellation.raise_if_cancelled()
        result = self.gateway.execute(tool_id, arguments)
        if self.cancellation.cancelled:
            return ToolGatewayResult(
                tool_id=tool_id,
                status="cancelled",
                payload={"reason": self.cancellation.reason},
                error=self.cancellation.reason,
            )
        return result


class ToolDispatchGateway:
    """Route one model-selected tool through the native or external MCP gateway."""

    def __init__(
        self,
        *,
        native_gateway: ToolGateway,
        external_mcp_gateway: ToolGateway,
    ) -> None:
        self.native_gateway = native_gateway
        self.external_mcp_gateway = external_mcp_gateway

    @property
    def calls(self) -> list[dict[str, Any]]:
        return [
            *getattr(self.native_gateway, "calls", []),
            *getattr(self.external_mcp_gateway, "calls", []),
        ]

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        if tool_id.startswith("external_mcp:"):
            return self.external_mcp_gateway.execute(tool_id, arguments)
        return self.native_gateway.execute(tool_id, arguments)


class ExternalMCPToolGateway:
    """Normalize an external MCP response without minting target evidence.

    External MCP results are external-service context, not observations made
    against the authorized target.  They therefore deliberately carry no
    ``evidence_records`` here; a later knowledge envelope may cite them, but the
    proof chain must not treat them as target-side evidence.
    """

    def __init__(
        self,
        executor: Callable[[str, dict[str, Any]], Any],
        *,
        engagement_id: str = "",
        run_id: str = "",
        agent_role: str = "",
        worker_kind: str = "",
        policy_tracker: PolicyViolationTracker | None = None,
    ) -> None:
        self.executor = executor
        self.engagement_id = engagement_id
        self.run_id = run_id
        self.agent_role = agent_role
        self.worker_kind = worker_kind
        self.policy_tracker = policy_tracker or PolicyViolationTracker()
        self.calls: list[dict[str, Any]] = []

    def execute(self, tool_id: str, arguments: dict[str, Any]) -> ToolGatewayResult:
        started = time.perf_counter()
        suppressed = self.policy_tracker.suppression_for(
            tool_id=tool_id,
            arguments=arguments,
        )
        if suppressed is not None:
            self.calls.append(self._trace(suppressed, started))
            return suppressed
        response = self.executor(tool_id, arguments)
        raw_status = str(self._response_value(response, "status", "failed") or "failed")
        decision = str(self._response_value(response, "decision", "") or "")
        result = self._response_value(response, "result", None)
        result = dict(result) if isinstance(result, Mapping) else {}
        blocked_reason = str(result.get("blocked_reason") or "").strip()
        if blocked_reason:
            result = {**result, "blocked_reason": blocked_reason}
        response_preview = str(self._response_value(response, "response_preview", "") or "")
        if response_preview and "response_preview" not in result:
            result["response_preview"] = response_preview
        if decision and "decision" not in result:
            result["decision"] = decision
        response_arguments = self._response_value(response, "arguments", None)
        artifact_refs = self._resource_refs(tool_id, result)
        gateway_result = ToolGatewayResult(
            tool_id=str(self._response_value(response, "tool_id", "") or tool_id),
            status=self._status(raw_status=raw_status, decision=decision),
            payload=result,
            artifact_refs=artifact_refs,
            request_arguments=dict(
                response_arguments
                if isinstance(response_arguments, Mapping)
                else arguments
            ),
            error=str(self._response_value(response, "error", "") or ""),
        )
        policy_correction = self.policy_tracker.record(
            gateway_result,
            arguments=arguments,
        )
        if policy_correction is not None:
            self.calls.append(self._trace(policy_correction, started))
            return policy_correction
        self.calls.append(self._trace(gateway_result, started))
        return gateway_result

    @staticmethod
    def _resource_refs(tool_id: str, result: Mapping[str, Any]) -> dict[str, str]:
        resource_uris: list[str] = []
        explicit_uri = str(result.get("mcp_resource_uri") or result.get("resource_uri") or "")
        if explicit_uri:
            resource_uris.append(explicit_uri)
        resources = result.get("resources")
        if isinstance(resources, list):
            resource_uris.extend(
                str(item.get("uri") or "")
                for item in resources[:8]
                if isinstance(item, Mapping) and item.get("uri")
            )
        resource_uris = list(dict.fromkeys(resource_uris))[:8]
        refs: dict[str, str] = {}
        for index, resource_uri in enumerate(resource_uris[:8]):
            canonical_uri = canonical_external_mcp_resource_uri(
                tool_id=tool_id,
                resource_uri=resource_uri,
            )
            if canonical_uri:
                refs["external_mcp_resource" if index == 0 else f"external_mcp_resource_{index}"] = canonical_uri
        return refs

    @staticmethod
    def _response_value(response: Any, key: str, default: Any = None) -> Any:
        if isinstance(response, Mapping):
            return response.get(key, default)
        return getattr(response, key, default)

    @staticmethod
    def _status(*, raw_status: str, decision: str) -> str:
        if decision == "needs_user_gate":
            return "needs_user_gate"
        if decision == "block" or raw_status == "blocked":
            return "blocked"
        if raw_status == "called" and decision in {"", "allow"}:
            return "success"
        if raw_status == "dry_run" and decision in {"", "allow", "dry_run"}:
            return "dry_run"
        return "failed"

    def _trace(self, result: ToolGatewayResult, started: float) -> dict[str, Any]:
        return {
            "tool_id": result.tool_id,
            "status": result.status,
            "duration_ms": round((time.perf_counter() - started) * 1000),
            "engagement_id": self.engagement_id,
            "run_id": self.run_id,
            "agent_role": self.agent_role,
            "worker_kind": self.worker_kind,
            "information_source": "external_mcp",
            "evidence_count": 0,
            "decision": str(result.payload.get("decision") or ""),
            "resource_count": len(result.artifact_refs),
        }
