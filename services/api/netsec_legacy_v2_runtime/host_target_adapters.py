"""Adapters for running the persistent Host target loop as a shadow path.

The loop core is deliberately transport-neutral.  These adapters connect it to
the same model, Tool Gateway, Evidence Judge and LangGraph checkpoint authority
used by the product path without activating a Host task.
"""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Protocol, TypedDict

from agent.core.tool_call import parse_tool_arguments_lenient

from netsec_agent_framework.checkpoints import durable_checkpointer
from netsec_agent_framework.execution_core import LangGraphExecutionCore
from netsec_agent_framework.sdk_tool_execution import execute_call_batch_with_tool_node
from .host_target_loop import (
    _MAX_TOOL_CALLS_PER_TURN,
    _canonical_endpoint,
    _declared_proof_channel_endpoints,
    HostTargetLoopState,
    host_read_receipt_for,
    host_tool_reuse_key,
    open_obligation_ids,
    open_evidence_opportunities,
    tool_result_summary,
)
from netsec_agent_framework.tool_evidence_contract import normalize_tool_typed_evidence_facts
from netsec_agent_framework.tool_gateway import (
    ExecutionCancellation,
    ExecutionCancelledError,
    ToolGateway,
    ToolGatewayResult,
    durable_mutation_signal,
)


class HostTargetAdapterContractError(RuntimeError):
    """Raised when an injected product service breaks the target-loop contract."""


class HostTargetPolicyBlocked(HostTargetAdapterContractError):
    """A schema-valid call intentionally blocked by the target proof policy."""


class HostModelProvider(Protocol):
    def __call__(self, state: HostTargetLoopState) -> Mapping[str, Any]:
        """Return one structured Agent decision turn."""


class HostClaimProvider(Protocol):
    def __call__(
        self,
        claims: tuple[dict[str, Any], ...],
        state: HostTargetLoopState,
    ) -> Iterable[Mapping[str, Any]] | Mapping[str, Any]:
        """Judge submitted claims independently from the proving Agent."""


EvidenceVerifier = Callable[
    [tuple[dict[str, Any], ...], HostTargetLoopState],
    tuple[Iterable[Mapping[str, Any]], Mapping[str, Any]],
]
SelfReviewGate = Callable[
    [Iterable[Mapping[str, Any]]],
    tuple[Iterable[Mapping[str, Any]], Mapping[str, Any]],
]
ToolParallelSafety = Callable[[Mapping[str, Any]], bool]
ToolMutationClassifier = Callable[[Mapping[str, Any]], bool]
ToolCallPreparer = Callable[
    [Mapping[str, Any], HostTargetLoopState],
    Mapping[str, Any],
]
HostTargetEventEmitter = Callable[
    [str, dict[str, Any], HostTargetLoopState],
    Any,
]


class HostModelTurnAdapter:
    """Adapt one provider call to the loop's cancellation-aware turn port."""

    def __init__(
        self,
        provider: HostModelProvider,
        *,
        cancellation: ExecutionCancellation | None = None,
    ) -> None:
        self.provider = provider
        self.cancellation = cancellation or ExecutionCancellation()

    def __call__(self, state: HostTargetLoopState) -> dict[str, Any]:
        self.cancellation.raise_if_cancelled()
        turn = self.provider(state.model_copy(deep=True))
        self.cancellation.raise_if_cancelled()
        if not isinstance(turn, Mapping):
            raise HostTargetAdapterContractError("model provider must return a mapping")
        return dict(turn)


_REUSE_METADATA_ARGUMENTS = frozenset(
    {
        "asset_id",
        "evidence_goal",
        "fresh_observation",
        "intentional_refresh",
        "reason",
        "reuse_policy",
    }
)


def _canonical_reuse_arguments(arguments: Any) -> dict[str, Any]:
    """Remove platform-added narration before comparing read-only calls.

    The runtime adds ``asset_id`` and model prompts often add a fresh ``reason``.
    Those fields are not part of a curl/schema request.  Including them made the
    same read-only call execute again on every turn and was a direct source of
    r35's repeated artifact reads.
    """

    if not isinstance(arguments, Mapping):
        return {}
    return {
        str(key): value
        for key, value in arguments.items()
        if str(key) not in _REUSE_METADATA_ARGUMENTS
    }


class HostToolGatewayAdapter:
    """Execute one model tool batch through the canonical Tool Gateway.

    Calls are serial by default.  Parallel execution is opt-in through
    ``parallel_safe`` so a mutating, state-changing or gated call can never be
    parallelized merely because it appeared in the same model turn.
    """

    def __init__(
        self,
        gateway: ToolGateway,
        *,
        cancellation: ExecutionCancellation | None = None,
        parallel_safe: ToolParallelSafety | None = None,
        state_mutating: ToolMutationClassifier | None = None,
        prepare_call: ToolCallPreparer | None = None,
        argument_validator: Callable[[str, dict[str, Any]], None] | None = None,
        max_workers: int = 4,
    ) -> None:
        self.gateway = gateway
        self.cancellation = cancellation or ExecutionCancellation()
        self.parallel_safe = parallel_safe
        self.state_mutating = state_mutating
        self.prepare_call = prepare_call
        self.argument_validator = argument_validator
        self.max_workers = max(1, int(max_workers))
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def __call__(
        self,
        calls: tuple[dict[str, Any], ...],
        state: HostTargetLoopState,
    ) -> tuple[dict[str, Any], ...]:
        self.cancellation.raise_if_cancelled()
        normalized_calls: list[tuple[int, dict[str, Any]]] = []
        preflight_results: list[tuple[int, dict[str, Any]]] = []
        for index, call in enumerate(calls):
            try:
                prepared = (
                    self.prepare_call(call, state)
                    if self.prepare_call is not None
                    else call
                )
                normalized = self._validate_call(prepared, state=state)
                if self.argument_validator is not None:
                    self.argument_validator(
                        str(normalized["tool_id"]),
                        normalized["arguments"],
                    )
                normalized_calls.append((index, normalized))
            except HostTargetPolicyBlocked as exc:
                preflight_results.append(
                    (index, self._policy_blocked_result(call, index, exc))
                )
            except (HostTargetAdapterContractError, TypeError, ValueError) as exc:
                # Model output is untrusted input.  A malformed call must become
                # an observation the Agent can repair on the next turn, not a
                # terminal Host-session failure.  Gateway/evidence integrity
                # violations raised after execution remain fail-closed.
                preflight_results.append(
                    (index, self._invalid_call_result(call, index, exc))
                )
        if (
            len(normalized_calls) > 1
            and self.parallel_safe is not None
            and all(self.parallel_safe(call) for _index, call in normalized_calls)
        ):
            executable_calls, duplicate_of = self._dedupe_batch_reads(normalized_calls)
            outcomes, _paired_tool_call_ids = execute_call_batch_with_tool_node(
                tuple(
                    lambda index=index, call=call: self._execute_or_reuse(
                        call,
                        index,
                        state,
                    )
                    for index, call in executable_calls
                ),
                max_concurrency=min(
                    self.max_workers,
                    max(1, len(executable_calls)),
                ),
            )
            collected = []
            for (index, _call), outcome in zip(executable_calls, outcomes):
                if isinstance(outcome, ExecutionCancelledError):
                    raise outcome
                if isinstance(outcome, Exception):
                    raise outcome
                collected.append((index, outcome))
            by_index = {index: result for index, result in collected}
            for duplicate_index, primary_index in duplicate_of.items():
                primary = by_index.get(primary_index)
                if primary is None:
                    continue
                call = next(
                    item
                    for idx, item in normalized_calls
                    if idx == duplicate_index
                )
                collected.append(
                    (
                        duplicate_index,
                        self._reuse_batch_result(primary, call, duplicate_index),
                    )
                )
            results = collected
        else:
            collected: list[tuple[int, dict[str, Any]]] = []
            batch_seen: dict[str, tuple[int, dict[str, Any]]] = {}
            for index, call in normalized_calls:
                try:
                    key = self._batch_reuse_key(call)
                    prior = batch_seen.get(key) if key else None
                    if prior is not None:
                        collected.append(
                            (
                                index,
                                self._reuse_batch_result(prior[1], call, index),
                            )
                        )
                        continue
                    result = self._execute_or_reuse(call, index, state)
                    collected.append(
                        (index, result)
                    )
                    if key:
                        batch_seen[key] = (index, result)
                except ExecutionCancelledError:
                    break
            results = collected
        return tuple(
            result
            for _index, result in sorted(
                (*results, *preflight_results),
                key=lambda item: item[0],
            )
        )

    def _batch_reuse_key(self, call: Mapping[str, Any]) -> str:
        # Identical actions in one model batch describe one intent. This applies
        # to writes as well: replaying the same POST twice cannot introduce new
        # information beyond the first response and can duplicate a side effect.
        # ``fresh_observation`` only permits refresh across turns; it cannot make
        # two byte-identical actions in the same planned batch distinct intents.
        return host_tool_reuse_key(
            str(call.get("tool_id") or ""),
            call.get("arguments"),
        )

    @staticmethod
    def _observation_control(call: Mapping[str, Any]) -> dict[str, Any]:
        arguments = call.get("arguments")
        arguments = arguments if isinstance(arguments, Mapping) else {}
        return {
            "fresh_observation": bool(
                call.get("fresh_observation")
                or arguments.get("fresh_observation")
            ),
            "reuse_policy": str(
                call.get("reuse_policy")
                or arguments.get("reuse_policy")
                or "reuse_read_only"
            ),
        }

    def _dedupe_batch_reads(
        self,
        calls: list[tuple[int, dict[str, Any]]],
    ) -> tuple[list[tuple[int, dict[str, Any]]], dict[int, int]]:
        executable: list[tuple[int, dict[str, Any]]] = []
        duplicate_of: dict[int, int] = {}
        seen: dict[str, int] = {}
        for index, call in calls:
            key = self._batch_reuse_key(call)
            if key and key in seen:
                duplicate_of[index] = seen[key]
                continue
            if key:
                seen[key] = index
            executable.append((index, call))
        return executable, duplicate_of

    def _reuse_batch_result(
        self,
        prior: Mapping[str, Any],
        call: Mapping[str, Any],
        index: int,
    ) -> dict[str, Any]:
        prior_status = str(prior.get("status") or "").strip().lower()
        status = (
            "reused_prior_result"
            if prior_status in {"success", "completed", "ok", "reused_prior_result"}
            else "duplicate_call_after_failure"
        )
        reused = {
            **dict(prior),
            "call_id": str(
                call.get("call_id") or call.get("id") or f"call-{index + 1}"
            ),
            "status": status,
            "reused_from_call_id": str(prior.get("call_id") or ""),
            "duration_ms": 0,
            "observation_control": {
                **self._observation_control(call),
                "reused_prior_result": True,
                **(
                    {"suppressed_duplicate_mutation": True}
                    if self._call_mutates_target(call)
                    else {}
                ),
            },
        }
        with self._lock:
            self.calls.append(
                {
                    "tool_id": call["tool_id"],
                    "status": status,
                    "reused_from_call_id": reused["reused_from_call_id"],
                    "evidence_count": len(reused.get("evidence_refs") or ()),
                }
            )
        return reused

    def _execute_or_reuse(
        self,
        call: dict[str, Any],
        index: int,
        state: HostTargetLoopState,
    ) -> dict[str, Any]:
        can_reuse = self._can_reuse_call(call)
        prior = self._prior_successful_result(state, call) if can_reuse else None
        if prior is None:
            return {
                **self._execute_one(call, index),
                "observation_control": self._observation_control(call),
            }
        reused = {
            **prior,
            "call_id": str(
                call.get("call_id") or call.get("id") or f"call-{index + 1}"
            ),
            "status": "reused_prior_result",
            "reused_from_call_id": str(prior.get("call_id") or ""),
            "duration_ms": 0,
            "observation_control": {
                **self._observation_control(call),
                "reused_prior_result": True,
                **(
                    {"suppressed_duplicate_mutation": True}
                    if self._call_mutates_target(call)
                    else {}
                ),
            },
        }
        with self._lock:
            self.calls.append(
                {
                    "tool_id": call["tool_id"],
                    "status": "reused_prior_result",
                    "reused_from_call_id": reused["reused_from_call_id"],
                    "evidence_count": len(reused.get("evidence_refs") or ()),
                }
            )
        return reused

    def _can_reuse_call(self, call: Mapping[str, Any]) -> bool:
        # Exact successful action identity is a statement about intent. Reads
        # are always reusable; writes are suppressed unless the model explicitly
        # requests a fresh execution. Re-running an exact successful POST cannot
        # discover a new response and may duplicate a target-side side effect.
        return not self._explicit_refresh_requested(call)

    @staticmethod
    def _explicit_refresh_requested(call: Mapping[str, Any]) -> bool:
        arguments = call.get("arguments")
        arguments = arguments if isinstance(arguments, Mapping) else {}
        return bool(
            call.get("fresh_observation")
            or arguments.get("fresh_observation")
            or call.get("intentional_refresh")
            or arguments.get("intentional_refresh")
            or str(call.get("reuse_policy") or arguments.get("reuse_policy") or "")
            == "refresh"
            or arguments.get("force_new_login") is True
        )

    @staticmethod
    def _state_neutral_read_call(call: Mapping[str, Any]) -> bool:
        """Curl reuse/dedup is limited to methods that do not write target state."""

        if str(call.get("tool_id") or "") != "curl_http_probe":
            return True
        arguments = call.get("arguments")
        arguments = arguments if isinstance(arguments, Mapping) else {}
        return str(arguments.get("method") or "GET").strip().upper() in {
            "GET",
            "HEAD",
        }

    def _call_mutates_target(self, call: Mapping[str, Any]) -> bool:
        if self.state_mutating is not None:
            return bool(self.state_mutating(call))
        return not self._state_neutral_read_call(call)

    @staticmethod
    def _prior_successful_result(
        state: HostTargetLoopState,
        call: Mapping[str, Any],
    ) -> dict[str, Any] | None:
        tool_id = str(call.get("tool_id") or "")
        arguments = _canonical_reuse_arguments(call.get("arguments"))
        receipt = host_read_receipt_for(state, tool_id, arguments)
        if receipt is not None:
            return receipt
        for prior in reversed(state.recent_results):
            if str(prior.get("tool_id") or "") != tool_id:
                continue
            if (
                _canonical_reuse_arguments(prior.get("request_arguments"))
                != arguments
            ):
                continue
            if str(prior.get("status") or "") not in {
                "success",
                "completed",
                "reused_prior_result",
            }:
                continue
            if prior.get("evidence_refs") or prior.get("artifact_refs"):
                return dict(prior)
        return None

    @staticmethod
    def _validate_call(
        call: Mapping[str, Any],
        *,
        state: HostTargetLoopState | None = None,
    ) -> dict[str, Any]:
        tool_id = str(call.get("tool_id") or call.get("name") or "").strip()
        arguments = call.get("arguments")
        if not tool_id:
            raise HostTargetAdapterContractError("tool call has no tool_id")
        if arguments is None:
            arguments = {}
        elif isinstance(arguments, str):
            arguments = parse_tool_arguments_lenient(arguments)
        if not isinstance(arguments, Mapping):
            raise HostTargetAdapterContractError(
                f"tool call {tool_id!r} arguments must be an object"
            )
        normalized_arguments = dict(arguments)
        # Observation reuse is a Host scheduling contract, not part of the
        # underlying tool schema. Providers sometimes serialize the control
        # fields inside ``arguments`` even though the tool itself rejects
        # additionalProperties. Preserve their meaning on the call envelope so
        # dedup/refresh still works, while dispatching only the registered tool
        # parameters.
        observation_control: dict[str, Any] = {}
        for key in (
            "fresh_observation",
            "reuse_policy",
            "intentional_refresh",
        ):
            if key not in normalized_arguments:
                continue
            value = normalized_arguments.pop(key)
            if value not in (None, "", [], {}):
                observation_control[key] = value
        call_reason = str(
            call.get("reason")
            or call.get("why")
            or call.get("rationale")
            or ""
        ).strip()
        argument_reason = str(normalized_arguments.get("reason") or "").strip()
        for alias in ("evidence_goal", "observation_goal", "expected_observation"):
            alias_value = str(normalized_arguments.pop(alias, "") or "").strip()
            if not alias_value:
                continue
            target_reason = argument_reason or call_reason
            if alias_value not in target_reason:
                target_reason = f"{target_reason}; {alias}: {alias_value}".strip("; ")
            if argument_reason:
                argument_reason = target_reason
            else:
                call_reason = target_reason
        if call_reason and not argument_reason:
            # ``reason`` is part of every registered tool schema, while the
            # provider commonly places it once at call level.  They describe the
            # same audit fact; requiring the model to duplicate the string is a
            # mechanical schema failure, not a security decision.
            normalized_arguments["reason"] = call_reason
        elif argument_reason:
            normalized_arguments["reason"] = argument_reason
        mutation_signal = durable_mutation_signal(tool_id, normalized_arguments)
        request_endpoint = _canonical_endpoint(
            normalized_arguments.get("url")
            or normalized_arguments.get("target")
            or normalized_arguments.get("endpoint")
            or normalized_arguments.get("uri")
        )
        if (
            mutation_signal
            and request_endpoint
            not in (
                _declared_proof_channel_endpoints(state)
                if state is not None
                else frozenset()
            )
        ):
            raise HostTargetPolicyBlocked(
                "state_change_requires_rollback_workflow: "
                f"signal={mutation_signal}. Use http_state_change_workflow with "
                "baseline (for credential changes), change, post_change_readback, "
                "rollback and readback; raw mutating curl/browser calls are not executable."
            )
        prepared_call = {
            **dict(call),
            "tool_id": tool_id,
            "arguments": normalized_arguments,
        }
        prepared_call.update(observation_control)
        return prepared_call

    @staticmethod
    def _policy_blocked_result(
        call: Mapping[str, Any],
        index: int,
        exc: BaseException,
    ) -> dict[str, Any]:
        tool_id = str(call.get("tool_id") or call.get("name") or "").strip()
        message = str(exc or "blocked by target policy")
        arguments = call.get("arguments")
        return {
            "call_id": str(
                call.get("call_id") or call.get("id") or f"call-{index + 1}"
            ),
            "tool_id": tool_id,
            "argument_fingerprint": host_tool_reuse_key(tool_id, arguments),
            "status": "blocked",
            "summary": f"tool_policy_blocked: {message}"[:4000],
            "payload": {
                "error": "tool_policy_blocked",
                "blocked_reason": "state_change_requires_rollback_workflow",
                "correction": (
                    "Use http_state_change_workflow with a complete change, readback, "
                    "rollback and restoration proof, or choose a read-only observation."
                ),
            },
            "artifact_refs": {},
            "evidence_refs": [],
            "evidence_records": [],
            "typed_evidence_facts": [],
            "request_arguments": (
                dict(arguments) if isinstance(arguments, Mapping) else {}
            ),
            "envelope_id": "",
            "envelope": {},
            "error": "tool_policy_blocked",
            "duration_ms": 0,
        }

    @staticmethod
    def _invalid_call_result(
        call: Mapping[str, Any],
        index: int,
        exc: BaseException,
    ) -> dict[str, Any]:
        tool_id = str(
            call.get("tool_id")
            or call.get("name")
            or ((call.get("function") or {}).get("name") if isinstance(call.get("function"), Mapping) else "")
            or "invalid_tool_call"
        ).strip()
        call_id = str(
            call.get("call_id")
            or call.get("id")
            or f"call-{index + 1}"
        ).strip()
        message = str(exc or "invalid tool call")
        return {
            "call_id": call_id,
            "tool_id": tool_id,
            "argument_fingerprint": host_tool_reuse_key(tool_id, call.get("arguments")),
            "status": "invalid_arguments",
            "summary": (
                "tool_arguments_invalid: the model call was rejected before "
                "execution. Return a JSON object matching the tool schema. "
                f"detail={message}"
            )[:4000],
            "payload": {
                "error": "tool_arguments_invalid",
                "correction": (
                    "Re-emit this call with an object-valued arguments field "
                    "that satisfies the selected tool schema."
                ),
                "detail": message[:1000],
            },
            "artifact_refs": {},
            "evidence_refs": [],
            "evidence_records": [],
            "typed_evidence_facts": [],
            "request_arguments": {},
            "envelope_id": "",
            "envelope": {},
            "error": "tool_arguments_invalid",
            "duration_ms": 0,
        }

    def _execute_one(
        self,
        call: dict[str, Any],
        index: int,
    ) -> dict[str, Any]:
        self.cancellation.raise_if_cancelled()
        started = time.perf_counter()
        raw_result = self.gateway.execute(call["tool_id"], call["arguments"])
        duration_ms = max(0, round((time.perf_counter() - started) * 1000))
        result = (
            raw_result
            if isinstance(raw_result, ToolGatewayResult)
            else ToolGatewayResult.from_mapping(dict(raw_result))
        )
        if result.status == "cancelled":
            raise ExecutionCancelledError(result.error or "execution_cancelled")
        normalized = self._normalize_result(
            call,
            result,
            index,
            duration_ms=duration_ms,
        )
        with self._lock:
            self.calls.append(dict(normalized))
        return normalized

    @staticmethod
    def _normalize_result(
        call: Mapping[str, Any],
        result: ToolGatewayResult,
        index: int,
        *,
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        requested_tool_id = str(call["tool_id"])
        # ``tool_call`` is the stable dynamic-dispatch wrapper.  Its runtime
        # result correctly names the concrete capability it invoked (for
        # example ``curl_http_probe``); that is the effective tool identity the
        # target state, metrics and evidence should retain.  Treating the
        # wrapper-to-concrete transition as an identity violation terminated a
        # valid Host turn.  A different concrete-to-concrete switch remains
        # fail-closed.
        dynamic_dispatch = (
            requested_tool_id == "tool_call"
            and bool(str(result.tool_id or "").strip())
        )
        if (
            result.tool_id
            and result.tool_id != requested_tool_id
            and not dynamic_dispatch
        ):
            raise HostTargetAdapterContractError(
                f"tool gateway changed identity {requested_tool_id!r} to {result.tool_id!r}"
            )
        effective_tool_id = (
            str(result.tool_id)
            if dynamic_dispatch
            else requested_tool_id
        )
        evidence_records = tuple(dict(item) for item in result.evidence_records)
        record_ids = tuple(
            str(item.get("evidence_id") or item.get("id") or "").strip()
            for item in evidence_records
        )
        evidence_refs = tuple(str(item).strip() for item in result.evidence_refs if str(item).strip())
        if any(not evidence_id for evidence_id in record_ids):
            raise HostTargetAdapterContractError(
                f"tool {call['tool_id']!r} returned evidence without an evidence_id"
            )
        missing_records = tuple(
            evidence_id for evidence_id in evidence_refs if evidence_id not in record_ids
        )
        if missing_records:
            raise HostTargetAdapterContractError(
                f"tool {call['tool_id']!r} cited evidence with no canonical record: "
                + ", ".join(missing_records)
            )
        if evidence_refs and not result.envelope:
            raise HostTargetAdapterContractError(
                f"tool {call['tool_id']!r} returned target evidence without an envelope"
            )
        summary = tool_result_summary(
            {
                "summary": result.payload.get("summary"),
                "status": result.status,
                "payload": result.payload,
                "envelope": dict(result.envelope),
                "error": result.error,
            },
            limit=4000,
        )
        if result.status == "invalid_arguments":
            details: list[str] = []
            for key in ("missing", "unknown", "type_errors"):
                values = result.payload.get(key)
                if isinstance(values, (list, tuple)) and values:
                    details.append(f"{key}={','.join(str(item) for item in values)}")
            if details:
                summary = "tool_arguments_invalid: " + "; ".join(details)
        request_arguments = dict(result.request_arguments or call["arguments"])
        typed_evidence_facts = normalize_tool_typed_evidence_facts(
            tool_id=effective_tool_id,
            payload=result.payload,
            request_arguments=request_arguments,
            evidence_refs=evidence_refs,
            target_binding=(
                dict(result.envelope.get("target_binding") or {})
                if isinstance(result.envelope.get("target_binding"), Mapping)
                else {}
            ),
            tool_status=result.status,
        )
        return {
            "call_id": str(call.get("call_id") or call.get("id") or f"call-{index + 1}"),
            "tool_id": effective_tool_id,
            "argument_fingerprint": host_tool_reuse_key(
                effective_tool_id,
                call.get("arguments"),
            ),
            "status": result.status,
            "summary": summary,
            "payload": dict(result.payload),
            "artifact_refs": dict(result.artifact_refs),
            "evidence_refs": list(evidence_refs),
            "evidence_records": list(evidence_records),
            "request_arguments": request_arguments,
            "typed_evidence_facts": list(typed_evidence_facts),
            "envelope_id": str(result.envelope.get("envelope_id") or ""),
            "envelope": dict(result.envelope),
            "error": result.error,
            "duration_ms": max(0, int(duration_ms)),
        }


class HostClaimJudgeAdapter:
    """Run an independent Judge and the platform's evidence gates.

    The model Judge decides the claim.  Evidence replay verifies that accepted
    or refuted rows cite immutable target artifacts, and self-review prevents an
    acceptance without a ruled-out counter-hypothesis.
    """

    def __init__(
        self,
        provider: HostClaimProvider,
        *,
        cancellation: ExecutionCancellation | None = None,
        evidence_verifier: EvidenceVerifier | None = None,
        self_review_gate: SelfReviewGate | None = None,
    ) -> None:
        self.provider = provider
        self.cancellation = cancellation or ExecutionCancellation()
        self.evidence_verifier = evidence_verifier
        self.self_review_gate = self_review_gate
        self.last_evidence_report: dict[str, Any] = {}
        self.last_self_review_report: dict[str, Any] = {}
        self.last_model_usage: dict[str, Any] = {}

    def __call__(
        self,
        claims: tuple[dict[str, Any], ...],
        state: HostTargetLoopState,
    ) -> tuple[dict[str, Any], ...]:
        self.cancellation.raise_if_cancelled()
        raw_output = self.provider(claims, state.model_copy(deep=True))
        budget_updates: Mapping[str, Any] = {}
        if isinstance(raw_output, Mapping) and (
            "verdicts" in raw_output or "rows" in raw_output
        ):
            raw_rows = raw_output.get("verdicts") or raw_output.get("rows") or ()
            raw_usage = (
                raw_output.get("usage")
                or raw_output.get("model_usage")
                or {}
            )
            self.last_model_usage = (
                dict(raw_usage) if isinstance(raw_usage, Mapping) else {}
            )
            candidate_updates = raw_output.get("budget_updates")
            if isinstance(candidate_updates, Mapping):
                budget_updates = candidate_updates
        else:
            raw_rows = raw_output
            self.last_model_usage = {}
        for key in (
            "judge_cache_head_messages",
            "judge_cache_head_message_count",
            "judge_conversation",
        ):
            if key not in budget_updates:
                continue
            state.budget[key] = copy.deepcopy(budget_updates[key])
        claims_by_id = {
            str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip(): claim
            for claim in claims
            if str(
                claim.get("obligation_id")
                or claim.get("obligation_ref")
                or ""
            ).strip()
        }
        raw_verdicts: list[dict[str, Any]] = []
        for item in raw_rows:
            if not isinstance(item, Mapping):
                continue
            verdict = dict(item)
            obligation_id = str(
                verdict.get("obligation_id")
                or verdict.get("obligation_ref")
                or ""
            ).strip()
            claim = claims_by_id.get(obligation_id, {})
            # Identity comes from the submitted obligation; the verdict itself
            # remains model-authored.  A Judge commonly omits repeated class and
            # target fields, and those omissions must not bypass the class
            # evidence standard before the Host loop updates its ledger.
            for target_key, source_key in (
                ("claim_kind", "claim_kind"),
                ("category", "claim_class"),
                ("class", "claim_class"),
                ("target", "target"),
                ("method", "method"),
                ("parameter", "parameter"),
            ):
                if str(verdict.get(target_key) or "").strip():
                    continue
                value = str(claim.get(source_key) or "").strip()
                if value:
                    verdict[target_key] = value
            raw_verdicts.append(verdict)
        self.cancellation.raise_if_cancelled()
        verdicts: tuple[dict[str, Any], ...] = tuple(raw_verdicts)
        if self.evidence_verifier is not None:
            verified, report = self.evidence_verifier(verdicts, state)
            verdicts = tuple(
                dict(item) for item in verified if isinstance(item, Mapping)
            )
            self.last_evidence_report = dict(report)
            self.cancellation.raise_if_cancelled()
        if self.self_review_gate is not None:
            reviewed, report = self.self_review_gate(verdicts)
            verdicts = tuple(
                dict(item) for item in reviewed if isinstance(item, Mapping)
            )
            self.last_self_review_report = dict(report)
            self.cancellation.raise_if_cancelled()
        return verdicts


class HostTargetTransitionEventSink:
    """Project target-loop transitions onto the durable event vocabulary."""

    _EVENT_TYPES = {
        "initialize": "host.session.started",
        "agent_turn": "host.agent_turn.completed",
        "tool_actions": "host.tool_batch.completed",
        "human_gate": "host.gate.requested",
        "verify_claims": "host.evidence.judged",
        "finish": "host.session.finished",
        "cancelled": "host.session.cancelled",
        "budget_exhausted": "host.session.finished",
        "contract_repair_exhausted": "host.session.finished",
        "fork": "host.session.forked",
    }

    def __init__(
        self,
        emitter: HostTargetEventEmitter,
        *,
        cancellation: ExecutionCancellation | None = None,
    ) -> None:
        self.emitter = emitter
        self.cancellation = cancellation or ExecutionCancellation()
        self._emitted_fingerprints: set[str] = set()

    def __call__(self, state: HostTargetLoopState, node_id: str) -> None:
        normalized_node = str(node_id or "").strip().lower()
        event_type = self._EVENT_TYPES.get(normalized_node)
        if not event_type:
            raise HostTargetAdapterContractError(
                f"no durable Host session event for transition {node_id!r}"
            )
        terminal_transition = normalized_node in {
            "finish",
            "cancelled",
            "budget_exhausted",
            "contract_repair_exhausted",
            "fork",
        }
        if not terminal_transition:
            self.cancellation.raise_if_cancelled()
        payload = {
            "schema_version": "netsec.host_target_session_event/1",
            "transition": normalized_node,
            "engagement_id": state.engagement_id,
            "mission_id": state.mission_id,
            "host_run_id": state.host_run_id,
            "target": state.target,
            "phase_label": state.phase_label,
            "loop_condition": state.loop_condition,
            "turn_index": state.turn_index,
            "terminal_status": state.terminal_status,
            "completion_status": (
                str(state.terminal_status or normalized_node)
                if normalized_node
                in {"finish", "budget_exhausted", "contract_repair_exhausted"}
                else ""
            ),
            "hypothesis_count": len(state.hypotheses),
            "hypothesis_ids": [
                str(item.get("id") or "")
                for item in state.hypotheses[:32]
                if isinstance(item, Mapping) and str(item.get("id") or "")
            ],
            "obligation_count": len(state.obligations),
            "open_obligation_ids": list(open_obligation_ids(state))[:48],
            "evidence_count": len(state.evidence_refs),
            "evidence_refs": list(dict.fromkeys(state.evidence_refs))[:48],
            "evidence_opportunity_count": len(
                open_evidence_opportunities(state, limit=None)
            ),
            "evidence_opportunities": open_evidence_opportunities(state, limit=12),
            "input_point_count": len(state.input_points),
            "input_points": list(state.input_points)[:64],
            "discovered_endpoint_count": len(state.discovered_endpoints),
            "discovered_endpoints": list(state.discovered_endpoints)[:64],
            "visited_endpoint_count": len(set(state.visited_endpoints)),
            "surface_review_records": list(state.surface_review_records)[:64],
            "tool_shortlist": list(state.tool_shortlist)[:32],
            "tool_usage": {
                str(tool_id): dict(row)
                for tool_id, row in list(state.tool_usage.items())[:64]
                if isinstance(row, Mapping)
            },
            "source_tools_used": list(state.source_tools_used)[:64],
            "runtime_build": dict(state.budget.get("runtime_build") or {}),
            "runtime_model": dict(state.budget.get("runtime_model") or {}),
            "source_usage": [
                dict(row)
                for row in list(state.source_usage)[-64:]
                if isinstance(row, Mapping)
            ],
            "loaded_skill_names": sorted(str(name) for name in state.loaded_skills)[:64],
            "loaded_skills": [
                {
                    "name": str(name),
                    "summary": str(row.get("summary") or "")[:500],
                    "path": str(row.get("path") or "")[:500],
                    "loaded_by": str(row.get("loaded_by") or "")[:120],
                }
                for name, row in list(state.loaded_skills.items())[:64]
                if isinstance(row, Mapping)
            ],
            "last_decision": dict(state.last_decision),
            "recent_result_count": len(state.recent_results),
            # The projection and report readers need the *facts* of this batch,
            # not only its size.  Without rows, a target session that really
            # called curl/resource_read showed zero tool calls and zero resource
            # reads while the global run counter knew better.
            "recent_results": [
                {
                    "call_id": str(result.get("call_id") or ""),
                    "turn_index": int(result.get("turn_index") or state.turn_index),
                    "tool_id": str(result.get("tool_id") or ""),
                    "status": str(result.get("status") or ""),
                    "summary": str(result.get("summary") or "")[:900],
                    "request_arguments": (
                        dict(result.get("request_arguments") or {})
                        if isinstance(result.get("request_arguments"), Mapping)
                        else {}
                    ),
                    "argument_fingerprint": str(result.get("argument_fingerprint") or "")
                    or host_tool_reuse_key(
                        str(result.get("tool_id") or ""),
                        result.get("request_arguments") or {},
                    ),
                    "observation_control": (
                        dict(result.get("observation_control") or {})
                        if isinstance(result.get("observation_control"), Mapping)
                        else {}
                    ),
                    "evidence_refs": list(result.get("evidence_refs") or ())[:24],
                    "envelope_id": str(result.get("envelope_id") or ""),
                    "duration_ms": max(
                        0,
                        int(result.get("duration_ms") or 0),
                    ),
                    "error": str(result.get("error") or "")[:600],
                }
                for result in state.recent_results
                if isinstance(result, Mapping)
                and int(result.get("turn_index") or state.turn_index)
                == int(state.turn_index)
            ][-_MAX_TOOL_CALLS_PER_TURN:],
            "judge_feedback_count": len(state.judge_feedback),
            "subagent_count": len(state.subagents),
            "active_subagent_count": sum(
                1
                for subagent in state.subagents.values()
                if str(subagent.get("status") or "")
                in {"ready", "running", "waiting", "leased", "claimed"}
            ),
            "subagent_message_count": len(state.subagent_messages),
            "model_usage": dict(state.model_usage),
            "latest_prompt": (
                dict(state.context_metrics[-1])
                if state.context_metrics
                else {}
            ),
            "compaction_count": sum(
                1
                for item in state.context_metrics
                if str(item.get("kind") or "") == "transcript_compaction"
            ),
            "budget": dict(state.budget),
            "metadata": {
                "applicability_record_count": len(state.applicability_records),
                "applicability_records": list(state.applicability_records)[-64:],
                "deferred_coverage_records": list(
                    state.deferred_coverage_records
                )[-64:],
            },
        }
        fingerprint = hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        if fingerprint in self._emitted_fingerprints:
            if not terminal_transition:
                self.cancellation.raise_if_cancelled()
            return
        self._emitted_fingerprints.add(fingerprint)
        self.emitter(event_type, payload, state.model_copy(deep=True))
        if not terminal_transition:
            self.cancellation.raise_if_cancelled()


class HostTargetTransitionRecorder:
    """Write the event projection, then persist the execution checkpoint."""

    def __init__(
        self,
        *,
        event_sink: HostTargetTransitionEventSink,
        checkpoint: Callable[[HostTargetLoopState, str], None],
    ) -> None:
        self.event_sink = event_sink
        self.checkpoint = checkpoint

    def __call__(self, state: HostTargetLoopState, node_id: str) -> None:
        snapshot = state.model_copy(deep=True)
        self.event_sink(snapshot, node_id)
        self.checkpoint(snapshot, node_id)


class _CheckpointGraphState(TypedDict, total=False):
    session: dict[str, Any]
    node_id: str


class LangGraphHostTargetCheckpointAdapter:
    """Persist and restore one Host target state through LangGraph."""

    def __init__(
        self,
        checkpointer: Any,
        *,
        thread_id: str,
        cancellation: ExecutionCancellation | None = None,
    ) -> None:
        if not thread_id.strip():
            raise ValueError("thread_id is required for Host target checkpoints")
        self.thread_id = thread_id.strip()
        self.cancellation = cancellation or ExecutionCancellation()
        self._checkpointer = checkpointer
        self._graph = _compile_checkpoint_graph(checkpointer)
        self._core = LangGraphExecutionCore(
            self._graph,
            run_id=f"host-target-checkpoint:{self.thread_id}",
            # The checkpoint writer must still record a terminal cancellation.
            # Cancellation is checked explicitly below for ordinary snapshots.
            cancellation=ExecutionCancellation(),
        )
        self.last_checkpoint_id = ""

    @classmethod
    def from_uri(
        cls,
        checkpoint_uri: str,
        *,
        thread_id: str,
        cancellation: ExecutionCancellation | None = None,
    ) -> "LangGraphHostTargetCheckpointAdapter":
        return cls(
            durable_checkpointer(checkpoint_uri),
            thread_id=thread_id,
            cancellation=cancellation,
        )

    def __call__(self, state: HostTargetLoopState, node_id: str) -> None:
        self.save(state, node_id=node_id)

    def save(self, state: HostTargetLoopState, *, node_id: str) -> str:
        normalized_node = str(node_id or "checkpoint")
        terminal_write = normalized_node in {
            "cancelled",
            "finish",
            "budget_exhausted",
            "contract_repair_exhausted",
        }
        if not terminal_write:
            self.cancellation.raise_if_cancelled()
        self._core.run(
            {
                "session": state.model_dump(mode="json"),
                "node_id": normalized_node,
            },
            thread_id=self.thread_id,
        )
        if not terminal_write:
            self.cancellation.raise_if_cancelled()
        self.last_checkpoint_id = self._core.checkpoint_id(thread_id=self.thread_id)
        return self.last_checkpoint_id

    def load(self, *, checkpoint_id: str = "") -> HostTargetLoopState:
        configurable: dict[str, str] = {"thread_id": self.thread_id}
        if checkpoint_id.strip():
            configurable["checkpoint_id"] = checkpoint_id.strip()
        snapshot = self._graph.get_state({"configurable": configurable})
        session = snapshot.values.get("session") if snapshot is not None else None
        if not isinstance(session, Mapping):
            raise HostTargetAdapterContractError(
                f"no Host target checkpoint for thread {self.thread_id!r}"
            )
        state = HostTargetLoopState.model_validate(dict(session))
        self.last_checkpoint_id = str(
            (snapshot.config.get("configurable") or {}).get("checkpoint_id") or ""
        )
        return state

    def delete(self) -> None:
        """Best-effort cleanup for shadow-only checkpoint threads."""

        checkpointer = getattr(self._graph, "checkpointer", None)
        delete_thread = getattr(checkpointer, "delete_thread", None)
        if callable(delete_thread):
            delete_thread(self.thread_id)

    def fork_to(
        self,
        thread_id: str,
        *,
        checkpoint_id: str = "",
    ) -> "LangGraphHostTargetCheckpointAdapter":
        """Copy a recoverable state to a new thread without mutating the source."""

        source = self.load(checkpoint_id=checkpoint_id)
        if source.terminal_status in {
            "finished",
            "cancelled",
            "budget_exhausted",
        }:
            raise HostTargetAdapterContractError(
                f"cannot fork terminal Host target state {source.terminal_status!r}"
            )
        fork = type(self)(
            self._checkpointer,
            thread_id=thread_id,
            cancellation=ExecutionCancellation(),
        )
        fork.save(source, node_id="fork")
        return fork


def _compile_checkpoint_graph(checkpointer: Any) -> Any:
    try:
        from langgraph.graph import END, START, StateGraph
    except ImportError as exc:  # pragma: no cover - dependency guard
        raise HostTargetAdapterContractError(
            "LangGraph is required for Host target checkpoints"
        ) from exc

    graph = StateGraph(_CheckpointGraphState)

    def preserve(state: _CheckpointGraphState) -> dict[str, Any]:
        return {
            "session": dict(state.get("session") or {}),
            "node_id": str(state.get("node_id") or "checkpoint"),
        }

    graph.add_node("snapshot", preserve)
    graph.add_edge(START, "snapshot")
    graph.add_edge("snapshot", END)
    return graph.compile(checkpointer=checkpointer)
