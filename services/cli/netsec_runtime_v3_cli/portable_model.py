from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.request import Request

from agent.providers.http_transport import urlopen_with_address_fallback
from agent.providers.provider_errors import classify_provider_exception
from agent.providers.provider_trace import provider_chat_with_trace
from agent.providers.model_runtime import (
    CostEstimator,
    metered_usage,
    plan_chat_invocation,
)
from agent.runtime import ProviderNativeModelCall
from netsec_runtime_v3_contracts import (
    AgentAction,
    Observation,
    TaskSpec,
    TraceInvocationContext,
    VerificationResult,
)


def _json_object(text: str) -> dict[str, Any]:
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError("model response must be a JSON object")
    return value


class PortableOpenAIProvider:
    """Small OpenAI-compatible chat client for the portable/competition image."""

    def __init__(
        self,
        *,
        base_url: str,
        model: str,
        provider_identity: str = "portable-openai-compatible",
        api_path: str = "/chat/completions",
        api_key_env: str = "",
        api_key: str | None = None,
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 120,
    ) -> None:
        import os

        self.base_url = base_url.rstrip("/")
        self.model = model
        self.provider_identity = provider_identity
        self.api_path = api_path if api_path.startswith("/") else "/" + api_path
        self.headers = dict(headers or {})
        self.api_key = (
            str(api_key)
            if api_key is not None
            else os.environ.get(api_key_env, "")
            if api_key_env
            else ""
        )
        self.timeout_seconds = float(timeout_seconds)

    def chat(self, messages: Sequence[Mapping[str, Any]], **kwargs: Any) -> Any:
        payload = {
            "model": self.model,
            "messages": list(messages),
            **kwargs,
        }
        headers = {
            "Content-Type": "application/json",
            **self.headers,
        }
        if self.api_key and not any(
            key.casefold() == "authorization" for key in headers
        ):
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = Request(
            self.base_url + self.api_path,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urlopen_with_address_fallback(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                decoded = json.loads(response.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            raise classify_provider_exception(
                exc,
                provider_identity=self.provider_identity,
                model_identity=self.model,
            ) from exc
        choices = decoded.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices else {}
        message = choice.get("message") if isinstance(choice, Mapping) else {}
        usage = decoded.get("usage") if isinstance(decoded, Mapping) else {}
        if isinstance(usage, Mapping):
            details = usage.get("prompt_tokens_details")
            if isinstance(details, Mapping) and "cached_prompt_tokens" not in usage:
                usage = dict(usage)
                usage["cached_prompt_tokens"] = int(details.get("cached_tokens") or 0)
        raw_tool_calls = (
            message.get("tool_calls") if isinstance(message, Mapping) else ()
        )
        if isinstance(raw_tool_calls, Mapping):
            tool_calls = (dict(raw_tool_calls),)
        elif isinstance(raw_tool_calls, Sequence) and not isinstance(
            raw_tool_calls, (str, bytes)
        ):
            tool_calls = tuple(raw_tool_calls)
        else:
            tool_calls = ()
        return type(
            "ChatResult",
            (),
            {
                "message": dict(message) if isinstance(message, Mapping) else {},
                "tool_calls": tool_calls,
                "usage": dict(usage) if isinstance(usage, Mapping) else {},
            },
        )()


class PortableActionModel(ProviderNativeModelCall):
    def __init__(
        self,
        provider: PortableOpenAIProvider,
        *,
        cost_estimator: CostEstimator | None = None,
        trace_recorder: Any | None = None,
    ) -> None:
        super().__init__(
            provider,
            provider_identity=provider.provider_identity,
            model_identity=provider.model,
            cost_estimator=cost_estimator,
            trace_recorder=trace_recorder,
        )


class PortableObjectiveVerifier:
    def __init__(
        self,
        provider: PortableOpenAIProvider,
        *,
        cost_estimator: CostEstimator | None = None,
        max_output_tokens: int = 4096,
        trace_recorder: Any | None = None,
    ) -> None:
        self.provider = provider
        self.provider_identity = provider.provider_identity
        self.model_identity = provider.model
        self.cost_estimator = cost_estimator or (
            lambda _provider, _model, _prompt, _completion, _cached: 0.0
        )
        self.max_output_tokens = max(256, int(max_output_tokens))
        self.trace_recorder = trace_recorder
        self.last_usage: dict[str, Any] = {}
        self.last_decision: dict[str, Any] = {}
        self._invocation_plan: dict[str, Any] = {}

    def _prepare(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> tuple[list[dict[str, str]], str] | VerificationResult:
        if task.outcome_contract and task.outcome_contract.evaluator_required:
            return VerificationResult(
                status="pending",
                message="official evaluator acceptance is required",
            )
        evidence = [
            {
                "kind": item.kind,
                "target": item.target,
                "summary": item.summary,
            }
            for observation in observations
            for item in observation.evidence_refs
        ]
        if not evidence:
            return VerificationResult(
                status="pending",
                message="no canonical evidence is available for objective verification",
            )
        payload = json.dumps(
            {
                "objective": task.objective,
                "finish_reason": action.finish_reason,
                "success_conditions": (
                    list(task.outcome_contract.success_conditions)
                    if task.outcome_contract
                    else []
                ),
                "evidence": evidence,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return (
            [
                {
                    "role": "system",
                    "content": (
                        "Verify only whether the supplied evidence satisfies the exact "
                        "objective. Return JSON with status accepted|rejected|inconclusive "
                        "and reason. Do not infer missing proof."
                    ),
                },
                {"role": "user", "content": payload},
            ],
            payload,
        )

    def plan_verification(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        remaining_budget: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._invocation_plan = {}
        prepared = self._prepare(task, action, observations)
        if isinstance(prepared, VerificationResult):
            return {}
        messages, _payload = prepared
        plan = plan_chat_invocation(
            provider=self.provider,
            provider_identity=self.provider_identity,
            model_identity=self.model_identity,
            messages=messages,
            maximum_completion_tokens=self.max_output_tokens,
            cost_estimator=self.cost_estimator,
            remaining_budget=remaining_budget,
        )
        self._invocation_plan = plan
        return plan

    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
        return self._verify(
            task,
            action,
            observations,
            trace_context=None,
        )

    def verify_traced(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext,
    ) -> VerificationResult:
        return self._verify(
            task,
            action,
            observations,
            trace_context=trace_context,
        )

    def _verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
        *,
        trace_context: TraceInvocationContext | None,
    ) -> VerificationResult:
        self.last_usage = {}
        self.last_decision = {}
        invocation_plan = dict(self._invocation_plan or {})
        planned_max_tokens = int(invocation_plan.get("max_tokens") or 0)
        planned_usage = invocation_plan.get("projected_usage")
        self._invocation_plan = {}
        prepared = self._prepare(task, action, observations)
        if isinstance(prepared, VerificationResult):
            return prepared
        messages, _payload = prepared
        request_kwargs: dict[str, Any] = {
            "temperature": 0,
            "response_format": {"type": "json_object"},
        }
        if planned_max_tokens > 0:
            request_kwargs["max_tokens"] = planned_max_tokens
        traced = provider_chat_with_trace(
            provider=self.provider,
            trace_recorder=self.trace_recorder,
            trace_context=trace_context,
            messages=messages,
            request_kwargs=request_kwargs,
            provider_identity=self.provider_identity,
            model_identity=self.model_identity,
            meter_usage=lambda result, provider, model: metered_usage(
                getattr(result, "usage", {}),
                provider_identity=provider,
                model_identity=model,
                cost_estimator=self.cost_estimator,
                estimated_usage=planned_usage,
            ),
        )
        result = traced.result
        self.last_usage = traced.usage
        decoded = _json_object(str((result.message or {}).get("content") or ""))
        raw_status = str(decoded.get("status") or "inconclusive").casefold()
        status = (
            "accepted"
            if raw_status == "accepted"
            else "rejected"
            if raw_status == "rejected"
            else "pending"
        )
        reason = str(decoded.get("reason") or "objective verification")
        self.last_decision = {"status": status, "reason": reason}
        return VerificationResult(status=status, message=reason)
