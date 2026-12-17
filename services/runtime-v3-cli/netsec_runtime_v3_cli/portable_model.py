from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.request import Request, urlopen

from netsec_agent_framework.runtime_v3 import ProviderNativeModelCall
from netsec_runtime_v3_contracts import (
    AgentAction,
    Observation,
    TaskSpec,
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
        api_path: str = "/chat/completions",
        api_key_env: str = "",
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 120,
    ) -> None:
        import os

        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_path = api_path if api_path.startswith("/") else "/" + api_path
        self.headers = dict(headers or {})
        self.api_key = os.environ.get(api_key_env, "") if api_key_env else ""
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
        with urlopen(request, timeout=self.timeout_seconds) as response:
            decoded = json.loads(response.read().decode("utf-8", errors="replace"))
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
    def __init__(self, provider: PortableOpenAIProvider) -> None:
        super().__init__(
            provider,
            provider_identity="portable-openai-compatible",
            model_identity=provider.model,
        )


class PortableObjectiveVerifier:
    def __init__(self, provider: PortableOpenAIProvider) -> None:
        self.provider = provider
        self.last_usage: dict[str, Any] = {}
        self.last_decision: dict[str, Any] = {}

    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Observation, ...],
    ) -> VerificationResult:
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
        result = self.provider.chat(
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
            temperature=0,
            response_format={"type": "json_object"},
        )
        self.last_usage = dict(getattr(result, "usage", {}) or {})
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
