from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.request import Request, urlopen

from netsec_agent_framework.runtime_v3 import (
    model_action_protocols,
    model_visible_capabilities,
)
from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    ModelVisibleContext,
    Observation,
    TaskSpec,
    VerificationResult,
    platform_only_fields,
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

    def chat(self, messages: Sequence[Mapping[str, str]], **kwargs: Any) -> Any:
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
        return type(
            "ChatResult",
            (),
            {
                "message": dict(message) if isinstance(message, Mapping) else {},
                "usage": dict(usage) if isinstance(usage, Mapping) else {},
            },
        )()


class PortableActionModel:
    def __init__(self, provider: PortableOpenAIProvider) -> None:
        self.provider = provider
        self.last_usage: dict[str, Any] = {}

    def __call__(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> dict[str, Any]:
        visible = model_visible_capabilities(capabilities)
        tools = [
            {
                "name": item.capability_id,
                "description": item.description,
                "arguments": {
                    key: value
                    for key, value in item.input_schema.items()
                    if key.casefold() not in platform_only_fields((key,))
                },
            }
            for item in visible
        ]
        stable = {
            "objective": context.objective,
            "target": context.target,
            "task_type": context.task_type,
            "outcome_kind": context.outcome_kind,
            "success_conditions": context.success_conditions,
            "requires_official_submission": context.requires_official_submission,
            "role": (
                context.agent_profile.model_dump(mode="json")
                if context.agent_profile is not None
                else None
            ),
            "skills": [item.model_dump(mode="json") for item in context.skills],
            "available_roles": [
                item.model_dump(mode="json") for item in context.available_roles
            ],
            "tools": tools,
            "action_shapes": model_action_protocols(context.allowed_actions),
            "completion_instruction": context.completion_instruction,
        }
        system = (
            "You are an autonomous security agent. Choose tools and arguments "
            "yourself from the real capability catalog. Return exactly one JSON "
            "action object and no markdown. In evaluated challenge mode, findings "
            "are intermediate; the official evaluator verdict is the only success.\n"
            + json.dumps(stable, ensure_ascii=False, sort_keys=True)
        )
        messages: list[dict[str, str]] = [{"role": "system", "content": system}]
        for row in context.history:
            is_action = str(row.get("entry_type") or "") == "action"
            messages.append(
                {
                    "role": "assistant" if is_action else "user",
                    "content": ("Action: " if is_action else "Observation: ")
                    + json.dumps(row, ensure_ascii=False, sort_keys=True),
                }
            )
        messages.append(
            {
                "role": "user",
                "content": "Current state: "
                + json.dumps(
                    {
                        "turn": context.step,
                        "latest_observations": context.latest_observations,
                        "evidence_pointers": context.evidence_pointers,
                        "evaluator": (
                            context.latest_evaluator_feedback.model_dump(mode="json")
                            if context.latest_evaluator_feedback is not None
                            else None
                        ),
                        "workboard": context.workboard.model_dump(mode="json"),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            }
        )
        result = self.provider.chat(
            messages,
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        usage = dict(getattr(result, "usage", {}) or {})
        prompt = int(usage.get("prompt_tokens") or 0)
        cached = min(int(usage.get("cached_prompt_tokens") or 0), prompt)
        usage["prompt_tokens"] = prompt
        usage["cached_prompt_tokens"] = cached
        usage["uncached_prompt_tokens"] = max(0, prompt - cached)
        usage["completion_tokens"] = int(usage.get("completion_tokens") or 0)
        self.last_usage = usage
        raw = _json_object(str((result.message or {}).get("content") or ""))
        if "tool_id" not in raw and raw.get("tool"):
            raw["tool_id"] = raw.pop("tool")
        if "finish_reason" not in raw and raw.get("message"):
            raw["finish_reason"] = raw.pop("message")
        if platform_only_fields(raw) or (
            isinstance(raw.get("arguments"), Mapping)
            and platform_only_fields(raw["arguments"])
        ):
            raise ValueError("model action contains platform-only fields")
        AgentAction.model_validate(raw)
        return raw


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
