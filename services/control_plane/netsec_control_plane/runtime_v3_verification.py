from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from agent.runtime import EvidenceLedger
from agent.kernel.outcomes import outcome_contract_for_task
from agent.kernel.errors import TraceCaptureError
from agent.providers.provider_trace import provider_chat_with_trace
from agent.providers.provider_errors import (
    classify_provider_exception,
    is_provider_failure_exception,
)
from netsec_runtime_v3_contracts import (
    AgentAction,
    Claim,
    JudgeDecision,
    TaskSpec,
    TraceInvocationContext,
    VerificationResult,
)

from .costing import estimate_llm_cost
from .runtime_v3_model_runtime import (
    CostEstimator,
    metered_usage,
    parse_json_object,
    plan_chat_invocation,
)


DEFAULT_VERIFICATION_MAX_OUTPUT_TOKENS = 4096


def _planned_request_kwargs(
    *,
    temperature: float,
    planned_max_tokens: int,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "temperature": temperature,
        "response_format": {"type": "json_object"},
    }
    if planned_max_tokens > 0:
        kwargs["max_tokens"] = planned_max_tokens
    return kwargs


class ModelBackedJudge:
    """Judge one semantic claim against its cited evidence."""

    def __init__(
        self,
        provider: Any,
        *,
        provider_identity: str = "",
        model_identity: str,
        cost_estimator: CostEstimator = estimate_llm_cost,
        temperature: float = 0.0,
        max_output_tokens: int | None = None,
        trace_recorder: Any | None = None,
    ) -> None:
        self.provider = provider
        self.provider_identity = provider_identity
        self.model_identity = model_identity
        self.cost_estimator = cost_estimator
        self.temperature = float(temperature)
        self.max_output_tokens = max(
            256,
            int(max_output_tokens or DEFAULT_VERIFICATION_MAX_OUTPUT_TOKENS),
        )
        self.trace_recorder = trace_recorder
        self.last_usage: dict[str, Any] = {}
        self.last_model_invocation = False
        self._invocation_plan: dict[str, Any] = {}

    @staticmethod
    def _messages(
        claim: Claim,
        evidence: tuple[Mapping[str, Any], ...],
    ) -> tuple[list[dict[str, str]], str, str]:
        system = (
            "You are a conservative security-evidence judge. Decide only whether the "
            "supplied evidence supports the exact claim. Reject broader claims, inferred "
            "impact, and unsupported exploitation. Return JSON only with keys status "
            "(accepted|rejected|inconclusive) and reason. Do not add evidence ids."
        )
        payload = json.dumps(
            {"claim": claim.summary, "evidence": list(evidence)},
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        return (
            [
                {"role": "system", "content": system},
                {"role": "user", "content": payload},
            ],
            system,
            payload,
        )

    def plan_invocation(
        self,
        claim: Claim,
        evidence: tuple[Mapping[str, Any], ...],
        *,
        remaining_budget: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Plan one bounded Judge call without invoking the provider."""

        self._invocation_plan = {}
        messages, _system, _payload = self._messages(claim, evidence)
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

    def judge(
        self,
        claim: Claim,
        evidence: tuple[Mapping[str, Any], ...],
    ) -> JudgeDecision:
        return self._judge(
            claim,
            evidence,
            trace_context=None,
        )

    def judge_traced(
        self,
        claim: Claim,
        evidence: tuple[Mapping[str, Any], ...],
        *,
        trace_context: TraceInvocationContext,
    ) -> JudgeDecision:
        return self._judge(
            claim,
            evidence,
            trace_context=trace_context,
        )

    def _judge(
        self,
        claim: Claim,
        evidence: tuple[Mapping[str, Any], ...],
        *,
        trace_context: TraceInvocationContext | None,
    ) -> JudgeDecision:
        self.last_usage = {}
        self.last_model_invocation = True
        messages, system, payload = self._messages(claim, evidence)
        invocation_plan = dict(self._invocation_plan or {})
        planned_max_tokens = int(invocation_plan.get("max_tokens") or 0)
        planned_usage = invocation_plan.get("projected_usage")
        self._invocation_plan = {}
        try:
            traced = provider_chat_with_trace(
                provider=self.provider,
                trace_recorder=self.trace_recorder,
                trace_context=trace_context,
                messages=messages,
                request_kwargs=_planned_request_kwargs(
                    temperature=self.temperature,
                    planned_max_tokens=planned_max_tokens,
                ),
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
            actual_model = traced.model_identity
            prompt_sha256 = hashlib.sha256(
                (system + "\n" + payload).encode("utf-8")
            ).hexdigest()
            parsed = parse_json_object(str((result.message or {}).get("content") or ""))
            status = str(parsed.get("status") or "inconclusive").lower()
            if status not in {"accepted", "rejected", "inconclusive"}:
                status = "inconclusive"
            return JudgeDecision(
                status=status,
                reason=str(parsed.get("reason") or "model judge decision")[:4000],
                evidence_refs=tuple(claim.evidence_refs),
                judge_id=f"model:{actual_model}",
                model_identity=actual_model,
                prompt_sha256=prompt_sha256,
            )
        except TraceCaptureError:
            raise
        except Exception as exc:  # noqa: BLE001 - judge failure is conservative
            if is_provider_failure_exception(exc):
                raise classify_provider_exception(
                    exc,
                    provider_identity=self.provider_identity,
                    model_identity=self.model_identity,
                ) from exc
            return JudgeDecision(
                status="inconclusive",
                reason=f"judge unavailable: {type(exc).__name__}: {exc}",
                evidence_refs=tuple(claim.evidence_refs),
                judge_id=f"model:{self.model_identity}",
                model_identity=self.model_identity,
            )


class ModelBackedOutcomeVerifier:
    """Verify objective completion after claim-level Judge acceptance."""

    def __init__(
        self,
        ledger: EvidenceLedger,
        provider: Any,
        *,
        provider_identity: str = "",
        model_identity: str,
        cost_estimator: CostEstimator = estimate_llm_cost,
        temperature: float = 0.0,
        max_output_tokens: int | None = None,
        trace_recorder: Any | None = None,
    ) -> None:
        self.ledger = ledger
        self.provider = provider
        self.provider_identity = provider_identity
        self.model_identity = model_identity
        self.cost_estimator = cost_estimator
        self.temperature = float(temperature)
        self.max_output_tokens = max(
            256,
            int(max_output_tokens or DEFAULT_VERIFICATION_MAX_OUTPUT_TOKENS),
        )
        self.trace_recorder = trace_recorder
        self.last_usage: dict[str, Any] = {}
        self.last_model_invocation = False
        self.last_decision: dict[str, Any] = {}
        self._invocation_plan: dict[str, Any] = {}

    def _prepare_verification(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Any, ...],
    ) -> tuple[list[dict[str, str]], str, str, tuple[str, ...]] | VerificationResult:
        del observations
        outcome = task.outcome_contract or outcome_contract_for_task(task)
        if outcome.evaluator_required:
            return VerificationResult(
                status="pending",
                message="objective completion requires the configured evaluator",
            )
        accepted = tuple(
            verdict
            for verdict in self.ledger.verdicts()
            if verdict.status == "accepted"
        )
        if not accepted:
            return VerificationResult(
                status="pending",
                message="finish requires at least one accepted evidence-bound claim",
            )
        evidence_ids = tuple(
            dict.fromkeys(
                evidence_id
                for verdict in accepted
                for evidence_id in verdict.evidence_refs
            )
        )
        evidence_by_id = {
            item.evidence_id: item for item in self.ledger.evidence_records()
        }
        records = tuple(
            evidence_by_id[evidence_id]
            for evidence_id in evidence_ids
            if evidence_id in evidence_by_id
        )
        if not records:
            return VerificationResult(
                status="pending",
                message="accepted claims have no canonical evidence",
            )
        required_kinds = {
            item.casefold() for item in outcome.required_evidence_kinds if item
        }
        present_kinds = {item.kind.casefold() for item in records if item.kind}
        missing_kinds = sorted(required_kinds - present_kinds)
        if missing_kinds:
            return VerificationResult(
                status="pending",
                message=(
                    "objective is missing required evidence kinds: "
                    + ", ".join(missing_kinds)
                ),
            )

        claims = {item.claim_id: item for item in self.ledger.claims()}
        claim_rows = []
        for verdict in accepted:
            claim = claims.get(verdict.claim_id)
            if claim is None:
                return VerificationResult(
                    status="pending",
                    message=f"accepted verdict references missing claim {verdict.claim_id}",
                )
            claim_rows.append(
                {
                    "claim_id": claim.claim_id,
                    "claim": claim.summary,
                    "verdict_id": verdict.verdict_id,
                    "evidence_ids": list(verdict.evidence_refs),
                }
            )
        evidence_rows = [
            {
                "evidence_id": item.evidence_id,
                "kind": item.kind,
                "target": item.target,
                "summary": item.summary,
                "artifact_id": item.artifact.artifact_id if item.artifact else "",
            }
            for item in records
        ]
        system = (
            "You are an objective completion verifier. The Judge already decided that "
            "each supplied claim is supported by its evidence. Decide only whether the "
            "accepted claims satisfy the task objective and outcome contract as a whole. "
            "Do not infer missing actions, coverage or unsupported impact. Return JSON "
            "only with status accepted|rejected|inconclusive and reason."
        )
        payload = json.dumps(
            {
                "objective": task.objective,
                "task_type": task.task_type,
                "target": task.target,
                "outcome_kind": outcome.kind.value,
                "success_conditions": list(outcome.success_conditions),
                "required_evidence_kinds": list(outcome.required_evidence_kinds),
                "finish_reason": action.finish_reason,
                "accepted_claims": claim_rows,
                "canonical_evidence": evidence_rows,
            },
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        return (
            [
                {"role": "system", "content": system},
                {"role": "user", "content": payload},
            ],
            system,
            payload,
            evidence_ids,
        )

    def plan_verification(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Any, ...],
        *,
        remaining_budget: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Plan one bounded Verifier call when local checks permit a call."""

        self._invocation_plan = {}
        prepared = self._prepare_verification(task, action, observations)
        if isinstance(prepared, VerificationResult):
            return {}
        messages, _system, _payload, _evidence_ids = prepared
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
        observations: tuple[Any, ...],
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
        observations: tuple[Any, ...],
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
        observations: tuple[Any, ...],
        *,
        trace_context: TraceInvocationContext | None,
    ) -> VerificationResult:
        self.last_usage = {}
        self.last_model_invocation = False
        self.last_decision = {}
        invocation_plan = dict(self._invocation_plan or {})
        planned_max_tokens = int(invocation_plan.get("max_tokens") or 0)
        planned_usage = invocation_plan.get("projected_usage")
        self._invocation_plan = {}
        prepared = self._prepare_verification(task, action, observations)
        if isinstance(prepared, VerificationResult):
            return prepared
        self.last_model_invocation = True
        messages, system, payload, evidence_ids = prepared
        try:
            traced = provider_chat_with_trace(
                provider=self.provider,
                trace_recorder=self.trace_recorder,
                trace_context=trace_context,
                messages=messages,
                request_kwargs=_planned_request_kwargs(
                    temperature=self.temperature,
                    planned_max_tokens=planned_max_tokens,
                ),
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
            actual_provider = traced.provider_identity
            actual_model = traced.model_identity
            parsed = parse_json_object(str((result.message or {}).get("content") or ""))
            raw_status = str(parsed.get("status") or "inconclusive").lower()
            status = (
                "accepted"
                if raw_status == "accepted"
                else "rejected"
                if raw_status == "rejected"
                else "pending"
            )
            reason = str(parsed.get("reason") or "objective verification")[:4000]
            self.last_decision = {
                "status": status,
                "reason": reason,
                "provider_identity": actual_provider,
                "model_identity": actual_model,
                "prompt_sha256": hashlib.sha256(
                    (system + "\n" + payload).encode("utf-8")
                ).hexdigest(),
            }
            return VerificationResult(
                status=status,
                message=reason,
                evidence_refs=evidence_ids,
            )
        except TraceCaptureError:
            raise
        except Exception as exc:  # noqa: BLE001 - verifier failure is conservative
            if is_provider_failure_exception(exc):
                raise classify_provider_exception(
                    exc,
                    provider_identity=self.provider_identity,
                    model_identity=self.model_identity,
                ) from exc
            reason = f"objective verifier unavailable: {type(exc).__name__}: {exc}"
            self.last_decision = {
                "status": "pending",
                "reason": reason,
                "model_identity": self.model_identity,
            }
            return VerificationResult(status="pending", message=reason)

