from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from netsec_agent_framework.runtime_v3 import (
    AgentKernel,
    ArtifactStore,
    EvidenceLedger,
    InMemoryApprovalGate,
    ModelProviderAdapter,
    PolicyEngine,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from netsec_agent_framework.runtime_v3.errors import ModelProtocolError
from netsec_runtime_v3_contracts import (
    AgentAction,
    CapabilityDescriptor,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    JudgeDecision,
    ModelVisibleContext,
    OutcomeContract,
    OutcomeKind,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)

from .runtime_v3_api_models import RuntimeV3RunRequest


@dataclass(frozen=True)
class RuntimeV3ExecutionSpec:
    run_id: str
    request: RuntimeV3RunRequest


@dataclass(frozen=True)
class RuntimeV3ExecutionOutcome:
    run_id: str
    status: RunStatus
    reason: TerminationReason
    turn_count: int
    evidence_count: int
    report_status: str
    answer: str = ""


@dataclass(frozen=True)
class RuntimeV3ExecutionBundle:
    model: Any
    tools: Any
    capabilities: tuple[CapabilityDescriptor, ...]
    verifier: Any
    judge: Any
    evidence_ledger: EvidenceLedger
    approval_gate: InMemoryApprovalGate


class EvidenceBackedVerifier:
    """Require an accepted semantic verdict before objective completion."""

    def __init__(self, ledger: EvidenceLedger) -> None:
        self.ledger = ledger

    def verify(
        self,
        task: TaskSpec,
        action: AgentAction,
        observations: tuple[Any, ...],
    ) -> VerificationResult:
        del task, action
        accepted = tuple(
            verdict for verdict in self.ledger.verdicts() if verdict.status == "accepted"
        )
        if accepted:
            return VerificationResult(
                status="accepted",
                evidence_refs=tuple(
                    dict.fromkeys(
                        evidence_id
                        for verdict in accepted
                        for evidence_id in verdict.evidence_refs
                    )
                ),
            )
        return VerificationResult(
            status="pending",
            message="finish requires an accepted evidence-bound semantic claim",
        )


class ModelBackedJudge:
    """Judge claim scope against evidence without exposing internal DSL."""

    def __init__(self, provider: Any, *, model_identity: str) -> None:
        self.provider = provider
        self.model_identity = model_identity

    def judge(
        self,
        claim: Any,
        evidence: tuple[Mapping[str, Any], ...],
    ) -> JudgeDecision:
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
        try:
            result = self.provider.chat(
                [
                    {"role": "system", "content": system},
                    {"role": "user", "content": payload},
                ],
                temperature=0,
                response_format={"type": "json_object"},
            )
            prompt_sha256 = hashlib.sha256(
                (system + "\n" + payload).encode("utf-8")
            ).hexdigest()
            parsed = _parse_json_object(str((result.message or {}).get("content") or ""))
            status = str(parsed.get("status") or "inconclusive").lower()
            if status not in {"accepted", "rejected", "inconclusive"}:
                status = "inconclusive"
            return JudgeDecision(
                status=status,
                reason=str(parsed.get("reason") or "model judge decision")[:4000],
                evidence_refs=tuple(claim.evidence_refs),
                judge_id=f"model:{self.model_identity}",
                model_identity=self.model_identity,
                prompt_sha256=prompt_sha256,
            )
        except Exception as exc:  # noqa: BLE001 - judge failure is conservative
            return JudgeDecision(
                status="inconclusive",
                reason=f"judge unavailable: {type(exc).__name__}: {exc}",
                evidence_refs=tuple(claim.evidence_refs),
                judge_id=f"model:{self.model_identity}",
                model_identity=self.model_identity,
            )


def _parse_json_object(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    try:
        value = json.loads(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start < 0 or end <= start:
            raise ModelProtocolError("model response did not contain a JSON object")
        try:
            value = json.loads(stripped[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ModelProtocolError(f"invalid model JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ModelProtocolError("model action must be a JSON object")
    return value


class OpenAICompatibleModelCall:
    def __init__(self, provider: Any, *, model_identity: str) -> None:
        self.provider = provider
        self.model_identity = model_identity

    def __call__(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> dict[str, Any]:
        action_contract = (
            '{"kind":"tool","reason":"why","tool_id":"capability.id","arguments":{}} '
            'or {"kind":"observation","observation":"exact supported claim",'
            '"evidence_refs":["evidence-id"]} '
            'or {"kind":"finish","finish_reason":"why the objective is complete"} '
            'or {"kind":"ask","question":"missing operator input"}'
        )
        system = (
            "You are the security action planner. Explore the authorized target and use "
            "only the listed capabilities. Every finding claim must cite evidence ids that "
            "already appear in the supplied context. Do not invent evidence. Return exactly "
            "one JSON action object and no markdown: " + action_contract
        )
        capability_rows = [
            {
                "id": item.capability_id,
                "description": item.description,
                "input_schema": item.input_schema,
                "effect_class": item.effect_class.value,
                "scope_type": item.scope_type,
                "risk": item.risk,
            }
            for item in capabilities
        ]
        user = json.dumps(
            {
                "context": context.model_dump(mode="json"),
                "capabilities": capability_rows,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        result = self.provider.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        content = (result.message or {}).get("content") or ""
        return _parse_json_object(str(content))


def _status_value(value: Any, key: str, default: str = "") -> str:
    if isinstance(value, Mapping):
        return str(value.get(key) or default)
    return str(getattr(value, key, default) or default)


def _packs_for_type(task_type: str) -> tuple[str, ...]:
    return {
        "web": ("web-api", "exec-whitebox"),
        "api": ("web-api", "exec-whitebox"),
        "host": ("host-ad", "exec-whitebox"),
        "whitebox": ("exec-whitebox",),
        "cryptography": ("crypto", "exec-whitebox"),
        "reverse": ("binary-re", "exec-whitebox"),
        "forensics": ("forensics", "exec-whitebox"),
        "ctf": ("web-api", "exec-whitebox", "crypto", "binary-re", "forensics"),
        "benchmark": ("web-api", "exec-whitebox", "crypto", "binary-re", "forensics"),
        "general": ("web-api", "exec-whitebox"),
    }.get(task_type, ("exec-whitebox",))


class RuntimeV3RunManager:
    """Own background V3 execution for the default Web/API entrypoint."""

    def __init__(
        self,
        *,
        store: RuntimeV3SQLiteStore,
        artifact_directory: str | Path,
        workspace_directory: str | Path,
        model_status_provider: Callable[[str], Any],
        secret_provider: Callable[[], Mapping[str, str]],
        provider_factory: Callable[[Any], Any] | None = None,
    ) -> None:
        self.store = store
        self.artifact_directory = Path(artifact_directory)
        self.workspace_directory = Path(workspace_directory)
        self.model_status_provider = model_status_provider
        self.secret_provider = secret_provider
        self.provider_factory = provider_factory
        self._threads: dict[str, threading.Thread] = {}
        self._runtimes: dict[str, ToolRuntime] = {}
        self._lock = threading.RLock()

    def new_run_id(self) -> str:
        return f"v3-{uuid.uuid4().hex}"

    def start(
        self,
        request: RuntimeV3RunRequest,
        *,
        run_id: str = "",
        on_finished: Callable[[RuntimeV3ExecutionOutcome], None] | None = None,
        bundle_factory: Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle]
        | None = None,
    ) -> str:
        effective_id = run_id or self.new_run_id()
        task = self._task_for(effective_id, request)
        self.store.create_run(effective_id, task)
        with self._lock:
            if effective_id in self._threads:
                raise ValueError(f"runtime v3 run already active: {effective_id}")
            thread = threading.Thread(
                target=self._execute,
                kwargs={
                    "spec": RuntimeV3ExecutionSpec(effective_id, request),
                    "task": task,
                    "on_finished": on_finished,
                    "bundle_factory": bundle_factory,
                },
                name=f"runtime-v3-{effective_id}",
                daemon=True,
            )
            self._threads[effective_id] = thread
            thread.start()
        return effective_id

    def run_sync(
        self,
        request: RuntimeV3RunRequest,
        *,
        run_id: str = "",
        bundle_factory: Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle]
        | None = None,
    ) -> RuntimeV3ExecutionOutcome:
        effective_id = run_id or self.new_run_id()
        task = self._task_for(effective_id, request)
        return self._execute(
            RuntimeV3ExecutionSpec(effective_id, request),
            task=task,
            on_finished=None,
            bundle_factory=bundle_factory,
        )

    def decide_approval(self, run_id: str, approval_id: str, *, approved: bool) -> Any:
        with self._lock:
            runtime = self._runtimes.get(run_id)
        if runtime is None:
            raise KeyError(run_id)
        return runtime.decide_approval(approval_id, approved=approved)

    def _execute(
        self,
        spec: RuntimeV3ExecutionSpec,
        *,
        task: TaskSpec | None = None,
        on_finished: Callable[[RuntimeV3ExecutionOutcome], None] | None,
        bundle_factory: Callable[[TaskSpec, RuntimeV3RunRequest], RuntimeV3ExecutionBundle]
        | None,
    ) -> RuntimeV3ExecutionOutcome:
        request = spec.request
        task = task or self._task_for(spec.run_id, request)
        try:
            self.store.create_run(spec.run_id, task)
            builder = bundle_factory or self._production_bundle
            bundle = builder(task, request)
            runtime = getattr(bundle.tools, "runtime", None)
            if runtime is not None:
                with self._lock:
                    self._runtimes[spec.run_id] = runtime
            result = AgentKernel(
                model=bundle.model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                judge=bundle.judge,
                evidence_ledger=bundle.evidence_ledger,
                event_store=self.store,
                max_steps=request.max_steps,
            ).run(task, run_id=spec.run_id)
            view = RuntimeV3ViewModelProjector().project(spec.run_id, self.store)
            outcome = RuntimeV3ExecutionOutcome(
                run_id=spec.run_id,
                status=result.status,
                reason=result.reason,
                turn_count=view.summary.turn_count,
                evidence_count=view.summary.evidence_count,
                report_status=view.report.status,
                answer=result.answer,
            )
        except Exception as exc:  # noqa: BLE001 - background boundary must close truthfully
            from netsec_runtime_v3_contracts import RunEventType

            try:
                events = self.store.events(spec.run_id)
                if not any(
                    item.event_type in {RunEventType.RUN_FINISHED, RunEventType.RUN_CANCELLED}
                    for item in events
                ):
                    self.store.append_event(
                        spec.run_id,
                        RunEventType.RUN_FINISHED,
                        {
                            "status": RunStatus.FAILED.value,
                            "reason": TerminationReason.PROVIDER_FAILED.value,
                            "summary": f"runtime v3 execution crashed: {type(exc).__name__}: {exc}",
                        },
                        actor="platform",
                        idempotency_key=f"runtime-v3-crash:{spec.run_id}",
                    )
            except Exception:
                pass
            outcome = RuntimeV3ExecutionOutcome(
                run_id=spec.run_id,
                status=RunStatus.FAILED,
                reason=TerminationReason.PROVIDER_FAILED,
                turn_count=0,
                evidence_count=0,
                report_status="failed",
            )
        finally:
            with self._lock:
                self._threads.pop(spec.run_id, None)
                if len(self._runtimes) > 32:
                    self._runtimes.pop(next(iter(self._runtimes)), None)
        if on_finished is not None:
            try:
                on_finished(outcome)
            except Exception:
                pass
        return outcome

    @staticmethod
    def _task_for(run_id: str, request: RuntimeV3RunRequest) -> TaskSpec:
        if request.task_type in {"ctf", "benchmark"}:
            raise ValueError(
                f"{request.task_type} execution requires an explicit adapter and evaluator"
            )
        outcome_kind = {
            "web": OutcomeKind.WEB,
            "api": OutcomeKind.API,
            "whitebox": OutcomeKind.WHITEBOX,
            "cryptography": OutcomeKind.CRYPTO,
            "reverse": OutcomeKind.REVERSE,
            "forensics": OutcomeKind.FORENSICS,
            "host": OutcomeKind.HOST,
            "general": OutcomeKind.OPEN_ENDED,
        }[request.task_type]
        return TaskSpec(
            task_id=f"task-{run_id}",
            objective=request.objective,
            task_type=request.task_type,
            target=request.target,
            capability_packs=request.capability_packs or _packs_for_type(request.task_type),
            outcome_contract=OutcomeContract(
                outcome_id=f"outcome-{run_id}",
                kind=outcome_kind,
                cleanup_required=request.task_type in {"web", "api", "host"},
                partial_allowed=True,
            ),
            metadata={**request.metadata, "engagement_id": request.engagement_id},
        )

    def _production_bundle(
        self,
        task: TaskSpec,
        request: RuntimeV3RunRequest,
    ) -> RuntimeV3ExecutionBundle:
        status = self.model_status_provider("host_pentest")
        if not bool(getattr(status, "configured", True)):
            raise RuntimeError("model provider is not configured")
        for key, value in self.secret_provider().items():
            os.environ.setdefault(str(key), str(value))
        if self.provider_factory is not None:
            provider = self.provider_factory(status)
        else:
            from agent.core.models import LLMConfig
            from agent.llm.factory import build_provider

            provider = build_provider(
                LLMConfig(
                    provider=_status_value(status, "provider"),
                    base_url=_status_value(status, "base_url"),
                    api_path=_status_value(status, "api_path", "/chat/completions"),
                    model=_status_value(status, "model"),
                    auth_env=_status_value(status, "auth_env"),
                    backend=_status_value(status, "backend", "auto"),
                    timeout_seconds=120.0,
                    max_retries=1,
                )
            )
        model_identity = _status_value(status, "model", "configured-model")
        self.workspace_directory.mkdir(parents=True, exist_ok=True)
        self.artifact_directory.mkdir(parents=True, exist_ok=True)
        registry = build_domain_pack_registry(workspace=self.workspace_directory)
        scope_targets = tuple(
            dict.fromkeys(
                item
                for item in (request.target, *request.scope_targets)
                if item
            )
        )
        approval_gate = InMemoryApprovalGate()
        ledger = EvidenceLedger()
        runtime = ToolRuntime(
            registry=registry,
            environment=ExecutionEnvironmentSpec(
                environment_id=f"runtime-v3-{request.engagement_id or 'standalone'}",
                kind=ExecutionEnvironmentKind.LOCAL_VM,
            ),
            policy=PolicyEngine(
                scope=ScopeEnvelope(scope_targets),
                workspace=self.workspace_directory,
            ),
            artifacts=ArtifactStore(self.artifact_directory / _spec_safe(task.task_id)),
            approvals=approval_gate,
        )
        return RuntimeV3ExecutionBundle(
            model=ModelProviderAdapter(
                call=OpenAICompatibleModelCall(provider, model_identity=model_identity),
                max_attempts=2,
            ),
            tools=ToolRuntimeAdapter(runtime),
            capabilities=registry.capabilities_for_task(task),
            verifier=EvidenceBackedVerifier(ledger),
            judge=ModelBackedJudge(provider, model_identity=model_identity),
            evidence_ledger=ledger,
            approval_gate=approval_gate,
        )


def _spec_safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"
