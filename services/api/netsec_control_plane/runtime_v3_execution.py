from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netsec_agent_framework.runtime_v3 import (
    AdapterRegistry,
    AgentKernel,
    ArtifactStore,
    EvidenceLedger,
    InMemoryApprovalGate,
    LeaseConflict,
    McpToolAdapter,
    ModelProviderAdapter,
    PolicyEngine,
    PlaywrightBrowserDriver,
    RuntimeV3SQLiteStore,
    RuntimeV3ViewModelProjector,
    ScopeEnvelope,
    SshProcessRunner,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
    model_action_protocols,
    validate_action_registry,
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
    RunEventType,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)

from .runtime_v3_api_models import RuntimeV3RunRequest
from .costing import estimate_llm_cost


CostEstimator = Callable[[str, str, int, int, int], float]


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
    evaluator: Any = None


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

    def __init__(
        self,
        provider: Any,
        *,
        provider_identity: str = "",
        model_identity: str,
        cost_estimator: CostEstimator = estimate_llm_cost,
    ) -> None:
        self.provider = provider
        self.provider_identity = provider_identity
        self.model_identity = model_identity
        self.cost_estimator = cost_estimator
        self.last_usage: dict[str, Any] = {}

    def judge(
        self,
        claim: Any,
        evidence: tuple[Mapping[str, Any], ...],
    ) -> JudgeDecision:
        self.last_usage = {}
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
            self.last_usage = _metered_usage(
                getattr(result, "usage", {}),
                provider_identity=self.provider_identity,
                model_identity=self.model_identity,
                cost_estimator=self.cost_estimator,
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


def _loads_json_with_safe_repair(candidate: str) -> Any:
    try:
        return json.loads(candidate, strict=False)
    except json.JSONDecodeError as original:
        # Models occasionally emit a raw control character inside a JSON string
        # or a single trailing comma. Both repairs are syntax-only and leave the
        # semantic action untouched. Anything else remains a protocol failure.
        repaired = re.sub(r",(\s*[}\]])", r"\1", candidate)
        if repaired == candidate:
            raise original
        try:
            return json.loads(repaired, strict=False)
        except json.JSONDecodeError:
            raise original from None


def _parse_json_object(text: str) -> dict[str, Any]:
    stripped = text.lstrip("\ufeff").strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    try:
        value = _loads_json_with_safe_repair(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start < 0 or end <= start:
            raise ModelProtocolError(
                "model response did not contain a JSON object"
            )
        try:
            value = _loads_json_with_safe_repair(stripped[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ModelProtocolError(
                f"invalid model JSON: {exc}"
            ) from exc
    if not isinstance(value, dict):
        raise ModelProtocolError(
            f"model action must be a JSON object, got {type(value).__name__}"
        )
    return value


class OpenAICompatibleModelCall:
    def __init__(
        self,
        provider: Any,
        *,
        provider_identity: str,
        model_identity: str,
        cost_estimator: CostEstimator = estimate_llm_cost,
    ) -> None:
        self.provider = provider
        self.provider_identity = provider_identity
        self.model_identity = model_identity
        self.cost_estimator = cost_estimator
        self.last_usage: dict[str, Any] = {}

    def __call__(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> dict[str, Any]:
        validate_action_registry()
        protocols = model_action_protocols(context.allowed_actions)
        evaluator_instruction = ""
        if any(item.get("kind") == "submit_solution" for item in protocols):
            evaluator_instruction = (
                "submit_solution invokes the official evaluator. Use the exact "
                "submission schema in the objective; a finding or finish proposal "
                "is not evaluator success."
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
        context_payload = context.model_dump(mode="json")
        history_payload = context_payload.pop("history", [])
        # The append-only history is the cache prefix. Sliding projections are
        # intentionally omitted here because they would rewrite that prefix.
        context_payload.pop("latest_observations", None)
        context_payload.pop("evidence_pointers", None)
        stable_context = {
            key: context_payload.pop(key)
            for key in (
                "run_id",
                "objective",
                "task_type",
                "allowed_actions",
                "stable_prefix_sha256",
                "available_capability_groups",
                "active_capabilities",
            )
            if key in context_payload
        }
        stable_context["guidance"] = context_payload.get("guidance", [])
        workboard = context_payload.get("workboard")
        cleanup_pending = []
        if isinstance(workboard, dict):
            cleanup_pending = list(workboard.get("cleanup_pending") or [])
        stable_payload = {
            "task": stable_context,
            "capabilities": capability_rows,
            "action_protocols": protocols,
            "evaluator_instruction": evaluator_instruction,
        }
        system = (
            "You are the security action planner. Explore the authorized target and "
            "use only the listed capabilities. Every finding claim must cite evidence "
            "ids that already appear in the supplied context. Do not invent evidence. "
            "Return exactly one JSON action object and no markdown. Stable task and "
            "capability contract:\n"
            + json.dumps(stable_payload, ensure_ascii=False, sort_keys=True)
        )
        user = json.dumps(
            {
                "history": history_payload,
                "current_state": {
                    "step": context_payload.get("step", 0),
                    "latest_evaluator_feedback": context_payload.get(
                        "latest_evaluator_feedback"
                    ),
                    "cleanup_pending": cleanup_pending,
                },
            },
            ensure_ascii=False,
            sort_keys=False,
        )
        result = self.provider.chat(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        self.last_usage = _metered_usage(
            getattr(result, "usage", {}),
            provider_identity=self.provider_identity,
            model_identity=self.model_identity,
            cost_estimator=self.cost_estimator,
        )
        content = (result.message or {}).get("content") or ""
        return _parse_json_object(str(content))


def _metered_usage(
    raw_usage: object,
    *,
    provider_identity: str,
    model_identity: str,
    cost_estimator: CostEstimator,
) -> dict[str, Any]:
    usage = dict(raw_usage) if isinstance(raw_usage, Mapping) else {}
    prompt = _non_negative_int(usage.get("prompt_tokens"))
    cached = min(_non_negative_int(usage.get("cached_prompt_tokens")), prompt)
    reported_uncached = _non_negative_int(usage.get("uncached_prompt_tokens"))
    uncached = (
        min(reported_uncached, max(0, prompt - cached))
        if prompt
        else 0
    )
    completion = _non_negative_int(usage.get("completion_tokens"))
    normalized: dict[str, Any] = {
        **usage,
        "provider": provider_identity,
        "model": model_identity,
        "prompt_tokens": prompt,
        "cached_prompt_tokens": cached,
        "uncached_prompt_tokens": uncached,
        "completion_tokens": completion,
    }
    try:
        normalized["estimated_cost_usd"] = round(
            float(
                cost_estimator(
                    provider_identity,
                    model_identity,
                    prompt,
                    completion,
                    cached,
                )
            ),
            6,
        )
    except Exception:  # noqa: BLE001 - telemetry cannot break an active run
        normalized["estimated_cost_usd"] = None
    normalized["usage_recorded_at"] = datetime.now(timezone.utc).isoformat()
    return normalized


def _non_negative_int(value: object) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _status_value(value: Any, key: str, default: str = "") -> str:
    if isinstance(value, Mapping):
        return str(value.get(key) or default)
    return str(getattr(value, key, default) or default)


def _freeze_model_binding(value: Any) -> dict[str, Any]:
    configured = (
        value.get("configured", True)
        if isinstance(value, Mapping)
        else getattr(value, "configured", True)
    )
    return {
        "role": "host_pentest",
        "configured": bool(configured),
        "provider": _status_value(value, "provider", "configured-provider"),
        "model": _status_value(value, "model", "configured-model"),
        "base_url": _status_value(value, "base_url"),
        "api_path": _status_value(value, "api_path", "/chat/completions"),
        "auth_env": _status_value(value, "auth_env"),
        "backend": _status_value(value, "backend", "auto"),
    }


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
        default_environment: ExecutionEnvironmentSpec | None = None,
        mcp_config_store: Any | None = None,
        mcp_tool_caller: Any | None = None,
        adapter_registry: AdapterRegistry | None = None,
    ) -> None:
        self.store = store
        self.artifact_directory = Path(artifact_directory)
        self.workspace_directory = Path(workspace_directory)
        self.model_status_provider = model_status_provider
        self.secret_provider = secret_provider
        self.provider_factory = provider_factory
        self.default_environment = default_environment
        self.mcp_config_store = mcp_config_store
        self.mcp_tool_caller = mcp_tool_caller
        self.adapter_registry = adapter_registry or AdapterRegistry()
        self._threads: dict[str, threading.Thread] = {}
        self._runtimes: dict[str, ToolRuntime] = {}
        self._kernels: dict[str, AgentKernel] = {}
        self._bundle_factories: dict[str, Callable[..., RuntimeV3ExecutionBundle]] = {}
        self._controls: dict[str, str] = {}
        self._leases: dict[str, Any] = {}
        self._lease_stops: dict[str, threading.Event] = {}
        self._lease_owner = f"runtime-v3-{uuid.uuid4().hex}"
        self._supervisor_stop = threading.Event()
        self._supervisor_thread: threading.Thread | None = None
        self._lock = threading.RLock()

    def new_run_id(self) -> str:
        return f"v3-{uuid.uuid4().hex}"

    def _acquire_lease(self, run_id: str) -> None:
        lease = self.store.acquire_lease(
            run_id,
            self._lease_owner,
            ttl_seconds=300,
        )
        stop = threading.Event()
        with self._lock:
            self._leases[run_id] = lease
            self._lease_stops[run_id] = stop

        def renew() -> None:
            while not stop.wait(60):
                try:
                    renewed = self.store.acquire_lease(
                        run_id,
                        self._lease_owner,
                        ttl_seconds=300,
                    )
                except Exception:
                    return
                with self._lock:
                    self._leases[run_id] = renewed

        threading.Thread(
            target=renew,
            name=f"runtime-v3-lease-{run_id}",
            daemon=True,
        ).start()

    def _release_lease(self, run_id: str) -> None:
        with self._lock:
            stop = self._lease_stops.pop(run_id, None)
            lease = self._leases.pop(run_id, None)
        if stop is not None:
            stop.set()
        if lease is not None:
            try:
                self.store.release_lease(lease)
            except Exception:
                pass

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
            if bundle_factory is not None:
                self._bundle_factories[effective_id] = bundle_factory
        self._acquire_lease(effective_id)
        with self._lock:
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
        self.store.create_run(effective_id, task)
        self._acquire_lease(effective_id)
        return self._execute(
            RuntimeV3ExecutionSpec(effective_id, request),
            task=task,
            on_finished=None,
            bundle_factory=bundle_factory,
        )

    def decide_approval(self, run_id: str, approval_id: str, *, approved: bool) -> Any:
        with self._lock:
            kernel = self._kernels.get(run_id)
        if kernel is None:
            request = self._request_from_stored_task(run_id)
            task = self.store.task(run_id)
            builder = self._bundle_factories.get(run_id) or self._production_bundle
            bundle = builder(task, request)
            kernel = AgentKernel(
                model=bundle.model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                judge=bundle.judge,
                evaluator=bundle.evaluator,
                evidence_ledger=bundle.evidence_ledger,
                event_store=self.store,
                max_steps=request.max_steps,
            )
            with self._lock:
                self._kernels[run_id] = kernel
        return kernel.decide_approval(run_id, approval_id, approved=approved)

    def pause(self, run_id: str) -> Any:
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        if summary.status in {RunStatus.SUCCEEDED, RunStatus.FAILED, RunStatus.CANCELLED}:
            return summary
        with self._lock:
            self._controls[run_id] = "pause"
            thread = self._threads.get(run_id)
        if thread is not None:
            thread.join(timeout=10)
        return RuntimeV3ViewModelProjector().project(run_id, self.store).summary

    def resume(
        self,
        run_id: str,
        *,
        reason: str = "operator_request",
        max_steps: int | None = None,
    ) -> Any:
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        terminal_reason = str(summary.terminal_reason or "")
        with self._lock:
            active_in_process = run_id in self._threads
        orphaned_running = summary.status == RunStatus.RUNNING and not active_in_process
        resumable_failure = summary.status == RunStatus.FAILED and terminal_reason in {
            TerminationReason.PROVIDER_FAILED.value,
            TerminationReason.MODEL_PROTOCOL_FAILED.value,
        }
        budget_exhausted = (
            summary.status == RunStatus.PARTIAL
            and terminal_reason == TerminationReason.BUDGET_EXHAUSTED.value
        )
        if (
            summary.status != RunStatus.PAUSED
            and not orphaned_running
            and not resumable_failure
            and not budget_exhausted
        ):
            raise ValueError(
                f"run {run_id} is not resumable from status {summary.status.value}"
            )
        if budget_exhausted and max_steps is None:
            raise ValueError(
                "budget-exhausted run requires an explicit higher max_steps"
            )
        task = self.store.task(run_id)
        current_max_steps = int(task.metadata.get("max_steps") or 96)
        if max_steps is not None:
            if max_steps <= current_max_steps:
                raise ValueError(
                    "max_steps must increase beyond the current bound "
                    f"{current_max_steps}"
                )
            task = self.store.extend_run_max_steps(run_id, max_steps)
        with self._lock:
            if run_id in self._threads:
                raise ValueError(f"run {run_id} is already active")
            self._controls.pop(run_id, None)
        request = self._request_from_stored_task(run_id)
        # Validate adapter/environment/task closure before changing terminal
        # state or writing a recovery event.
        self._task_for(run_id, request)
        if (
            summary.status != RunStatus.PAUSED
            and not orphaned_running
        ):
            events = self.store.events(run_id)
            cursor = events[-1].sequence if events else 0
            self.store.append_event(
                run_id,
                RunEventType.RUN_RESUMED,
                {
                    "event_cursor": cursor,
                    "previous_terminal_reason": terminal_reason,
                    "resume_reason": reason[:800],
                    "max_steps": int(task.metadata.get("max_steps") or 96),
                    "revised_from_max_steps": current_max_steps,
                },
                actor="operator",
                idempotency_key=f"operator-resume:{run_id}:{cursor}",
            )
        self.start(
            request,
            run_id=run_id,
            bundle_factory=self._bundle_factories.get(run_id),
        )
        return RuntimeV3ViewModelProjector().project(run_id, self.store).summary

    def cancel(self, run_id: str, *, reason: str = "operator_request") -> Any:
        del reason
        summary = RuntimeV3ViewModelProjector().project(run_id, self.store).summary
        if summary.status == RunStatus.CANCELLED:
            return summary
        with self._lock:
            self._controls[run_id] = "cancel"
            thread = self._threads.get(run_id)
        if thread is not None:
            thread.join(timeout=10)
        else:
            self.start(
                self._request_from_stored_task(run_id),
                run_id=run_id,
                bundle_factory=self._bundle_factories.get(run_id),
            )
        return RuntimeV3ViewModelProjector().project(run_id, self.store).summary

    def recover_running(self) -> tuple[str, ...]:
        recovered: list[str] = []
        projector = RuntimeV3ViewModelProjector()
        for row in self.store.list_runs(limit=500):
            run_id = str(row["run_id"])
            try:
                status = projector.project(run_id, self.store).summary.status
            except Exception:
                continue
            if status not in {RunStatus.PLANNED, RunStatus.RUNNING}:
                continue
            with self._lock:
                if run_id in self._threads:
                    continue
            try:
                self.start(self._request_from_stored_task(run_id), run_id=run_id)
            except (LeaseConflict, ValueError):
                continue
            recovered.append(run_id)
        return tuple(recovered)

    def start_supervisor(self, *, interval_seconds: float = 30.0) -> None:
        with self._lock:
            if self._supervisor_thread is not None:
                return
            self._supervisor_stop.clear()

            def monitor() -> None:
                while not self._supervisor_stop.wait(interval_seconds):
                    self.recover_running()

            self._supervisor_thread = threading.Thread(
                target=monitor,
                name="runtime-v3-supervisor",
                daemon=True,
            )
            self._supervisor_thread.start()

    def stop_supervisor(self) -> None:
        self._supervisor_stop.set()
        with self._lock:
            thread = self._supervisor_thread
            self._supervisor_thread = None
        if thread is not None:
            thread.join(timeout=2)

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
            kernel = AgentKernel(
                model=bundle.model,
                tools=bundle.tools,
                capabilities=bundle.capabilities,
                verifier=bundle.verifier,
                judge=bundle.judge,
                evaluator=bundle.evaluator,
                evidence_ledger=bundle.evidence_ledger,
                event_store=self.store,
                max_steps=request.max_steps,
                control_check=lambda run_id, step: self._controls.get(run_id),
            )
            with self._lock:
                self._kernels[spec.run_id] = kernel
            result = kernel.run(task, run_id=spec.run_id)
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
            self._release_lease(spec.run_id)
            with self._lock:
                self._threads.pop(spec.run_id, None)
                self._controls.pop(spec.run_id, None)
                if len(self._runtimes) > 32:
                    self._runtimes.pop(next(iter(self._runtimes)), None)
                if len(self._kernels) > 32:
                    self._kernels.pop(next(iter(self._kernels)), None)
        if on_finished is not None:
            try:
                on_finished(outcome)
            except Exception:
                pass
        return outcome

    def _task_for(self, run_id: str, request: RuntimeV3RunRequest) -> TaskSpec:
        if request.adapter_id:
            try:
                task = self.adapter_registry.compile(
                    request.adapter_id,
                    task_id=f"task-{run_id}",
                )
            except KeyError as exc:
                raise ValueError(
                    f"adapter is not registered: {request.adapter_id}"
                ) from exc
            if task.task_type != request.task_type:
                raise ValueError("request task type does not match adapter")
            if (
                request.target
                and task.target
                and request.target.rstrip("/") != task.target.rstrip("/")
            ):
                raise ValueError("request target does not match adapter target")
            if not task.target and request.target:
                task = task.model_copy(update={"target": request.target})
            _authorize_adapter_scope(
                task,
                request.scope_targets,
                evaluator=self.adapter_registry.spec(request.adapter_id).evaluator,
            )
        else:
            if request.task_type in {"ctf", "benchmark"}:
                raise ValueError(
                    f"{request.task_type} execution requires a registered adapter and evaluator"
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
            task = TaskSpec(
                task_id=f"task-{run_id}",
                objective=request.objective,
                task_type=request.task_type,
                target=request.target,
                outcome_contract=OutcomeContract(
                    outcome_id=f"outcome-{run_id}",
                    kind=outcome_kind,
                    cleanup_required=request.task_type in {"web", "api", "host"},
                    partial_allowed=True,
                ),
            )
        model_binding = _freeze_model_binding(
            self.model_status_provider("host_pentest")
        )
        environment = self._environment_for_task(request=request)
        if task.environment_id:
            if (
                request.environment is not None
                and environment.environment_id != task.environment_id
            ):
                raise ValueError(
                    "request environment does not match adapter environment_id"
                )
            if request.environment is None:
                environment = environment.model_copy(
                    update={"environment_id": task.environment_id}
                )
        _validate_adapter_task_contract(task)
        selected_packs = (
            request.capability_packs
            or task.capability_packs
            or _packs_for_type(request.task_type)
        )
        if environment.kind in {
            ExecutionEnvironmentKind.REMOTE_MCP,
            ExecutionEnvironmentKind.HYBRID,
        }:
            selected_packs = tuple(dict.fromkeys((*selected_packs, "mcp")))
        return task.model_copy(
            update={
                "capability_packs": selected_packs,
                "environment_id": environment.environment_id,
                "metadata": {
                    **request.metadata,
                    **task.metadata,
                    "engagement_id": request.engagement_id,
                    "scope_targets": list(request.scope_targets),
                    "max_steps": request.max_steps,
                    "model_binding": model_binding,
                    "environment": environment.model_dump(mode="json"),
                },
            }
        )

    def _request_from_stored_task(self, run_id: str) -> RuntimeV3RunRequest:
        task = self.store.task(run_id)
        metadata = dict(task.metadata)
        environment_raw = metadata.get("environment")
        return RuntimeV3RunRequest(
            engagement_id=str(metadata.get("engagement_id") or ""),
            objective=task.objective,
            target=task.target,
            task_type=task.task_type,
            scope_targets=tuple(metadata.get("scope_targets") or ()),
            capability_packs=task.capability_packs,
            adapter_id=task.adapter_id,
            environment=(
                ExecutionEnvironmentSpec.model_validate(environment_raw)
                if isinstance(environment_raw, Mapping)
                else None
            ),
            metadata=metadata,
            max_steps=int(metadata.get("max_steps") or 96),
        )

    def _production_bundle(
        self,
        task: TaskSpec,
        request: RuntimeV3RunRequest,
    ) -> RuntimeV3ExecutionBundle:
        frozen_binding = task.metadata.get("model_binding")
        status = (
            dict(frozen_binding)
            if isinstance(frozen_binding, Mapping)
            and frozen_binding.get("provider")
            and frozen_binding.get("model")
            else self.model_status_provider("host_pentest")
        )
        configured = (
            status.get("configured", True)
            if isinstance(status, Mapping)
            else getattr(status, "configured", True)
        )
        if not bool(configured):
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
        provider_identity = _status_value(status, "provider", "configured-provider")
        model_identity = _status_value(status, "model", "configured-model")
        self.workspace_directory.mkdir(parents=True, exist_ok=True)
        self.artifact_directory.mkdir(parents=True, exist_ok=True)
        environment = self._environment_for_task(task=task, request=request)
        registry = build_domain_pack_registry(
            workspace=self.workspace_directory,
            mcp_tools=self._mcp_tools(),
            process_runner=self._process_runner_for(environment),
            browser_driver=self._browser_driver_for(environment),
        )
        scope_targets = tuple(
            dict.fromkeys(
                item
                for item in (request.target, *request.scope_targets)
                if item
            )
        )
        approval_gate = InMemoryApprovalGate(
            auto_approve=str(
                environment.limits.get("approval_policy") or "manual"
            ).lower()
            == "auto"
        )
        ledger = EvidenceLedger()
        runtime = ToolRuntime(
            registry=registry,
            environment=environment,
            policy=PolicyEngine(
                scope=ScopeEnvelope(scope_targets),
                workspace=self.workspace_directory,
            ),
            artifacts=ArtifactStore(self.artifact_directory / _spec_safe(task.task_id)),
            approvals=approval_gate,
        )
        return RuntimeV3ExecutionBundle(
            model=ModelProviderAdapter(
                call=OpenAICompatibleModelCall(
                    provider,
                    provider_identity=provider_identity,
                    model_identity=model_identity,
                ),
                max_attempts=2,
            ),
            tools=ToolRuntimeAdapter(runtime),
            capabilities=registry.capabilities_for_task(task),
            verifier=EvidenceBackedVerifier(ledger),
            judge=ModelBackedJudge(
                provider,
                provider_identity=provider_identity,
                model_identity=model_identity,
            ),
            evidence_ledger=ledger,
            approval_gate=approval_gate,
            evaluator=(
                self.adapter_registry.evaluator(task.adapter_id)
                if task.adapter_id
                else None
            ),
        )

    def _environment_for_task(
        self,
        *,
        task: TaskSpec | None = None,
        request: RuntimeV3RunRequest | None = None,
    ) -> ExecutionEnvironmentSpec:
        raw = task.metadata.get("environment") if task is not None else None
        if isinstance(raw, Mapping):
            environment = ExecutionEnvironmentSpec.model_validate(raw)
        elif request is not None and request.environment is not None:
            environment = request.environment
        elif self.default_environment is not None:
            environment = self.default_environment
        else:
            environment = _fallback_execution_environment()
        if environment.workspace:
            return environment
        return environment.model_copy(
            update={"workspace": str(self.workspace_directory.resolve())}
        )

    def artifact_content(self, run_id: str, artifact_id: str) -> tuple[bytes, str]:
        view = RuntimeV3ViewModelProjector().project(run_id, self.store)
        artifact = next(
            (item for item in view.artifacts if item.artifact_id == artifact_id),
            None,
        )
        if artifact is None:
            raise KeyError(artifact_id)
        digest = artifact.sha256
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid artifact digest")
        task = self.store.task(run_id)
        path = self.artifact_directory / _spec_safe(task.task_id) / digest
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("artifact content failed integrity verification")
        return content, artifact.media_type or "application/octet-stream"

    @staticmethod
    def _process_runner_for(
        environment: ExecutionEnvironmentSpec,
    ) -> SshProcessRunner | None:
        raw = environment.limits.get("remote_shell")
        if raw is None:
            return None
        if not isinstance(raw, Mapping):
            raise ValueError("remote_shell environment limit must be an object")
        return SshProcessRunner(
            host=str(raw.get("host") or ""),
            user=str(raw.get("user") or ""),
            port=int(raw.get("port") or 22),
            known_hosts_file=str(raw.get("known_hosts_file") or ""),
            identity_file=str(raw.get("identity_file") or ""),
            timeout_seconds=float(raw.get("timeout_seconds") or 120),
        )

    @staticmethod
    def _browser_driver_for(
        environment: ExecutionEnvironmentSpec,
    ) -> PlaywrightBrowserDriver | None:
        if not environment.supports_browser:
            return None
        if importlib.util.find_spec("playwright") is None:
            return None
        return PlaywrightBrowserDriver(
            headless=bool(environment.limits.get("headless_browser", True)),
            timeout_ms=int(environment.limits.get("browser_timeout_ms") or 30_000),
        )

    def _mcp_tools(self) -> tuple[McpToolAdapter, ...]:
        if self.mcp_config_store is None:
            return ()
        from netsec_v2_contracts import RiskMode

        from .mcp_tool_call import (
            DefaultMCPExternalToolCaller,
            MCPExternalToolCallRequest,
        )

        response = self.mcp_config_store.response()
        connectors = {
            str(item.server_id): item
            for item in getattr(response, "connectors", ())
            if bool(getattr(item, "enabled", False))
            and str(getattr(item, "approval_status", "")) == "approved"
            and str(getattr(item, "availability", "")) == "configured"
        }
        caller = self.mcp_tool_caller or DefaultMCPExternalToolCaller()
        adapters: list[McpToolAdapter] = []
        capability_ids: set[str] = set()
        for tool in getattr(response, "tool_schemas", ()):
            connector = connectors.get(str(getattr(tool, "server_id", "")))
            if (
                connector is None
                or str(getattr(tool, "availability", ""))
                != "available_with_server"
            ):
                continue
            capability_id = _mcp_capability_id(
                str(getattr(tool, "server_id", "")),
                str(getattr(tool, "tool_name", "")),
            )
            if capability_id in capability_ids:
                continue
            capability_ids.add(capability_id)

            def invoke(
                arguments: Mapping[str, Any],
                *,
                _caller=caller,
                _connector=connector,
                _tool=tool,
            ) -> Mapping[str, Any]:
                transport = _caller.call(
                    _connector,
                    _tool,
                    MCPExternalToolCallRequest(
                        agent_role="host_pentest",
                        current_phase="runtime_v3",
                        arguments=dict(arguments),
                        dry_run=False,
                        confirmed=True,
                        risk_mode=RiskMode.OPEN_MODE,
                        timeout_seconds=30.0,
                    ),
                )
                payload = dict(getattr(transport, "result", {}) or {})
                return {
                    "status": (
                        "ok"
                        if str(getattr(transport, "status", "")) == "called"
                        else "error"
                    ),
                    "summary": str(
                        getattr(transport, "error", "")
                        or payload.get("content")
                        or payload.get("summary")
                        or ""
                    ),
                    "payload": payload,
                }

            adapters.append(
                McpToolAdapter(
                    capability_id=capability_id,
                    tool_name=str(getattr(tool, "tool_name", "")),
                    description=str(
                        getattr(tool, "description", "")
                        or getattr(tool, "title", "")
                        or capability_id
                    )[:2000],
                    input_schema=dict(getattr(tool, "input_schema", {}) or {}),
                    invoke=invoke,
                    risk=str(getattr(connector, "risk_level", "medium")),
                    scope_type=_mcp_scope_type(
                        dict(getattr(tool, "input_schema", {}) or {})
                    ),
                    effect_class=_mcp_effect_class(tool, connector),
                )
            )
        return tuple(adapters)


def _spec_safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value)[:120].strip("-") or "run"


def _fallback_execution_environment() -> ExecutionEnvironmentSpec:
    return ExecutionEnvironmentSpec(
        environment_id="runtime-v3-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        supports_shell=True,
        supports_binary_execution=True,
        supports_long_running_process=True,
        supports_persistent_workspace=True,
    )


def _mcp_capability_id(server_id: str, tool_name: str) -> str:
    raw = f"{server_id}:{tool_name}"
    safe_server = re.sub(r"[^A-Za-z0-9_.-]+", "-", server_id).strip("-")
    safe_tool = re.sub(r"[^A-Za-z0-9_.-]+", "-", tool_name).strip("-")
    suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return f"mcp.{safe_server}.{safe_tool}.{suffix}"[:160]


def _mcp_scope_type(input_schema: Mapping[str, Any]) -> str:
    properties = input_schema.get("properties")
    fields = properties if isinstance(properties, Mapping) else input_schema
    keys = {str(key).casefold() for key in fields}
    if keys & {"url", "uri", "target", "host", "endpoint"}:
        return "network"
    if keys & {"path", "file", "workspace"}:
        return "workspace"
    return "none"


def _mcp_effect_class(tool: Any, connector: Any):
    from netsec_runtime_v3_contracts import EffectClass

    annotations = getattr(tool, "annotations", None)
    if isinstance(annotations, Mapping):
        if bool(annotations.get("readOnlyHint", False)):
            return EffectClass.READ_ONLY
        if bool(
            annotations.get("destructiveHint", False)
            or annotations.get("openWorldHint", False)
        ):
            return EffectClass.EXTERNAL_SIDE_EFFECT
    return (
        EffectClass.EXTERNAL_SIDE_EFFECT
        if str(getattr(connector, "risk_level", "low")) == "high"
        else EffectClass.READ_ONLY
    )


def _authorize_adapter_scope(
    task: TaskSpec,
    scope_targets: tuple[str, ...],
    *,
    evaluator: Any | None,
) -> None:
    scope = ScopeEnvelope(scope_targets)
    required = (task.target,) if task.target else ()
    if evaluator is not None:
        submission = getattr(evaluator, "submission", None)
        oracle = getattr(evaluator, "oracle", None)
        required = tuple(
            dict.fromkeys(
                item
                for item in (
                    *required,
                    str(getattr(submission, "url", "") or ""),
                    str(getattr(oracle, "url", "") or ""),
                )
                if item
            )
        )
    denied = [target for target in required if not scope.authorize(target).allowed]
    if denied:
        raise ValueError(
            "adapter target or evaluator endpoint is outside authorized scope: "
            + ",".join(denied)
        )


def _validate_adapter_task_contract(task: TaskSpec) -> None:
    if not task.adapter_id:
        return
    if task.outcome_contract is None:
        raise ValueError("adapter task requires an OutcomeContract")
    termination_mode = str(task.metadata.get("termination_mode") or "")
    if task.outcome_contract.evaluator_required and termination_mode != "evaluator":
        raise ValueError("adapter termination mode conflicts with OutcomeContract")
    if (
        not task.outcome_contract.evaluator_required
        and termination_mode not in {"verifier", "operator"}
    ):
        raise ValueError("non-evaluator adapter requires verifier/operator termination")
    from netsec_agent_framework.runtime_v3.action_contract import (
        model_action_protocols,
    )

    model_action_protocols(task.allowed_actions)
