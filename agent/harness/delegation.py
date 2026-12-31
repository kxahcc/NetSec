"""Generic in-process delegation port built on the same AgentKernel."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    AgentInstanceSpec,
    ContinuityMode,
    DelegationBudget,
    DelegationRequest,
    DelegationResult,
    RunLease,
    Observation,
    RunStatus,
    TaskSpec,
    TargetContext,
    TerminationReason,
)

from agent.harness.agent_instances import RuntimeV3AgentInstanceResolver
from agent.harness.domain_agents import RuntimeV3DomainAgentRegistry
from agent.harness.harness_registry import RuntimeV3HarnessRegistry, default_runtime_v3_harness_registry
from agent.kernel.execution_budget import ExecutionBudgetLedger, ExecutionBudgetLimits


class InProcessDelegationPort:
    """Assemble a specialist from role/profile data and run the same kernel."""

    def __init__(
        self,
        *,
        model: Any,
        tools: Any,
        capabilities: Sequence[Any],
        domain_agents: RuntimeV3DomainAgentRegistry,
        harness_registry: RuntimeV3HarnessRegistry | None = None,
        max_provider_retries: int = 1,
        model_for_role: Callable[[str], Any] | None = None,
        model_for_instance: Callable[[AgentInstanceSpec], Any] | None = None,
        evidence_ledger: Any | None = None,
        memory: Any | None = None,
        execution_budget: ExecutionBudgetLedger | None = None,
        budget_limits_provider: Callable[[str], ExecutionBudgetLimits] | None = None,
    ) -> None:
        self.model = model
        self.tools = tools
        self.capabilities = tuple(capabilities)
        self.domain_agents = domain_agents
        if harness_registry is None:
            default_harness = default_runtime_v3_harness_registry()
            harness_registry = RuntimeV3HarnessRegistry(
                presets=default_harness.presets,
                domain_agents=domain_agents,
            )
        self.harness_registry = harness_registry
        self.agent_instance_resolver = RuntimeV3AgentInstanceResolver(harness_registry)
        self.max_provider_retries = max(0, int(max_provider_retries))
        self.model_for_role = model_for_role
        self.model_for_instance = model_for_instance
        self.evidence_ledger = evidence_ledger
        self.memory = memory
        self.execution_budget = execution_budget
        self.budget_limits_provider = budget_limits_provider

    def bind_execution_budget(
        self,
        execution_budget: ExecutionBudgetLedger | None,
        *,
        budget_limits_provider: Callable[[str], ExecutionBudgetLimits] | None = None,
    ) -> None:
        """Attach the Run-owned ledger before a late-composed kernel starts."""

        self.execution_budget = execution_budget
        self.budget_limits_provider = budget_limits_provider

    def bind_base_model(self, *, source: Any, wrapped: Any) -> None:
        """Propagate a wall-time wrapper to default child models only."""

        if self.model is source:
            self.model = wrapped

    def _child_budget_limits(
        self,
        child_spec: AgentInstanceSpec,
        role: str,
    ) -> ExecutionBudgetLimits:
        limits = (
            self.budget_limits_provider(role)
            if self.budget_limits_provider is not None
            else ExecutionBudgetLimits()
        )
        token_values = [
            value
            for value in (limits.max_total_tokens, child_spec.max_tokens)
            if value is not None and value > 0
        ]
        cost_values = [
            value
            for value in (limits.max_cost_usd, child_spec.max_cost_usd)
            if value is not None and value > 0
        ]
        return ExecutionBudgetLimits(
            max_total_tokens=min(token_values) if token_values else None,
            max_uncached_tokens=limits.max_uncached_tokens,
            max_cost_usd=min(cost_values) if cost_values else None,
            max_tool_calls=limits.max_tool_calls,
        )

    def _surface_for_role(self, role: str):
        for surface in self.domain_agents.surfaces:
            if role in {surface.profile.role, surface.profile.profile_id}:
                return surface
        return None

    def delegate(
        self,
        *,
        request: DelegationRequest,
        task: TaskSpec,
        run_id: str,
        step: int,
        depth: int,
        budget: DelegationBudget,
        observations: tuple[Observation, ...],
        event_store: Any | None = None,
        lease: RunLease | None = None,
        control_check: Callable[[str, int], str | None] | None = None,
    ) -> DelegationResult:
        del observations
        from agent.harness.context import RuntimeV3ContextBuilder
        from agent.kernel.kernel import AgentKernel

        if task.agent_profile is None:
            task = self.harness_registry.apply_task(task)
        parent_profile = task.agent_profile
        parent_instance_id = (
            task.agent_instance_id or f"{run_id}-root"
        )
        try:
            resolved = self.agent_instance_resolver.resolve_child(
                parent_task=task,
                request=request,
                run_id=run_id,
                step=step,
                depth=depth,
                budget=budget,
                parent_instance_id=parent_instance_id,
            )
        except ValueError as exc:
            message = str(exc)
            unavailable = (
                "unknown Runtime V3 agent role" in message
                or "no Runtime V3 Role is registered" in message
            )
            return DelegationResult(
                status="unavailable" if unavailable else "blocked",
                summary=message,
                blocking_reason=message,
                parent_agent_instance_id=parent_instance_id,
                preset_id=(
                    parent_profile.preset_id if parent_profile is not None else ""
                ),
                role=request.role,
                target_context=(
                    parent_profile.target_context
                    if parent_profile is not None
                    else TargetContext.LAB
                ),
                continuity_mode=(
                    parent_profile.continuity_mode
                    if parent_profile is not None
                    else ContinuityMode.SINGLE_RUN
                ),
                effective_profile_hash=(
                    parent_profile.profile_hash if parent_profile is not None else ""
                ),
            )
        child_spec = resolved.spec
        child_task = resolved.task
        child_profile = child_task.agent_profile
        assert child_profile is not None
        if self.execution_budget is not None:
            child_limits = self._child_budget_limits(
                child_spec,
                child_profile.role,
            )
            self.execution_budget.register_instance(
                child_spec.agent_instance_id,
                child_limits,
            )
            child_spec = child_spec.model_copy(
                update={
                    "max_tokens": child_limits.max_total_tokens,
                    "max_cost_usd": child_limits.max_cost_usd,
                    "metadata": {
                        **child_spec.metadata,
                        "max_tool_calls": child_limits.max_tool_calls,
                    },
                }
            )
        if self.model_for_instance is not None:
            child_model = self.model_for_instance(child_spec)
        elif self.model_for_role is not None:
            child_model = self.model_for_role(child_profile.role)
        else:
            child_model = self.model
        child_event_store = None
        if event_store is not None:
            from agent.harness.agent_instance_events import AgentInstanceEventStore

            child_event_store = AgentInstanceEventStore(
                parent_store=event_store,
                parent_run_id=run_id,
                agent_instance_id=child_spec.agent_instance_id,
                parent_agent_instance_id=child_spec.parent_agent_instance_id,
                lease=lease,
            )
        child_control_check = None
        if control_check is not None:
            def _child_control(_child_run_id: str, child_step: int) -> str | None:
                return control_check(run_id, child_step)

            child_control_check = _child_control
        child = AgentKernel(
            model=child_model,
            tools=self.tools,
            capabilities=self.capabilities,
            evidence_ledger=self.evidence_ledger,
            memory=self.memory,
            event_store=child_event_store,
            context_builder=RuntimeV3ContextBuilder().with_role_catalog(
                self.domain_agents.role_catalog()
            ),
            max_steps=resolved.budget.max_steps,
            provider_retry_limit=self.max_provider_retries,
            control_check=child_control_check,
            delegation_port=self,
            execution_budget=self.execution_budget,
        )
        result = child.run(child_task, run_id=child_spec.agent_instance_id)
        summaries = [
            item.summary
            for item in result.observations
            if item.summary
            and item.kind
            in {"model_observation", "verdict", "delegation_result", "reflection"}
        ][-6:]
        summary = result.answer or "\n".join(summaries)
        if not summary:
            summary = f"specialist finished with {result.status.value}: {result.reason.value}"
        usage: Mapping[str, Any] = dict(getattr(child_model, "last_usage", {}) or {})
        status = {
            RunStatus.SUCCEEDED: "completed",
            RunStatus.PARTIAL: "partial",
            RunStatus.PAUSED: "partial",
            RunStatus.CANCELLED: "cancelled",
        }.get(result.status, "failed")
        # A child without its own verifier intentionally ends its Run as
        # partial/model_finished.  At the delegation boundary that is a clean
        # task-handoff completion: evidence remains candidate and the parent
        # still owns Judge/verifier authority for its own terminal outcome.
        if (
            result.status is RunStatus.PARTIAL
            and result.reason is TerminationReason.MODEL_FINISHED
        ):
            status = "completed"
        evidence_refs = tuple(
            dict.fromkeys(
                evidence.evidence_id
                for observation in result.observations
                for evidence in observation.evidence_refs
                if evidence.evidence_id
            )
        )
        artifact_refs = tuple(
            dict.fromkeys(
                artifact.artifact_id
                for observation in result.observations
                for artifact in observation.artifact_refs
                if artifact.artifact_id
            )
        )
        steps_used = result.step + 1
        incomplete = status != "completed"
        return DelegationResult(
            status=status,
            summary=summary[:8000],
            key_findings=tuple(summaries),
            evidence_refs=evidence_refs,
            artifact_refs=artifact_refs,
            unresolved_gaps=(
                (f"child terminal status {result.status.value}: {result.reason.value}",)
                if incomplete
                else ()
            ),
            blocking_reason=result.reason.value if incomplete else "",
            next_recommended_action=(
                "Review returned evidence and gaps before deciding the next action."
                if incomplete
                else ""
            ),
            agent_instance_id=child_spec.agent_instance_id,
            parent_agent_instance_id=child_spec.parent_agent_instance_id,
            preset_id=child_spec.preset_id,
            role=child_spec.role,
            target_context=child_spec.target_context,
            continuity_mode=child_spec.continuity_mode,
            effective_profile_hash=child_spec.effective_profile_hash,
            steps_used=steps_used,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            parent_budget_remaining_steps=max(
                0,
                resolved.budget.remaining_parent_steps - steps_used,
            ),
            model_identity=str(
                usage.get("model") or child_spec.model_identity or ""
            ),
            model_route_id=str(child_spec.model_route_id or ""),
        )

    def delegate_many(
        self,
        *,
        requests: Sequence[DelegationRequest],
        task: TaskSpec,
        run_id: str,
        step: int,
        depth: int,
        budget: DelegationBudget,
        observations: tuple[Observation, ...],
        event_store: Any | None = None,
        lease: RunLease | None = None,
        control_check: Callable[[str, int], str | None] | None = None,
        max_workers: int = 4,
        budgets: Sequence[DelegationBudget] | None = None,
    ) -> tuple[DelegationResult, ...]:
        """Run bounded AgentInstances concurrently and merge their receipts in order."""

        requests = tuple(requests)
        if not requests:
            return ()
        if budgets is not None and len(budgets) != len(requests):
            raise ValueError("delegation budgets must match request count")
        worker_limit = max(1, min(int(max_workers), len(requests)))
        parent_profile = task.agent_profile
        if worker_limit == 1:
            return tuple(
                self.delegate(
                    request=request,
                    task=task,
                    run_id=run_id,
                    step=step + index,
                    depth=depth,
                    budget=budgets[index] if budgets is not None else budget,
                    observations=observations,
                    event_store=event_store,
                    lease=lease,
                    control_check=control_check,
                )
                for index, request in enumerate(requests)
            )

        def _run(request: DelegationRequest, index: int) -> DelegationResult:
            try:
                return self.delegate(
                    request=request,
                    task=task,
                    run_id=run_id,
                    step=step + index,
                    depth=depth,
                    budget=budgets[index] if budgets is not None else budget,
                    observations=observations,
                    event_store=event_store,
                    lease=lease,
                    control_check=control_check,
                )
            except Exception as exc:  # noqa: BLE001 - isolate each child instance
                message = f"{type(exc).__name__}: {exc}"
                return DelegationResult(
                    status="failed",
                    summary=message[:8000],
                    blocking_reason=message[:4000],
                    parent_agent_instance_id=(
                        task.agent_instance_id or f"{run_id}-root"
                    ),
                    preset_id=(
                        parent_profile.preset_id if parent_profile is not None else ""
                    ),
                    role=request.role,
                    target_context=(
                        parent_profile.target_context
                        if parent_profile is not None
                        else TargetContext.LAB
                    ),
                    continuity_mode=(
                        parent_profile.continuity_mode
                        if parent_profile is not None
                        else ContinuityMode.SINGLE_RUN
                    ),
                    effective_profile_hash=(
                        parent_profile.profile_hash
                        if parent_profile is not None
                        else ""
                    ),
                )

        results: list[DelegationResult | None] = [None] * len(requests)
        with ThreadPoolExecutor(
            max_workers=worker_limit,
            thread_name_prefix=f"runtime-v3-agent-{run_id}",
        ) as pool:
            futures = {
                pool.submit(_run, request, index): index
                for index, request in enumerate(requests)
            }
            for future, index in futures.items():
                results[index] = future.result()
        return tuple(item for item in results if item is not None)
