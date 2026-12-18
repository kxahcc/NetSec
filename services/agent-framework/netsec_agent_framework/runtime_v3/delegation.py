"""Generic in-process delegation port built on the same AgentKernel."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    AgentInstanceSpec,
    ContinuityMode,
    DelegationBudget,
    DelegationRequest,
    DelegationResult,
    Observation,
    RunStatus,
    TaskSpec,
    TargetContext,
)

from .agent_instances import RuntimeV3AgentInstanceResolver
from .domain_agents import RuntimeV3DomainAgentRegistry
from .harness_registry import RuntimeV3HarnessRegistry, default_runtime_v3_harness_registry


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
    ) -> DelegationResult:
        del observations
        from .context import RuntimeV3ContextBuilder
        from .kernel import AgentKernel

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
        if self.model_for_instance is not None:
            child_model = self.model_for_instance(child_spec)
        elif self.model_for_role is not None:
            child_model = self.model_for_role(child_profile.role)
        else:
            child_model = self.model
        child = AgentKernel(
            model=child_model,
            tools=self.tools,
            capabilities=self.capabilities,
            context_builder=RuntimeV3ContextBuilder().with_role_catalog(
                self.domain_agents.role_catalog()
            ),
            max_steps=resolved.budget.max_steps,
            provider_retry_limit=self.max_provider_retries,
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
            model_identity=str(usage.get("model") or ""),
        )
