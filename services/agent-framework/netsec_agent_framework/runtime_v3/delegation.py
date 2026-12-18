"""Generic in-process delegation port built on the same AgentKernel."""

from __future__ import annotations

import uuid
from typing import Any, Callable, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    DelegationBudget,
    DelegationRequest,
    DelegationResult,
    Observation,
    RunStatus,
    TaskSpec,
)

from .domain_agents import RuntimeV3DomainAgentRegistry


class InProcessDelegationPort:
    """Assemble a specialist from role/profile data and run the same kernel."""

    def __init__(
        self,
        *,
        model: Any,
        tools: Any,
        capabilities: Sequence[Any],
        domain_agents: RuntimeV3DomainAgentRegistry,
        max_provider_retries: int = 1,
        model_for_role: Callable[[str], Any] | None = None,
    ) -> None:
        self.model = model
        self.tools = tools
        self.capabilities = tuple(capabilities)
        self.domain_agents = domain_agents
        self.max_provider_retries = max(0, int(max_provider_retries))
        self.model_for_role = model_for_role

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
        del step, observations
        from .context import RuntimeV3ContextBuilder
        from .kernel import AgentKernel

        surface = self._surface_for_role(request.role)
        if surface is None:
            return DelegationResult(
                status="unavailable",
                summary=f"delegation role is not registered: {request.role}",
            )
        child_id = f"{run_id}-delegate-{depth}-{uuid.uuid4().hex[:12]}"
        child_objective = request.objective.strip()
        if request.context.strip():
            child_objective += "\n\nDelegation context:\n" + request.context.strip()
        child_task = TaskSpec(
            task_id=f"{task.task_id}-delegate-{depth}",
            objective=child_objective,
            task_type=surface.task_types[0],
            target=task.target,
            agent_profile=surface.profile,
            skills=surface.skills,
            delegation_depth=depth,
        )
        child = AgentKernel(
            model=(
                self.model_for_role(surface.profile.role)
                if self.model_for_role is not None
                else self.model
            ),
            tools=self.tools,
            capabilities=self.capabilities,
            context_builder=RuntimeV3ContextBuilder().with_role_catalog(
                self.domain_agents.role_catalog()
            ),
            max_steps=budget.max_steps,
            provider_retry_limit=self.max_provider_retries,
        )
        result = child.run(child_task, run_id=child_id)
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
        usage: Mapping[str, Any] = dict(getattr(self.model, "last_usage", {}) or {})
        status = {
            RunStatus.SUCCEEDED: "completed",
            RunStatus.PARTIAL: "partial",
            RunStatus.PAUSED: "partial",
            RunStatus.CANCELLED: "blocked",
        }.get(result.status, "failed")
        return DelegationResult(
            status=status,
            summary=summary[:8000],
            key_findings=tuple(summaries),
            steps_used=result.step + 1,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            model_identity=str(usage.get("model") or ""),
        )
