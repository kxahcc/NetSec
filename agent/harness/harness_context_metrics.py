"""Context, active-tool and memory-isolation sampling for harness metrics."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    HarnessActiveToolMetrics,
    HarnessContextMetrics,
    HarnessContextSample,
    HarnessMemoryMetrics,
    TaskSpec,
)

from agent.harness.harness_metric_utils import non_negative_int
from agent.harness.context_compaction import (
    compaction_watermark_tokens,
    context_window_tokens,
)
from agent.harness.memory_policy import memory_cross_run_allowed


class ContextState:
    """Accumulate validated context samples and compaction events."""

    def __init__(self) -> None:
        self.model_decisions = 0
        self.samples = 0
        self.missing = 0
        self.malformed = 0
        self.instances: set[str] = set()
        self.last_prefix: dict[str, str] = {}
        self.stable_prefix_changes = 0
        self.compactions = 0
        self.compaction_target_overruns = 0
        self.max_compaction_retained_ratio: float | None = None
        self.max_generation = 0
        self.max_history = 0
        self.max_observations = 0
        self.max_evidence = 0
        self.prompt_tokens: list[int] = []
        self.active_counts: list[int] = []
        self.resident_counts: list[int] = []
        self.max_control_actions = 0
        self.last_surface: dict[str, str] = {}
        self.tool_surface_changes = 0
        self.surfaces: set[str] = set()
        self.memory_recall_samples = 0
        self.memory_turns_with_recalls = 0
        self.memory_recall_record_samples = 0
        self.memory_agent_instance = 0
        self.memory_work_session = 0
        self.memory_project = 0
        self.memory_global = 0
        self.memory_cross_run = 0
        self.memory_max_records = 0
        self.memory_violations = 0

    def observe_decision(self, payload: Mapping[str, Any], prompt: int | None) -> None:
        self.model_decisions += 1
        if prompt is not None and prompt > 0:
            self.prompt_tokens.append(prompt)
        raw = payload.get("context_sample")
        if not raw:
            self.missing += 1
            return
        try:
            sample = HarnessContextSample.model_validate(raw)
        except ValueError:
            self.malformed += 1
            return
        self.samples += 1
        instance = sample.agent_instance_id
        self.instances.add(instance)
        if sample.stable_prefix_sha256:
            previous = self.last_prefix.get(instance)
            if previous and previous != sample.stable_prefix_sha256:
                self.stable_prefix_changes += 1
            self.last_prefix[instance] = sample.stable_prefix_sha256
        if sample.active_tool_surface_sha256:
            self.surfaces.add(sample.active_tool_surface_sha256)
            previous_surface = self.last_surface.get(instance)
            if (
                previous_surface
                and previous_surface != sample.active_tool_surface_sha256
            ):
                self.tool_surface_changes += 1
            self.last_surface[instance] = sample.active_tool_surface_sha256
        self.active_counts.append(sample.active_tool_count)
        self.resident_counts.append(sample.resident_tool_count)
        self.max_control_actions = max(
            self.max_control_actions, sample.allowed_action_count
        )
        self.max_generation = max(self.max_generation, sample.context_generation)
        self.max_history = max(self.max_history, sample.history_entry_count)
        self.max_observations = max(
            self.max_observations, sample.recent_observation_count
        )
        self.max_evidence = max(self.max_evidence, sample.evidence_pointer_count)
        self.memory_recall_samples += 1
        if sample.memory_recall_count:
            self.memory_turns_with_recalls += 1
        self.memory_recall_record_samples += sample.memory_recall_count
        self.memory_agent_instance += sample.memory_agent_instance_count
        self.memory_work_session += sample.memory_work_session_count
        self.memory_project += sample.memory_project_count
        self.memory_global += sample.memory_global_knowledge_count
        self.memory_cross_run += (
            sample.memory_work_session_count
            + sample.memory_project_count
            + sample.memory_global_knowledge_count
        )
        self.memory_max_records = max(
            self.memory_max_records, sample.memory_recall_count
        )
        self.memory_violations += sample.memory_scope_violation_count

    def observe_compaction(self, payload: Mapping[str, Any]) -> None:
        self.compactions += 1
        self.max_generation = max(
            self.max_generation, non_negative_int(payload.get("generation"))
        )
        compaction = payload.get("compaction")
        if not isinstance(compaction, Mapping):
            return
        if compaction.get("target_met") is False:
            self.compaction_target_overruns += 1
        watermark = non_negative_int(compaction.get("watermark_tokens"))
        if watermark and "retained_estimated_tokens" in compaction:
            retained = non_negative_int(compaction.get("retained_estimated_tokens"))
            ratio = round(retained / watermark, 6)
            if (
                self.max_compaction_retained_ratio is None
                or ratio > self.max_compaction_retained_ratio
            ):
                self.max_compaction_retained_ratio = ratio

    def context_metrics(self, task: TaskSpec) -> HarnessContextMetrics:
        window = context_window_tokens(task)
        watermark = compaction_watermark_tokens(window)
        max_prompt = max(self.prompt_tokens) if self.prompt_tokens else None
        return HarnessContextMetrics(
            model_decisions=self.model_decisions,
            samples=self.samples,
            missing_samples=self.missing,
            malformed_samples=self.malformed,
            agent_instances=len(self.instances),
            stable_prefix_changes=self.stable_prefix_changes,
            compaction_count=self.compactions,
            max_context_generation=self.max_generation,
            max_history_entries=self.max_history,
            max_observation_pointers=self.max_observations,
            max_evidence_pointers=self.max_evidence,
            max_prompt_tokens=max_prompt,
            mean_prompt_tokens=(
                round(sum(self.prompt_tokens) / len(self.prompt_tokens), 6)
                if self.prompt_tokens
                else None
            ),
            window_tokens=window or None,
            watermark_tokens=watermark or None,
            over_watermark_samples=(
                sum(item >= watermark for item in self.prompt_tokens)
                if watermark
                else 0
            ),
            max_prompt_to_watermark_ratio=(
                round(max_prompt / watermark, 6)
                if watermark and max_prompt is not None
                else None
            ),
            max_compaction_retained_ratio=self.max_compaction_retained_ratio,
            compaction_target_overrun_count=self.compaction_target_overruns,
        )

    def active_tool_metrics(self) -> HarnessActiveToolMetrics:
        return HarnessActiveToolMetrics(
            samples=self.samples,
            min_active_tools=min(self.active_counts) if self.active_counts else None,
            max_active_tools=max(self.active_counts) if self.active_counts else None,
            mean_active_tools=(
                round(sum(self.active_counts) / len(self.active_counts), 6)
                if self.active_counts
                else None
            ),
            min_resident_tools=min(self.resident_counts)
            if self.resident_counts
            else None,
            max_resident_tools=max(self.resident_counts)
            if self.resident_counts
            else None,
            max_control_actions=self.max_control_actions,
            tool_surface_changes=self.tool_surface_changes,
            distinct_tool_surfaces=len(self.surfaces),
        )

    def memory_metrics(self, task: TaskSpec) -> HarnessMemoryMetrics:
        profile = task.agent_profile
        mode = profile.memory_policy.mode if profile is not None else "read_write"
        return HarnessMemoryMetrics(
            policy_mode=str(mode),
            cross_run_policy_enabled=memory_cross_run_allowed(task),
            recall_samples=self.memory_recall_samples,
            turns_with_recalls=self.memory_turns_with_recalls,
            recall_record_samples=self.memory_recall_record_samples,
            agent_instance_record_samples=self.memory_agent_instance,
            work_session_record_samples=self.memory_work_session,
            project_record_samples=self.memory_project,
            global_knowledge_record_samples=self.memory_global,
            cross_run_record_samples=self.memory_cross_run,
            max_records_per_turn=self.memory_max_records,
            scope_violation_count=self.memory_violations,
        )
