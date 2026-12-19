"""Delegation-quality and recovery metrics from canonical Run events."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    HarnessDelegationMetrics,
    HarnessRecoveryMetrics,
    RunEvent,
    RunEventType,
)

from agent.harness.harness_metric_utils import non_negative_int


_DELEGATION_STATUSES = (
    "completed",
    "partial",
    "blocked",
    "unavailable",
    "cancelled",
    "failed",
    "unknown",
)


class DelegationState:
    def __init__(self) -> None:
        self.requests = 0
        self.rejected = 0
        self.counts = {status: 0 for status in _DELEGATION_STATUSES}
        self.malformed = 0
        self.evidence_bearing = 0
        self.evidence_refs = 0
        self.unresolved_gaps = 0
        self.steps_used = 0
        self.prompt_tokens = 0
        self.roles: set[str] = set()
        self.max_depth = 0

    def observe_request(self, action: Mapping[str, Any]) -> None:
        if str(action.get("kind") or "").strip().casefold() == "delegate":
            self.requests += 1

    def observe_rejected(self, payload: Mapping[str, Any]) -> None:
        if str(payload.get("kind") or "").strip().casefold() == "delegate":
            self.rejected += 1

    def observe_observation(self, observation: Mapping[str, Any]) -> None:
        kind = str(observation.get("kind") or "").strip().casefold()
        payload = observation.get("payload")
        data = payload if isinstance(payload, Mapping) else {}
        if kind == "delegation_policy_blocked":
            self.counts["blocked"] += 1
        elif kind == "delegation_unavailable":
            self.counts["unavailable"] += 1
        elif kind == "delegation_error":
            self.counts["failed"] += 1
        elif kind == "delegation_result":
            status = str(
                data.get("delegation_status") or observation.get("status") or ""
            ).casefold()
            if status in self.counts:
                self.counts[status] += 1
            else:
                self.counts["unknown"] += 1
                self.malformed += 1
        elif kind == "recovery_required" and (
            str(data.get("recovery_kind") or "").casefold() == "delegation"
            or data.get("delegation_attempt") is True
        ):
            self.counts["unknown"] += 1
        else:
            return
        role = str(data.get("delegation_role") or "").strip()
        if role:
            self.roles.add(role)
        self.max_depth = max(self.max_depth, non_negative_int(data.get("delegation_depth")))
        refs = observation.get("evidence_refs")
        ref_count = len(refs) if isinstance(refs, (list, tuple)) else 0
        self.evidence_refs += ref_count
        if kind in {"delegation_result", "recovery_required"} and ref_count:
            self.evidence_bearing += 1
        gaps = data.get("unresolved_gaps")
        if isinstance(gaps, (list, tuple)):
            self.unresolved_gaps += len(gaps)
        self.steps_used += non_negative_int(data.get("steps_used"))
        self.prompt_tokens += non_negative_int(data.get("prompt_tokens"))

    def metrics(self) -> HarnessDelegationMetrics:
        outcomes = sum(self.counts.values())
        usable = self.counts["completed"] + self.counts["partial"]
        return HarnessDelegationMetrics(
            requests=self.requests,
            rejected_requests=self.rejected,
            outcomes=outcomes,
            completed=self.counts["completed"],
            partial=self.counts["partial"],
            blocked=self.counts["blocked"],
            unavailable=self.counts["unavailable"],
            cancelled=self.counts["cancelled"],
            failed=self.counts["failed"],
            unknown=self.counts["unknown"],
            malformed_results=self.malformed,
            completed_rate=(
                round(self.counts["completed"] / outcomes, 6) if outcomes else None
            ),
            evidence_bearing_results=self.evidence_bearing,
            evidence_bearing_rate=(
                round(self.evidence_bearing / usable, 6) if usable else None
            ),
            evidence_refs_returned=self.evidence_refs,
            unresolved_gap_count=self.unresolved_gaps,
            steps_used=self.steps_used,
            prompt_tokens=self.prompt_tokens,
            distinct_role_count=len(self.roles),
            max_depth=self.max_depth,
        )


class RecoveryState:
    def __init__(self) -> None:
        self.resumes = 0
        self.tool = 0
        self.delegation = 0
        self.evaluator = 0
        self.replays = 0
        self.cleanup_unverified_terminals = 0
        self._tool_action_ids: set[str] = set()
        self._evaluator_action_ids: set[str] = set()

    def observe_event(self, event: RunEvent) -> None:
        payload = event.payload
        if event.event_type is RunEventType.RUN_RESUMED:
            self.resumes += 1
        elif (
            event.event_type is RunEventType.RUN_FINISHED
            and str(payload.get("reason") or "") == "cleanup_unverified"
        ):
            self.cleanup_unverified_terminals += 1
        elif (
            event.event_type is RunEventType.EVALUATOR_FEEDBACK
            and str(payload.get("recovery_kind") or "") == "evaluator_submission"
        ):
            action_id = str(payload.get("action_id") or event.action_id or event.event_id)
            if action_id not in self._evaluator_action_ids:
                self._evaluator_action_ids.add(action_id)
                self.evaluator += 1
        elif event.event_type is RunEventType.TOOL_STARTED:
            action_id = str(payload.get("action_id") or event.action_id)
            if action_id and action_id in self._tool_action_ids:
                self.replays += 1

    def observe_observation(self, observation: Mapping[str, Any]) -> None:
        kind = str(observation.get("kind") or "").casefold()
        payload = observation.get("payload")
        data = payload if isinstance(payload, Mapping) else {}
        recovery_kind = str(data.get("recovery_kind") or "").casefold()
        action_id = str(data.get("action_id") or "")
        if kind == "recovery_required":
            if not recovery_kind:
                recovery_kind = (
                    "delegation"
                    if data.get("delegation_attempt") is True
                    or str(observation.get("source_capability") or "") == "delegation"
                    else "tool"
                )
            if recovery_kind == "delegation":
                self.delegation += 1
            else:
                self.tool += 1
            if action_id:
                self._tool_action_ids.add(action_id)
        elif kind == "evaluator" and recovery_kind == "evaluator_submission":
            key = action_id or str(observation.get("observation_id") or "")
            if key and key not in self._evaluator_action_ids:
                self._evaluator_action_ids.add(key)
                self.evaluator += 1

    def metrics(self) -> HarnessRecoveryMetrics:
        return HarnessRecoveryMetrics(
            resume_count=self.resumes,
            tool_recovery_count=self.tool,
            delegation_recovery_count=self.delegation,
            evaluator_recovery_count=self.evaluator,
            replayed_pending_action_count=self.replays,
            cleanup_unverified_terminal_events=self.cleanup_unverified_terminals,
        )
