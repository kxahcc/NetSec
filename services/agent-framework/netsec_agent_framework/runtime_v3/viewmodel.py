from __future__ import annotations

from typing import Mapping

from netsec_runtime_v3_contracts import (
    ActionView,
    ApprovalView,
    ArtifactRef,
    ArtifactView,
    CapabilityCallView,
    EvaluatorFeedback,
    EvaluatorFeedbackView,
    EvidenceRef,
    EvidenceView,
    Observation,
    ObservationView,
    ReportView,
    RunEventType,
    RunStatus,
    RunSummary,
    RunTimelineEvent,
    RunViewModel,
    TerminationReason,
)

from .context import _redact
from .ports import EventStorePort


class RuntimeV3ViewModelProjector:
    """Deterministically project durable V3 events for the frontend."""

    def project(
        self,
        run_id: str,
        event_store: EventStorePort,
    ) -> RunViewModel:
        events = event_store.events(run_id)
        task = event_store.task(run_id)
        run_row = event_store.run_row(run_id)
        observations: list[ObservationView] = []
        actions: list[ActionView] = []
        evidence: dict[str, EvidenceView] = {}
        artifacts: dict[str, ArtifactView] = {}
        evaluator_feedback: list[EvaluatorFeedbackView] = []
        calls: dict[str, CapabilityCallView] = {}
        approvals: dict[str, ApprovalView] = {}
        latest_evaluator: EvaluatorFeedback | None = None
        report = ReportView(report_id=f"report-{run_id}")

        for event in events:
            if event.event_type in {
                RunEventType.ACTION_ACCEPTED,
                RunEventType.ACTION_REJECTED,
            }:
                actions.append(
                    ActionView(
                        action_id=str(
                            event.payload.get("action_id") or event.action_id
                        ),
                        sequence=event.sequence,
                        kind=str(event.payload.get("kind") or ""),
                        status=(
                            "accepted"
                            if event.event_type == RunEventType.ACTION_ACCEPTED
                            else "rejected"
                        ),
                        summary=_redact(str(event.payload.get("summary") or "")),
                        occurred_at=event.occurred_at,
                    )
                )
            elif event.event_type == RunEventType.TOOL_STARTED:
                call_id = str(
                    event.payload.get("call_id")
                    or event.action_id
                    or f"call-{event.sequence}"
                )
                calls[call_id] = CapabilityCallView(
                    call_id=call_id,
                    capability_id=str(event.payload.get("capability_id") or ""),
                    provider=str(event.payload.get("provider") or ""),
                    status="running",
                    started_sequence=event.sequence,
                )
            elif event.event_type in {
                RunEventType.TOOL_COMPLETED,
                RunEventType.TOOL_FAILED,
            }:
                call_id = str(
                    event.payload.get("call_id")
                    or event.action_id
                    or f"call-{event.sequence}"
                )
                current = calls.get(call_id)
                if current is not None:
                    calls[call_id] = current.model_copy(
                        update={
                            "status": (
                                "completed"
                                if event.event_type == RunEventType.TOOL_COMPLETED
                                else "failed"
                            ),
                            "finished_sequence": event.sequence,
                        }
                    )
            elif event.event_type == RunEventType.OBSERVATION_RECORDED:
                raw = event.payload.get("observation")
                if isinstance(raw, Mapping):
                    observation = Observation.model_validate(raw)
                    observations.append(
                        ObservationView(
                            observation_id=observation.observation_id,
                            sequence=event.sequence,
                            kind=observation.kind,
                            status=observation.status,
                            summary=_redact(observation.summary),
                            target=observation.target,
                            trust_level=observation.trust_level,
                            occurred_at=observation.observed_at,
                        )
                    )
                    for artifact in observation.artifact_refs:
                        artifacts.setdefault(
                            artifact.artifact_id,
                            self._artifact_view(artifact),
                        )
                    for item in observation.evidence_refs:
                        evidence.setdefault(
                            item.evidence_id,
                            self._evidence_view(item),
                        )
            elif event.event_type == RunEventType.ARTIFACT_CREATED:
                raw = event.payload.get("artifact")
                if isinstance(raw, Mapping):
                    artifact = ArtifactRef.model_validate(raw)
                    artifacts.setdefault(
                        artifact.artifact_id, self._artifact_view(artifact)
                    )
            elif event.event_type == RunEventType.EVIDENCE_BOUND:
                raw = event.payload.get("evidence")
                if isinstance(raw, Mapping):
                    item = EvidenceRef.model_validate(raw)
                    evidence.setdefault(item.evidence_id, self._evidence_view(item))
            elif event.event_type == RunEventType.EVALUATOR_FEEDBACK:
                raw = event.payload.get("feedback")
                if isinstance(raw, Mapping):
                    latest_evaluator = EvaluatorFeedback.model_validate(raw)
                    evaluator_feedback.append(
                        EvaluatorFeedbackView(
                            status=latest_evaluator.status,
                            message=_redact(latest_evaluator.message),
                            submission_id=latest_evaluator.submission_id,
                            score=latest_evaluator.score,
                            sequence=event.sequence,
                        )
                    )
            elif event.event_type == RunEventType.REPORT_STARTED:
                report = report.model_copy(update={"status": "pending"})
            elif event.event_type == RunEventType.REPORT_COMPLETED:
                raw = event.payload.get("report")
                if isinstance(raw, Mapping):
                    report = ReportView.model_validate(raw)
            elif event.event_type == RunEventType.APPROVAL_REQUESTED:
                approval = ApprovalView(
                    approval_id=str(event.payload.get("approval_id") or ""),
                    action_id=str(event.payload.get("action_id") or event.action_id),
                    action_sha256=str(event.payload.get("action_sha256") or ""),
                    scope_hash=str(event.payload.get("scope_hash") or ""),
                    status="pending",
                )
                approvals[approval.approval_id] = approval
            elif event.event_type == RunEventType.APPROVAL_DECIDED:
                approval_id = str(event.payload.get("approval_id") or "")
                current = approvals.get(approval_id)
                if current is not None:
                    decision = str(event.payload.get("decision") or "rejected")
                    approvals[approval_id] = current.model_copy(
                        update={
                            "status": (
                                decision
                                if decision in {"approved", "rejected", "expired"}
                                else "rejected"
                            )
                        }
                    )

        status = RunStatus(str(run_row.get("status") or RunStatus.PLANNED.value))
        terminal_raw = str(run_row.get("terminal_reason") or "")
        terminal_reason = (
            TerminationReason(terminal_raw) if terminal_raw else None
        )
        timeline = tuple(
            RunTimelineEvent(
                sequence=event.sequence,
                event_type=event.event_type,
                occurred_at=event.occurred_at,
                actor=event.actor,
                summary=str(event.payload.get("summary") or ""),
                observation_id=event.observation_id,
                action_id=event.action_id,
                evidence_id=event.evidence_id,
            )
            for event in events
        )
        return RunViewModel(
            summary=RunSummary(
                run_id=run_id,
                task_id=task.task_id,
                objective=_redact(task.objective),
                task_type=task.task_type,
                status=status,
                terminal_reason=terminal_reason,
                turn_count=sum(
                    1
                    for event in events
                    if event.event_type == RunEventType.MODEL_DECISION
                ),
                observation_count=len(observations),
                evidence_count=len(evidence),
                latest_evaluator_feedback=latest_evaluator,
                report_status=report.status,
                revision=events[-1].sequence if events else 0,
            ),
            timeline=timeline,
            actions=tuple(actions),
            capability_calls=tuple(calls.values()),
            observations=tuple(observations),
            evidence=tuple(evidence.values()),
            artifacts=tuple(artifacts.values()),
            approvals=tuple(approvals.values()),
            evaluator_feedback=tuple(evaluator_feedback),
            report=report,
        )

    @staticmethod
    def _artifact_view(artifact: ArtifactRef) -> ArtifactView:
        return ArtifactView(
            artifact_id=artifact.artifact_id,
            media_type=artifact.media_type,
            size=artifact.size,
            sha256=artifact.sha256,
            summary=_redact(artifact.summary),
            download_uri=artifact.uri,
        )

    @staticmethod
    def _evidence_view(evidence: EvidenceRef) -> EvidenceView:
        return EvidenceView(
            evidence_id=evidence.evidence_id,
            observation_id=evidence.observation_id,
            kind=evidence.kind,
            summary=_redact(evidence.summary),
            target=evidence.target,
            artifact_id=evidence.artifact.artifact_id if evidence.artifact else "",
            observed_at=evidence.observed_at,
        )
