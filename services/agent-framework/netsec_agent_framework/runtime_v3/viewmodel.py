from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Mapping, Sequence

from netsec_runtime_v3_contracts import (
    ActionErrorCode,
    ActionView,
    ApprovalView,
    ArtifactRef,
    ArtifactView,
    CapabilityCallView,
    ClaimView,
    EvaluatorFeedback,
    EvaluatorFeedbackView,
    EvidenceRef,
    EvidenceView,
    FindingView,
    Observation,
    ObservationView,
    ReportView,
    RunEventType,
    RunStatus,
    RunSummary,
    RunTimelineEvent,
    RunViewModel,
    TerminationReason,
    VerdictView,
)

from .context import _redact
from .evidence import EvidenceLedger
from .ports import EventStorePort


class RuntimeV3ViewModelProjector:
    """Deterministically project durable V3 events for the frontend."""

    def project(
        self,
        run_id: str,
        event_store: EventStorePort,
    ) -> RunViewModel:
        snapshot_reader = getattr(event_store, "projection_snapshot", None)
        if callable(snapshot_reader):
            snapshot = snapshot_reader(run_id)
            events = tuple(snapshot["events"])
            task = snapshot["task"]
            run_row = snapshot["run_row"]
        else:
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
        ledger = EvidenceLedger()
        model_calls = 0
        frozen_binding = task.metadata.get("model_binding")
        provider_identities: set[str] = set(
            (str(frozen_binding.get("provider") or ""),)
            if isinstance(frozen_binding, Mapping)
            and frozen_binding.get("provider")
            else ()
        )
        model_identities: set[str] = set(
            (str(frozen_binding.get("model") or ""),)
            if isinstance(frozen_binding, Mapping)
            and frozen_binding.get("model")
            else ()
        )
        prompt_tokens = 0
        cached_prompt_tokens = 0
        uncached_prompt_tokens = 0
        completion_tokens = 0
        estimated_cost_usd = 0.0
        contract_failure_count = 0
        duplicate_action_count = 0
        action_by_id: dict[str, dict[str, object]] = {}
        action_step_by_id: dict[str, int] = {}
        accepted_tool_signatures: set[str] = set()
        repeatable_tool_signatures: set[str] = set()
        accepted_tool_signature_by_step: dict[int, str] = {}

        for event in events:
            if event.event_type in {
                RunEventType.MODEL_DECISION,
                RunEventType.VERDICT_RECORDED,
            }:
                usage = event.payload.get("usage")
                if event.event_type == RunEventType.MODEL_DECISION:
                    if event.payload.get("model_invocation", True):
                        model_calls += 1
                elif isinstance(usage, Mapping):
                    model_calls += 1
                if isinstance(usage, Mapping):
                    prompt = _usage_int(usage.get("prompt_tokens"))
                    cached = min(
                        _usage_int(usage.get("cached_prompt_tokens")),
                        prompt,
                    )
                    uncached = _usage_int(usage.get("uncached_prompt_tokens"))
                    prompt_tokens += prompt
                    cached_prompt_tokens += cached
                    uncached_prompt_tokens += (
                        uncached if uncached else max(0, prompt - cached)
                    )
                    completion_tokens += _usage_int(
                        usage.get("completion_tokens")
                    )
                    estimated_cost_usd += _usage_float(
                        usage.get("estimated_cost_usd")
                    )
                    provider = str(usage.get("provider") or "").strip()
                    model = str(usage.get("model") or "").strip()
                    if provider:
                        provider_identities.add(provider)
                    if model:
                        model_identities.add(model)
            if event.event_type in {
                RunEventType.RUN_FINISHED,
                RunEventType.RUN_CANCELLED,
            }:
                usage = event.payload.get("verifier_usage")
                if isinstance(usage, Mapping) and usage:
                    model_calls += 1
                    prompt = _usage_int(usage.get("prompt_tokens"))
                    cached = min(
                        _usage_int(usage.get("cached_prompt_tokens")),
                        prompt,
                    )
                    uncached = _usage_int(usage.get("uncached_prompt_tokens"))
                    prompt_tokens += prompt
                    cached_prompt_tokens += cached
                    uncached_prompt_tokens += (
                        uncached if uncached else max(0, prompt - cached)
                    )
                    completion_tokens += _usage_int(
                        usage.get("completion_tokens")
                    )
                    estimated_cost_usd += _usage_float(
                        usage.get("estimated_cost_usd")
                    )
                    provider = str(usage.get("provider") or "").strip()
                    model = str(usage.get("model") or "").strip()
                    if provider:
                        provider_identities.add(provider)
                    if model:
                        model_identities.add(model)
            if event.event_type == RunEventType.MODEL_DECISION:
                action = event.payload.get("action")
                if isinstance(action, Mapping):
                    action_id = str(
                        event.payload.get("action_id") or event.action_id
                    )
                    action_by_id[action_id] = dict(action)
                    action_step_by_id[action_id] = int(
                        event.payload.get("step") or 0
                    )
            elif event.event_type in {
                RunEventType.ACTION_ACCEPTED,
                RunEventType.ACTION_REJECTED,
            }:
                action_id = str(event.payload.get("action_id") or event.action_id)
                if event.event_type == RunEventType.ACTION_ACCEPTED:
                    action = action_by_id.get(action_id, {})
                    if str(action.get("kind") or "") == "tool":
                        signature = json.dumps(
                            {
                                "tool_id": action.get("tool_id"),
                                "arguments": action.get("arguments") or {},
                            },
                            sort_keys=True,
                            ensure_ascii=False,
                        )
                        if (
                            signature in accepted_tool_signatures
                            and signature not in repeatable_tool_signatures
                        ):
                            duplicate_action_count += 1
                        accepted_tool_signatures.add(signature)
                        repeatable_tool_signatures.discard(signature)
                        accepted_tool_signature_by_step[
                            action_step_by_id.get(action_id, -1)
                        ] = signature
                actions.append(
                    ActionView(
                        action_id=action_id,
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
                    accepted_signature = accepted_tool_signature_by_step.pop(
                        observation.step,
                        "",
                    )
                    if accepted_signature:
                        if observation.retryable or observation.status == "pending":
                            repeatable_tool_signatures.add(accepted_signature)
                        else:
                            repeatable_tool_signatures.discard(accepted_signature)
                    if observation.error_code == ActionErrorCode.INVALID_ARGUMENT:
                        contract_failure_count += 1
                    usage = observation.payload.get("usage")
                    if isinstance(usage, Mapping):
                        model_calls += 1
                        prompt = _usage_int(usage.get("prompt_tokens"))
                        cached = min(
                            _usage_int(usage.get("cached_prompt_tokens")),
                            prompt,
                        )
                        uncached = _usage_int(
                            usage.get("uncached_prompt_tokens")
                        )
                        prompt_tokens += prompt
                        cached_prompt_tokens += cached
                        uncached_prompt_tokens += (
                            uncached if uncached else max(0, prompt - cached)
                        )
                        completion_tokens += _usage_int(
                            usage.get("completion_tokens")
                        )
                        estimated_cost_usd += _usage_float(
                            usage.get("estimated_cost_usd")
                        )
                        provider = str(usage.get("provider") or "").strip()
                        model = str(usage.get("model") or "").strip()
                        if provider:
                            provider_identities.add(provider)
                        if model:
                            model_identities.add(model)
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
                            self._artifact_view(artifact, run_id=run_id),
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
                        artifact.artifact_id,
                        self._artifact_view(artifact, run_id=run_id),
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
                    event_source_sha = str(
                        event.payload.get("source_sha256") or ""
                    )
                    if (
                        event_source_sha
                        and report.source_sha256
                        and event_source_sha != report.source_sha256
                    ):
                        raise RuntimeError(
                            "report event envelope does not match report snapshot"
                        )
                    event_report_sha = str(
                        event.payload.get("report_sha256") or ""
                    )
                    if (
                        event_report_sha
                        and report.content_sha256
                        and event_report_sha != report.content_sha256
                    ):
                        raise RuntimeError(
                            "report event envelope does not match report content"
                        )
            elif event.event_type == RunEventType.RUN_RESUMED:
                report = ReportView(
                    report_id=f"report-{run_id}",
                    status="pending",
                )
            elif event.event_type == RunEventType.APPROVAL_REQUESTED:
                raw_expires_at = str(event.payload.get("expires_at") or "")
                approval = ApprovalView(
                    approval_id=str(event.payload.get("approval_id") or ""),
                    action_id=str(event.payload.get("action_id") or event.action_id),
                    action_sha256=str(event.payload.get("action_sha256") or ""),
                    target=str(event.payload.get("target") or ""),
                    risk=str(event.payload.get("risk") or ""),
                    scope_hash=str(event.payload.get("scope_hash") or ""),
                    expires_at=(
                        datetime.fromisoformat(raw_expires_at)
                        if raw_expires_at
                        else None
                    ),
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

        for approval_id, approval in tuple(approvals.items()):
            if (
                approval.status == "pending"
                and approval.expires_at is not None
                and approval.expires_at <= datetime.now(approval.expires_at.tzinfo)
            ):
                approvals[approval_id] = approval.model_copy(
                    update={"status": "expired"}
                )

        ledger.restore_from_events(events)
        evidence = {
            item.evidence_id: EvidenceView(
                evidence_id=item.evidence_id,
                observation_id=item.observation_id,
                kind=item.kind,
                summary=_redact(item.summary),
                target=item.target,
                artifact_id=item.artifact.artifact_id if item.artifact else "",
                observed_at=item.observed_at,
            )
            for item in ledger.evidence_records()
        }
        claims = tuple(
            ClaimView(
                claim_id=item.claim_id,
                step=item.step,
                summary=_redact(item.summary),
                evidence_ids=item.evidence_refs,
                created_at=item.created_at,
            )
            for item in sorted(ledger.claims(), key=lambda value: value.claim_id)
        )
        verdicts = tuple(
            VerdictView(
                verdict_id=item.verdict_id,
                claim_id=item.claim_id,
                canonical_finding_id=item.canonical_finding_id,
                status=item.status,
                reason=_redact(item.reason),
                evidence_ids=item.evidence_refs,
                verifier_id=item.verifier_id,
                created_at=item.created_at,
            )
            for item in sorted(ledger.verdicts(), key=lambda value: value.verdict_id)
        )
        findings = tuple(
            FindingView(
                finding_id=item.finding_id,
                title=_redact(item.title),
                summary=_redact(item.summary),
                evidence_ids=item.evidence_refs,
                verdict_ids=item.verdict_ids,
                aliases=item.aliases,
                provenance_ids=item.provenance_ids,
                created_at=item.created_at,
            )
            for item in sorted(
                ledger.display_findings(),
                key=lambda value: value.finding_id,
            )
        )
        latest_state_event = next(
            (
                event
                for event in reversed(events)
                if event.event_type
                in {
                    RunEventType.RUN_FINISHED,
                    RunEventType.RUN_CANCELLED,
                    RunEventType.RUN_RESUMED,
                }
            ),
            None,
        )
        if latest_state_event is not None and latest_state_event.event_type in {
            RunEventType.RUN_FINISHED,
            RunEventType.RUN_CANCELLED,
        }:
            expected_report_id = str(
                latest_state_event.payload.get("report_id") or ""
            )
            expected_source_sha = str(
                latest_state_event.payload.get("source_sha256") or ""
            )
            expected_source_revision = int(
                latest_state_event.payload.get("source_revision") or 0
            )
            expected_source_event_ids = tuple(
                str(item)
                for item in latest_state_event.payload.get("source_event_ids") or ()
            )
            expected_report_sha = str(
                latest_state_event.payload.get("report_sha256") or ""
            )
            if expected_report_id and report.report_id != expected_report_id:
                raise RuntimeError(
                    "terminal close references a different report"
                )
            if expected_source_sha and report.status != "final":
                raise RuntimeError(
                    "terminal close lacks a completed report"
                )
            if (
                expected_source_sha
                and report.source_sha256
                and report.source_sha256 != expected_source_sha
            ):
                raise RuntimeError(
                    "terminal close source snapshot does not match report"
                )
            if (
                expected_source_revision
                and report.source_revision
                and report.source_revision != expected_source_revision
            ):
                raise RuntimeError(
                    "terminal close revision does not match report"
                )
            if (
                expected_source_event_ids
                and report.source_event_ids
                and tuple(report.source_event_ids) != expected_source_event_ids
            ):
                raise RuntimeError(
                    "terminal close event lineage does not match report"
                )
            if (
                expected_report_sha
                and report.content_sha256
                and expected_report_sha != report.content_sha256
            ):
                raise RuntimeError(
                    "terminal close report digest does not match report"
                )
        status, terminal_reason = _derive_run_state(events)
        row_status = RunStatus(
            str(run_row.get("status") or RunStatus.PLANNED.value)
        )
        row_terminal = str(run_row.get("terminal_reason") or "")
        if row_status != status or row_terminal != (
            terminal_reason.value if terminal_reason is not None else ""
        ):
            raise RuntimeError(
                "run row state does not match the durable event projection"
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
        profile = task.agent_profile
        environment_meta = task.metadata.get("environment")
        environment_meta = (
            environment_meta if isinstance(environment_meta, Mapping) else {}
        )
        scope_targets = tuple(
            str(item)
            for item in task.metadata.get("scope_targets") or ()
            if str(item)
        )
        return RunViewModel(
            summary=RunSummary(
                run_id=run_id,
                task_id=task.task_id,
                engagement_id=str(task.metadata.get("engagement_id") or ""),
                objective=_redact(task.objective),
                task_type=task.task_type,
                agent_role=profile.role if profile is not None else "",
                agent_profile_id=(
                    profile.profile_id if profile is not None else ""
                ),
                agent_profile_version=(
                    profile.version if profile is not None else ""
                ),
                preset_id=profile.preset_id if profile is not None else "",
                preset_version=profile.preset_version if profile is not None else "",
                target_context=(
                    profile.target_context.value
                    if profile is not None and profile.target_context is not None
                    else ""
                ),
                continuity_mode=(
                    profile.continuity_mode.value
                    if profile is not None and profile.continuity_mode is not None
                    else ""
                ),
                agent_instance_id=task.agent_instance_id,
                parent_agent_instance_id=task.parent_agent_instance_id,
                effective_profile_hash=(
                    profile.profile_hash if profile is not None else ""
                ),
                scope_targets=scope_targets,
                resource_scope_targets=task.resource_scope_targets,
                capability_packs=task.capability_packs,
                environment_id=str(
                    environment_meta.get("environment_id")
                    or task.environment_id
                    or ""
                ),
                environment_kind=str(environment_meta.get("kind") or ""),
                adapter_id=task.adapter_id,
                task_package=str(task.metadata.get("task_package") or ""),
                status=status,
                terminal_reason=terminal_reason,
                turn_count=sum(
                    1
                    for event in events
                    if event.event_type == RunEventType.MODEL_DECISION
                ),
                observation_count=len(observations),
                evidence_count=len(evidence),
                provider_identity=(
                    next(iter(provider_identities))
                    if len(provider_identities) == 1
                    else ",".join(sorted(provider_identities))
                ),
                model_identity=(
                    next(iter(model_identities))
                    if len(model_identities) == 1
                    else ",".join(sorted(model_identities))
                ),
                model_calls=model_calls,
                prompt_tokens=prompt_tokens,
                cached_prompt_tokens=cached_prompt_tokens,
                uncached_prompt_tokens=uncached_prompt_tokens,
                completion_tokens=completion_tokens,
                cache_hit_rate=(
                    round(cached_prompt_tokens / prompt_tokens, 6)
                    if prompt_tokens
                    else 0.0
                ),
                estimated_cost_usd=round(estimated_cost_usd, 6),
                contract_failure_count=contract_failure_count,
                duplicate_action_count=duplicate_action_count,
                latest_evaluator_feedback=latest_evaluator,
                report_status=report.status,
                revision=events[-1].sequence if events else 0,
            ),
            timeline=timeline,
            actions=tuple(actions),
            capability_calls=tuple(calls.values()),
            observations=tuple(observations),
            evidence=tuple(evidence.values()),
            claims=claims,
            verdicts=verdicts,
            findings=findings,
            artifacts=tuple(artifacts.values()),
            approvals=tuple(approvals.values()),
            evaluator_feedback=tuple(evaluator_feedback),
            report=report,
        )

    @staticmethod
    def _artifact_view(artifact: ArtifactRef, *, run_id: str) -> ArtifactView:
        return ArtifactView(
            artifact_id=artifact.artifact_id,
            media_type=artifact.media_type,
            size=artifact.size,
            sha256=artifact.sha256,
            summary=_redact(artifact.summary),
            download_uri=(
                f"/runtime-v3/runs/{run_id}/artifacts/{artifact.artifact_id}"
            ),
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


def _usage_int(value: object) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def _usage_float(value: object) -> float:
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _derive_run_state(
    events: Sequence[Any],
) -> tuple[RunStatus, TerminationReason | None]:
    status = RunStatus.PLANNED
    terminal_reason: TerminationReason | None = None
    for event in events:
        if event.event_type == RunEventType.RUN_STARTED:
            status = RunStatus.RUNNING
            terminal_reason = None
        elif event.event_type == RunEventType.RUN_PAUSED:
            status = RunStatus.PAUSED
            raw_reason = str(
                event.payload.get("reason") or "awaiting_user"
            )
            terminal_reason = TerminationReason(raw_reason)
        elif event.event_type == RunEventType.RUN_RESUMED:
            status = RunStatus.RUNNING
            terminal_reason = None
        elif event.event_type == RunEventType.RUN_CANCELLED:
            status = RunStatus.CANCELLED
            raw_reason = str(event.payload.get("reason") or "cancelled")
            terminal_reason = TerminationReason(raw_reason)
        elif event.event_type == RunEventType.RUN_FINISHED:
            status = RunStatus(str(event.payload.get("status") or "failed"))
            raw_reason = str(event.payload.get("reason") or "model_finished")
            terminal_reason = TerminationReason(raw_reason)
    return status, terminal_reason
