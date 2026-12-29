from __future__ import annotations

import hashlib
import json
import re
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
    WorkspaceSyncView,
    artifact_download_filename,
)

from agent.verification.evidence_redaction import clean_omitted_text, redact_evidence_text
from agent.verification.evidence import EvidenceLedger
from agent.harness.harness_metrics import project_harness_metrics
from agent.providers.ports import EventStorePort
from agent.runtime.task_context_projection import project_material_context_entries
from agent.runtime.text_safety import readable_excerpt


_INTERNAL_ENTITY = re.compile(
    r"(?i)\b(evidence|observation|obs|artifact|claim|verdict|finding|approval|report|"
    r"run|task|session|workspace|operation|projcfg|mat|ws|v3)-"
    r"(?:(?=[A-Za-z0-9_.:-]*\d)[A-Za-z0-9][A-Za-z0-9_.:-]{5,}|"
    r"[A-Za-z0-9][A-Za-z0-9_.:-]{19,})\b"
)
_UNDERSCORE_ENTITY = re.compile(
    r"(?i)\b(?:ws|mat|projcfg|scope|proj|operation)_[A-Za-z0-9]{8,}\b"
)
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"
)
_LONG_HEX = re.compile(
    r"(?<![A-Za-z0-9])[0-9a-fA-F]{40,64}(?![A-Za-z0-9])"
)
_PYTHON_BYTES_LITERAL = re.compile(
    r"(?<![\w])[bB](['\"])(.{0,240}?)\1",
    flags=re.DOTALL,
)
_RAW_OUTPUT_KINDS = {
    "shell_result",
    "shell_error",
    "external_cli_result",
    "python_result",
    "python_error",
    "quickjs_result",
    "quickjs_error",
    "process",
    "process_result",
}


def _task_language(task: Any) -> str:
    response_language = str(getattr(task, "response_language", "auto") or "auto")
    if response_language in {"zh-CN", "en-US"}:
        return response_language
    objective = str(getattr(task, "objective", "") or "")
    return "zh-CN" if any("\u4e00" <= ch <= "\u9fff" for ch in objective) else "en-US"


def _redact(value: object) -> str:
    text = str(value or "")
    return redact_evidence_text(text, max(4096, len(text) * 2))


def _sanitize_user_text(value: object, *, language: str) -> str:
    del language
    text = _redact(value)
    text = _PYTHON_BYTES_LITERAL.sub(lambda match: match.group(2), text)
    text = _INTERNAL_ENTITY.sub("", text)
    text = _UNDERSCORE_ENTITY.sub("", text)
    text = _UUID.sub("", text)
    text = _LONG_HEX.sub("", text)
    return clean_omitted_text(text)


def _presentation(value: object, *, limit: int = 320, language: str = "en-US") -> str:
    return readable_excerpt(
        _sanitize_user_text(value, language=language),
        limit=limit,
    )


def _format_bytes(size: int) -> str:
    value = max(0, int(size))
    if value < 1024:
        return f"{value} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / (1024 * 1024):.1f} MB"


def _presentation_summary(
    value: object,
    *,
    kind: str = "",
    observation: Observation | None = None,
    language: str = "en-US",
    limit: int = 320,
) -> str:
    zh = language == "zh-CN"
    cleaned = _sanitize_user_text(value, language=language)
    normalized_kind = kind.casefold()
    if normalized_kind in _RAW_OUTPUT_KINDS:
        payload = observation.payload if observation is not None and isinstance(observation.payload, Mapping) else {}
        exit_code = payload.get("exit_code")
        has_artifact = bool(observation is not None and observation.artifact_refs)
        observation_status = (
            str(getattr(observation, "status", "") or "").casefold()
            if observation is not None
            else ""
        )
        succeeded = exit_code == 0 if isinstance(exit_code, int) else observation_status == "ok"
        subject = (
            "Shell 命令"
            if zh and normalized_kind.startswith("shell")
            else "Shell command"
            if normalized_kind.startswith("shell")
            else "Python"
            if zh and normalized_kind.startswith("python")
            else "Python execution"
            if normalized_kind.startswith("python")
            else "脚本"
            if zh and normalized_kind.startswith("quickjs")
            else "Script execution"
            if normalized_kind.startswith("quickjs")
            else "命令"
            if zh
            else "Command execution"
        )
        if isinstance(exit_code, int):
            head = (
                f"{subject}执行{'成功' if succeeded else '失败'}（退出码 {exit_code}）"
                if zh
                else f"{subject} {'succeeded' if succeeded else 'failed'} (exit {exit_code})"
            )
        else:
            head = (
                f"{subject}执行{'成功' if succeeded else '失败'}"
                if zh
                else f"{subject} {'succeeded' if succeeded else 'failed'}"
            )
        tail = (
            "输出已收起到关联产物"
            if zh and has_artifact
            else "output stored in the linked artifact"
            if has_artifact
            else "原始输出已省略"
            if zh
            else "raw output omitted"
        )
        return readable_excerpt(f"{head} · {tail}", limit=limit)
    if normalized_kind == "artifact_slice":
        match = re.search(r"of\s+(\d+)\s+bytes", cleaned, flags=re.IGNORECASE)
        if match:
            size = _format_bytes(int(match.group(1)))
            return (
                f"产物片段（{size}）"
                if zh
                else f"Artifact slice ({size})"
            )
    return readable_excerpt(cleaned, limit=limit)


def _presentation_target(value: object) -> str:
    raw = _redact(value)
    return "workspace://" if raw.startswith("workspace://") else raw


def _execution_action_summary(
    action: Mapping[str, Any] | None,
    *,
    kind: str,
    language: str,
) -> str:
    if not isinstance(action, Mapping):
        return ""
    if str(action.get("kind") or "").casefold() != "tool":
        return ""
    if str(kind or "").casefold() not in _RAW_OUTPUT_KINDS:
        return ""
    arguments = action.get("arguments")
    if not isinstance(arguments, Mapping):
        return ""
    command = str(arguments.get("command") or "").strip()
    if not command or "\n" in command or "\r" in command:
        return ""
    cleaned = re.sub(
        r"\s+",
        " ",
        _sanitize_user_text(command, language=language),
    ).strip()
    if not cleaned:
        return ""
    return f"{cleaned[:83].rstrip()}…" if len(cleaned) > 84 else cleaned


def _action_summary(
    kind: str,
    summary: object,
    action: Mapping[str, object] | None = None,
    *,
    language: str = "en-US",
) -> str:
    raw = str(summary or "")
    if raw.casefold() == f"accepted {kind} action".casefold():
        if isinstance(action, Mapping):
            identifier = str(
                action.get("tool_id")
                or action.get("role")
                or action.get("finish_reason")
                or ""
            )
            return _presentation(identifier, limit=180, language=language)
        return ""
    return _presentation(raw, limit=260, language=language)


def _timeline_summary(event: Any, *, language: str = "en-US") -> str:
    raw = str(event.payload.get("summary") or "")
    if event.event_type == RunEventType.ACTION_ACCEPTED:
        return _action_summary(
            str(event.payload.get("kind") or ""),
            raw,
            language=language,
        )
    return _presentation(raw, limit=260, language=language)


def _positive_budget_value(value: object, *, integer: bool) -> int | float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(value) if integer else float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def _effective_budget_limit(
    run_limits: Mapping[str, object],
    role_limits: Mapping[str, object],
    policy: Mapping[str, object],
    key: str,
    *,
    integer: bool,
) -> int | float | None:
    candidates = [
        _positive_budget_value(run_limits.get(key), integer=integer),
        _positive_budget_value(role_limits.get(key), integer=integer),
        _positive_budget_value(policy.get(key), integer=integer),
    ]
    values = [value for value in candidates if value is not None]
    return min(values) if values else None


class RuntimeV3ViewModelProjector:
    """Deterministically project durable V3 events for the frontend."""

    def project(
        self,
        run_id: str,
        event_store: EventStorePort,
        *,
        language: str | None = None,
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
        harness_metrics = project_harness_metrics(events, task)
        requested_language = str(language or "").strip()
        language = (
            requested_language
            if requested_language in {"zh-CN", "en-US"}
            else _task_language(task)
        )
        observations: list[ObservationView] = []
        observations_by_id: dict[str, Observation] = {}
        actions: list[ActionView] = []
        evidence: dict[str, EvidenceView] = {}
        artifacts: dict[str, ArtifactView] = {}
        evaluator_feedback: list[EvaluatorFeedbackView] = []
        calls: dict[str, CapabilityCallView] = {}
        approvals: dict[str, ApprovalView] = {}
        latest_evaluator: EvaluatorFeedback | None = None
        report = ReportView(report_id=f"report-{run_id}")
        ledger = EvidenceLedger()
        contract_failure_count = 0
        duplicate_action_count = 0
        action_by_id: dict[str, dict[str, object]] = {}
        action_step_by_id: dict[str, int] = {}
        action_by_step: dict[int, dict[str, object]] = {}
        observation_actions: dict[str, str] = {}
        accepted_tool_signatures: set[str] = set()
        repeatable_tool_signatures: set[str] = set()
        accepted_tool_signature_by_step: dict[int, str] = {}
        workspace_sync: WorkspaceSyncView | None = None

        for event in events:
            if event.event_type == RunEventType.MODEL_DECISION:
                action = event.payload.get("action")
                if isinstance(action, Mapping):
                    action_id = str(
                        event.payload.get("action_id") or event.action_id
                    )
                    action_by_id[action_id] = dict(action)
                    action_step = int(event.payload.get("step") or 0)
                    action_step_by_id[action_id] = action_step
                    action_by_step[action_step] = dict(action)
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
                        summary=_action_summary(
                            str(event.payload.get("kind") or ""),
                            event.payload.get("summary"),
                            action_by_id.get(action_id),
                            language=language,
                        ),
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
                    observations_by_id[observation.observation_id] = observation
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
                    observation_action = _execution_action_summary(
                        action_by_step.get(observation.step),
                        kind=observation.kind,
                        language=language,
                    )
                    observation_actions[observation.observation_id] = observation_action
                    observations.append(
                        ObservationView(
                            observation_id=observation.observation_id,
                            sequence=event.sequence,
                            kind=observation.kind,
                            status=observation.status,
                            summary=_presentation_summary(
                                observation.summary,
                                kind=observation.kind,
                                observation=observation,
                                language=language,
                                limit=320,
                            ),
                            action_summary=observation_action,
                            target=_presentation_target(observation.target),
                            trust_level=observation.trust_level,
                            occurred_at=observation.observed_at,
                        )
                    )
                    for artifact in observation.artifact_refs:
                        artifacts.setdefault(
                            artifact.artifact_id,
                            self._artifact_view(
                                artifact,
                                run_id=run_id,
                                language=language,
                            ),
                        )
                    for item in observation.evidence_refs:
                        evidence.setdefault(
                            item.evidence_id,
                            self._evidence_view(
                                item,
                                observation=observation,
                                action_summary=observation_action,
                                language=language,
                            ),
                        )
            elif event.event_type == RunEventType.ARTIFACT_CREATED:
                raw = event.payload.get("artifact")
                if isinstance(raw, Mapping):
                    artifact = ArtifactRef.model_validate(raw)
                    artifacts.setdefault(
                        artifact.artifact_id,
                        self._artifact_view(
                            artifact,
                            run_id=run_id,
                            language=language,
                        ),
                    )
            elif event.event_type == RunEventType.EVIDENCE_BOUND:
                raw = event.payload.get("evidence")
                if isinstance(raw, Mapping):
                    item = EvidenceRef.model_validate(raw)
                    evidence.setdefault(
                        item.evidence_id,
                        self._evidence_view(
                            item,
                            observation=observations_by_id.get(
                                item.observation_id
                            ),
                            action_summary=observation_actions.get(
                                item.observation_id,
                                "",
                            ),
                            language=language,
                        ),
                    )
            elif event.event_type == RunEventType.EVALUATOR_FEEDBACK:
                raw = event.payload.get("feedback")
                if isinstance(raw, Mapping):
                    latest_evaluator = EvaluatorFeedback.model_validate(raw)
                    feedback_artifact_id = ""
                    feedback_download_uri = ""
                    if latest_evaluator.raw_artifact is not None:
                        artifact_view = self._artifact_view(
                            latest_evaluator.raw_artifact,
                            run_id=run_id,
                            language=language,
                        )
                        artifacts.setdefault(artifact_view.artifact_id, artifact_view)
                        feedback_artifact_id = artifact_view.artifact_id
                        feedback_download_uri = artifact_view.download_uri
                    evaluator_feedback.append(
                        EvaluatorFeedbackView(
                            status=latest_evaluator.status,
                            message=_sanitize_user_text(
                                latest_evaluator.message,
                                language=language,
                            ),
                            submission_id=latest_evaluator.submission_id,
                            score=latest_evaluator.score,
                            receipt=latest_evaluator.receipt,
                            sequence=event.sequence,
                            artifact_id=feedback_artifact_id,
                            download_uri=feedback_download_uri,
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
            elif event.event_type == RunEventType.WORKSPACE_SYNCED:
                counts = event.payload.get("counts")
                counts = counts if isinstance(counts, Mapping) else {}
                conflicts = event.payload.get("conflicts")
                conflict_rows = (
                    conflicts if isinstance(conflicts, list) else []
                )
                added_raw = event.payload.get("added", ())
                modified_raw = event.payload.get("modified", ())
                deleted_raw = event.payload.get("deleted", ())
                added_raw = added_raw if isinstance(added_raw, (list, tuple)) else ()
                modified_raw = modified_raw if isinstance(modified_raw, (list, tuple)) else ()
                deleted_raw = deleted_raw if isinstance(deleted_raw, (list, tuple)) else ()
                mode = str(event.payload.get("sync_mode") or "").strip()
                if mode not in {"incremental", "full"}:
                    mode = "incremental" if counts else "full"
                workspace_sync = WorkspaceSyncView(
                    status="synced",
                    revision=max(0, int(event.payload.get("revision") or 0)),
                    sequence=event.sequence,
                    verified=bool(event.payload.get("verified", True)),
                    sync_mode=mode,
                    added=max(0, int(counts.get("added") or 0)),
                    modified=max(0, int(counts.get("modified") or 0)),
                    deleted=max(0, int(counts.get("deleted") or 0)),
                    conflicts=max(0, int(counts.get("conflicts") or 0)),
                    added_paths=tuple(
                        _redact(str(item))
                        for item in added_raw
                        if str(item)
                    ),
                    modified_paths=tuple(
                        _redact(str(item))
                        for item in modified_raw
                        if str(item)
                    ),
                    deleted_paths=tuple(
                        _redact(str(item))
                        for item in deleted_raw
                        if str(item)
                    ),
                    conflict_paths=tuple(
                        _redact(str(item.get("path") or ""))
                        for item in conflict_rows
                        if isinstance(item, Mapping) and item.get("path")
                    ),
                    conflict_backup_available=bool(
                        event.payload.get("conflict_backup_directory")
                    ),
                    remote_tree_sha256=str(
                        event.payload.get("remote_tree_sha256") or ""
                    ),
                    local_workspace_sha256=str(
                        event.payload.get("local_tree_sha256") or ""
                    ),
                    last_synced_at=event.occurred_at,
                )
            elif event.event_type == RunEventType.WORKSPACE_SYNC_FAILED:
                previous = workspace_sync or WorkspaceSyncView()
                workspace_sync = previous.model_copy(
                    update={
                        "status": "failed",
                        "sequence": event.sequence,
                        "verified": False,
                        "error": _redact(str(event.payload.get("error") or "")),
                    }
                )
            elif event.event_type == RunEventType.APPROVAL_REQUESTED:
                raw_expires_at = str(event.payload.get("expires_at") or "")
                approval = ApprovalView(
                    approval_id=str(event.payload.get("approval_id") or ""),
                    action_id=str(event.payload.get("action_id") or event.action_id),
                    action_sha256=str(event.payload.get("action_sha256") or ""),
                    target=_presentation_target(event.payload.get("target")),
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
            item.evidence_id: self._evidence_view(
                item,
                observation=observations_by_id.get(item.observation_id),
                action_summary=observation_actions.get(item.observation_id, ""),
                language=language,
            )
            for item in ledger.evidence_records()
        }
        claims = tuple(
            ClaimView(
                claim_id=item.claim_id,
                step=item.step,
                summary=_sanitize_user_text(item.summary, language=language),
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
                reason=_sanitize_user_text(item.reason, language=language),
                evidence_ids=item.evidence_refs,
                verifier_id=item.verifier_id,
                created_at=item.created_at,
            )
            for item in sorted(ledger.verdicts(), key=lambda value: value.verdict_id)
        )
        findings = tuple(
            FindingView(
                finding_id=item.finding_id,
                title=_sanitize_user_text(item.title, language=language)[:180],
                summary=_sanitize_user_text(
                    item.summary,
                    language=language,
                )[:4000],
                verified_result=item.verified_result[:16000],
                verified_result_source=item.verified_result_source[:240],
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
        accepted_result = ""
        accepted_result_sha256 = ""
        accepted_result_source = ""
        accepted_result_sequence = 0
        if (
            latest_state_event is not None
            and latest_state_event.event_type == RunEventType.RUN_FINISHED
            and str(latest_state_event.payload.get("status") or "") == "succeeded"
            and str(latest_state_event.payload.get("reason") or "")
            == "evaluator_accepted"
        ):
            candidate = str(latest_state_event.payload.get("answer") or "")
            if candidate:
                accepted_result = candidate
                accepted_result_sha256 = hashlib.sha256(
                    candidate.encode("utf-8")
                ).hexdigest()
                accepted_result_source = "evaluator_accepted"
                accepted_result_sequence = latest_state_event.sequence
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
                summary=_timeline_summary(event, language=language),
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
        environment_limits = environment_meta.get("limits")
        environment_limits = (
            environment_limits if isinstance(environment_limits, Mapping) else {}
        )
        effective_approval_policy = str(
            environment_limits.get("approval_policy") or ""
        ).strip().casefold()
        if effective_approval_policy not in {"auto", "manual"}:
            effective_approval_policy = ""
        bindings_meta = task.metadata.get("model_bindings")
        planner_binding = (
            bindings_meta.get("planner")
            if isinstance(bindings_meta, Mapping)
            else {}
        )
        planner_binding = (
            planner_binding if isinstance(planner_binding, Mapping) else {}
        )
        budget_policy = task.metadata.get("run_budget_policy")
        budget_policy = (
            budget_policy if isinstance(budget_policy, Mapping) else {}
        )
        budget_manifest = task.metadata.get("execution_budget")
        budget_manifest = (
            budget_manifest if isinstance(budget_manifest, Mapping) else {}
        )
        run_limits = budget_manifest.get("run_limits")
        run_limits = run_limits if isinstance(run_limits, Mapping) else {}
        root_role = str(budget_manifest.get("root_role") or "")
        role_limits_by_role = budget_manifest.get("agent_limits_by_role")
        role_limits_by_role = (
            role_limits_by_role if isinstance(role_limits_by_role, Mapping) else {}
        )
        root_role_limits = role_limits_by_role.get(root_role)
        root_role_limits = (
            root_role_limits if isinstance(root_role_limits, Mapping) else {}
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
                project_id=str(task.metadata.get("project_id") or ""),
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
                environment_profile=str(
                    task.metadata.get("environment_profile") or ""
                ),
                environment_id=str(
                    environment_meta.get("environment_id")
                    or task.environment_id
                    or ""
                ),
                environment_kind=str(environment_meta.get("kind") or ""),
                effective_approval_policy=effective_approval_policy,
                model_route_id=str(planner_binding.get("route_id") or ""),
                reasoning_effort=str(
                    planner_binding.get("reasoning_effort") or ""
                ),
                model_selection_source=str(
                    task.metadata.get("model_selection_source") or ""
                ),
                reasoning_selection_source=str(
                    task.metadata.get("reasoning_selection_source") or ""
                ),
                max_cost_usd=_effective_budget_limit(
                    run_limits,
                    root_role_limits,
                    budget_policy,
                    "max_cost_usd",
                    integer=False,
                ),
                max_uncached_tokens=_effective_budget_limit(
                    run_limits,
                    root_role_limits,
                    budget_policy,
                    "max_uncached_tokens",
                    integer=True,
                ),
                max_tool_calls=_effective_budget_limit(
                    run_limits,
                    root_role_limits,
                    budget_policy,
                    "max_tool_calls",
                    integer=True,
                ),
                max_total_tokens=_effective_budget_limit(
                    run_limits,
                    root_role_limits,
                    budget_policy,
                    "max_total_tokens",
                    integer=True,
                ),
                max_steps=int(task.metadata.get("max_steps") or 0),
                adapter_id=task.adapter_id,
                target_lifecycle=task.target_lifecycle.value,
                task_package=str(task.metadata.get("task_package") or ""),
                project_materials=project_material_context_entries(task),
                status=status,
                terminal_reason=terminal_reason,
                turn_count=sum(
                    1
                    for event in events
                    if event.event_type == RunEventType.MODEL_DECISION
                ),
                observation_count=len(observations),
                evidence_count=len(evidence),
                provider_identity=",".join(harness_metrics.model_usage.provider_identities),
                model_identity=",".join(harness_metrics.model_usage.model_identities),
                model_calls=harness_metrics.model_usage.model_calls,
                tool_call_count=sum(
                    1
                    for event in events
                    if event.event_type == RunEventType.TOOL_STARTED
                ),
                prompt_tokens=harness_metrics.model_usage.prompt_tokens,
                cached_prompt_tokens=harness_metrics.model_usage.cached_prompt_tokens,
                uncached_prompt_tokens=harness_metrics.model_usage.uncached_prompt_tokens,
                completion_tokens=harness_metrics.model_usage.completion_tokens,
                cache_hit_rate=(
                    round(
                        harness_metrics.model_usage.cached_prompt_tokens
                        / harness_metrics.model_usage.prompt_tokens,
                        6,
                    )
                    if harness_metrics.model_usage.prompt_tokens
                    else 0.0
                ),
                estimated_cost_usd=harness_metrics.model_usage.estimated_cost_usd,
                contract_failure_count=contract_failure_count,
                duplicate_action_count=duplicate_action_count,
                latest_evaluator_feedback=latest_evaluator,
                report_status=report.status,
                revision=events[-1].sequence if events else 0,
                accepted_result_present=bool(accepted_result),
                accepted_result=accepted_result,
                accepted_result_sha256=accepted_result_sha256,
                accepted_result_source=accepted_result_source,
                accepted_result_sequence=accepted_result_sequence,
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
            harness_metrics=harness_metrics,
            workspace_sync=workspace_sync,
        )

    @staticmethod
    def _artifact_view(
        artifact: ArtifactRef,
        *,
        run_id: str,
        language: str = "en-US",
    ) -> ArtifactView:
        summary = (
            "任务产物 · 可下载查看原始内容"
            if language == "zh-CN"
            else "Task artifact · download to inspect raw content"
        )
        return ArtifactView(
            artifact_id=artifact.artifact_id,
            media_type=artifact.media_type,
            size=artifact.size,
            sha256=artifact.sha256,
            summary=summary,
            download_filename=artifact_download_filename(artifact),
            download_uri=(
                f"/runtime-v3/runs/{run_id}/artifacts/{artifact.artifact_id}"
            ),
        )

    @staticmethod
    def _evidence_view(
        evidence: Any,
        *,
        observation: Observation | None = None,
        action_summary: str = "",
        language: str = "en-US",
    ) -> EvidenceView:
        kind = str(
            getattr(evidence, "kind", "")
            or (observation.kind if observation is not None else "")
        )
        return EvidenceView(
            evidence_id=evidence.evidence_id,
            observation_id=evidence.observation_id,
            kind=kind,
            summary=_presentation_summary(
                evidence.summary,
                kind=kind,
                observation=observation,
                language=language,
                limit=320,
            ),
            action_summary=action_summary,
            target=_presentation_target(evidence.target),
            artifact_id=evidence.artifact.artifact_id if evidence.artifact else "",
            observed_at=evidence.observed_at,
        )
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
