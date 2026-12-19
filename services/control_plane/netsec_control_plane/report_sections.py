from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from netsec_v2_contracts import (
    AgentEvent,
    Asset,
    HostRunRecord,
    ScopePolicySnapshot,
)

from agent.core.redaction import redact_secrets

from .host_evidence import (
    HostRunEvidenceSyncRecord,
)
from .endpoint_coverage import MAX_UNPROBED_LISTED
from .class_coverage import normalize_class_name
from .costing import estimate_llm_cost
#: All class knowledge (vocabulary, aliases, de-duplication families) comes from
#: one module; the report must not keep its own copy of any of it.
from .localization import ResponseLanguage
from .report_findings import (
    _DOWNGRADE_REASON_LABELS as _DOWNGRADE_REASON_LABELS,
    _EXPERIMENT_EVENT_TYPE as _EXPERIMENT_EVENT_TYPE,
    _LOOKS_NUMERIC as _LOOKS_NUMERIC,
    _MODEL_FINDING_REQUIRED_FIELDS as _MODEL_FINDING_REQUIRED_FIELDS,
    _OBSERVATION_TITLE_MARKERS as _OBSERVATION_TITLE_MARKERS,
    _PROOF_STAGE_DEPTH as _PROOF_STAGE_DEPTH,
    _URL_IN_TEXT_RE as _URL_IN_TEXT_RE,
    _apply_proof_record_to_row as _apply_proof_record_to_row,
    _auth_gated_url_paths as _auth_gated_url_paths,
    _bounded_items as _bounded_items,
    _bounded_sentences as _bounded_sentences,
    _candidate_finding_row as _candidate_finding_row,
    _candidate_host_proof_refs as _candidate_host_proof_refs,
    _candidate_verified_by_host as _candidate_verified_by_host,
    _canonical_vulnerability_identity as _canonical_vulnerability_identity,
    _category_family as _category_family,
    _clean_artifact_uris as _clean_artifact_uris,
    _clean_evidence_ids as _clean_evidence_ids,
    _compact_text as _compact_text,
    _derive_host_finding_category as _derive_host_finding_category,
    _derive_host_finding_risk as _derive_host_finding_risk,
    _derive_methods_from_notes as _derive_methods_from_notes,
    _deterministic_observation_verdict as _deterministic_observation_verdict,
    _downgrade_reason_label as _downgrade_reason_label,
    _evidence_ids_from_records as _evidence_ids_from_records,
    _executed_experiment_index as _executed_experiment_index,
    _finding_description as _finding_description,
    _finding_instance_key as _finding_instance_key,
    _finding_poc_from_host_validation as _finding_poc_from_host_validation,
    _finding_section as _finding_section,
    _host_description as _host_description,
    _host_finding_row as _host_finding_row,
    _host_finding_verification as _host_finding_verification,
    _is_generic_observation as _is_generic_observation,
    _is_surface_observation as _is_surface_observation,
    _is_unauth_access_claim as _is_unauth_access_claim,
    _merge_finding_instance_rows as _merge_finding_instance_rows,
    _missing_model_finding_fields as _missing_model_finding_fields,
    _model_text as _model_text,
    _normalized_report_category as _normalized_report_category,
    _normalized_report_url as _normalized_report_url,
    _parse_proof_ref as _parse_proof_ref,
    _process_timeline_section as _process_timeline_section,
    _proof_record_index as _proof_record_index,
    _report_command as _report_command,
    _report_description as _report_description,
    _risk_level as _risk_level,
    _risk_level_for_finding as _risk_level_for_finding,
    _risk_rank as _risk_rank,
    _row_is_class_anchored as _row_is_class_anchored,
    _stated_cvss as _stated_cvss,
    _strings_from_any as _strings_from_any,
    _url_covered_by_confirmed as _url_covered_by_confirmed,
    _vulnerability_findings_section as _vulnerability_findings_section,
)
from .report_revisions import (
    create_report_draft as create_report_draft,
    markdown_report_filename as markdown_report_filename,
    normalize_narrative_headings as normalize_narrative_headings,
    report_lifecycle_revision as report_lifecycle_revision,
    transition_report as transition_report,
)
from .report_markdown import (
    REPORT_HEADER_WORDS as REPORT_HEADER_WORDS,
    _EVIDENCE_INDEX_HEADERS as _EVIDENCE_INDEX_HEADERS,
    _EVIDENCE_TOKEN_RE as _EVIDENCE_TOKEN_RE,
    _FIELD_LABELS as _FIELD_LABELS,
    _FIELD_LABELS_ZH as _FIELD_LABELS_ZH,
    _INTERNAL_REF_PREFIXES as _INTERNAL_REF_PREFIXES,
    _ZH_CATEGORY_LABELS as _ZH_CATEGORY_LABELS,
    _ZH_RISK_LABELS as _ZH_RISK_LABELS,
    _category_label as _category_label,
    _evidence_numbering as _evidence_numbering,
    _looks_like_internal_ref as _looks_like_internal_ref,
    _markdown_findings_blocks as _markdown_findings_blocks,
    _markdown_report as _markdown_report,
    _markdown_section as _markdown_section,
    _markdown_table as _markdown_table,
    _md_cell as _md_cell,
    _report_model_label as _report_model_label,
    _section_keys as _section_keys,
    _with_evidence_index as _with_evidence_index,
    _zh_category_label as _zh_category_label,
    _zh_risk_label as _zh_risk_label,
)
from .reporting_models import (
    ReportSection,
    readable_report_payload as readable_report_payload,
)
from .store import WebAssessmentRecord

def _target_impact_finding_ids(
    host_validation_findings: tuple[dict[str, Any], ...],
) -> list[str]:
    return sorted(
        {
            str(row.get("finding_id") or row.get("id") or "").strip()
            for row in _target_impact_finding_rows(host_validation_findings)
            if str(row.get("finding_id") or row.get("id") or "").strip()
        }
    )


def _target_impact_finding_rows(
    host_validation_findings: tuple[dict[str, Any], ...],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for row in host_validation_findings:
        if not isinstance(row, Mapping):
            continue
        refs = [
            str(value)
            for value in (
                list(row.get("proof_refs") or ())
                + list(row.get("host_proof_refs") or ())
            )
        ]
        effect = normalize_class_name(
            row.get("effect_kind") or row.get("category") or row.get("claim_class")
        )
        if not (
            any("l5_impact" in ref.lower() for ref in refs)
            or effect in _TARGET_IMPACT_CLASSES
            or normalize_class_name(row.get("category")) in _TARGET_IMPACT_CLASSES
        ):
            continue
        finding_id = str(row.get("finding_id") or row.get("id") or "").strip()
        if finding_id:
            rows.append(dict(row))
    return rows


def _process_stats_section(
    events: tuple[AgentEvent, ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Execution statistics, in the report's own language.

    This section used to be built without the language, so a Chinese audit report carried
    "Process statistics" and its English summary next to eight Chinese sections (measured
    2026-09-21).
    """

    zh = response_language == "zh-CN"
    stage_kinds = {
        "stage1_asm": {"passive_recon", "dns_ownership", "web_surface", "technology_waf", "safe_validation", "attack_correlator"},
        "stage2_host": {"host_pentest", "supervisor", "subagent"},
        "knowledge_skill_evidence": {"knowledge_retriever", "skill_loader", "skill_distiller", "skill_reviewer", "evidence_judge"},
        "reporting": {"report_writer"},
    }
    buckets: dict[str, dict[str, Any]] = {}

    def _bucket(stage: str) -> dict[str, Any]:
        return buckets.setdefault(
            stage,
            {
                "stage": stage,
                "model_call_count": 0,
                "completed_calls": 0,
                "failed_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_prompt_tokens": 0,
                "uncached_prompt_tokens": 0,
                "duration_ms": 0,
                "estimated_cost_usd": 0.0,
                "tool_call_count": 0,
            },
        )

    host_tool_call_ids: set[str] = set()
    for event in events:
        if event.event_type in {"agent_runtime.model_call_completed", "agent_runtime.model_call_failed"}:
            payload = event.payload if isinstance(event.payload, dict) else {}
            worker_kind = str(payload.get("worker_kind") or "unknown")
            stage = next((key for key, kinds in stage_kinds.items() if worker_kind in kinds), "other")
            bucket = _bucket(stage)
            usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else {}
            prompt = max(0, int(usage.get("prompt_tokens") or 0))
            completion = max(0, int(usage.get("completion_tokens") or 0))
            cached_tokens = max(0, int(usage.get("cached_prompt_tokens") or 0))
            uncached_tokens = max(
                0,
                int(usage.get("uncached_prompt_tokens") or 0),
            )
            if prompt and not uncached_tokens:
                uncached_tokens = max(0, prompt - cached_tokens)
            total = max(0, int(usage.get("total_tokens") or 0)) or (prompt + completion)
            bucket["model_call_count"] += 1
            if event.event_type == "agent_runtime.model_call_completed":
                bucket["completed_calls"] += 1
            else:
                bucket["failed_calls"] += 1
            bucket["prompt_tokens"] += prompt
            bucket["completion_tokens"] += completion
            bucket["total_tokens"] += total
            bucket["cached_prompt_tokens"] += cached_tokens
            bucket["uncached_prompt_tokens"] += uncached_tokens
            bucket["duration_ms"] += max(0, int(payload.get("duration_ms") or 0))
            bucket["estimated_cost_usd"] += estimate_llm_cost(
                str(payload.get("provider") or ""),
                str(payload.get("model") or ""),
                prompt,
                completion,
                cached_tokens,
                getattr(event, "created_at", None),
            )
        elif event.event_type in {"agent_runtime.tool_call_completed", "agent_runtime.tool_call_failed"}:
            payload = event.payload if isinstance(event.payload, dict) else {}
            worker_kind = str(payload.get("worker_kind") or "unknown")
            stage = next((key for key, kinds in stage_kinds.items() if worker_kind in kinds), "other")
            bucket = _bucket(stage)
            bucket["tool_call_count"] += 1
        elif event.event_type == "host.tool_batch.completed":
            payload = event.payload if isinstance(event.payload, dict) else {}
            bucket = _bucket("stage2_host")
            for index, row in enumerate(payload.get("recent_results") or ()):
                if not isinstance(row, Mapping):
                    continue
                identity = (
                    str(row.get("call_id") or "").strip()
                    or str(row.get("envelope_id") or "").strip()
                    or f"{getattr(event, 'event_id', '')}:{index}"
                )
                if identity in host_tool_call_ids:
                    continue
                host_tool_call_ids.add(identity)
                bucket["tool_call_count"] += 1
    for bucket in buckets.values():
        cached = int(bucket.get("cached_prompt_tokens") or 0)
        uncached = int(bucket.get("uncached_prompt_tokens") or 0)
        bucket["cache_hit_rate"] = round(cached / (cached + uncached), 4) if cached + uncached > 0 else 0.0
        bucket["estimated_cost_usd"] = round(
            float(bucket.get("estimated_cost_usd") or 0.0),
            6,
        )
    if not buckets:
        return ReportSection(
            section_id="process_stats",
            title="执行统计" if zh else "Process statistics",
            summary=(
                "尚未记录到模型或工具的执行统计。"
                if zh
                else "No model or tool execution statistics have been recorded yet."
            ),
        )
    return ReportSection(
        section_id="process_stats",
        title="执行统计" if zh else "Process statistics",
        summary=(
            "本次评估各阶段的模型调用、token、缓存命中与工具调用。"
            if zh
            else "Per-stage model calls, tokens, cache hits and tool calls across the engagement."
        ),
        items=_bounded_items(tuple(buckets.values())),
    )


def _summary_section(
    candidate_findings: tuple[Any, ...],
    host_validation_findings: tuple[dict[str, Any], ...],
    events: tuple[AgentEvent, ...],
    host_runs: tuple[Any, ...] = (),
) -> ReportSection:
    confirmed = len(host_validation_findings)
    target_impact_finding_ids = _target_impact_finding_ids(host_validation_findings)
    # ``highest_risk_level`` is the risk of what was *confirmed*; the candidate
    # set is published separately.  Mixing the two made the r11 narrative claim
    # "confirmed highest risk = critical" while every confirmed row was
    # high/medium/low -- the critical came from a scanner-template class in the
    # candidate set, not from anything this run proved.
    highest_candidate = "none"
    for finding in candidate_findings:
        level, _basis = _risk_level_for_finding(
            getattr(finding, "category", ""), getattr(finding, "severity_signal", "")
        )
        if _risk_rank(level) > _risk_rank(highest_candidate):
            highest_candidate = level
    highest_confirmed = "none"
    for item in host_validation_findings:
        status = str(item.get("status") or "").lower()
        refs = " ".join(str(ref) for ref in _strings_from_any(item.get("proof_refs")))
        # A confirmed row carries its own measured band; that band is the
        # answer.  The ref-based ceiling below is only the fallback for rows
        # that arrived without one.
        declared = str(item.get("risk_level") or "").strip().lower()
        if declared and _risk_rank(declared) > _risk_rank(highest_confirmed):
            highest_confirmed = declared
        # completed tool-loop rows carry the same evidential weight as
        # succeeded/confirmed; an L5 impact ref raises the ceiling to high.
        if status in {"completed", "succeeded", "confirmed", "ok"}:
            if "l5_impact" in refs:
                if _risk_rank("high") > _risk_rank(highest_confirmed):
                    highest_confirmed = "high"
            elif _risk_rank("medium") > _risk_rank(highest_confirmed):
                highest_confirmed = "medium"
    highest = highest_confirmed if confirmed else "none"
    stages = {
        "stage1_asm_completed": bool(candidate_findings) or any(
            event.event_type == "web_surface.assessed" for event in events
        ),
        "stage2_host_started": bool(host_runs) or any(
            event.event_type in {"host_run.created", "host_runs.prepared", "host_stage.materialized"} for event in events
        ),
    }
    return ReportSection(
        section_id="summary",
        title="Test conclusion",
        summary="Confirmed findings, candidate findings, highest risk level and stage progress.",
        items=_bounded_items(
            [
                {
                    "confirmed_finding_count": confirmed,
                    "candidate_finding_count": len(candidate_findings),
                    "highest_risk_level": highest,
                    "highest_candidate_risk_level": highest_candidate,
                    "target_impact_finding_count": len(target_impact_finding_ids),
                    "target_impact_finding_ids": target_impact_finding_ids,
                    **stages,
                }
            ]
        ),
    )


def _finding_level_counts(findings_section: ReportSection | None) -> dict[str, int]:
    """Finding-level counts, derived from the deduplicated finding rows only.

    One source of truth for "how many were confirmed / candidates / observations
    / distinct categories".  The report used to take the confirmed count from the
    channel-level host-validation rows and the candidate count from the
    assessment while the section below listed deduplicated findings, so a single
    report could name three different totals for the same fact (measured on a
    real acceptance run).  Anything channel-level must be named channel-level.
    """

    items = tuple(getattr(findings_section, "items", ()) or ())

    # The four buckets come from the one rule (``report_export.row_status``), not
    # from a second copy of it.  The counts and the findings CSV must not be able
    # to disagree about the same row; a local re-implementation of "what level is
    # this row" is exactly how the archive and the rendering drifted apart.
    from .report_export import row_status

    levels = [row_status(item if isinstance(item, Mapping) else {}) for item in items]
    confirmed = levels.count("confirmed")
    candidate = levels.count("candidate")
    # No status, no proof and no evidence == a surface observation (e.g. "module
    # present behind auth gate"), never a finding.
    observation = levels.count("observation")
    # Evidence but no adjudicated status: the row was proven (or partially
    # proven) and the level was never written.  Counting it as neither a finding
    # nor an observation is what made the header numbers fail to add up to the
    # row count, so it gets its own bucket and the four buckets partition rows.
    unrated = levels.count("unrated")
    deduped_categories = len(
        {
            _category_family(str((item or {}).get("category") or ""))
            for item in items
            if str((item or {}).get("category") or "").strip()
        }
    )
    downgraded = sum(1 for item in items if str((item or {}).get("downgrade_reason") or ""))
    verified = sum(1 for item in items if (item or {}).get("verified"))
    # False-positive work is expensive (a human has to re-check every claim), so
    # the report carries its own conversion reading: of the finding-level rows
    # that reached a verdict, how many the platform accepted.  A candidate that
    # never converted is not an error -- it is the number that says how much of
    # the pipeline's output still needs evidence (ledger R9).
    adjudicated = confirmed + candidate
    return {
        "confirmed_finding_count": confirmed,
        "candidate_finding_count": candidate,
        "unrated_row_count": unrated,
        "observation_row_count": observation,
        "deduped_category_count": deduped_categories,
        "downgraded_finding_count": downgraded,
        "verified_finding_count": verified,
        "adjudicated_finding_row_count": adjudicated,
        # 0.0 with ``adjudicated_finding_row_count == 0`` means "nothing reached
        # a verdict", which is a different fact from "nothing confirmed"; the
        # companion count is what tells them apart (metrics are scalar-typed).
        "finding_confirmation_ratio": (
            round(confirmed / adjudicated, 4) if adjudicated else 0.0
        ),
    }


def _report_partial_state(
    host_runs: tuple[Any, ...],
    events: Sequence[Any],
) -> dict[str, Any]:
    """Whether this snapshot is a *partial* report, and why.

    A budget stop parks a run as ``paused`` (resumable) and may publish what has
    been established so far.  That report must say so, or a reader cannot tell a
    mid-run snapshot from a finished engagement -- and "the report said 2
    confirmed findings" would look final while the run was still going.

    ``covered_event_count`` is the watermark: compare it against the run's event
    count after it continues to see how much the partial view missed.
    """

    runs = tuple(host_runs or ())
    reasons: list[str] = []
    status_by_id = {
        str(getattr(run, "run_id", "") or ""): str(
            getattr(getattr(run, "status", ""), "value", getattr(run, "status", ""))
            or ""
        ).lower()
        for run in runs
    }
    parents: dict[str, str] = {}
    children: dict[str, set[str]] = {}
    target_key_by_run: dict[str, tuple[str, ...]] = {}
    for run in runs:
        run_id = str(getattr(run, "run_id", "") or "")
        handoff = getattr(run, "handoff", None)
        target = getattr(handoff, "target", None)
        target_key = (
            str(getattr(target, "asset_id", "") or ""),
            str(getattr(target, "url", "") or ""),
            str(getattr(target, "host", "") or ""),
            str(getattr(target, "port", "") or ""),
        )
        if run_id and any(target_key):
            target_key_by_run[run_id] = target_key
    successful_targets = {
        target_key_by_run[run_id]
        for run_id, status in status_by_id.items()
        if status in {"completed", "succeeded"}
        and run_id in target_key_by_run
    }
    for event in events or ():
        event_type = str(
            getattr(event, "event_type", None)
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type != "host.session.forked":
            continue
        payload = (
            getattr(event, "payload", None)
            if not isinstance(event, Mapping)
            else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        child = str(payload.get("forked_host_run_id") or "")
        parent = str(payload.get("source_host_run_id") or "")
        if child and parent:
            parents[child] = parent
            children.setdefault(parent, set()).add(child)
    # A failed/cancelled branch that was explicitly forked into a successful
    # continuation is history, not a missing part of the final result.  Count
    # every ancestor on a successful fork lineage; unrelated targets that failed
    # still keep the project report partial.
    superseded: set[str] = set()
    stack = [
        run_id
        for run_id, status in status_by_id.items()
        if status in {"completed", "succeeded"}
    ]
    while stack:
        child = stack.pop()
        parent = parents.get(child, "")
        if not parent:
            continue
        if status_by_id.get(parent) in {
            "failed",
            "cancelled",
            "budget_exhausted",
        }:
            superseded.add(parent)
        stack.append(parent)
    # A failed diagnostic fork is historical when a sibling fork of the same
    # source run completed the target. Both are alternate executions of one
    # source state; the successful sibling supersedes the failed attempt for
    # final-report completeness while remaining visible in the audit trail.
    for parent, child_runs in children.items():
        if not any(status_by_id.get(child) in {"completed", "succeeded"} for child in child_runs):
            continue
        for child in child_runs:
            if status_by_id.get(child) in {"failed", "cancelled", "budget_exhausted"}:
                superseded.add(child)
    for run in runs:
        status = str(getattr(getattr(run, "status", ""), "value", getattr(run, "status", "")) or "").lower()
        run_id = str(getattr(run, "run_id", "") or "")
        if run_id in superseded:
            continue
        if (
            status in {"failed", "cancelled", "budget_exhausted"}
            and target_key_by_run.get(run_id) in successful_targets
        ):
            continue
        if status in {"completed", "succeeded"}:
            continue
        if status == "paused":
            reasons.append(f"host run {run_id} is paused (resumable): {getattr(run, 'last_message', '') or 'budget or operator stop'}")
        elif status in {"failed", "budget_exhausted", "cancelled"}:
            reasons.append(
                f"host run {run_id} ended {status}: "
                f"{getattr(run, 'last_message', '') or 'the target workboard did not complete'}"
            )
        else:
            reasons.append(f"host run {run_id} is still {status or 'open'}")
    if not runs:
        # No deep-test run at all: the engagement has not reached its second
        # stage, so this is a reconnaissance snapshot, not a result.
        reasons.append("no host run has been recorded yet")
    _host_payload, host_obligations = _latest_host_obligation_rows(events)
    terminal_statuses = {
        "accepted",
        "refuted",
        "inconclusive",
        "not_attempted",
    }
    open_obligations = sum(
        1
        for row in host_obligations
        if str(row.get("status") or "pending").strip().lower()
        not in terminal_statuses
    )
    if open_obligations:
        reasons.append(
            f"{open_obligations} Host obligation(s) remain open"
        )
    settlement = (
        _host_payload.get("settlement")
        if isinstance(_host_payload.get("settlement"), Mapping)
        else {}
    )
    if settlement and not bool(settlement.get("complete")):
        blocking_debt = int(settlement.get("blocking_debt_count") or 0)
        deferred_debt = int(settlement.get("deferrable_debt_count") or 0)
        reasons.append(
            "Host settlement remains incomplete"
            + (
                f": {blocking_debt} blocking, {deferred_debt} deferred debt"
                if blocking_debt or deferred_debt
                else ""
            )
        )
    return {
        "is_partial": bool(reasons),
        "partial_reason": "; ".join(reasons)[:400],
        "covered_event_count": sum(
            1 for event in events or () if not _is_report_maintenance_event(event)
        ),
    }


def _is_report_maintenance_event(event: Any) -> bool:
    """Whether an event is report machinery rather than a reportable fact."""

    event_type = str(
        event.get("event_type")
        if isinstance(event, Mapping)
        else getattr(event, "event_type", "")
    )
    if event_type.startswith(("report.", "agent_runtime.report_writer_")):
        return True
    payload = (
        event.get("payload")
        if isinstance(event, Mapping)
        else getattr(event, "payload", None)
    )
    if not isinstance(payload, Mapping):
        return False
    task_id = str(payload.get("task_id") or "").strip()
    if task_id.startswith("task.report.writer.") or task_id == "control_plane_hook.report_writer":
        return True
    if str(payload.get("worker_kind") or "").strip() == "report_writer":
        return True
    task = payload.get("task")
    if isinstance(task, Mapping):
        metadata = task.get("metadata")
        if str(task.get("task_id") or "").startswith("task.report.writer."):
            return True
        if isinstance(metadata, Mapping) and metadata.get("report_writer"):
            return True
    update = payload.get("update")
    return isinstance(update, Mapping) and bool(update.get("report_writer_completed"))


def _risk_band_for_score(score: float) -> str:
    """CVSS 3.1 score -> report risk band (same bands the CVSS spec defines)."""

    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


def _endpoint_coverage_section(
    coverage: Mapping[str, Any],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Report which discovered endpoints were never requested by a tool."""

    zh = response_language == "zh-CN"
    discovered = int(coverage.get("discovered_count") or 0)
    probed = int(coverage.get("probed_count") or 0)
    unprobed = int(coverage.get("unprobed_count") or 0)
    if not discovered:
        return ReportSection(
            section_id="endpoint_coverage",
            title="端点覆盖" if zh else "Endpoint coverage",
            summary=(
                "本次运行没有记录到任何 Web 端点，因此无法给出端点级覆盖。"
                if zh
                else "No Web endpoint was recorded in this run, so endpoint-level coverage cannot be stated."
            ),
        )
    summary = (
        f"发现 {discovered} 个端点：{probed} 个已被工具实际请求探测，"
        f"{unprobed} 个只被发现、从未被请求。"
        if zh
        else f"Discovered {discovered} endpoint(s): {probed} requested by a tool, "
        f"{unprobed} discovered but never requested."
    )
    items: list[dict[str, Any]] = [
        {
            "endpoint": str(value),
            "status": "unprobed",
            "detail": "未记录到任何指向该端点的工具请求" if zh else "no tool request against this endpoint was recorded",
        }
        for value in (coverage.get("unprobed_limited") or ())
    ]
    truncated = int(coverage.get("unprobed_truncated") or 0)
    if truncated:
        items.append(
            {
                "endpoint": "",
                "status": "unprobed",
                "detail": (
                    f"另有 {truncated} 个未探测端点未逐条列出（列表上限 {MAX_UNPROBED_LISTED}）"
                    if zh
                    else f"{truncated} further unprobed endpoint(s) are not listed "
                    f"(list capped at {MAX_UNPROBED_LISTED})"
                ),
            }
        )
    return ReportSection(
        section_id="endpoint_coverage",
        title="端点覆盖" if zh else "Endpoint coverage",
        summary=summary,
        items=tuple(items),
    )


def _coverage_gap_section(
    *,
    input_coverage: Mapping[str, Any],
    class_coverage: Mapping[str, Any],
    auth_state: Mapping[str, Any] | None = None,
    ledger_summary: Mapping[str, Any] | None = None,
    canonical_coverage: Mapping[str, Any] | None = None,
    canonical_coverage_debt: Sequence[Mapping[str, Any]] = (),
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """What we *could* have tested and never did.

    "N endpoints requested" says nothing about whether a class was ever looked
    at.  This section lists, per applicable class, how many input units could
    carry it and how many of them produced any claim at all -- the number that
    used to be invisible and is now actionable.
    """

    zh = response_language == "zh-CN"
    classes = class_coverage.get("classes") or {}
    missing_by_class = dict((ledger_summary or {}).get("missing_reasons_by_class") or {})
    rows = [
        {
            "class": str(class_name),
            "units": int((row or {}).get("units") or 0),
            "claims": int((row or {}).get("claims") or 0),
            "accepted_claims": int((row or {}).get("accepted_claims") or 0),
            "status": "untried" if not int((row or {}).get("claims") or 0) else "attempted",
        }
        for class_name, row in classes.items()
    ]
    canonical = dict(canonical_coverage or {})
    canonical_debt = tuple(
        dict(row) for row in canonical_coverage_debt if isinstance(row, Mapping)
    )
    if canonical_debt:
        rows = [
            {
                "class": str(
                    row.get("mechanism_class") or row.get("kind") or "coverage"
                ),
                "units": 1,
                "claims": 0,
                "accepted_claims": 0,
                "status": "untried",
                "detail": (
                    f"{row.get('target') or 'target'}: "
                    f"{row.get('reason') or row.get('kind') or 'open coverage debt'}"
                ),
            }
            for row in canonical_debt
        ]
    # a face nobody could enter is not "untried", it is *blocked*.
    # r22 recorded `auth_session_unavailable` while every module sat behind the
    # login and the report still read as ordinary pending work.
    auth = dict(auth_state or {})
    auth_blocked = bool(auth.get("auth_required_uncovered"))
    if auth_blocked:
        rows.append(
            {
                "class": "authentication_required",
                "units": int(auth.get("login_surface_count") or 0),
                "claims": int(auth.get("auth_attempts") or 0),
                "accepted_claims": 0,
                "status": "blocked",
                "detail": (
                    "登录墙后的面未覆盖：没有建立会话"
                    + (
                        f"（{auth.get('auth_unavailable_reason')}）"
                        if auth.get("auth_unavailable_reason")
                        else ""
                    )
                    + f"；已尝试 {int(auth.get('auth_attempts') or 0)} 次，成功 0 次。"
                    if zh
                    else "login-walled surface not covered: no session was established"
                    + (
                        f" ({auth.get('auth_unavailable_reason')})"
                        if auth.get("auth_unavailable_reason")
                        else ""
                    )
                    + f"; {int(auth.get('auth_attempts') or 0)} attempt(s), 0 established."
                ),
            }
        )
    untried = [row for row in rows if row["status"] == "untried"]

    def _attempted_detail(row: Mapping[str, Any]) -> str:
        """Why a class that was attempted produced no accepted claim.

        "attempted / 0 accepted" with an empty cell is the reading that made an
        acceptance run's classes look like ordinary pending work.  The reason is recorded
        per claim by the ledger, so the cell quotes it (one source) instead of
        inventing prose.  A class whose claims carry no recorded reason says that
        too -- an unexplained non-acceptance is itself a defect a reader has to
        see.
        """

        if int(row.get("accepted_claims") or 0):
            return ""
        reasons = missing_by_class.get(normalize_class_name(row.get("class"))) or {}
        total = sum(int(count) for count in reasons.values())
        if not total:
            return (
                f"有 {row['claims']} 条结论，0 条被接受，且没有记录不被接受的原因"
                if zh
                else f"{row['claims']} claim(s), none accepted, and no reason was recorded"
            )
        parts = [
            f"{_downgrade_reason_label(reason, response_language)}（{count}）"
            for reason, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0]))
        ]
        return (
            f"有 {row['claims']} 条结论，0 条被接受：" + "；".join(parts)
            if zh
            else f"{row['claims']} claim(s), none accepted: " + "; ".join(parts)
        )

    rows.sort(key=lambda row: (row["claims"], -row["units"], row["class"]))
    if canonical:
        summary = (
            (
                f"规范覆盖债务 {len(canonical_debt)} 项；输入点 "
                f"{canonical.get('input_point_count', 0)} 个，端点已访问 "
                f"{canonical.get('endpoint_visited_count', 0)}/"
                f"{canonical.get('endpoint_discovered_count', 0)}。"
            )
            if zh
            else (
                f"Canonical coverage debt: {len(canonical_debt)} item(s); input points "
                f"{canonical.get('input_point_count', 0)}, endpoints visited "
                f"{canonical.get('endpoint_visited_count', 0)}/"
                f"{canonical.get('endpoint_discovered_count', 0)}."
            )
        )
    else:
        summary = (
            ((
            f"覆盖单元 {class_coverage.get('unit_count', 0)} 个（{class_coverage.get('class_count', 0)} 个适用类别）；"
            f"其中 {len(untried)} 个类别**从未被尝试**。输入点：发现 "
            f"{input_coverage.get('discovered_count', 0)}，已喂值 {input_coverage.get('tested_count', 0)}，"
            f"未喂值 {input_coverage.get('untested_count', 0)}。"
            )
            if zh
            else (
            f"{class_coverage.get('unit_count', 0)} coverage unit(s) across "
            f"{class_coverage.get('class_count', 0)} applicable class(es); "
            f"{len(untried)} class(es) were never attempted. Input points: "
            f"{input_coverage.get('discovered_count', 0)} discovered, "
            f"{input_coverage.get('tested_count', 0)} exercised, "
            f"{input_coverage.get('untested_count', 0)} never exercised."
            )
        )
        )
    if auth_blocked:
        summary = (
            summary
            + (
                " 另有 **1 个面因认证未覆盖**（登录墙后未建立会话）。"
                if zh
                else " Also **1 face is uncovered because of authentication** "
                "(no session was established behind the login wall)."
            )
        )
    items = [
        {
            "class": _category_label(row["class"], zh=zh),
            "class_code": str(row["class"]),
            "status": row["status"],
            "units": row["units"],
            "claims": row["claims"],
            "accepted_claims": row["accepted_claims"],
            "detail": (
                # A blocked row carries its own reason (F72: which wall, how
                # many attempts, why no session); truncating it here would hide
                # exactly the sentence the operator needs.
                str(row.get("detail") or "")
                or (
                    (
                        f"有 {row['units']} 个输入单元可能承载该类，但没有任何 claim"
                        if zh
                        else f"{row['units']} input unit(s) could carry this class, but no claim exists"
                    )
                    if row["status"] == "untried"
                    else _attempted_detail(row)
                )
            ),
        }
        for row in rows[:MAX_COVERAGE_CLASS_ROWS]
    ]
    return ReportSection(
        section_id="coverage_gaps",
        title="覆盖缺口" if zh else "Coverage gaps",
        summary=summary,
        items=tuple(items),
    )


def _auth_coverage_state(
    events: tuple[AgentEvent, ...],
    assessment: WebAssessmentRecord | None,
    response_language: ResponseLanguage = "en-US",
) -> dict[str, Any]:
    """F72: was a login-walled surface ever entered? (r22: it was not.)

    The readings are the producer-side events, not a re-derivation: the crawler
    records ``web_surface.auth_session_unavailable`` when it cannot bind a
    session, the login action records ``web_surface.auth_attempt`` and
    ``web_surface.auth_session_established``.  A surface with login interfaces
    and no established session is *blocked coverage*, not pending work.

    The reason has to name the layer that can fix it.  Measured on
    eng_accept_20260917_dvwa_full_r22: two login surfaces were found, the crawler
    had written "no recorded browser session with cookies matches this target",
    and the run had made **zero** login attempts -- so the published reason
    described a missing session record while the actual fact was that the login
    action was never chosen.  A zero-attempt reading now says that first and keeps
    the crawler's own note as a secondary detail.
    """

    attempts = 0
    established = 0
    unavailable_reason = ""
    seen_host_login_calls: set[str] = set()
    accepted_auth_claim_ids: set[str] = set()
    for event in events:
        event_type = str(getattr(event, "event_type", "") or "")
        if event_type == "web_surface.auth_attempt":
            attempts += 1
        elif event_type == "web_surface.auth_session_established":
            established += 1
        elif event_type == "web_surface.auth_session_unavailable" and not unavailable_reason:
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict):
                unavailable_reason = str(payload.get("reason") or "")
        elif event_type == "host.tool_batch.completed":
            payload = getattr(event, "payload", None)
            if not isinstance(payload, dict):
                continue
            for result_index, result in enumerate(
                payload.get("recent_results") or ()
            ):
                if not isinstance(result, dict):
                    continue
                if str(result.get("tool_id") or "") != "web_login_form":
                    continue
                call_id = str(result.get("call_id") or "").strip() or (
                    f"{getattr(event, 'event_id', '')}:{result_index}"
                )
                if call_id in seen_host_login_calls:
                    continue
                seen_host_login_calls.add(call_id)
                attempts += 1
                if str(result.get("status") or "").strip().lower() in {
                    "success",
                    "succeeded",
                    "completed",
                    "ok",
                }:
                    established += 1
        if event_type.startswith("host."):
            payload = getattr(event, "payload", None)
            obligations = (
                payload.get("obligations")
                if isinstance(payload, dict)
                else None
            )
            if isinstance(obligations, dict):
                obligation_rows = obligations.items()
            elif isinstance(obligations, list):
                obligation_rows = enumerate(obligations)
            else:
                obligation_rows = ()
            for obligation_index, row in obligation_rows:
                if not isinstance(row, dict):
                    continue
                claim_class = str(
                    row.get("claim_class")
                    or row.get("class")
                    or row.get("category")
                    or ""
                ).strip().lower()
                status = str(row.get("status") or "").strip().lower()
                evidence_refs = row.get("evidence_refs") or row.get("evidence_ref") or ()
                if (
                    claim_class in {"auth_surface", "authentication_surface", "authentication"}
                    and status == "accepted"
                    and evidence_refs
                ):
                    accepted_auth_claim_ids.add(
                        str(row.get("id") or row.get("obligation_id") or obligation_index)
                    )
    if accepted_auth_claim_ids:
        established = max(established, len(accepted_auth_claim_ids))
        attempts = max(attempts, len(accepted_auth_claim_ids))
    login_surfaces: tuple[str, ...] = ()
    surface = getattr(assessment, "web_surface", None) if assessment is not None else None
    if surface is not None:
        login_surfaces = tuple(
            str(item) for item in (getattr(surface, "login_interfaces", ()) or ()) if str(item)
        )
        if not login_surfaces:
            login_surfaces = tuple(
                str(item) for item in (getattr(surface, "admin_interfaces", ()) or ()) if str(item)
            )
    if login_surfaces and established == 0 and attempts == 0:
        crawler_note = (
            ("；爬虫侧的备注：" + unavailable_reason) if unavailable_reason else ""
        ) if response_language == "zh-CN" else (
            ("; crawler note: " + unavailable_reason) if unavailable_reason else ""
        )
        unavailable_reason = (
            (
                f"发现了 {len(login_surfaces)} 个登录面，本轮没有做过任何登录尝试"
                f"（没有选择登录动作）{crawler_note}"
            )
            if response_language == "zh-CN"
            else (
                f"{len(login_surfaces)} login surface(s) were found and no login attempt was "
                f"made at all (the login action was never chosen){crawler_note}"
            )
        )
    initially_unavailable_reason = unavailable_reason
    if established > 0:
        # A later successful login resolves the initial crawler miss.  Keeping
        # the old text in the live "unavailable_reason" made a fully
        # authenticated run publish both "session established = 1" and
        # "no session matches this target".
        unavailable_reason = ""
    return {
        "login_surface_count": len(login_surfaces),
        "auth_attempts": attempts,
        "auth_sessions_established": established,
        "auth_unavailable_reason": unavailable_reason,
        "auth_initial_unavailable_reason": initially_unavailable_reason,
        "auth_required_uncovered": bool(login_surfaces) and established == 0,
    }


def _verification_consistency_section(
    consistency: Mapping[str, Any],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """State, in the report, whether the confirmed rows and the ledger agree.

    Review 07 (P1/P2) keeps findings, observations and their evidence apart; this
    section is the place a reader can see that the two counting paths agree -- or
    exactly how they disagree -- instead of having to trust a single total.
    """

    zh = response_language == "zh-CN"
    canonical_mode = "canonical_confirmed_finding_count" in consistency
    rows = int(
        consistency.get("canonical_confirmed_finding_count")
        if canonical_mode
        else consistency.get("report_ledger_confirmed_row_count") or 0
    )
    ledger = int(
        consistency.get("canonical_confirmed_finding_count")
        if canonical_mode
        else consistency.get("ledger_accepted_finding_claim_count") or 0
    )
    unmatched = int(consistency.get("report_ledger_unmatched_row_count") or 0)
    ledger_only = int(consistency.get("report_ledger_ledger_only_claim_count") or 0)
    canonical_rows = int(consistency.get("canonical_confirmed_finding_count") or rows)
    promotion_gaps = int(
        consistency.get("canonical_finding_promotion_gap_count") or 0
    )
    consistent = bool(consistency.get("report_ledger_consistent"))
    summary = (
        (
            (
                f"规范账本确认 {rows} 条，报告确认行 {rows} 条——"
                if canonical_mode
                else f"确认行 {rows} 条，判定台账已接受发现 {ledger} 条——"
            )
            + ("两者一致。" if consistent else f"**尚不一致**：未匹配行 {unmatched}，台账独有 {ledger_only}。")
            + ((
                f" 规范账本确认 {canonical_rows} 条；裁决到发现提升缺口 {promotion_gaps} 条。"
                if promotion_gaps
                else f" 规范账本确认 {canonical_rows} 条。"
            ) if not (canonical_mode and consistent and not promotion_gaps) else "")
            + " 观测（攻击面事实）不计入发现；只有台账接受的发现才算确认。"
            + (" 本报告为**零发现报告**：请结合『覆盖缺口』章节看『测了什么、还缺什么』，不要理解为『没有风险』。"
               if rows == 0 else "")
        )
        if zh
        else (
            (
                f"Canonical ledger and report both contain {rows} confirmed row(s) -- "
                if canonical_mode
                else f"{rows} confirmed row(s) vs {ledger} ledger-accepted finding(s) -- "
            )
            + ("they agree." if consistent else f"**not yet equal**: unmatched rows {unmatched}, ledger-only {ledger_only}.")
            + ((
                f" Canonical confirmed rows: {canonical_rows}; accepted-verdict promotion gaps: {promotion_gaps}."
                if promotion_gaps
                else f" Canonical confirmed rows: {canonical_rows}."
            ) if not (canonical_mode and consistent and not promotion_gaps) else "")
            + " Observations (surface facts) never count as findings; only ledger-accepted findings do."
            + (" This is a **zero-finding report**: read it together with the coverage-gap section"
               " ('what was tested, what is still missing'), not as 'no risk'."
               if rows == 0 else "")
        )
    )
    items: list[dict[str, Any]] = [
        {
            "metric": "report_ledger_consistent",
            "value": consistent,
            "detail": "" if consistent else (str(consistency.get("report_ledger_unmatched_claim_ids") or "")),
        }
    ]
    if promotion_gaps:
        items.append(
            {
                "metric": "canonical_finding_promotion_gap_count",
                "value": promotion_gaps,
                "detail": (
                    "accepted verdicts without a model-authored finding row"
                    if not zh
                    else "已接受裁决缺少模型撰写的 finding 行"
                ),
            }
        )
    if not consistent:
        items.append(
            {
                "metric": "ledger_only_claim_ids",
                "value": ledger_only,
                "detail": str(consistency.get("report_ledger_ledger_only_claim_ids") or ""),
            }
        )
    return ReportSection(
        section_id="verification_consistency",
        title="判定一致性" if zh else "Verification consistency",
        summary=summary,
        items=tuple(items),
    )


MAX_COVERAGE_CLASS_ROWS = 24


def _with_attack_surface_observations(
    sections: Sequence[ReportSection],
    items: tuple[Mapping[str, Any], ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> tuple[ReportSection, ...]:
    """Insert the observations section directly before the findings section."""

    if not items:
        # An empty module is noise: say nothing rather than print a heading with
        # "0 observations" and no rows.
        return tuple(sections)
    observations = _attack_surface_observations_section(items, response_language=response_language)
    result: list[ReportSection] = []
    inserted = False
    for section in sections:
        if section.section_id == "vulnerability_findings" and not inserted:
            result.append(observations)
            inserted = True
        result.append(section)
    if not inserted:
        result.append(observations)
    return tuple(result)


def _attack_surface_observations_section(
    items: tuple[Mapping[str, Any], ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """The attack-surface observations, in their own section with own columns.

    These rows are what the crawler/surface probe actually *saw* (a module
    index, a technology fingerprint, an exposed interface).  They carry no
    evidence and no verdict, so they are not findings; keeping them in the
    findings list inflated the report and made "N findings" mean nothing.  The
    section is deliberately explicit about that difference instead of hiding
    the rows: an unprobed or unexplained observation must stay visible.
    """

    zh = response_language == "zh-CN"
    # A scanner-template label with no target and no parameter is not an
    # observation of *this* target.  r11's report listed rows such as
    # "WAF Detection", "Gitignore Config - Detect", "Wappalyzer Technology
    # Detection" and "WAF detected: None" -- tool artifacts and negative
    # results dressed up as findings.  Exact duplicates are merged too.
    rows: list[dict[str, Any]] = []
    seen_observations: set[tuple[str, str, str]] = set()
    for item in items:
        title = str(item.get("title") or "").strip()
        target = str(item.get("target") or "").strip()
        param = str(item.get("param") or "").strip()
        if not title:
            continue
        if not target and not param and _is_bare_scanner_label(title):
            continue
        key = (title.casefold(), target.casefold(), param.casefold())
        if key in seen_observations:
            continue
        seen_observations.add(key)
        evidence_ids = tuple(str(value) for value in item.get("evidence_ids") or () if str(value))
        rows.append(
            {
                "observation": title,
                "category": str(item.get("category_label") or item.get("category") or ""),
                "target": target,
                "parameter": param,
                "evidence_count": len(evidence_ids),
                "evidence_refs": ", ".join(evidence_ids[:6]),
                "verdict": (
                    "观察（未定级；已绑定证据）"
                    if zh and evidence_ids
                    else "observation (not a finding; evidence attached)"
                    if evidence_ids
                    else "观察（无证据、未定级）"
                    if zh
                    else "observation (no evidence, no verdict)"
                ),
                "next_step": (
                    "需要升级为发现时，用工具对端点取实证并写入证据引用"
                    if zh
                    else "to promote it, probe the endpoint with a tool and bind evidence"
                )
                if not evidence_ids
                else (
                    "保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现"
                    if zh
                    else "keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding"
                ),
            }
        )
    return ReportSection(
        section_id="attack_surface_observations",
        title="攻击面观测" if zh else "Attack-surface observations",
        summary=(
            f"共 {len(rows)} 条测绘观测：这些是爬取/探测看到的事实，"
            "不等同于漏洞发现；已绑定证据的观测保留其引用。"
            if zh
            else f"{len(rows)} mapping observation(s): facts the crawl/probe saw. "
            "They are not findings; any bound evidence is retained on the row."
        ),
        items=tuple(rows),
    )


def _is_bare_scanner_label(title: str) -> bool:
    """True for scanner-template / template-id labels that assert nothing.

    These rows carry no target and no parameter, so they are the tool's own
    naming rather than an observation about the engagement's assets.  A label
    that also reports a *negative* (``WAF detected: None``) is equally empty:
    there is nothing an operator can act on.
    """

    text = str(title or "").strip().casefold()
    if not text:
        return True
    if text in _BARE_SCANNER_LABELS:
        return True
    if re.search(r"\b(?:none|not detected|no waf|disabled)\b", text):
        return True
    return any(text.endswith(suffix) for suffix in _BARE_SCANNER_LABEL_SUFFIXES)


_BARE_SCANNER_LABELS = frozenset(
    {
        "tech-detect",
        "technology detection",
        "waf detection",
        "cdn detection",
        "http missing security headers",
        "missing security headers",
        "fingerprinthub-web-fingerprints",
        "exposed-config",
        "known_cve",
    }
)


_BARE_SCANNER_LABEL_SUFFIXES = (" - detect", " - detection", " detection")


def _scope_note_for(report_level: str, response_language: ResponseLanguage) -> str:
    """Say what a single-mission report does and does not conclude.

    A Stage-1 (ASM) or Host mission report only owns its own evidence, so it can
    legitimately contain zero confirmed findings; without this sentence an
    operator reading the mission scope concludes that reporting is broken (and
    the confirmed-findings CSV really is header-only).  The project scope is
    where the confirmed result lives, and the note points there.
    """

    level = str(report_level or "")
    if not level.startswith("mission_"):
        return ""
    if str(response_language).lower().startswith("zh"):
        return (
            "**报告范围说明**：本报告只覆盖该任务自身的证据与结论；"
            "如果“已确认发现”为 0，表示**本任务范围内**没有已确认结论，"
            "跨任务汇总的确认结论见“项目范围”报告，"
            "本报告中的攻击面观测不计为漏洞发现。"
        )
    return (
        "**Scope note**: this report covers only this mission's own evidence and conclusions. "
        "An empty confirmed-findings list means nothing was confirmed *within this mission*; "
        "the aggregated confirmed result is in the project-scope report, and the "
        "attack-surface observations in this report are not findings."
    )


def _web_surface_section(assessment: WebAssessmentRecord | None) -> ReportSection:
    if assessment is None:
        return ReportSection(
            section_id="web_surface",
            title="Web attack surface",
            summary="No Web surface assessment has been recorded yet.",
        )
    surface = assessment.web_surface
    items: list[dict[str, Any]] = [
        {
            "assessed_asset_ids": list(assessment.asset_ids),
            "urls": list(surface.urls),
            "observed_paths": list(surface.observed_paths),
            "api_endpoints": list(surface.api_endpoints),
            "admin_interfaces": list(surface.admin_interfaces),
            "login_interfaces": list(surface.login_interfaces),
            "exposure_signals": list(surface.exposure_signals),
            "technologies": list(surface.technologies),
            "waf": surface.waf,
            "cdn": surface.cdn,
            "services": list(surface.services),
            "service_observation_count": len(surface.service_observations),
            "relation_count": len(assessment.relations),
        }
    ]
    items.extend(
        {
            "service_id": observation.service_id,
            "host": observation.host,
            "port": observation.port,
            "service": observation.service,
            "url": observation.url,
            "status_code": observation.status_code,
            "title": observation.title,
            "technologies": list(observation.technologies),
            "evidence_ids": [ref.evidence_id for ref in observation.evidence_refs],
        }
        for observation in surface.service_observations
    )
    return ReportSection(
        section_id="web_surface",
        title="Web attack surface",
        summary="Approved Stage 1 Web surface observations and asset-service relations.",
        items=_bounded_items(items),
    )


def _asset_section(assets: tuple[Asset, ...]) -> ReportSection:
    items = [
        {
            # No platform asset id: the row already carries the target itself, and a second,
            # unreadable identifier next to it is noise in a document (C.70b).
            "type": asset.asset_type.value,
            "value": asset.value,
            "status": asset.status.value,
            "ownership_confidence": asset.ownership_confidence.value,
            "risk_flags": list(asset.risk_flags),
            "source_count": len(asset.sources),
        }
        for asset in assets
    ]
    return ReportSection(
        section_id="assets",
        title="Assets and operator decisions",
        summary="Normalized assets with approval state and boundary hints.",
        items=_bounded_items(items),
    )


def _scope_section(
    scope: ScopePolicySnapshot,
    *,
    scope_note: str = "",
    response_language: str = "en-US",
) -> ReportSection:
    zh = response_language == "zh-CN"
    risk_labels = RISK_MODE_LABELS["zh-CN" if zh else "en-US"]
    quota_labels = QUOTA_LABELS["zh-CN" if zh else "en-US"]
    separator = "：" if zh else ": "
    item: dict[str, Any] = {
        "snapshot_id": scope.snapshot_id,
        "allowed_roots": list(scope.allowed_roots),
        "risk_mode": risk_labels.get(scope.risk_mode.value, scope.risk_mode.value),
        "denied_patterns": list(scope.denied_patterns),
        # A dict is rendered cell-by-cell as ``key=value``, which is how the raw quota field
        # names reached the reader; a list of labelled pairs reads as facts instead.
        "quotas": [
            f"{quota_labels.get(key, key)}{separator}{value}"
            for key, value in sorted(scope.quotas.model_dump(mode="json").items())
        ],
        "credential_ref_count": len(scope.credential_refs),
        "created_at": scope.created_at.isoformat(),
    }
    if scope_note:
        # The report level decides what "confirmed" can mean here, so it belongs
        # to the scope statement rather than to a footnote.
        item["scope_note"] = scope_note
    return ReportSection(
        section_id="scope",
        title="Scope and authorization",
        summary="Immutable authorization snapshot used by Stage 1 and Stage 2.",
        items=(item,),
    )


QUOTA_LABELS: dict[str, dict[str, str]] = {
    "en-US": {
        "passive_candidates": "Passive candidate assets",
        "dns_verification": "DNS verifications",
        "http_probe": "HTTP probes",
        "port_scan": "Port scans",
        "deep_test_targets": "Deep-test targets",
        "auto_approve_candidates": "Auto-approve candidates",
    },
    "zh-CN": {
        "passive_candidates": "被动候选资产上限",
        "dns_verification": "DNS 验证上限",
        "http_probe": "HTTP 探测上限",
        "port_scan": "端口扫描上限",
        "deep_test_targets": "深测目标上限",
        "auto_approve_candidates": "候选自动批准",
    },
}


RISK_MODE_LABELS: dict[str, dict[str, str]] = {
    "en-US": {
        "open_mode": "Open mode",
        "safe_mode": "Safe mode",
        "manual_review": "Manual review",
    },
    "zh-CN": {
        "open_mode": "完全放开模式",
        "safe_mode": "安全模式",
        "manual_review": "人工复核",
    },
}


def _stage_reports_section(
    child_reports: tuple[dict[str, Any], ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Project-level roll-up of the ASM/Host stage reports (B3)."""
    zh = response_language == "zh-CN"
    rows = []
    for item in child_reports:
        rows.append(
            {
                "mission_id": str(item.get("mission_id") or ""),
                "mission_type": str(item.get("mission_type") or ""),
                "title": str(item.get("title") or ""),
                "report_status": str(item.get("report_status") or "none"),
                "report_id": str(item.get("report_id") or ""),
                "report_revision": int(item.get("report_revision") or 0),
            }
        )
    return ReportSection(
        section_id="stage_reports",
        title=("Stage reports" if not zh else "阶段报告"),
        summary=(
            "Project-level roll-up of the ASM and Host stage reports."
            if not zh
            else "项目级聚合 ASM 与 Host 阶段报告的状态与编号。"
        ),
        items=_bounded_items(tuple(rows)),
    )


def _localize_sections(
    sections: tuple[ReportSection, ...],
    *,
    response_language: ResponseLanguage,
) -> tuple[ReportSection, ...]:
    if response_language != "zh-CN":
        return sections
    localized: list[ReportSection] = []
    for section in sections:
        zh = _ZH_SECTION_TEXT.get(section.section_id)
        if zh is None:
            localized.append(section)
            continue
        title, summary = zh
        localized.append(section.model_copy(update={"title": title, "summary": summary}))
    return tuple(localized)


_ZH_SECTION_TEXT: dict[str, tuple[str, str]] = {
    "summary": ("测试结论", "确认发现、候选发现、最高风险等级与阶段进度。"),
    "execution_integrity": (
        "执行完整性与目标影响",
        "区分 Agent 运行时失败、目标可达性变化和带证据确认的目标影响。",
    ),
    "scope": ("授权范围与边界", "Stage 1 和 Stage 2 共用的不可变授权快照。"),
    "assets": ("资产清单", "当前 Engagement 中发现、归一化和审批后的资产。"),
    # The platform's own component names stay out of a reader-facing string: the report-writer
    # prompt forbids internal ids and field names in the prose, and the same rule applies to the
    # section headers the platform writes itself (measured 2026-09-21: r23's Chinese report
    # carried "Web Asset Intelligence Agent" and a section titled "Host Pentest Run").
    "web_surface": ("Web 攻击面", "测绘阶段发现的 URL、技术栈、WAF/CDN 与入口信号。"),
    "web_findings": ("候选安全发现", "非破坏性验证得到的 Web 暴露面、弱配置或漏洞候选。"),
    "evidence": ("证据引用", "所有结论引用的目标绑定证据、artifact、session 或 readback 指针。"),
    "host_runs": ("主机深测任务", "已准备或执行的主机深测任务。"),
    "host_tool_runtime": ("主机深测工具运行时", "主机深测 Agent 的工具清单、上下文包与本地执行桥接状态。"),
    "host_evidence": ("主机深测证据同步", "从主机深测任务同步回平台的证据包。"),
    "agent_actions": ("Agent 动作队列", "等待用户审批、重试、修复或恢复的 Agent 动作。"),
    "runtime_dispatch_decisions": ("运行时调度决策", "任务调度器对任务、阻塞点与重试机会的结构化判断。"),
    "remediation": ("修复建议汇总", "基于当前候选发现、证据和流程状态生成的修复与下一步建议。"),
    "flow_state": ("流程状态", "两阶段 Agent 流程的当前阶段、阻塞点和推荐动作。"),
    "readiness": ("就绪度", "迁移到 Kali 或进入真实工具/模型执行前的就绪检查。"),
    "conformance": ("实现符合度", "当前实现与 V2 成熟 Agent 目标之间的符合度、差距和下一步。"),
    "audit": ("审计事件", "Engagement 的追加式事件流摘要。"),
}


def _safety_boundary(
    response_language: ResponseLanguage,
    *,
    risk_mode: str = "",
) -> tuple[str, ...]:
    normalized_mode = str(risk_mode or "").strip().lower()
    if response_language == "zh-CN":
        lines = [
            "核对目标、授权范围、模型供应商和风险模式后，系统才会把 Web/ASM 结果交接到隔离的主机深测任务。",
            "Stage 1 Web Asset Intelligence 默认只执行非破坏性分析与验证，发现结果进入候选证据。",
            "Stage 2 handoff 需要已批准且适合深测的资产；Web/域名资产需要 Web surface 覆盖，用户明确给出的 IP/service 可直接进入 Host review。",
            "同步的 Host 证据必须绑定目标，并引用 run artifact，不在报告中嵌入原始敏感输出。",
            "报告引用目标侧证据 artifact，不嵌入原始工具长输出或 secret。",
        ]
        if normalized_mode == "open_mode":
            lines.insert(
                3,
                "当前为完全放开模式：授权范围内的批准动作可由系统自动执行，Scope/RoE/工具策略和证据门仍然强制执行；越界动作继续阻断。",
            )
        elif normalized_mode == "manual_review":
            lines.insert(3, "当前为人工审核模式：高风险动作和资产交接需要操作员明确批准。")
        else:
            lines.insert(3, "当前为安全模式：只执行非破坏性检查，高风险动作不会自动升级。")
        return tuple(lines)
    lines = [
        "Stage 1 Web Asset Intelligence remains non-destructive and records candidate findings only.",
        "Stage 2 handoff requires approved Stage2-ready assets: Web/domain assets need Web surface coverage, while explicit IP/service targets may enter direct Host review.",
        "Synced Host evidence stays target-bound and references run artifacts rather than embedding raw content.",
        "The report references target-bound evidence artifacts and does not embed raw tool output or secrets.",
    ]
    if normalized_mode == "open_mode":
        lines.insert(
            2,
            "Open mode auto-approves authorized actions; Scope, RoE, tool policy and evidence gates remain enforced, and out-of-scope actions stay blocked.",
        )
    elif normalized_mode == "manual_review":
        lines.insert(2, "Manual-review mode requires explicit operator approval for high-risk actions and handoffs.")
    else:
        lines.insert(2, "Safe mode permits non-destructive checks only; it never auto-escalates to high-risk actions.")
    return tuple(lines)


def _en_flow_phase(value: str) -> str:
    """The same phase, in the words the English report reads.

    The English branch used to interpolate the internal phase code, so a client report opened
    with "Current phase is web_surface_assessment" -- a state-machine node name.
    """

    normalized = value.strip().lower()
    labels = {
        "engagement_created": "engagement created",
        "asset_discovery": "asset discovery",
        "scope_confirmation": "scope confirmation",
        "web_surface_assessment": "Web attack surface assessment",
        "target_selection": "target selection",
        "handoff_ready": "ready for Host handoff",
        "host_pentest_prepared": "Host deep test prepared",
        "host_run_start": "Host run starting",
        "host_pentest_running": "Host deep test running",
        "host_pentest_completed": "Host deep test completed",
        "host_pentest_failed": "Host deep test failed",
        "host_run_review": "Host run review",
        "report": "reporting",
    }
    return labels.get(normalized, value.replace("_", " "))


def _zh_flow_phase(value: str) -> str:
    normalized = value.strip().lower()
    labels = {
        "engagement_created": "任务已创建",
        "asset_discovery": "资产发现",
        "scope_confirmation": "范围确认",
        "web_surface_assessment": "Web 攻击面评估",
        "target_selection": "目标选择",
        "handoff_ready": "Host 交接就绪",
        "host_pentest_prepared": "Host 深测已准备",
        "host_run_start": "Host 运行准备",
        "host_pentest_running": "Host 深测运行中",
        "host_pentest_completed": "Host 深测已完成",
        "host_pentest_failed": "Host 深测失败",
        "host_run_review": "Host 运行复核",
        "report": "报告汇总",
    }
    return labels.get(normalized, value.replace("_", " "))


def _executive_summary(
    *,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    host_evidence_syncs: tuple[HostRunEvidenceSyncRecord, ...],
    agent_actions: tuple[Any, ...],
    flow: dict[str, Any],
    response_language: ResponseLanguage = "en-US",
    scope_note: str = "",
    coverage: Mapping[str, Any] | None = None,
) -> str:
    approved_count = sum(1 for asset in assets if asset.status.value == "approved")
    url_count = len(assessment.web_surface.urls) if assessment else 0
    finding_count = len(assessment.candidate_findings) if assessment else 0
    confirmed_count = int(
        (coverage or {}).get("confirmed_finding_count")
        or (coverage or {}).get("domain_finding_count")
        or 0
    )
    host_terminal_counts: dict[str, int] = {}
    host_failure_notes: list[str] = []
    for host_run in host_runs:
        raw_status = getattr(host_run, "status", "")
        status = str(getattr(raw_status, "value", raw_status) or "").strip().lower()
        if status:
            host_terminal_counts[status] = host_terminal_counts.get(status, 0) + 1
        if status in {
            "budget_exhausted",
            "cancelled",
            "canceled",
            "contract_repair_exhausted",
            "failed",
        }:
            message = str(getattr(host_run, "last_message", "") or "").strip()
            if message:
                redacted = redact_secrets({"message": message})
                cleaned = str(
                    redacted.get("message") if isinstance(redacted, Mapping) else message
                ).strip()
                if cleaned:
                    host_failure_notes.append(
                        f"{getattr(host_run, 'run_id', 'Host run')}: {_compact_text(cleaned, 260)}"
                    )
    open_action_count = sum(1 for action in agent_actions if action.status.value in {"awaiting_user", "ready_for_retry", "proposed"})
    suffix = f"\n\n{scope_note}" if scope_note else ""
    # What the run did *not* reach belongs in the same breath as what it did.  The summary
    # counted only open agent actions, so a run with 155 unresolved obligations and 5
    # never-requested endpoints opened with "0 open agent action(s)" and read as clean
    # (measured on the fourth acceptance run, 2026-09-21).  These are readings, not prose --
    # the narrative itself is the report writer's job.
    unvisited = int(
        (coverage or {}).get(
            "endpoint_unvisited_count",
            (coverage or {}).get("endpoint_unprobed_count") or 0,
        )
        or 0
    )
    coverage_map = coverage or {}
    # Surface-review debt is a canonical ledger fact. The legacy
    # endpoint_unresolved_count means "discovered minus explicitly labelled",
    # which can be non-zero even when no canonical surface-review debt exists.
    # Prefer the debt reading whenever the producer supplies it, including a
    # legitimate zero, so the summary cannot contradict the Host ledger.
    if "domain_surface_review_debt_count" in coverage_map:
        unreviewed_surfaces = int(
            coverage_map.get("domain_surface_review_debt_count") or 0
        )
    elif "surface_review_debt_count" in coverage_map:
        unreviewed_surfaces = int(
            coverage_map.get("surface_review_debt_count") or 0
        )
    else:
        unreviewed_surfaces = int(
            coverage_map.get("endpoint_unresolved_count") or 0
        )
    classes = int((coverage or {}).get("class_coverage_class_count") or 0)
    classes_without_claim = int((coverage or {}).get("class_coverage_without_any_claim") or 0)
    coverage_zh = (
        f"覆盖读数：{unvisited} 个已发现端点尚未访问，{unreviewed_surfaces} 个端点"
        "尚未完成带依据的 surface review；"
        f"{classes} 个结构建议类别中有 {classes_without_claim} 个没有声明"
        "（这是探索提示，不是强制类别矩阵）。"
    )
    coverage_en = (
        f"Coverage: {unvisited} discovered endpoint(s) remain unvisited; "
        f"{unreviewed_surfaces} endpoint(s) still lack an evidence-backed surface review; "
        f"{classes_without_claim} of {classes} structural class suggestion(s) carry no claim "
        "(advisory exploration, not a mandatory class matrix)."
    )
    if response_language == "zh-CN":
        phase_label = _zh_flow_phase(str(flow.get("current_phase") or "unknown"))
        failure_note = (
            f"最近 Host 运行失败原因：{'; '.join(host_failure_notes)}。"
            if host_failure_notes
            else ""
        )
        return (
            f"当前阶段为 {phase_label}。"
            f"已确认漏洞 {confirmed_count} 个；Host 终态："
            f"{', '.join(f'{key}={value}' for key, value in sorted(host_terminal_counts.items())) or '无'}。"
            f"本次任务包含 {len(assets)} 个资产、{approved_count} 个已批准资产、"
            f"{url_count} 个已观测 Web URL、{finding_count} 个非破坏性 Web 候选发现、"
            f"{len(host_runs)} 条主机深测任务记录、{len(host_evidence_syncs)} 个已同步的主机深测证据包，"
            f"以及 {open_action_count} 个等待修复、重试、审批或恢复的 Agent 动作。"
            f"{failure_note}{coverage_zh}{suffix}"
        )
    failure_note_en = (
        f"Latest Host failure reason: {'; '.join(host_failure_notes)}. "
        if host_failure_notes
        else ""
    )
    return (
        f"Current phase is {_en_flow_phase(str(flow.get('current_phase') or 'unknown'))}. "
        f"Confirmed findings: {confirmed_count}; Host terminal states: "
        f"{', '.join(f'{key}={value}' for key, value in sorted(host_terminal_counts.items())) or 'none'}. "
        f"The engagement contains {len(assets)} asset(s), {approved_count} approved asset(s), "
        f"{url_count} observed Web URL(s), {finding_count} non-destructive Web candidate finding(s), "
        f"{len(host_runs)} Host Agent run record(s), {len(host_evidence_syncs)} synced host evidence package(s), "
        f"and {open_action_count} open agent action(s) for repair, retry, approval or recovery. "
        f"{failure_note_en}{coverage_en}{suffix}"
    )


def _actionable_agent_actions(
    candidates: tuple[Any, ...],
    *,
    engagement_id: str,
    host_runs: tuple[Any, ...],
) -> tuple[Any, ...]:
    """Operator cards that are still actionable, using the console's own rule.

    The console has always hidden stale worker-report cards
    (`_actionable_agent_action_candidates`), while the report counted the raw
    candidate stream: the same engagement reported "7 open agent actions" while
    the operator saw none.  Report and console must agree, so the filtered set
    is the one that gets counted (the raw count is kept under an explicit
    ``agent_action_recorded_count``).  The import is function-level because
    ``app_helpers`` imports this module.
    """

    try:
        from .app_helpers import _actionable_agent_action_candidates

        return _actionable_agent_action_candidates(
            engagement_id,
            tuple(candidates),
            host_runs=tuple(host_runs),
        )
    except Exception:  # noqa: BLE001 - a projection failure must not fail the report
        return tuple(candidates)


def _latest_host_obligation_rows(
    events: Sequence[Any],
) -> tuple[Mapping[str, Any], tuple[Mapping[str, Any], ...]]:
    """The newest durable Host workboard carried by the event stream."""

    for event in reversed(events):
        if isinstance(event, Mapping):
            event_type = str(event.get("event_type") or "")
            payload = event.get("payload")
        else:
            event_type = str(getattr(event, "event_type", "") or "")
            payload = getattr(event, "payload", None)
        if not event_type.startswith("host.") or not isinstance(payload, Mapping):
            continue
        raw_obligations = payload.get("obligations")
        if isinstance(raw_obligations, Mapping):
            rows = tuple(
                dict(row)
                for row in raw_obligations.values()
                if isinstance(row, Mapping)
            )
        elif isinstance(raw_obligations, (list, tuple)):
            rows = tuple(
                dict(row)
                for row in raw_obligations
                if isinstance(row, Mapping)
            )
        else:
            rows = ()
        if not rows:
            continue
        # The newest event carrying obligations is the canonical workboard.
        # An older event containing a report snapshot must not override newer
        # turns (R147: canonical turn 22 was projected as turn 17 because only
        # the older event happened to include a snapshot).
        return payload, rows
    return {}, ()


_TARGET_IMPACT_CLASSES = frozenset(
    {
        "availability",
        "availability_impact",
        "data_destruction",
        "denial_of_service",
        "dos",
        "integrity",
        "integrity_impact",
        "service_disruption",
    }
)


