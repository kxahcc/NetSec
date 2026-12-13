from __future__ import annotations

from __future__ import annotations


import hashlib


import json


from datetime import datetime, timezone


from typing import Any, Callable, Iterable, Literal, Mapping, Sequence


from netsec_v2_contracts import (
    AgentEvent,
    Asset,
    HostRunRecord,
    endpoint_origin,
)


from agent.core.redaction import redact_secrets


from .conformance import ConformanceReportResponse


from .host_evidence import (
    HostRunEvidenceSyncRecord,
    collect_host_evidence_refs,
    collect_host_run_evidence_sync_records,
    merge_evidence_refs,
)


from .host_runtime_health import summarize_host_runtime_health


from .agent_actions import collect_agent_action_candidates


from .skill_usage import build_skill_usage


from .knowledge_usage import build_knowledge_usage


from .subagent_lifecycle import collect_subagents, summarize_subagents


from .dialect_reading import summarize_dialect


from .model_participation import summarize_model_participation


from .platform_limitations import summarize_platform_limitations


from .report_authorship import CONTENT_FIELDS, summarize_report_field_authorship


from .tool_discovery_usage import summarize_tool_discovery_usage


from .capability_attribution import summarize_capability_attribution


from .intel_obligations import summarize_intel_obligations


from .context_growth import summarize_context_growth


from .subagent_binding import summarize_subagent_binding


from .report_place import summarize_report_and_learning_placement


from .tool_failure_repair import summarize_tool_failures


from .artifact_reads import summarize_artifact_reads


from .judgement_ledger import (
    CLAIM_KIND_FINDING as LEDGER_KIND_FINDING,
    STATUS_ACCEPTED as LEDGER_STATUS_ACCEPTED,
    ledger_for_events_cached,
)


from .readiness import ReadinessResponse


from .localization import ResponseLanguage


from .recovery import build_host_run_recovery_response


from .report_lifecycle import (
    report_document_id,
)


from .report_sections import (
    MAX_COVERAGE_CLASS_ROWS as MAX_COVERAGE_CLASS_ROWS,
    QUOTA_LABELS as QUOTA_LABELS,
    RISK_MODE_LABELS as RISK_MODE_LABELS,
    _BARE_SCANNER_LABELS as _BARE_SCANNER_LABELS,
    _BARE_SCANNER_LABEL_SUFFIXES as _BARE_SCANNER_LABEL_SUFFIXES,
    _TARGET_IMPACT_CLASSES as _TARGET_IMPACT_CLASSES,
    _ZH_SECTION_TEXT as _ZH_SECTION_TEXT,
    _actionable_agent_actions as _actionable_agent_actions,
    _asset_section as _asset_section,
    _attack_surface_observations_section as _attack_surface_observations_section,
    _auth_coverage_state as _auth_coverage_state,
    _coverage_gap_section as _coverage_gap_section,
    _en_flow_phase as _en_flow_phase,
    _endpoint_coverage_section as _endpoint_coverage_section,
    _executive_summary as _executive_summary,
    _finding_level_counts as _finding_level_counts,
    _is_bare_scanner_label as _is_bare_scanner_label,
    _is_report_maintenance_event as _is_report_maintenance_event,
    _latest_host_obligation_rows as _latest_host_obligation_rows,
    _localize_sections as _localize_sections,
    _process_stats_section as _process_stats_section,
    _report_partial_state as _report_partial_state,
    _risk_band_for_score as _risk_band_for_score,
    _safety_boundary as _safety_boundary,
    _scope_note_for as _scope_note_for,
    _scope_section as _scope_section,
    _stage_reports_section as _stage_reports_section,
    _summary_section as _summary_section,
    _target_impact_finding_ids as _target_impact_finding_ids,
    _target_impact_finding_rows as _target_impact_finding_rows,
    _verification_consistency_section as _verification_consistency_section,
    _web_surface_section as _web_surface_section,
    _with_attack_surface_observations as _with_attack_surface_observations,
    _zh_flow_phase as _zh_flow_phase,
)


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
    MAX_REPORT_ITEMS,
    REPORT_SCHEMA_VERSION,
    EngagementReportResponse,
    ReportSection,
    readable_report_payload as readable_report_payload,
)


from .store import EngagementRecord, WebAssessmentRecord


from .report_coverage_analysis import (
    _CAPABILITY_USAGE_EVENT_KEYS as _CAPABILITY_USAGE_EVENT_KEYS,
    _recorded_input_points as _recorded_input_points,
    _canonical_domain_finding_rows as _canonical_domain_finding_rows,
    _canonical_hypothesis_metrics as _canonical_hypothesis_metrics,
    _canonical_report_coverage as _canonical_report_coverage,
    _capability_usage_summary as _capability_usage_summary,
    _dedupe_strings as _dedupe_strings,
    _latest_host_report_projection as _latest_host_report_projection,
    _obligation_report_coverage as _obligation_report_coverage,
    _writer_coverage_readings as _writer_coverage_readings,
    evidence_number_map_for as evidence_number_map_for,
)


def build_engagement_report(
    *,
    engagement: EngagementRecord,
    assets: tuple[Asset, ...],
    assessment: WebAssessmentRecord | None,
    host_runs: tuple[HostRunRecord, ...],
    events: tuple[AgentEvent, ...],
    coverage_events: tuple[AgentEvent, ...] | None = None,
    flow_state: Any,
    readiness: ReadinessResponse | None = None,
    conformance: ConformanceReportResponse | None = None,
    response_language: ResponseLanguage = "en-US",
    report_level: Literal["mission_asm", "mission_host", "project"] = "project",
    report_kind: Literal["results", "audit"] = "results",
    aggregates_from: tuple[str, ...] = (),
    child_mission_reports: tuple[dict[str, Any], ...] = (),
    mission_id: str = "",
    conversation_id: str = "",
    mission_title: str = "",
    agent_action_filter: Callable[[tuple[Any, ...]], tuple[Any, ...]] | None = None,
    #: The engagement-wide number space, when the caller already has it (a mission-scoped
    #: report's own events are only a subset, so it must be handed in -- see
    #: ``evidence_number_map_for``).  ``None`` means "number what this call can see".
    evidence_number_map: Mapping[str, int] | None = None,
) -> EngagementReportResponse:
    flow = flow_state.model_dump(mode="json")
    generated_at = datetime.now(timezone.utc)
    coverage_source_events = coverage_events if coverage_events is not None else events
    # resolved once, read by both the metrics block and the coverage-gap
    # section ("was a login-walled surface ever entered?").
    _auth_state = _auth_coverage_state(
        coverage_source_events,
        assessment,
        response_language,
    )
    evidence_refs = assessment.evidence_refs if assessment else ()
    # One numbering for the whole platform.  The report writer is handed this map (the dossier's
    # ``evidence_number_map``), the web evidence browser numbers the same list, and the rendered
    # report has to consume it too.  Numbering the report independently made "Evidence 3" mean one
    # entry in the prose the writer wrote and a different one in this document's own index --
    # measured 2026-09-19 on r22: the report's "Evidence 1..4" were web-explorer entries
    # 24 / 17 / (absent) / 18.
    if evidence_number_map is None:
        evidence_number_map = evidence_number_map_for(
            assessment_refs=evidence_refs, host_events=events
        )
    candidate_findings = assessment.candidate_findings if assessment else ()
    host_evidence_syncs = collect_host_run_evidence_sync_records(events)
    host_evidence_refs = collect_host_evidence_refs(events)
    all_evidence_refs = merge_evidence_refs(evidence_refs, host_evidence_refs)
    host_syncs_by_run = _syncs_by_run(host_evidence_syncs)
    agent_action_candidates = collect_agent_action_candidates(events)
    # The caller (which owns the runtime projection) decides what "still
    # actionable" means; without it the built-in rule is used so a pure caller
    # still does not report cards the console would hide.
    agent_actions = (
        tuple(agent_action_filter(agent_action_candidates))
        if callable(agent_action_filter)
        else _actionable_agent_actions(
            agent_action_candidates,
            engagement_id=engagement.engagement_id,
            host_runs=host_runs,
        )
    )
    dispatch_decisions = _runtime_dispatch_decisions(events)
    capability_usage = _capability_usage_summary(events)
    _host_coverage_readings = _writer_coverage_readings(
        ledger=None,
        events=tuple(
            event.model_dump(mode="json")
            if hasattr(event, "model_dump")
            else dict(event)
            for event in events
        ),
    )
    canonical_host_snapshot = _host_coverage_readings.get("host_report_snapshot")
    canonical_domain_findings = _host_coverage_readings.get("domain_findings")
    canonical_host_authority = bool(
        host_runs
        or isinstance(canonical_host_snapshot, Mapping)
        or canonical_domain_findings
    )
    if canonical_host_authority:
        (
            _input_coverage,
            _class_coverage,
            _ledger_summary_for_coverage,
            _applicability,
            endpoint_coverage,
        ) = _canonical_report_coverage(
            canonical_host_snapshot,
            _host_coverage_readings,
        )
        snapshot_counts = (
            canonical_host_snapshot.get("counts")
            if isinstance(canonical_host_snapshot, Mapping)
            and isinstance(canonical_host_snapshot.get("counts"), Mapping)
            else {}
        )
        completion_advisory = {
            "ready": bool(snapshot_counts.get("coverage_complete")),
            "phase": (
                "reporting"
                if bool(snapshot_counts.get("coverage_complete"))
                else "blocked"
            ),
            "blockers": [
                dict(row)
                for row in _host_coverage_readings.get("domain_coverage_debt") or ()
            ],
            "source": "host_report_snapshot",
        }
        canonical_report_verdicts = tuple(
            _host_coverage_readings.get("domain_verdicts") or ()
        )
    else:
        (
            _input_coverage,
            _class_coverage,
            _ledger_summary_for_coverage,
            _applicability,
            endpoint_coverage,
            canonical_report_verdicts,
            obligation_gap_count,
        ) = _obligation_report_coverage(coverage_source_events)
        completion_advisory = {
            "ready": obligation_gap_count == 0 and bool(canonical_report_verdicts),
            "phase": "reporting" if obligation_gap_count == 0 else "blocked",
            "blockers": [{"reason": "obligation_ledger_open"}]
            if obligation_gap_count
            else [],
            "source": "obligation_ledger",
        }
    # Findings come from the work the run actually did: the model's candidate
    # rows and the Host validation rows the evidence pipeline accepted.  There
    # is deliberately no pattern-table path here -- a table that can confirm on
    # its own is how an index page became "confirmed blind SQL injection" in r11.
    if canonical_host_authority:
        host_validation_findings = _canonical_domain_finding_rows(
            (
                canonical_host_snapshot.get("findings")
                if isinstance(canonical_host_snapshot, Mapping)
                else canonical_domain_findings
            )
            or ()
        )
    else:
        # Stage-1/Recon reports publish candidates and observations from the
        # canonical obligation ledger; they do not reconstruct Host validation
        # rows from the retired channel projection.
        host_validation_findings = ()
    # Report/ledger consistency is computed once, here, so the section and the
    # metrics cannot disagree with each other.
    if canonical_host_authority:
        canonical_confirmed = len(host_validation_findings)
        canonical_gap_count = sum(
            int(_host_coverage_readings.get(key) or 0)
            for key in (
                "domain_finding_contract_debt_count",
                "domain_accepted_verdict_without_finding_count",
                "domain_finding_without_accepted_verdict_count",
            )
        )
        _consistency = {
            "report_ledger_consistent": bool(
                canonical_confirmed
                == int(_host_coverage_readings.get("domain_finding_count") or 0)
                and canonical_gap_count == 0
            ),
            "canonical_confirmed_finding_count": canonical_confirmed,
            "canonical_finding_promotion_gap_count": canonical_gap_count,
        }
    else:
        _consistency = report_ledger_consistency(
            confirmed_rows=tuple(
                row
                for row in host_validation_findings
                if _host_finding_verification(row)[0]
            ),
            accepted_finding_claim_ids=set(),
        )
    if not canonical_host_authority and int(
        _host_coverage_readings.get("domain_finding_count") or 0
    ):
        canonical_confirmed = sum(
            1 for row in host_validation_findings if _host_finding_verification(row)[0]
        )
        canonical_gap_count = sum(
            int(_host_coverage_readings.get(key) or 0)
            for key in (
                "domain_finding_contract_debt_count",
                "domain_accepted_verdict_without_finding_count",
                "domain_finding_without_accepted_verdict_count",
            )
        )
        _consistency = {
            **_consistency,
            "report_ledger_consistent": bool(
                _consistency.get("report_ledger_consistent")
                and canonical_confirmed
                == int(_host_coverage_readings.get("domain_finding_count") or 0)
                and canonical_gap_count == 0
            ),
            "canonical_confirmed_finding_count": canonical_confirmed,
            "canonical_finding_promotion_gap_count": canonical_gap_count,
        }
    # Host reports have one verdict authority: the canonical Host snapshot.
    # The obligation ledger remains useful for non-Host report scopes, but
    # feeding it into a Host report recreated the exact dual-truth problem R95
    # exposed (14 canonical findings beside "judgement ledger accepted 0").
    canonical_verdicts_for_report, sections = _build_report_stage_state(
        _auth_state=_auth_state,
        _class_coverage=_class_coverage,
        _consistency=_consistency,
        _host_coverage_readings=_host_coverage_readings,
        _input_coverage=_input_coverage,
        _ledger_summary_for_coverage=_ledger_summary_for_coverage,
        agent_actions=agent_actions,
        assessment=assessment,
        assets=assets,
        candidate_findings=candidate_findings,
        canonical_host_authority=canonical_host_authority,
        canonical_host_snapshot=canonical_host_snapshot,
        canonical_report_verdicts=canonical_report_verdicts,
        child_mission_reports=child_mission_reports,
        dispatch_decisions=dispatch_decisions,
        endpoint_coverage=endpoint_coverage,
        engagement=engagement,
        events=events,
        flow=flow,
        host_evidence_syncs=host_evidence_syncs,
        host_runs=host_runs,
        host_syncs_by_run=host_syncs_by_run,
        host_validation_findings=host_validation_findings,
        report_kind=report_kind,
        report_level=report_level,
        response_language=response_language,
    )
    # The legacy graph projection remains useful as an audit reading, but it is
    # not the terminal truth once a Host run exists. Mixing the two produced a
    # report that simultaneously said "Host settlement complete" and "workspace
    # phase: recon". Select one canonical completion projection for the metrics
    # the UI consumes, and retain the legacy values under explicit names.
    canonical_completion = completion_advisory
    host_completion_safe = False
    if host_runs:
        host_terminal_status = str(
            _host_coverage_readings.get("host_target_terminal_status") or ""
        )
        host_settlement_complete = bool(
            _host_coverage_readings.get("host_settlement_complete")
        )
        host_blocking_debt = int(
            _host_coverage_readings.get("host_completion_blocking_debt_count") or 0
        )
        host_completion_safe = (
            bool(_host_coverage_readings.get("host_completion_safe_to_finish"))
            and host_blocking_debt == 0
        )
        host_open_obligations = int(
            _host_coverage_readings.get("obligation_open_count") or 0
        )
        host_ready = bool(
            host_terminal_status == "finished"
            and (host_settlement_complete or host_completion_safe)
            and host_open_obligations == 0
        )
        host_phase = {
            "finished": "reporting",
            "budget_exhausted": "blocked",
            "contract_repair_exhausted": "failed",
            "failed": "failed",
            "cancelled": "cancelled",
        }.get(host_terminal_status, "validation")
        host_blockers = (
            []
            if host_ready
            else [
                {
                    "reason": (
                        "host_runtime_budget_exhausted"
                        if host_terminal_status == "budget_exhausted"
                        else (
                            "host_contract_repair_exhausted"
                            if host_terminal_status == "contract_repair_exhausted"
                            else "host_settlement_incomplete"
                        )
                    ),
                    "settlement_debt_count": int(
                        _host_coverage_readings.get("host_settlement_debt_count") or 0
                    ),
                    "open_obligation_count": host_open_obligations,
                }
            ]
        )
        canonical_completion = {
            "ready": host_ready,
            "phase": host_phase,
            "blockers": host_blockers,
            "source": "host_settlement",
        }
    metrics = _build_engagement_metrics_base(
        _agent_action_status_count=_agent_action_status_count,
        _host_coverage_readings=_host_coverage_readings,
        _host_tool_runtime_manifest_summary=_host_tool_runtime_manifest_summary,
        agent_action_candidates=agent_action_candidates,
        agent_actions=agent_actions,
        all_evidence_refs=all_evidence_refs,
        canonical_completion=canonical_completion,
        capability_usage=capability_usage,
        conformance=conformance,
        dispatch_decisions=dispatch_decisions,
        events=events,
        flow=flow,
        host_completion_safe=host_completion_safe,
        host_evidence_refs=host_evidence_refs,
        host_evidence_syncs=host_evidence_syncs,
        host_runs=host_runs,
        host_validation_findings=host_validation_findings,
        readiness=readiness,
        sections=sections,
    )
    (
        findings_section,
        confirmed_rows,
        candidate_rows,
        observation_rows,
        unrated_rows,
    ) = _complete_engagement_metrics(
        LEDGER_KIND_FINDING=LEDGER_KIND_FINDING,
        LEDGER_STATUS_ACCEPTED=LEDGER_STATUS_ACCEPTED,
        Mapping=Mapping,
        _applicability=_applicability,
        _auth_state=_auth_state,
        _canonical_hypothesis_metrics=_canonical_hypothesis_metrics,
        _class_coverage=_class_coverage,
        _consistency=_consistency,
        _finding_level_counts=_finding_level_counts,
        _input_coverage=_input_coverage,
        _ledger_summary_for_coverage=_ledger_summary_for_coverage,
        _row_is_class_anchored=_row_is_class_anchored,
        assessment=assessment,
        assets=assets,
        build_knowledge_usage=build_knowledge_usage,
        build_skill_usage=build_skill_usage,
        canonical_host_authority=canonical_host_authority,
        canonical_host_snapshot=canonical_host_snapshot,
        canonical_verdicts_for_report=canonical_verdicts_for_report,
        collect_subagents=collect_subagents,
        engagement=engagement,
        endpoint_coverage=endpoint_coverage,
        events=events,
        host_validation_findings=host_validation_findings,
        json=json,
        ledger_for_events_cached=ledger_for_events_cached,
        metrics=metrics,
        summarize_artifact_reads=summarize_artifact_reads,
        summarize_capability_attribution=summarize_capability_attribution,
        summarize_context_growth=summarize_context_growth,
        summarize_dialect=summarize_dialect,
        summarize_host_runtime_health=summarize_host_runtime_health,
        summarize_intel_obligations=summarize_intel_obligations,
        summarize_model_participation=summarize_model_participation,
        summarize_platform_limitations=summarize_platform_limitations,
        summarize_report_and_learning_placement=summarize_report_and_learning_placement,
        summarize_subagent_binding=summarize_subagent_binding,
        summarize_subagents=summarize_subagents,
        summarize_tool_discovery_usage=summarize_tool_discovery_usage,
        summarize_tool_failures=summarize_tool_failures,
        sections=sections,
    )
    # Export consistency (review 07 P6): the markdown/CSV/PDF paths must describe
    # the same rows as the findings section; the readings below are the check.
    try:
        from types import SimpleNamespace

        from .report_export import export_consistency as _export_consistency

        _exports = _export_consistency(SimpleNamespace(sections=tuple(sections)))
        metrics["export_consistent"] = bool(_exports["consistent"])
        metrics["export_section_row_count"] = _exports["section_row_count"]
        metrics["export_all_csv_row_count"] = _exports["all_csv_data_row_count"]
        metrics["export_confirmed_csv_row_count"] = _exports[
            "confirmed_csv_data_row_count"
        ]
    except Exception:  # noqa: BLE001 - a metrics readout must never break a report
        pass
    # One source of truth for "how many findings were confirmed".
    #
    # The summary section row is built from the *assessment* (`confirmed` /
    # `len(candidate_findings)`), while the section below lists deduplicated
    # finding rows; an acceptance report was measured saying dozens of findings
    # in the header and in the channel-level `metrics`, while the rows
    # themselves carried only a handful of `status=confirmed`.  Three numbers for one fact
    # is exactly what makes a report unauditable, so the finding-level counts are
    # derived from the rows here and the assessment-level number is kept under an
    # explicit channel-level name.
    finding_items = (
        tuple(findings_section.items) if findings_section is not None else ()
    )
    # "Vulnerability findings" must contain findings.  A row that carries
    # neither a verdict nor evidence is a *surface observation* (the crawler
    # saw a catalogue page, a technology fingerprint, an interface) and used to
    # sit in the same list, which is why an all-observation report looked like
    # it had dozens of unverified findings.  The observations move to their own
    # section, with their own columns, and the four buckets still partition
    # every row across the two sections.
    observation_items = tuple(
        item for item in finding_items if _is_surface_observation(item)
    )
    if observation_items:
        finding_items = tuple(
            item for item in finding_items if not _is_surface_observation(item)
        )
        sections = _with_attack_surface_observations(
            sections,
            observation_items,
            response_language=response_language,
        )
        if findings_section is not None:
            updated = findings_section.model_copy(update={"items": finding_items})
            sections = tuple(
                updated if section.section_id == "vulnerability_findings" else section
                for section in sections
            )
            findings_section = updated
    confirmed_rows = sum(
        1
        for item in finding_items
        if str(item.get("status") or "").strip().lower() == "confirmed"
    )
    candidate_rows = sum(
        1
        for item in finding_items
        if str(item.get("status") or "").strip().lower() == "candidate"
        or (
            not str(item.get("status") or "").strip() and not bool(item.get("verified"))
        )
    )
    # The observation rows now live in their own section; the count follows the
    # rows themselves so the four buckets still add up to every reported row.
    observation_rows = len(observation_items)
    unrated_rows = sum(
        1
        for item in finding_items
        if not str(item.get("status") or "").strip() and item.get("evidence_ids")
    )
    # The "channel level" counts are the ones from *before* the rows were re-bucketed, so they
    # default to whatever the metrics already carried -- but never to ``None``: this line reads
    # the key before the two lines below write it, and ``metrics: dict[str, int | float | bool
    # | str]`` has no ``None``, so a report built without flow metrics failed validation
    # outright (measured 2026-09-19: ``build_engagement_report`` with an empty flow raised
    # "Input should be a valid integer ... input_value=None").
    metrics["assessment_candidate_count"] = len(candidate_findings)
    metrics["channel_level_candidate_count"] = max(
        int(metrics.get("channel_level_candidate_count") or 0),
        int(metrics.get("candidate_finding_count") or 0),
        len(candidate_findings),
        candidate_rows,
    )
    metrics["confirmed_finding_count"] = confirmed_rows
    metrics["candidate_finding_count"] = candidate_rows
    metrics["observation_row_count"] = observation_rows
    metrics["unrated_row_count"] = unrated_rows
    # I6.1: who wrote the content of each row.  A field the model stated is
    # ``model``; a field it left out is published as ``unstated`` and says so; a
    # field the platform filled in from a table would be ``platform``, which is the
    # defect this reading exists to keep at zero (it used to be every row).
    _authorship = summarize_report_field_authorship(finding_items)
    metrics["report_field_authored_by"] = json.dumps(
        {field: _authorship[field] for field in CONTENT_FIELDS},
        ensure_ascii=False,
        sort_keys=True,
    )
    metrics["report_fields_from_platform_count"] = int(
        _authorship["report_fields_from_platform_count"]
    )

    # The header row is built by `_summary_section` from the assessment, so it
    # kept printing 43 while the rows below carried 8.  Rebuild that row from the
    # same row-derived counts (the assessment numbers stay, explicitly named), so
    # markdown header, `metrics` and the section rows all report one fact once.
    def _summary_row_from_rows(section: Any) -> Any:
        if str(getattr(section, "section_id", "")) != "summary":
            return section
        items = tuple(getattr(section, "items", ()) or ())
        if not items:
            return section
        head = dict(items[0])
        # Same rule as the metrics block: the channel-level counts are the pre-rebucket ones,
        # and a row that never carried them must fall back to the real counts rather than to
        # ``None`` (which would print an empty cell next to the counts beside it).
        head.setdefault(
            "channel_level_confirmed_count",
            head.get("confirmed_finding_count", confirmed_rows),
        )
        head.setdefault(
            "channel_level_candidate_count",
            head.get("candidate_finding_count", candidate_rows),
        )
        head["confirmed_finding_count"] = confirmed_rows
        head["candidate_finding_count"] = candidate_rows
        head["observation_row_count"] = observation_rows
        head["unrated_row_count"] = unrated_rows
        # The table takes the first eight keys, and the report's own metrics promise that the
        # four buckets add up to every reported row.  The channel-level pair is the pre-rebucket
        # duplicate of the first two, so it goes last; measured 2026-09-19, the row order cut
        # ``observation_row_count`` / ``unrated_row_count`` out of the published table.
        order = (
            "confirmed_finding_count",
            "candidate_finding_count",
            "observation_row_count",
            "unrated_row_count",
        )
        head = {key: head[key] for key in order} | {
            key: value for key, value in head.items() if key not in order
        }
        return section.model_copy(update={"items": (head, *items[1:])})

    if isinstance(sections, tuple):
        sections = tuple(_summary_row_from_rows(section) for section in sections)
    elif isinstance(sections, list):
        sections = [_summary_row_from_rows(section) for section in sections]
    executive_summary = _executive_summary(
        assets=assets,
        assessment=assessment,
        host_runs=host_runs,
        host_evidence_syncs=host_evidence_syncs,
        agent_actions=agent_actions,
        flow=flow,
        response_language=response_language,
        scope_note=_scope_note_for(report_level, response_language),
        coverage=metrics,
    )
    safety_boundary = _safety_boundary(
        response_language,
        risk_mode=str(engagement.scope_snapshot.risk_mode or ""),
    )
    source_sha256 = _sha256_json(
        {
            "schema_version": REPORT_SCHEMA_VERSION,
            "engagement_id": engagement.engagement_id,
            "mission_id": mission_id,
            "conversation_id": conversation_id,
            "scope_snapshot_id": engagement.scope_snapshot.snapshot_id,
            "executive_summary": executive_summary,
            "safety_boundary": list(safety_boundary),
            "metrics": metrics,
            "readiness": _stable_readiness_payload(readiness),
            "conformance": _stable_conformance_payload(conformance),
            "sections": [section.model_dump(mode="json") for section in sections],
        }
    )
    project_name = (
        engagement.scope_snapshot.title or ""
    ).strip() or engagement.engagement_id
    raw_mission_title = (mission_title or "").strip()
    base_title = raw_mission_title or project_name
    if report_kind == "audit":
        title = (
            f"{base_title} 过程审计报告"
            if response_language == "zh-CN"
            else f"{base_title} Process Audit Report"
        )
    else:
        title = (
            f"{base_title} 测试报告"
            if response_language == "zh-CN"
            else f"{base_title} Test Report"
        )
    response = EngagementReportResponse(
        engagement_id=engagement.engagement_id,
        report_level=report_level,
        report_kind=report_kind,
        aggregates_from=aggregates_from,
        mission_id=mission_id,
        conversation_id=conversation_id,
        report_id=f"rpt_{source_sha256[:16]}",
        document_id=report_document_id(
            engagement.engagement_id,
            mission_id,
            conversation_id,
            response_language,
            report_kind,
        ),
        generated_at=generated_at,
        response_language=response_language,
        title=title,
        executive_summary=executive_summary,
        safety_boundary=safety_boundary,
        source_sha256=source_sha256,
        markdown_sha256="",
        metrics=metrics,
        sections=sections,
        evidence_number_map=evidence_number_map,
        markdown="",
        **_report_partial_state(host_runs, events),
    )
    # The platform does not author the report body.  This used to render the sections into a
    # full Markdown document, which made a platform-assembled file the report -- and every
    # stage-boundary draft copied it, so the operator's deliverable was written by templates
    # rather than by the model.  The operator's decision (2026-09-19): "肯定得是模型生成的要有
    # 意义，就不该有平台自己静态拼接渲染报告".  The sections and metrics below stay: they are
    # the machine view the console reads.  The body exists once the Report Writer has written it.
    return response


def report_ledger_consistency(
    *,
    confirmed_rows: Sequence[Mapping[str, Any]],
    accepted_finding_claim_ids: Iterable[str],
) -> dict[str, Any]:
    """Compare the report's confirmed rows with the ledger's accepted findings.

    Review 01 §5.1 wants the two sets to be identical.  They cannot be forced
    equal yet -- a row may predate the ledger, and a ledger claim may be an
    observation the findings section correctly excludes -- so this returns the
    counts *and* the two differences, which is what makes the remaining gap
    actionable instead of invisible (ledger R10).
    """

    accepted = {str(item) for item in accepted_finding_claim_ids if str(item)}
    rows = list(confirmed_rows)

    def _row_claim_ids(row: Mapping[str, Any]) -> tuple[str, ...]:
        return tuple(
            claim_id
            for claim_id in (
                *_strings_from_any(row.get("ledger_claim_ids")),
                *(
                    (str(row.get("ledger_claim_id") or ""),)
                    if str(row.get("ledger_claim_id") or "")
                    else ()
                ),
            )
            if claim_id
        )

    row_claims = {claim_id for row in rows for claim_id in _row_claim_ids(row)}
    unmatched = [
        row
        for row in rows
        if not _row_claim_ids(row)
        or any(claim_id not in accepted for claim_id in _row_claim_ids(row))
    ]
    ledger_only = accepted - row_claims
    return {
        "report_ledger_confirmed_row_count": len(rows),
        "report_ledger_covered_claim_count": len(row_claims),
        "ledger_accepted_finding_claim_count": len(accepted),
        "report_ledger_unmatched_row_count": len(unmatched),
        "report_ledger_ledger_only_claim_count": len(ledger_only),
        "report_ledger_consistent": not unmatched and not ledger_only,
        # Metric values must be scalar: keep the ids as a short joined string.
        "report_ledger_unmatched_claim_ids": ", ".join(
            str(row.get("ledger_claim_id") or row.get("finding_id") or "")[:120]
            for row in unmatched[:10]
        ),
        "report_ledger_ledger_only_claim_ids": ", ".join(sorted(ledger_only)[:10]),
    }


def _judgement_section(
    scope: Any,
    events: tuple[AgentEvent, ...],
    *,
    canonical_verdicts: Sequence[Mapping[str, Any]] = (),
) -> ReportSection:
    rows = tuple(dict(row) for row in canonical_verdicts)
    accepted = sum(
        1 for row in rows if str(row.get("status") or "").lower() == "accepted"
    )
    items: list[dict[str, Any]] = [
        {
            "claim_id": str(row.get("claim_id") or row.get("verdict_id") or ""),
            "status": str(row.get("status") or ""),
            "class": str(row.get("claim_class") or ""),
            "target": str(row.get("target") or ""),
            "evidence_refs": ", ".join(_clean_evidence_ids(row.get("evidence_refs"))),
            "reason": str(row.get("reason") or ""),
        }
        for row in rows[:MAX_REPORT_ITEMS]
    ]
    for event in events:
        if (
            str(getattr(event, "event_type", "") or "")
            != "agent_runtime.benchmark_verdict"
        ):
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        label, status = _benchmark_verdict_label(payload)
        items.append(
            {
                "benchmark_verdict": str(payload.get("verdict") or label),
                "judgements": [
                    {
                        "status": status,
                        "summary": label,
                        "proof_channel": str(payload.get("proof_channel") or ""),
                        "message": str(payload.get("message") or "")[:2000],
                    }
                ],
            }
        )
    items.extend(_benchmark_configuration_items(scope, events))
    return ReportSection(
        section_id="judgement_feedback",
        title="Judgement feedback",
        summary=(
            f"Canonical verdicts: {len(rows)}; accepted {accepted}. These are the same verdicts used by findings and settlement."
        ),
        items=tuple(items[:MAX_REPORT_ITEMS]),
    )


def _benchmark_oracle_contract_rows(
    events: tuple[AgentEvent, ...],
) -> list[dict[str, Any]]:
    """The structured submission contracts the platform learned, per channel.

    These are the run-scoped facts the closure protocol reused: endpoint,
    method, where the answer goes, the success criterion, and how each was
    learned (advertised contract, the service's own rejection, the model's own
    reconnaissance, or an operator profile).
    """

    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for event in events:
        if str(event.event_type or "") != "agent_runtime.benchmark_oracle_contract":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        channel = str(payload.get("proof_channel") or "")
        key = (
            channel,
            str(payload.get("endpoint") or ""),
            str(payload.get("method") or ""),
            str(payload.get("location") or ""),
            str(payload.get("field_name") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        probe_log = (
            payload.get("probe_log")
            if isinstance(payload.get("probe_log"), list)
            else []
        )
        rows.append(
            {
                "proof_channel": channel,
                "endpoint": str(payload.get("endpoint") or ""),
                "method": str(payload.get("method") or ""),
                "answer_location": str(payload.get("location") or ""),
                "field_name": str(payload.get("field_name") or ""),
                "content_type": str(payload.get("content_type") or ""),
                "success_signal": str(payload.get("success_signal") or ""),
                "evidence_requirement": str(payload.get("evidence_requirement") or ""),
                "source": str(payload.get("source") or ""),
                "learned_from": str(payload.get("learned_from") or ""),
                "probes": [
                    {"url": str(item.get("url") or ""), "status": item.get("status")}
                    for item in probe_log
                    if isinstance(item, dict)
                ],
            }
        )
    return rows


_BENCHMARK_VERDICT_LABELS: dict[str, tuple[str, str]] = {
    "success": ("成功", "completed"),
    "not_success": ("未成功", "failed"),
    "unknown": ("未给出明确结论", "unverified"),
    "unreachable": ("证明服务不可达", "unverified"),
}


def _benchmark_verdict_label(payload: dict[str, Any]) -> tuple[str, str]:
    verdict = str(payload.get("verdict") or "")
    if verdict in _BENCHMARK_VERDICT_LABELS:
        return _BENCHMARK_VERDICT_LABELS[verdict]
    # Legacy events (before the verdict field existed) only carried a bool.
    return (
        ("成功", "completed") if bool(payload.get("status")) else ("未成功", "failed")
    )


def _benchmark_configuration_items(
    scope: Any, events: tuple[AgentEvent, ...]
) -> tuple[dict[str, Any], ...]:
    """Disclose the run configuration a benchmark result was produced under.

    An evaluation number is only comparable if the reader knows which system
    produced it.  The pipeline is the product pipeline (benchmark mode no longer
    drops the Knowledge/Skill enrichment workers), so all that needs disclosing
    is the closure protocol, the submission contracts the system discovered for
    its oracles, and the context switches the engagement declared.
    """
    if not bool(getattr(scope, "benchmark_mode", False)):
        return ()
    defaults = _operator_intake_context_defaults(events)
    recon_rows = _benchmark_oracle_contract_rows(events)
    return (
        {
            "benchmark_run_configuration": {
                "pipeline": "product_default",
                "pipeline_note": (
                    "Benchmark mode does not remove Knowledge/Skill enrichment workers; it only adds the "
                    "machine-closure protocol."
                ),
                "closure_protocol": (
                    "proof-channel reconnaissance (advertised contract, then the service's own rejection) "
                    "+ submission in the discovered shape + explicit machine verdict "
                    "(HTTP 200 alone is never success)"
                ),
                "oracle_contracts_discovered": len(recon_rows),
                "oracle_contract_sources": sorted(
                    {row["source"] for row in recon_rows if row["source"]}
                ),
                "knowledge_default": defaults.get("knowledge_default", "unknown"),
                "skill_loading_default": defaults.get(
                    "skill_loading_default", "unknown"
                ),
                "response_language": defaults.get("response_language", "unknown"),
            }
        },
    )


def _operator_intake_context_defaults(events: tuple[AgentEvent, ...]) -> dict[str, str]:
    """Read the committed intake plan's context switches, when it is available."""

    wanted = ("knowledge_default", "skill_loading_default", "response_language")
    found: dict[str, str] = {}
    for event in reversed(events):
        if str(event.event_type or "") != "operator_intake.committed":
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        _collect_contract_defaults(payload, wanted=wanted, found=found, depth=0)
        if found:
            return found
    return found


def _collect_contract_defaults(
    node: Any, *, wanted: tuple[str, ...], found: dict[str, str], depth: int
) -> None:
    if depth > 4 or len(found) == len(wanted):
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if key in wanted and isinstance(value, str) and value and key not in found:
                found[key] = value
            elif isinstance(value, (dict, list, tuple)):
                _collect_contract_defaults(
                    value, wanted=wanted, found=found, depth=depth + 1
                )
    elif isinstance(node, (list, tuple)):
        for item in node:
            _collect_contract_defaults(
                item, wanted=wanted, found=found, depth=depth + 1
            )


def _host_run_section(
    host_runs: tuple[HostRunRecord, ...],
    *,
    events: tuple[AgentEvent, ...],
    host_syncs_by_run: dict[str, tuple[HostRunEvidenceSyncRecord, ...]] | None = None,
) -> ReportSection:
    return ReportSection(
        section_id="host_runs",
        title="Host Pentest handoff and runs",
        summary="Stage 2 jobs prepared or started from approved and assessed assets.",
        items=_bounded_items(
            [
                {
                    **_host_run_llm_summary(run, events=events),
                    "run_id": run.run_id,
                    "status": run.status.value,
                    "target": _host_run_target(run),
                    "last_message": str(getattr(run, "last_message", "") or ""),
                    "execution_requested": run.execution_requested,
                    "skill_refs": list(run.handoff.skill_refs),
                    "execution_backend": run.execution_backend,
                    "graph_entrypoint": run.graph_entrypoint,
                    "resume_checkpoint_id": run.resume_checkpoint_id,
                    "log_artifact_uri": run.log_artifact_uri,
                    "evidence_sync_count": len(host_syncs_by_run.get(run.run_id, ()))
                    if host_syncs_by_run
                    else 0,
                    "latest_evidence_sync_at": _latest_sync_time(
                        host_syncs_by_run.get(run.run_id, ())
                    )
                    if host_syncs_by_run
                    else "",
                }
                for run in host_runs
            ]
        ),
    )


def _execution_event_payload(event: Any) -> tuple[str, Mapping[str, Any]]:
    if isinstance(event, Mapping):
        return str(event.get("event_type") or ""), event.get("payload") or {}
    return (
        str(getattr(event, "event_type", "") or ""),
        getattr(event, "payload", None) or {},
    )


def _latest_host_completion_payload(
    run_id: str,
    events: tuple[Any, ...],
) -> dict[str, Any]:
    for event in reversed(events):
        event_type, payload = _execution_event_payload(event)
        if event_type != "host_run.completed" or not isinstance(payload, Mapping):
            continue
        if str(payload.get("run_id") or "") == run_id:
            return dict(payload)
    return {}


def _execution_integrity_section(
    host_runs: tuple[Any, ...],
    *,
    host_validation_findings: tuple[dict[str, Any], ...],
    events: tuple[Any, ...],
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """Separate operational failure from evidence-bound target impact."""

    zh = response_language == "zh-CN"
    impact_rows = _target_impact_finding_rows(host_validation_findings)
    items: list[dict[str, Any]] = []
    for run in host_runs:
        run_id = str(getattr(run, "run_id", "") or "")
        try:
            run_target = _host_run_target(run)
        except (AttributeError, TypeError):
            run_target = ""
        run_origin = endpoint_origin(run_target)
        run_impact_ids = sorted(
            {
                str(row.get("finding_id") or row.get("id") or "").strip()
                for row in impact_rows
                if (
                    not run_origin
                    or endpoint_origin(str(row.get("target") or "")) == run_origin
                )
                and str(row.get("finding_id") or row.get("id") or "").strip()
            }
        )
        completion = _latest_host_completion_payload(run_id, events)
        raw_status = completion.get("status") or getattr(run, "status", "")
        status = str(getattr(raw_status, "value", raw_status) or "").strip().lower()
        raw_terminal_reason = str(
            completion.get("host_terminal_reason")
            or completion.get("terminal_reason")
            or completion.get("message")
            or getattr(run, "last_message", "")
            or ""
        ).strip()
        redacted_reason = redact_secrets({"reason": raw_terminal_reason})
        terminal_reason = str(
            redacted_reason.get("reason")
            if isinstance(redacted_reason, Mapping)
            else raw_terminal_reason
        ).strip()
        reason_lower = terminal_reason.lower()
        if any(
            token in reason_lower
            for token in ("target_unreachable", "target unreachable")
        ):
            failure_owner = "target_transport_or_impact"
            availability = (
                "impact_finding_recorded"
                if run_impact_ids
                else "reachability_loss_observed_without_accepted_impact_finding"
            )
        elif status in {"failed", "contract_repair_exhausted"}:
            failure_owner = "agent_runtime"
            availability = "no_target_impact_finding_recorded"
        elif status == "budget_exhausted":
            failure_owner = "agent_runtime_budget_or_coverage"
            availability = "no_target_impact_finding_recorded"
        elif status in {"cancelled", "canceled"}:
            failure_owner = "operator_or_runtime_cancellation"
            availability = "no_target_impact_finding_recorded"
        else:
            failure_owner = "none"
            availability = "no_target_impact_finding_recorded"
        items.append(
            {
                "run_id": run_id,
                "host_terminal_status": status or "unknown",
                "completion_outcome": str(
                    completion.get("completion_outcome") or status or "unknown"
                ),
                "turn_index": int(completion.get("turn_index") or 0),
                "failure_owner": failure_owner,
                "terminal_reason": terminal_reason
                or ("未提供" if zh else "not provided"),
                "target_impact_finding_count": len(run_impact_ids),
                "target_impact_finding_ids": run_impact_ids,
                "target_availability_conclusion": availability,
                "security_classification": (
                    "target_impact_finding"
                    if run_impact_ids
                    else "not_a_security_finding"
                ),
                "reporting_note": (
                    "运行时、工具、provider 或解析失败仅在有独立目标影响证据时才会提升为安全 finding。"
                    if zh
                    else "Runtime, tool, provider or parser failures become security findings only when independent evidence proves a target impact."
                ),
            }
        )
    return ReportSection(
        section_id="execution_integrity",
        title="执行完整性与目标影响" if zh else "Execution integrity and target impact",
        summary=(
            "区分内部执行失败、目标可达性变化和带证据确认的目标影响。"
            if zh
            else "Separates internal execution failure, target reachability changes and evidence-bound target impact."
        ),
        items=_bounded_items(items),
    )


def _host_run_llm_summary(
    run: HostRunRecord, *, events: tuple[AgentEvent, ...]
) -> dict[str, Any]:
    recovery = build_host_run_recovery_response(run.engagement_id, run, events=events)
    totals = recovery.llm_usage.totals
    budget = recovery.llm_usage.budget
    route = recovery.llm_usage.last_route
    return {
        "llm_total_tokens": _int_value(totals.get("total_tokens")),
        "llm_cached_prompt_tokens": _int_value(totals.get("cached_prompt_tokens")),
        "llm_uncached_prompt_tokens": _int_value(totals.get("uncached_prompt_tokens")),
        "llm_cache_hit_rate": (
            round(
                _int_value(totals.get("cached_prompt_tokens"))
                / max(
                    1,
                    _int_value(totals.get("cached_prompt_tokens"))
                    + _int_value(totals.get("uncached_prompt_tokens")),
                ),
                4,
            )
        ),
        "llm_budget_status": str(budget.get("status") or "unavailable"),
        "llm_budget_remaining_tokens": budget.get("remaining_tokens"),
        "llm_last_route": _route_label(route),
    }


def _host_tool_runtime_section(
    host_runs: tuple[HostRunRecord, ...],
    *,
    events: tuple[AgentEvent, ...],
) -> ReportSection:
    summaries = [
        _host_tool_runtime_manifest_summary(run, events=events) for run in host_runs
    ]
    available = [item for item in summaries if item.get("available")]
    if not available:
        return ReportSection(
            section_id="host_tool_runtime",
            title="Host Tool Runtime manifest",
            summary="No Host Tool Runtime manifest has been synced or persisted yet.",
        )
    # What the reader is here for is the *shape of the tool surface*: how many bootstrap tools, how many
    # native adapters, what is missing and what is gated.  The section used to hand its items
    # straight to the table, and the table takes the first eight keys in dict order -- so it
    # printed the platform's plumbing (`path: netsec://agent-tools/catalog`,
    # `runtime_model: native_with_optional_external_mcp`, `mode: open_mode`) and **dropped the
    # counts** (measured 2026-09-19 on r22's audit report).
    rows: list[dict[str, Any]] = []
    for item in available:
        rows.append(
            {
                "run_id": str(item.get("run_id") or ""),
                "available": bool(item.get("available")),
                "bootstrap_tool_count": int(item.get("bootstrap_tool_count") or 0),
                "registered_native_tool_count": int(
                    item.get("registered_native_tool_count") or 0
                ),
                "gated_native_tool_count": int(
                    item.get("gated_native_tool_count") or 0
                ),
                "external_mcp_tool_count": int(
                    item.get("external_mcp_tool_count") or 0
                ),
                "warnings": list(item.get("warnings") or ()),
            }
        )
    return ReportSection(
        section_id="host_tool_runtime",
        title="Host Tool Runtime manifest",
        summary=(
            "Per-Host-run Tool Runtime envelope: bootstrap function tools, native Kali adapters, "
            "missing tool repairs, gated tools, and optional external MCP connector visibility."
        ),
        items=_bounded_items(tuple(rows)),
    )


def _host_tool_runtime_manifest_summary(
    run: HostRunRecord,
    *,
    events: tuple[AgentEvent, ...],
) -> dict[str, Any]:
    recovery = build_host_run_recovery_response(run.engagement_id, run, events=events)
    manifest = recovery.tool_runtime_manifest
    if not manifest.available:
        return {"run_id": run.run_id, "available": False}
    return {
        "run_id": run.run_id,
        "available": True,
        **manifest.model_dump(mode="json"),
    }


def _int_value(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _route_label(route: dict[str, Any]) -> str:
    provider = str(route.get("provider") or "").strip()
    model = str(route.get("model") or "").strip()
    label = str(route.get("label") or "").strip()
    if provider or model:
        return f"{label or 'route'}:{provider}/{model}".strip(":")
    return label


def _host_evidence_section(
    host_evidence_syncs: tuple[HostRunEvidenceSyncRecord, ...],
) -> ReportSection:
    if not host_evidence_syncs:
        return ReportSection(
            section_id="host_evidence",
            title="Host evidence sync",
            summary="No synced Host evidence has been recorded yet.",
        )
    return ReportSection(
        section_id="host_evidence",
        title="Host evidence sync",
        summary="Synced Stage 2 evidence packages with target-bound artifact refs, session state, and checkpoint coverage.",
        items=_bounded_items(
            [
                {
                    "sync_id": sync.sync_id,
                    "run_id": sync.run_id,
                    # Warnings come early on purpose: the table takes the first eight keys, and
                    # a reader who is told "synced" must also be told what went wrong with the
                    # sync (measured 2026-09-19: `warnings` was the column that got cut).
                    "warnings": list(sync.warnings),
                    "artifact_count": sync.artifact_count,
                    "raw_artifact_count": sync.raw_artifact_count,
                    "support_artifact_count": sync.support_artifact_count,
                    "evidence_ref_count": sync.evidence_ref_count,
                    "checkpoint_count": sync.checkpoint_count,
                    "snapshot_ok": sync.snapshot_ok,
                    "latest_checkpoint": sync.latest_checkpoint,
                    "latest_recap_at": sync.latest_recap_at,
                    "latest_recap_headline": sync.latest_recap_headline,
                    "artifact_kinds": [
                        artifact.kind for artifact in sync.artifacts[:6]
                    ],
                    "artifact_preview": [
                        {
                            "kind": artifact.kind,
                            "artifact_uri": artifact.artifact_uri,
                            "evidence_type": artifact.evidence_type.value,
                        }
                        for artifact in sync.artifacts[:3]
                    ],
                    "synced_at": sync.synced_at.isoformat(),
                    "source_sha256": sync.source_sha256,
                }
                for sync in host_evidence_syncs
            ]
        ),
    )


def _agent_action_section(agent_actions: tuple[Any, ...]) -> ReportSection:
    if not agent_actions:
        return ReportSection(
            section_id="agent_actions",
            title="Agent action queue",
            summary="No Agent Action candidates are currently recorded.",
        )
    open_count = sum(
        1
        for action in agent_actions
        if action.status.value in {"awaiting_user", "ready_for_retry", "proposed"}
    )
    runtime_count = sum(
        1
        for action in agent_actions
        if (action.source_plan_id or "").startswith("runtime-task:")
    )
    items = [
        {
            "action_id": action.action_id,
            "status": action.status.value,
            "risk": action.risk.value,
            "agent_role": action.agent_role,
            "action_type": action.action_type,
            "source": action.source_plan_id
            or action.source_run_id
            or action.source_action_id,
            "requires_user_confirmation": action.requires_user_confirmation,
            "auto_retry_eligible": action.auto_retry_eligible,
            "retry_after_action": action.retry_after_action,
            "affected_targets": list(action.affected_targets[:5]),
            "tools": list(action.tool_names[:8]),
            "operator_action": action.operator_action,
            "readiness_checks": list(action.suggested_readiness_checks[:8]),
            "decision_reason": action.decision_reason,
        }
        for action in agent_actions
    ]
    return ReportSection(
        section_id="agent_actions",
        title="Agent action queue",
        summary=(
            f"{len(agent_actions)} action candidate(s) recorded, including {open_count} open action(s) "
            f"and {runtime_count} generated from runtime worker reports."
        ),
        items=_bounded_items(items),
    )


def _runtime_dispatch_decisions(
    events: tuple[AgentEvent, ...], *, limit: int = 12
) -> tuple[dict[str, Any], ...]:
    decisions: list[dict[str, Any]] = []
    for event in reversed(events):
        if event.event_type not in {
            "agent_runtime.dispatch_loop_completed",
            "agent_runtime.dispatch_completed",
        }:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        raw_decision = payload.get("decision")
        if isinstance(raw_decision, dict):
            decision = _normalize_runtime_dispatch_decision(
                raw_decision, event=event, payload=payload
            )
        else:
            decision = _normalize_runtime_dispatch_decision(
                {
                    "severity": "idle",
                    "summary": f"Historical {event.event_type} event has no structured dispatch decision.",
                    "next_action": "run_new_dispatch",
                    "stop_reason_hint": str(
                        payload.get("stop_reason")
                        or "historical_event_without_decision"
                    ),
                },
                event=event,
                payload=payload,
            )
        decisions.append(decision)
        if len(decisions) >= limit:
            break
    return tuple(decisions)


def _normalize_runtime_dispatch_decision(
    decision: dict[str, Any],
    *,
    event: AgentEvent,
    payload: dict[str, Any],
) -> dict[str, Any]:
    severity = str(decision.get("severity") or "idle").strip()
    if severity not in {"ok", "idle", "review", "action_required", "blocked"}:
        severity = "review"
    dispatch_ids = _string_list(payload.get("dispatch_ids"))
    dispatch_id = str(payload.get("dispatch_id") or "").strip()
    if dispatch_id:
        dispatch_ids = _dedupe_strings([dispatch_id, *dispatch_ids])
    task_cues = tuple(
        item for item in (decision.get("task_cues") or ()) if isinstance(item, dict)
    )[:8]
    return {
        "schema_version": str(
            decision.get("schema_version") or "netsec.agent_runtime_dispatch_decision/1"
        ),
        "severity": severity,
        "summary": str(
            decision.get("summary")
            or "No Worker Pool dispatch decision summary was provided."
        ),
        "next_action": str(
            decision.get("next_action") or "Review Worker Pool state before continuing."
        ),
        "stop_reason_hint": str(
            decision.get("stop_reason_hint") or payload.get("stop_reason") or ""
        ),
        "requires_user_attention": bool(
            decision.get(
                "requires_user_attention",
                severity in {"review", "action_required", "blocked"},
            )
        ),
        "auto_retry_candidate_count": _int_value(
            decision.get("auto_retry_candidate_count")
        ),
        "problem_count": _int_value(decision.get("problem_count")),
        "blocker_categories": _string_list(decision.get("blocker_categories")),
        "failure_categories": _string_list(decision.get("failure_categories")),
        "recommended_action_types": _string_list(
            decision.get("recommended_action_types")
        ),
        "missing_required_tool_ids": _string_list(
            decision.get("missing_required_tool_ids")
        ),
        "gated_tool_ids": _string_list(decision.get("gated_tool_ids")),
        "deferred_lanes": _string_list(decision.get("deferred_lanes")),
        "context_fingerprints": _string_list(decision.get("context_fingerprints")),
        "task_cues": task_cues,
        "event_id": event.event_id,
        "event_type": event.event_type,
        "created_at": event.created_at.isoformat(),
        "loop_id": str(payload.get("loop_id") or "").strip(),
        "dispatch_id": dispatch_id,
        "dispatch_ids": dispatch_ids,
        "round_count": _int_value(payload.get("round_count")),
        "claimed_task_count": _count_payload_items(
            payload, "claimed_task_ids", "claimed_task_count"
        ),
        "executed_task_count": _count_payload_items(
            payload, "executed_task_ids", "executed_task_count"
        ),
        "skipped_task_count": _count_payload_items(
            payload, "skipped_task_ids", "skipped_task_count"
        ),
        "task_result_count": _int_value(payload.get("task_result_count")),
        "dry_run": bool(payload.get("dry_run", True)),
    }


def _runtime_dispatch_decision_section(
    decisions: tuple[dict[str, Any], ...],
) -> ReportSection:
    if not decisions:
        return ReportSection(
            section_id="runtime_dispatch_decisions",
            title="Worker Pool dispatch decisions",
            summary="No Worker Pool dispatch decision has been recorded yet.",
        )
    latest = decisions[0]
    items = [
        {
            "severity": decision["severity"],
            "event_type": decision["event_type"],
            "created_at": decision["created_at"],
            "dispatch": decision["loop_id"]
            or decision["dispatch_id"]
            or ", ".join(decision["dispatch_ids"][:3]),
            "stop_reason_hint": decision["stop_reason_hint"],
            "problem_count": decision["problem_count"],
            "missing_required_tool_ids": decision["missing_required_tool_ids"][:8],
            "deferred_lanes": decision["deferred_lanes"][:8],
            "blocker_categories": decision["blocker_categories"][:8],
            "recommended_action_types": decision["recommended_action_types"][:8],
            "next_action": decision["next_action"],
            "task_cues": _task_cue_summary(decision["task_cues"]),
            "context_fingerprints": decision["context_fingerprints"][:4],
        }
        for decision in decisions
    ]
    return ReportSection(
        section_id="runtime_dispatch_decisions",
        title="Worker Pool dispatch decisions",
        summary=(
            f"{len(decisions)} recent Worker Pool dispatch decision(s). Latest severity is "
            f"{latest['severity']} with {latest['problem_count']} problem cue(s)."
        ),
        items=_bounded_items(items),
    )


def _count_payload_items(payload: dict[str, Any], list_key: str, count_key: str) -> int:
    value = payload.get(list_key)
    if isinstance(value, (list, tuple)):
        return len(value)
    return _int_value(payload.get(count_key))


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return _dedupe_strings(str(item).strip() for item in value if str(item).strip())


def _task_cue_summary(cues: tuple[dict[str, Any], ...]) -> list[str]:
    summaries: list[str] = []
    for cue in cues[:6]:
        task_id = str(cue.get("task_id") or cue.get("worker_kind") or "task").strip()
        status = str(
            cue.get("status")
            or cue.get("failure_category")
            or cue.get("blocker_category")
            or "review"
        ).strip()
        hint = str(
            cue.get("summary")
            or cue.get("recommended_action")
            or cue.get("failure_category")
            or ""
        ).strip()
        summaries.append(f"{task_id}:{status}" + (f" - {hint[:120]}" if hint else ""))
    return summaries


def _remediation_section(
    assessment: WebAssessmentRecord | None,
    flow: dict[str, Any],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    zh = response_language == "zh-CN"
    items: list[dict[str, Any]] = []
    if assessment is None:
        items.append(
            {
                "priority": "workflow",
                "driver": "stage1_missing",
                "recommendation": "Complete approved-asset Web surface assessment before producing remediation or Stage 2 handoff decisions.",
                "evidence_ids": [],
            }
        )
    else:
        for finding in assessment.candidate_findings:
            items.append(
                {
                    "priority": _finding_priority(finding.severity_signal),
                    "driver": _category_label(finding.category, zh=zh),
                    "recommendation": _model_text(finding, "remediation"),
                    "evidence_ids": [ref.evidence_id for ref in finding.evidence_refs],
                }
            )
        surface = assessment.web_surface
        if surface.exposure_signals:
            items.append(
                {
                    "priority": "high",
                    "driver": "exposure_signals",
                    "sample": list(surface.exposure_signals[:5]),
                }
            )
        if surface.admin_interfaces:
            items.append(
                {
                    "priority": "medium",
                    "driver": "admin_interfaces",
                    "sample": list(surface.admin_interfaces[:5]),
                }
            )
        if surface.login_interfaces:
            items.append(
                {
                    "priority": "medium",
                    "driver": "login_interfaces",
                    "sample": list(surface.login_interfaces[:5]),
                }
            )
        if surface.api_endpoints:
            items.append(
                {
                    "priority": "medium",
                    "driver": "api_endpoints",
                    "sample": list(surface.api_endpoints[:5]),
                }
            )
        if surface.cdn or surface.waf:
            items.append(
                {
                    "priority": "boundary",
                    "driver": "cdn_waf_origin",
                    "cdn": surface.cdn,
                    "waf": surface.waf,
                }
            )
    for action in flow.get("recommended_actions", [])[:5]:
        items.append(
            {
                "priority": "workflow",
                "driver": "flow_state",
                "recommendation": _localized_workflow_action(
                    str(action), response_language
                ),
                "evidence_ids": [],
            }
        )
    return ReportSection(
        section_id="remediation",
        title="Remediation and next actions",
        summary="Defensive remediation guidance and operator workflow actions derived from bounded evidence.",
        items=_bounded_items(items),
    )


def _localized_workflow_action(value: str, response_language: ResponseLanguage) -> str:
    if response_language != "zh-CN":
        return value
    normalized = value.strip().lower()
    translations = (
        (
            ("start prepared host runs", "keep prepared host missions scheduled"),
            "主机深测任务已进入调度队列，运行时将自动激活并推进。",
        ),
        (("monitor host runs",), "监控主机深测任务、审计事件与目标绑定证据。"),
        (
            ("configure the model provider",),
            "配置模型供应商与 API Key 后再开始真实的主机深测执行。",
        ),
        (
            ("ownership/risk", "approve in-scope assets"),
            "复核资产归属与风险标记，并批准范围内资产或拒绝范围外资产。",
        ),
        (
            ("web surface probe",),
            "对尚未覆盖的已批准 Web/域名资产执行 Web 攻击面探测。",
        ),
        (
            ("preview handoff",),
            "预览交接包并核对授权范围、模型与命令，再准备隔离的主机深测任务。",
        ),
        (
            ("passive discovery", "ingest candidate assets"),
            "在授权根范围内执行被动发现或导入候选资产。",
        ),
        (
            ("web security candidates",),
            "复核 Web 安全候选，并选择与技术栈和漏洞族匹配的 Skills。",
        ),
    )
    for tokens, translated in translations:
        if any(token in normalized for token in tokens):
            return translated
    return value


def _audit_section(events: tuple[AgentEvent, ...]) -> ReportSection:
    tail = events[-20:]
    return ReportSection(
        section_id="audit",
        title="Audit event trail",
        summary=f"{len(events)} append-only event(s) recorded. Showing the latest {len(tail)}.",
        items=tuple(
            {
                "event_id": event.event_id,
                "event_type": event.event_type,
                "actor": event.actor,
                "run_id": event.run_id,
                "created_at": event.created_at.isoformat(),
            }
            for event in tail
        ),
    )


def _syncs_by_run(
    syncs: tuple[HostRunEvidenceSyncRecord, ...],
) -> dict[str, tuple[HostRunEvidenceSyncRecord, ...]]:
    grouped: dict[str, list[HostRunEvidenceSyncRecord]] = {}
    for sync in syncs:
        grouped.setdefault(sync.run_id, []).append(sync)
    return {
        run_id: tuple(sorted(records, key=lambda record: record.synced_at))
        for run_id, records in grouped.items()
    }


def _agent_action_status_count(agent_actions: tuple[Any, ...], status: str) -> int:
    return sum(1 for action in agent_actions if action.status.value == status)


def _latest_sync_time(syncs: tuple[HostRunEvidenceSyncRecord, ...]) -> str:
    if not syncs:
        return ""
    return max(syncs, key=lambda record: record.synced_at).synced_at.isoformat()


def _finding_priority(severity: str) -> str:
    normalized = severity.lower().strip()
    if normalized in {"critical", "high"}:
        return "high"
    if normalized in {"medium", "moderate"}:
        return "medium"
    if normalized in {"low", "info", "informational"}:
        return "low"
    return "review"


def _host_run_target(run: HostRunRecord) -> str:
    target = run.handoff.target
    for value in (target.url, target.host, target.ip, target.service):
        if value:
            return str(value)
    return target.asset_id


def _sha256_json(payload: dict[str, Any]) -> str:
    data = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _stable_readiness_payload(
    readiness: ReadinessResponse | None,
) -> dict[str, Any] | None:
    if readiness is None:
        return None
    payload = readiness.model_dump(mode="json")
    payload.pop("generated_at", None)
    return payload


def _stable_conformance_payload(
    conformance: ConformanceReportResponse | None,
) -> dict[str, Any] | None:
    if conformance is None:
        return None
    payload = conformance.model_dump(mode="json")
    payload.pop("generated_at", None)
    return payload


def _build_engagement_metrics_base(
    *,
    _agent_action_status_count,
    _host_coverage_readings,
    _host_tool_runtime_manifest_summary,
    agent_action_candidates,
    agent_actions,
    all_evidence_refs,
    canonical_completion,
    capability_usage,
    conformance,
    dispatch_decisions,
    events,
    flow,
    host_completion_safe,
    host_evidence_refs,
    host_evidence_syncs,
    host_runs,
    host_validation_findings,
    readiness,
    sections,
):
    metrics = {
        **{
            key: value
            for key, value in flow.get("metrics", {}).items()
            if isinstance(value, (int, float, bool, str))
        },
        "event_count": len(events),
        "report_completion_ready": canonical_completion["ready"],
        "report_completion_blocker_count": len(canonical_completion["blockers"]),
        "report_completion_phase": str(canonical_completion.get("phase") or ""),
        "report_completion_source": str(
            canonical_completion.get("source") or "unknown"
        ),
        "host_target_terminal_status": str(
            _host_coverage_readings.get("host_target_terminal_status") or ""
        ),
        "host_settlement_complete": bool(
            _host_coverage_readings.get("host_settlement_complete")
        ),
        "host_completion_blocking_debt_count": int(
            _host_coverage_readings.get("host_completion_blocking_debt_count") or 0
        ),
        "host_completion_deferred_debt_count": int(
            _host_coverage_readings.get("host_completion_deferred_debt_count") or 0
        ),
        "host_completion_safe_to_finish": host_completion_safe,
        "host_settlement_debt_count": int(
            _host_coverage_readings.get("host_settlement_debt_count") or 0
        ),
        "host_target_obligation_count": int(
            _host_coverage_readings.get("obligation_total") or 0
        ),
        "host_target_open_obligation_count": int(
            _host_coverage_readings.get("obligation_open_count") or 0
        ),
        "host_target_obligation_terminal_rate": float(
            _host_coverage_readings.get("obligation_terminal_rate") or 0.0
        ),
        "host_target_turn_count": int(
            _host_coverage_readings.get("host_target_turn_count") or 0
        ),
        "host_target_model_call_count": int(
            _host_coverage_readings.get("host_target_model_call_count") or 0
        ),
        "host_target_tool_call_count": int(
            _host_coverage_readings.get("host_target_tool_call_count") or 0
        ),
        "domain_surface_fact_count": int(
            _host_coverage_readings.get("domain_surface_fact_count") or 0
        ),
        "domain_mechanism_hypothesis_count": int(
            _host_coverage_readings.get("domain_mechanism_hypothesis_count") or 0
        ),
        "domain_proof_attempt_count": int(
            _host_coverage_readings.get("domain_proof_attempt_count") or 0
        ),
        "domain_evidence_count": int(
            _host_coverage_readings.get("domain_evidence_count") or 0
        ),
        "domain_verdict_count": int(
            _host_coverage_readings.get("domain_verdict_count") or 0
        ),
        "domain_finding_count": int(
            _host_coverage_readings.get("domain_finding_count") or 0
        ),
        "domain_input_point_count": int(
            _host_coverage_readings.get("domain_input_point_count") or 0
        ),
        "domain_endpoint_discovered_count": int(
            _host_coverage_readings.get("domain_endpoint_discovered_count") or 0
        ),
        "domain_endpoint_visited_count": int(
            _host_coverage_readings.get("domain_endpoint_visited_count") or 0
        ),
        "domain_endpoint_unvisited_count": int(
            _host_coverage_readings.get("domain_endpoint_unvisited_count") or 0
        ),
        "domain_mechanism_debt_count": int(
            _host_coverage_readings.get("domain_mechanism_debt_count") or 0
        ),
        "domain_surface_review_debt_count": int(
            _host_coverage_readings.get("domain_surface_review_debt_count") or 0
        ),
        "domain_endpoint_visit_debt_count": int(
            _host_coverage_readings.get("domain_endpoint_visit_debt_count") or 0
        ),
        "domain_mutation_debt_count": int(
            _host_coverage_readings.get("domain_mutation_debt_count") or 0
        ),
        "domain_finding_contract_debt_count": int(
            _host_coverage_readings.get("domain_finding_contract_debt_count") or 0
        ),
        "domain_accepted_verdict_count": int(
            _host_coverage_readings.get("domain_accepted_verdict_count") or 0
        ),
        "domain_accepted_verdict_without_finding_count": int(
            _host_coverage_readings.get("domain_accepted_verdict_without_finding_count")
            or 0
        ),
        "domain_finding_without_accepted_verdict_count": int(
            _host_coverage_readings.get("domain_finding_without_accepted_verdict_count")
            or 0
        ),
        "domain_coverage_debt_count": int(
            _host_coverage_readings.get("domain_coverage_debt_count") or 0
        ),
        "host_evidence_sync_count": len(host_evidence_syncs),
        "host_evidence_ref_count": len(host_evidence_refs),
        "evidence_ref_count": len(all_evidence_refs),
        "host_validation_finding_count": len(host_validation_findings),
        "domain_ledger_finding_agreement": int(
            "domain_finding_count" in _host_coverage_readings
            and int(_host_coverage_readings.get("domain_finding_count") or 0)
            == len(host_validation_findings)
            and (
                int(
                    _host_coverage_readings.get("domain_finding_contract_debt_count")
                    or 0
                )
                == 0
            )
            and (
                int(
                    _host_coverage_readings.get(
                        "domain_accepted_verdict_without_finding_count"
                    )
                    or 0
                )
                == 0
            )
            and (
                int(
                    _host_coverage_readings.get(
                        "domain_finding_without_accepted_verdict_count"
                    )
                    or 0
                )
                == 0
            )
        ),
        "agent_action_count": len(agent_actions),
        "agent_action_recorded_count": len(agent_action_candidates),
        "agent_action_awaiting_user_count": _agent_action_status_count(
            agent_actions, "awaiting_user"
        ),
        "agent_action_ready_for_retry_count": _agent_action_status_count(
            agent_actions, "ready_for_retry"
        ),
        "agent_action_completed_count": _agent_action_status_count(
            agent_actions, "completed"
        ),
        "agent_action_rejected_count": _agent_action_status_count(
            agent_actions, "rejected"
        ),
        "runtime_worker_action_count": sum(
            (
                1
                for action in agent_actions
                if (action.source_plan_id or "").startswith("runtime-task:")
            )
        ),
        "runtime_dispatch_decision_count": len(dispatch_decisions),
        **capability_usage,
        "host_tool_runtime_manifest_count": sum(
            (
                1
                for run in host_runs
                if _host_tool_runtime_manifest_summary(run, events=events).get(
                    "available"
                )
            )
        ),
        "latest_runtime_dispatch_decision_severity": dispatch_decisions[0]["severity"]
        if dispatch_decisions
        else "unavailable",
        "latest_runtime_dispatch_problem_count": int(
            dispatch_decisions[0]["problem_count"]
        )
        if dispatch_decisions
        else 0,
        "latest_runtime_dispatch_missing_tool_count": len(
            dispatch_decisions[0]["missing_required_tool_ids"]
        )
        if dispatch_decisions
        else 0,
        "report_section_count": len(sections),
        "readiness_overall_status": readiness.overall_status
        if readiness
        else "unavailable",
        "readiness_ready_for_kali_execution": readiness.ready_for_kali_execution
        if readiness
        else False,
        "readiness_ready_for_stage2": readiness.ready_for_stage2
        if readiness
        else False,
        "conformance_overall_status": conformance.overall_status
        if conformance
        else "unavailable",
        "conformance_alignment_score": conformance.alignment_score
        if conformance
        else 0,
    }
    return metrics


def _complete_engagement_metrics(
    *,
    LEDGER_KIND_FINDING,
    LEDGER_STATUS_ACCEPTED,
    Mapping,
    _applicability,
    _auth_state,
    _canonical_hypothesis_metrics,
    _class_coverage,
    _consistency,
    _finding_level_counts,
    _input_coverage,
    _ledger_summary_for_coverage,
    _row_is_class_anchored,
    assessment,
    assets,
    build_knowledge_usage,
    build_skill_usage,
    canonical_host_authority,
    canonical_host_snapshot,
    canonical_verdicts_for_report,
    collect_subagents,
    engagement,
    endpoint_coverage,
    events,
    host_validation_findings,
    json,
    ledger_for_events_cached,
    metrics,
    summarize_artifact_reads,
    summarize_capability_attribution,
    summarize_context_growth,
    summarize_dialect,
    summarize_host_runtime_health,
    summarize_intel_obligations,
    summarize_model_participation,
    summarize_platform_limitations,
    summarize_report_and_learning_placement,
    summarize_subagent_binding,
    summarize_subagents,
    summarize_tool_discovery_usage,
    summarize_tool_failures,
    sections,
):
    findings_section = next(
        (
            section
            for section in sections
            if section.section_id == "vulnerability_findings"
        ),
        None,
    )
    finding_counts = _finding_level_counts(findings_section)
    confirmed_rows = finding_counts["confirmed_finding_count"]
    candidate_rows = finding_counts["candidate_finding_count"]
    observation_rows = finding_counts["observation_row_count"]
    unrated_rows = finding_counts["unrated_row_count"]
    metrics["deduped_category_count"] = finding_counts["deduped_category_count"]
    metrics["verified_finding_count"] = finding_counts["verified_finding_count"]
    metrics["downgraded_finding_count"] = finding_counts["downgraded_finding_count"]
    metrics["adjudicated_finding_row_count"] = finding_counts[
        "adjudicated_finding_row_count"
    ]
    metrics["finding_confirmation_ratio"] = finding_counts["finding_confirmation_ratio"]
    canonical_claim_count = len(canonical_verdicts_for_report)
    canonical_accepted_claim_count = sum(
        (
            1
            for row in canonical_verdicts_for_report
            if str(row.get("status") or "").lower() == "accepted"
        )
    )
    canonical_finding_count = len(host_validation_findings)
    metrics["judgement_ledger_claim_count"] = canonical_claim_count
    metrics["workspace_evidence_judgement_count"] = 0
    metrics["judgement_ledger_accepted_claim_count"] = canonical_accepted_claim_count
    metrics["judgement_ledger_finding_claim_count"] = canonical_finding_count
    metrics["judgement_ledger_accepted_finding_claim_count"] = canonical_finding_count
    metrics["judgement_ledger_finding_class_unstated_count"] = 0
    metrics["judgement_ledger_registration_claim_count"] = 0
    metrics["judgement_ledger_registered_unjudged_claim_count"] = 0
    metrics["judgement_ledger_missing_reasons"] = ""
    metrics["judgement_ledger_accepted_finding_dropped_count"] = 0
    metrics["judgement_ledger_accepted_finding_dropped_reasons"] = ""
    metrics["legacy_depth_inference_count"] = sum(
        (
            1
            for row in host_validation_findings
            if not str(row.get("ledger_status") or "")
        )
    )
    from .app_helpers import _canonical_graph_key

    _asset_keys = [
        str(_canonical_graph_key(asset.asset_type.value, asset.value) or "")
        for asset in assets
    ]
    if assessment is not None:
        from .app_helpers import _web_service_label

        _asset_keys.extend(
            (
                str(
                    _canonical_graph_key(
                        "web_service",
                        _web_service_label(observation.model_dump(mode="json")),
                    )
                    or ""
                )
                for observation in assessment.web_surface.service_observations
            )
        )
    metrics["asset_graph_node_key_count"] = len(_asset_keys)
    metrics["asset_graph_nodes_without_canonical_key"] = sum(
        (1 for key in _asset_keys if not key)
    )
    _distinct_keys = {key for key in _asset_keys if key}
    metrics["asset_graph_distinct_key_count"] = len(_distinct_keys)
    metrics["asset_graph_key_alias_row_count"] = sum(
        (1 for key in _asset_keys if key)
    ) - len(_distinct_keys)
    metrics["ledger_kind_upgraded_by_row_class_count"] = sum(
        (
            1
            for row in host_validation_findings
            if str(row.get("ledger_status") or "") == LEDGER_STATUS_ACCEPTED
            and str(row.get("ledger_claim_kind") or "") != LEDGER_KIND_FINDING
            and _row_is_class_anchored(row)
        )
    )
    metrics["endpoint_discovered_count"] = endpoint_coverage["discovered_count"]
    metrics["endpoint_probed_count"] = endpoint_coverage["probed_count"]
    metrics["endpoint_surface_reviewed_count"] = endpoint_coverage[
        "surface_reviewed_count"
    ]
    metrics["endpoint_resolved_count"] = endpoint_coverage["resolved_count"]
    metrics["endpoint_unprobed_count"] = endpoint_coverage["unprobed_count"]
    metrics["endpoint_unresolved_count"] = endpoint_coverage["unresolved_count"]
    metrics["input_discovered_count"] = _input_coverage["discovered_count"]
    metrics["input_tested_count"] = _input_coverage["tested_count"]
    metrics["input_untested_count"] = _input_coverage["untested_count"]
    metrics["input_context_only_count"] = _input_coverage["context_only_input_count"]
    metrics["class_coverage_class_count"] = _class_coverage["class_count"]
    metrics["class_coverage_unit_count"] = _class_coverage["unit_count"]
    metrics["class_context_only_input_count"] = _class_coverage[
        "context_only_input_count"
    ]
    metrics["class_coverage_without_any_claim"] = _class_coverage[
        "classes_without_any_claim"
    ]
    metrics["class_coverage_with_accepted_claim"] = _class_coverage[
        "classes_with_accepted_claim"
    ]
    metrics["auth_required_surface_uncovered"] = (
        1 if _auth_state["auth_required_uncovered"] else 0
    )
    metrics["auth_login_surface_count"] = _auth_state["login_surface_count"]
    metrics["auth_attempt_count"] = _auth_state["auth_attempts"]
    metrics["auth_session_established_count"] = _auth_state["auth_sessions_established"]
    metrics["auth_session_unavailable_reason"] = _auth_state["auth_unavailable_reason"]
    metrics["auth_initial_unavailable_reason"] = _auth_state[
        "auth_initial_unavailable_reason"
    ]
    snapshot_hypotheses = (
        canonical_host_snapshot.get("mechanism_hypotheses")
        if isinstance(canonical_host_snapshot, Mapping)
        else ()
    ) or ()
    _hypothesis_summary = _canonical_hypothesis_metrics(snapshot_hypotheses)
    for _key, _value in _hypothesis_summary.items():
        metrics[_key] = _value
    _skill_usage = build_skill_usage(events)
    metrics["skill_searched_count"] = _skill_usage["searched_count"]
    metrics["skill_loaded_count"] = _skill_usage["loaded_count"]
    metrics["skill_tool_call_count"] = _skill_usage["skill_tool_call_count"]
    metrics["skill_usage_reason"] = _skill_usage["reason"]
    metrics["skill_names_loaded"] = ", ".join(_skill_usage["loaded"][:10])
    metrics["skill_body_tokens_loaded"] = _skill_usage["skill_body_tokens_loaded"]
    metrics["skill_miss_count"] = _skill_usage["skill_miss_count"]
    metrics["skill_miss_queries"] = ", ".join(_skill_usage["skill_miss_queries"][:5])
    metrics["skill_miss_with_closest_count"] = len(_skill_usage["skill_miss_closest"])
    metrics["skill_result_unreadable_count"] = _skill_usage[
        "skill_result_unreadable_count"
    ]
    _knowledge_usage = build_knowledge_usage(events)
    metrics["knowledge_tool_call_count"] = _knowledge_usage["knowledge_tool_call_count"]
    metrics["knowledge_query_count"] = _knowledge_usage["query_count"]
    metrics["knowledge_matched_count"] = _knowledge_usage["matched_count"]
    metrics["knowledge_miss_count"] = _knowledge_usage["miss_count"]
    metrics["knowledge_usage_reason"] = _knowledge_usage["reason"]
    metrics["knowledge_miss_queries"] = ", ".join(_knowledge_usage["misses"][:5])
    _attribution = summarize_capability_attribution(events)
    metrics["skills_loaded_and_used_ratio"] = _attribution[
        "skills_loaded_and_used_ratio"
    ]
    metrics["knowledge_retrieved_and_used_ratio"] = _attribution[
        "knowledge_retrieved_and_used_ratio"
    ]
    metrics["claims_citing_skill_source_count"] = _attribution[
        "claims_citing_skill_source_count"
    ]
    metrics["claims_citing_knowledge_source_count"] = _attribution[
        "claims_citing_knowledge_source_count"
    ]
    metrics["claims_citing_experience_source_count"] = _attribution[
        "claims_citing_experience_source_count"
    ]
    metrics["capability_attribution_gap"] = _attribution["capability_attribution_gap"]
    metrics["model_authored_unit_count"] = _applicability["model_authored_unit_count"]
    metrics["model_authored_unit_ratio"] = _applicability["model_authored_unit_ratio"]
    metrics["narrowed_with_reason_ratio"] = _applicability["narrowed_with_reason_ratio"]
    metrics["zero_model_units_run"] = _applicability["zero_model_units_run"]
    metrics["applicability_unreviewed_unit_count"] = _applicability[
        "unreviewed_unit_count"
    ]
    metrics["skill_contract_turn_count"] = _ledger_summary_for_coverage.get(
        "skill_contract_turn_count", 0
    )
    metrics["recommended_with_basis_ratio"] = _ledger_summary_for_coverage.get(
        "recommended_with_basis_ratio", 1.0
    )
    metrics["rejected_with_reason_ratio"] = _ledger_summary_for_coverage.get(
        "rejected_with_reason_ratio", 1.0
    )
    metrics["zero_skill_contract_turns"] = _ledger_summary_for_coverage.get(
        "zero_skill_contract_turns", True
    )
    metrics["claim_source_entry_count"] = _ledger_summary_for_coverage.get(
        "claim_source_entry_count", 0
    )
    metrics["claims_with_source_count"] = _ledger_summary_for_coverage.get(
        "claims_with_source_count", 0
    )
    metrics["claims_without_source_reason"] = _ledger_summary_for_coverage.get(
        "claims_without_source_reason", 0
    )
    metrics["source_kind_counts"] = json.dumps(
        _ledger_summary_for_coverage.get("source_kind_counts", {}),
        ensure_ascii=False,
        sort_keys=True,
    )
    _subagent_decisions = (
        []
        if canonical_host_authority
        else [
            record.subagent_usage
            for record in ledger_for_events_cached(
                engagement.engagement_id, events
            ).records.values()
            if record.record_type == "subagent_usage" and record.subagent_usage
        ]
    )
    _subagents = summarize_subagents(collect_subagents(events), _subagent_decisions)
    metrics["subagent_spawned_count"] = _subagents["subagent_spawned_count"]
    metrics["subagent_executed_count"] = _subagents["subagent_executed_count"]
    metrics["subagent_never_executed_count"] = _subagents[
        "subagent_never_executed_count"
    ]
    metrics["subagent_results_reported_count"] = _subagents[
        "subagent_results_reported_count"
    ]
    metrics["unconsumed_subagent_result_count"] = _subagents[
        "unconsumed_subagent_result_count"
    ]
    _participation = summarize_model_participation(events)
    metrics["model_route_decision_count"] = _participation["model_route_decision_count"]
    metrics["model_route_decision_points"] = json.dumps(
        _participation["model_route_decision_points"],
        ensure_ascii=False,
        sort_keys=True,
    )
    metrics["model_proposal_present_count"] = _participation[
        "model_proposal_present_count"
    ]
    metrics["model_proposal_absent_count"] = _participation[
        "model_proposal_absent_count"
    ]
    metrics["model_proposal_illegal_count"] = _participation[
        "model_proposal_illegal_count"
    ]
    metrics["model_proposal_recovered_count"] = _participation[
        "model_proposal_recovered_count"
    ]
    _host_runtime_health = summarize_host_runtime_health(events)
    metrics["host_decision_mix"] = json.dumps(
        _host_runtime_health["host_decision_mix"], ensure_ascii=False, sort_keys=True
    )
    metrics["host_decision_author_mix"] = json.dumps(
        _host_runtime_health["host_decision_author_mix"],
        ensure_ascii=False,
        sort_keys=True,
    )
    metrics["host_contract_failure_by_signature"] = json.dumps(
        _host_runtime_health["host_contract_failure_by_signature"],
        ensure_ascii=False,
        sort_keys=True,
    )
    metrics["host_contract_repair_attempt_count"] = _host_runtime_health[
        "host_contract_repair_attempt_count"
    ]
    metrics["host_prompt_observation_count"] = _host_runtime_health[
        "host_prompt_observation_count"
    ]
    metrics["host_prompt_chars_median"] = _host_runtime_health[
        "host_prompt_chars_median"
    ]
    metrics["host_prompt_chars_max"] = _host_runtime_health["host_prompt_chars_max"]
    metrics["host_tool_schema_chars_median"] = _host_runtime_health[
        "host_tool_schema_chars_median"
    ]
    metrics["host_tool_schema_chars_max"] = _host_runtime_health[
        "host_tool_schema_chars_max"
    ]
    metrics["host_provider_tool_count_median"] = _host_runtime_health[
        "host_provider_tool_count_median"
    ]
    metrics["host_provider_tool_count_max"] = _host_runtime_health[
        "host_provider_tool_count_max"
    ]
    metrics["host_tool_choice_counts"] = json.dumps(
        _host_runtime_health["host_tool_choice_counts"],
        ensure_ascii=False,
        sort_keys=True,
    )
    metrics["host_loaded_skills"] = ", ".join(
        _host_runtime_health["host_loaded_skills"]
    )
    metrics["host_loaded_skill_count"] = _host_runtime_health["host_loaded_skill_count"]
    metrics["host_source_tools_used"] = ", ".join(
        _host_runtime_health["host_source_tools_used"]
    )
    metrics["host_source_usage_row_count"] = _host_runtime_health[
        "host_source_usage_row_count"
    ]
    metrics["host_source_citation_count"] = _host_runtime_health[
        "host_source_citation_count"
    ]
    metrics["host_skill_citation_count"] = _host_runtime_health[
        "host_skill_citation_count"
    ]
    metrics["host_capability_attribution_gap"] = _host_runtime_health[
        "host_capability_attribution_gap"
    ]
    metrics["host_model_usage_by_role"] = json.dumps(
        _host_runtime_health["host_model_usage_by_role"],
        ensure_ascii=False,
        sort_keys=True,
    )
    _agent_usage = _host_runtime_health["host_agent_model_usage"]
    metrics["host_agent_model_call_count"] = _agent_usage["calls"]
    metrics["host_agent_prompt_tokens"] = _agent_usage["prompt_tokens"]
    metrics["host_agent_cached_prompt_tokens"] = _agent_usage["cached_prompt_tokens"]
    metrics["host_agent_uncached_prompt_tokens"] = _agent_usage[
        "uncached_prompt_tokens"
    ]
    metrics["host_agent_cache_hit_ratio"] = _agent_usage["cache_hit_ratio"]
    _judge_usage = _host_runtime_health["evidence_judge_model_usage"]
    metrics["evidence_judge_model_call_count"] = int(_judge_usage.get("calls") or 0)
    metrics["evidence_judge_prompt_tokens"] = int(
        _judge_usage.get("prompt_tokens") or 0
    )
    metrics["evidence_judge_cached_prompt_tokens"] = int(
        _judge_usage.get("cached_prompt_tokens") or 0
    )
    metrics["evidence_judge_uncached_prompt_tokens"] = int(
        _judge_usage.get("uncached_prompt_tokens") or 0
    )
    metrics["evidence_judge_cache_hit_ratio"] = float(
        _judge_usage.get("cache_hit_ratio") or 0.0
    )
    _limitations = summarize_platform_limitations(events)
    metrics["platform_limitation_total"] = _limitations["platform_limitation_total"]
    metrics["platform_limitation_counts"] = json.dumps(
        _limitations["platform_limitation_counts"], ensure_ascii=False, sort_keys=True
    )
    _tool_failures = summarize_tool_failures(events)
    metrics["tool_failure_count"] = _tool_failures["tool_failure_count"]
    metrics["tool_failure_repaired_count"] = _tool_failures[
        "tool_failure_repaired_count"
    ]
    metrics["tool_failure_repeated_count"] = _tool_failures[
        "tool_failure_repeated_count"
    ]
    metrics["tool_failure_no_retry_count"] = _tool_failures[
        "tool_failure_no_retry_count"
    ]
    metrics["tool_failure_repaired_ratio"] = _tool_failures[
        "tool_failure_repaired_ratio"
    ]
    metrics["tool_failure_by_class"] = json.dumps(
        _tool_failures["tool_failure_by_class"], ensure_ascii=False, sort_keys=True
    )
    metrics["tool_failure_class_mismatch_count"] = _tool_failures[
        "tool_failure_class_mismatch_count"
    ]
    metrics["capability_gap_without_search_count"] = _tool_failures[
        "capability_gap_without_search_count"
    ]
    _discovery = summarize_tool_discovery_usage(events)
    metrics["tool_discovery_search_count"] = _discovery["tool_discovery_search_count"]
    metrics["tool_discovery_surfaced_distinct_count"] = _discovery[
        "tool_discovery_surfaced_distinct_count"
    ]
    metrics["tools_used_from_search_count"] = _discovery["tools_used_from_search_count"]
    metrics["tools_used_from_search_distinct_count"] = _discovery[
        "tools_used_from_search_distinct_count"
    ]
    metrics["tools_used_from_search"] = ", ".join(
        _discovery["tools_used_from_search"][:12]
    )
    metrics["tools_used_from_search_ratio"] = _discovery["tools_used_from_search_ratio"]
    metrics["tool_discovery_conversion_ratio"] = _discovery[
        "tool_discovery_conversion_ratio"
    ]
    metrics["tool_discovery_search_yield_ratio"] = _discovery[
        "tool_discovery_search_yield_ratio"
    ]
    metrics["tool_discovery_unreadable_result_count"] = _discovery[
        "tool_discovery_unreadable_result_count"
    ]
    _intel = summarize_intel_obligations(events)
    metrics["intel_lookup_count"] = _intel["intel_lookup_count"]
    metrics["intel_lookup_with_candidates_count"] = _intel[
        "intel_lookup_with_candidates_count"
    ]
    metrics["intel_obligation_count"] = _intel["intel_obligation_count"]
    metrics["intel_lookup_without_class_request"] = ", ".join(
        _intel["intel_lookup_without_class_request"][:5]
    )
    metrics["intel_lookup_without_target"] = ", ".join(
        _intel["intel_lookup_without_target"][:5]
    )
    _growth = summarize_context_growth(events)
    metrics["context_model_call_count"] = _growth["context_model_call_count"]
    metrics["context_prompt_tokens_first"] = _growth["context_prompt_tokens_first"]
    metrics["context_prompt_tokens_last"] = _growth["context_prompt_tokens_last"]
    metrics["context_prompt_tokens_median"] = _growth["context_prompt_tokens_median"]
    metrics["context_last_over_first"] = _growth["context_last_over_first"]
    _placement = summarize_report_and_learning_placement(events)
    metrics["report_draft_created_count"] = _placement["report_draft_created_count"]
    metrics["report_document_count"] = _placement["report_document_count"]
    metrics["report_max_revision"] = _placement["report_max_revision"]
    metrics["skill_draft_created_count"] = _placement["skill_draft_created_count"]
    metrics["learning_candidate_entry_count"] = _placement[
        "learning_candidate_entry_count"
    ]
    _subagents = summarize_subagent_binding(events)
    metrics["subagent_obligation_bound_count"] = _subagents[
        "subagent_obligation_bound_count"
    ]
    metrics["subagent_obligation_unbound_count"] = _subagents[
        "subagent_obligation_unbound_count"
    ]
    metrics["subagent_obligation_terminal_count"] = _subagents[
        "subagent_obligation_terminal_count"
    ]
    metrics["subagent_claim_blind_spot_count"] = _subagents[
        "subagent_claim_blind_spot_count"
    ]
    metrics["subagent_never_claimed_count"] = _subagents["subagent_never_claimed_count"]
    metrics["subagent_binding_readable"] = _subagents["subagent_binding_readable"]
    _reads = summarize_artifact_reads(events)
    metrics["artifact_read_count"] = _reads["artifact_read_count"]
    metrics["artifact_read_resolved_count"] = _reads["artifact_read_resolved_count"]
    metrics["artifact_read_unresolved_count"] = _reads["artifact_read_unresolved_count"]
    metrics["artifact_read_resolvable_ratio"] = _reads["artifact_read_resolvable_ratio"]
    metrics["artifact_read_by_form"] = json.dumps(
        _reads["artifact_read_by_form"], ensure_ascii=False, sort_keys=True
    )
    metrics["artifact_read_failure_reasons"] = json.dumps(
        _reads["artifact_read_failure_reasons"], ensure_ascii=False, sort_keys=True
    )
    _dialect = summarize_dialect(events)
    metrics["dialect_rows_seen"] = _dialect["dialect_rows_seen"]
    metrics["dialect_rows_illegal"] = _dialect["dialect_rows_illegal"]
    metrics["dialect_normalization_rate"] = json.dumps(
        _dialect["dialect_normalization_rate"], ensure_ascii=False, sort_keys=True
    )
    metrics.update(_consistency)
    return (
        findings_section,
        confirmed_rows,
        candidate_rows,
        observation_rows,
        unrated_rows,
    )


def _build_report_stage_state(
    *,
    _auth_state,
    _class_coverage,
    _consistency,
    _host_coverage_readings,
    _input_coverage,
    _ledger_summary_for_coverage,
    agent_actions,
    assessment,
    assets,
    candidate_findings,
    canonical_host_authority,
    canonical_host_snapshot,
    canonical_report_verdicts,
    child_mission_reports,
    dispatch_decisions,
    endpoint_coverage,
    engagement,
    events,
    flow,
    host_evidence_syncs,
    host_runs,
    host_syncs_by_run,
    host_validation_findings,
    report_kind,
    report_level,
    response_language,
):
    canonical_verdicts_for_report: tuple[Mapping[str, Any], ...] = (
        tuple(
            (
                row
                for row in canonical_host_snapshot.get("verdicts") or ()
                if isinstance(row, Mapping)
            )
        )
        if canonical_host_authority and isinstance(canonical_host_snapshot, Mapping)
        else tuple(canonical_report_verdicts)
    )
    stage_reports_section = (
        _stage_reports_section(
            child_mission_reports, response_language=response_language
        )
        if report_level == "project" and child_mission_reports
        else None
    )
    if report_kind == "audit":
        sections = _localize_sections(
            (
                _process_timeline_section(events, response_language=response_language),
                _process_stats_section(events, response_language=response_language),
                *(
                    (
                        _execution_integrity_section(
                            host_runs,
                            host_validation_findings=host_validation_findings,
                            events=events,
                            response_language=response_language,
                        ),
                    )
                    if host_runs
                    else ()
                ),
                _host_run_section(
                    host_runs, events=events, host_syncs_by_run=host_syncs_by_run
                ),
                _host_tool_runtime_section(host_runs, events=events),
                _host_evidence_section(host_evidence_syncs),
                _agent_action_section(agent_actions),
                _runtime_dispatch_decision_section(dispatch_decisions),
                _audit_section(events),
            ),
            response_language=response_language,
        )
    else:
        sections = _localize_sections(
            (
                _summary_section(
                    candidate_findings,
                    host_validation_findings,
                    events,
                    host_runs=host_runs,
                ),
                *(
                    (
                        _execution_integrity_section(
                            host_runs,
                            host_validation_findings=host_validation_findings,
                            events=events,
                            response_language=response_language,
                        ),
                    )
                    if host_runs
                    else ()
                ),
                *(
                    (stage_reports_section,)
                    if stage_reports_section is not None
                    else ()
                ),
                _scope_section(
                    engagement.scope_snapshot,
                    scope_note=_scope_note_for(report_level, response_language),
                    response_language=response_language,
                ),
                _asset_section(assets),
                _web_surface_section(assessment),
                _endpoint_coverage_section(
                    endpoint_coverage, response_language=response_language
                ),
                _coverage_gap_section(
                    input_coverage=_input_coverage,
                    class_coverage=_class_coverage,
                    auth_state=_auth_state,
                    ledger_summary=_ledger_summary_for_coverage,
                    canonical_coverage={
                        "input_point_count": _host_coverage_readings.get(
                            "domain_input_point_count", 0
                        ),
                        "endpoint_discovered_count": _host_coverage_readings.get(
                            "domain_endpoint_discovered_count", 0
                        ),
                        "endpoint_visited_count": _host_coverage_readings.get(
                            "domain_endpoint_visited_count", 0
                        ),
                    },
                    canonical_coverage_debt=tuple(
                        _host_coverage_readings.get("domain_coverage_debt") or ()
                    ),
                    response_language=response_language,
                ),
                _verification_consistency_section(
                    _consistency, response_language=response_language
                ),
                _vulnerability_findings_section(
                    candidate_findings,
                    host_validation_findings,
                    response_language=response_language,
                    auth_gated_paths=_auth_gated_url_paths(assessment, events),
                    experiments=_executed_experiment_index(events),
                ),
                _judgement_section(
                    engagement.scope_snapshot,
                    events,
                    canonical_verdicts=canonical_verdicts_for_report,
                ),
                _runtime_dispatch_decision_section(dispatch_decisions),
                _remediation_section(
                    assessment, flow, response_language=response_language
                ),
            ),
            response_language=response_language,
        )
    if host_runs:
        latest_host_run = max(
            host_runs,
            key=lambda row: (
                str(getattr(row, "completed_at", "") or ""),
                str(getattr(row, "updated_at", "") or ""),
                str(getattr(row, "run_id", "") or ""),
            ),
        )
        run_status = (
            str(
                getattr(
                    getattr(latest_host_run, "status", ""),
                    "value",
                    getattr(latest_host_run, "status", ""),
                )
                or ""
            )
            .strip()
            .lower()
        )
        terminal_status = {
            "succeeded": "finished",
            "completed": "finished",
            "budget_exhausted": "budget_exhausted",
            "failed": "failed",
            "cancelled": "cancelled",
            "canceled": "cancelled",
        }.get(run_status)
        if terminal_status:
            prior_terminal_status = str(
                _host_coverage_readings.get("host_target_terminal_status") or ""
            )
            if not (
                terminal_status == "failed"
                and prior_terminal_status == "contract_repair_exhausted"
            ):
                _host_coverage_readings["host_target_terminal_status"] = terminal_status
    return canonical_verdicts_for_report, sections
