from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping, Sequence


#: All class knowledge (vocabulary, aliases, de-duplication families) comes from
#: one module; the report must not keep its own copy of any of it.
from .report_builder import (
    _BENCHMARK_VERDICT_LABELS as _BENCHMARK_VERDICT_LABELS,
    _CAPABILITY_USAGE_EVENT_KEYS as _CAPABILITY_USAGE_EVENT_KEYS,
    _agent_action_section as _agent_action_section,
    _agent_action_status_count as _agent_action_status_count,
    _audit_section as _audit_section,
    _benchmark_configuration_items as _benchmark_configuration_items,
    _benchmark_oracle_contract_rows as _benchmark_oracle_contract_rows,
    _benchmark_verdict_label as _benchmark_verdict_label,
    _canonical_domain_finding_rows as _canonical_domain_finding_rows,
    _canonical_hypothesis_metrics as _canonical_hypothesis_metrics,
    _canonical_report_coverage as _canonical_report_coverage,
    _capability_usage_summary as _capability_usage_summary,
    _collect_contract_defaults as _collect_contract_defaults,
    _count_payload_items as _count_payload_items,
    _dedupe_strings as _dedupe_strings,
    _execution_event_payload as _execution_event_payload,
    _execution_integrity_section as _execution_integrity_section,
    _finding_priority as _finding_priority,
    _host_evidence_section as _host_evidence_section,
    _host_run_llm_summary as _host_run_llm_summary,
    _host_run_section as _host_run_section,
    _host_run_target as _host_run_target,
    _host_tool_runtime_manifest_summary as _host_tool_runtime_manifest_summary,
    _host_tool_runtime_section as _host_tool_runtime_section,
    _int_value as _int_value,
    _judgement_section as _judgement_section,
    _latest_host_completion_payload as _latest_host_completion_payload,
    _latest_host_report_projection as _latest_host_report_projection,
    _latest_sync_time as _latest_sync_time,
    _localized_workflow_action as _localized_workflow_action,
    _normalize_runtime_dispatch_decision as _normalize_runtime_dispatch_decision,
    _obligation_report_coverage as _obligation_report_coverage,
    _operator_intake_context_defaults as _operator_intake_context_defaults,
    _recorded_input_points as _recorded_input_points,
    _remediation_section as _remediation_section,
    _route_label as _route_label,
    _runtime_dispatch_decision_section as _runtime_dispatch_decision_section,
    _runtime_dispatch_decisions as _runtime_dispatch_decisions,
    _sha256_json as _sha256_json,
    _stable_conformance_payload as _stable_conformance_payload,
    _stable_readiness_payload as _stable_readiness_payload,
    _string_list as _string_list,
    _syncs_by_run as _syncs_by_run,
    _task_cue_summary as _task_cue_summary,
    _writer_coverage_readings as _writer_coverage_readings,
    build_engagement_report as build_engagement_report,
    evidence_number_map_for as evidence_number_map_for,
    report_ledger_consistency as report_ledger_consistency,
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
from .report_authorship import (
    summarize_report_field_authorship as summarize_report_field_authorship,
)
from .judgement_ledger import (
    ledger_for_events_cached as ledger_for_events_cached,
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
    MAX_REPORT_ITEMS as MAX_REPORT_ITEMS,
    REPORT_SCHEMA_VERSION as REPORT_SCHEMA_VERSION,
    EngagementReportResponse,
    ReportSection as ReportSection,
    readable_report_payload as readable_report_payload,
)
from .store import WebAssessmentRecord as WebAssessmentRecord


def _model_report_fields(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    allowed = (
        "title",
        "description",
        "cwe",
        "risk_level",
        "cvss",
        "impact",
        "poc",
        "repro",
        "remediation",
        "target",
        "method",
        "param",
        "parameter",
    )
    fields = {
        key: value.get(key)
        for key in allowed
        if value.get(key) not in (None, "", [], {})
    }
    if "param" not in fields and "parameter" in fields:
        fields["param"] = fields["parameter"]
    return fields


def _host_obligation_report_fields(
    events: Sequence[Any],
) -> dict[str, dict[str, Any]]:
    """Index model-authored report fields by obligation and hypothesis identity."""

    _payload, obligations = _latest_host_obligation_rows(events)
    indexed: dict[str, dict[str, Any]] = {}
    for row in obligations:
        fields = _model_report_fields(row.get("report_fields"))
        # The accepted obligation itself carries the target-bound identity the
        # Host model used. ``report_fields`` historically did not repeat those
        # columns, which made verified findings render with an empty method and
        # parameter even though the obligation row had both. Keep identity
        # separate from authored prose and fill it from the producer's row.
        for key in ("target", "method", "param", "category"):
            value = row.get(key)
            if key == "param" and not str(value or "").strip():
                value = row.get("parameter")
            if str(value or "").strip():
                fields.setdefault(key, value)
        if not fields:
            continue
        for identity in (
            str(row.get("id") or "").strip(),
            str(row.get("source_hypothesis_id") or "").strip(),
        ):
            if identity:
                indexed[identity] = fields
    return indexed


def build_report_writer_context(
    engagement_id: str,
    events: Sequence[Any],
) -> dict[str, Any]:
    """One canonical fact bundle for the report writer.

    Host security facts come from the frozen report snapshot/domain ledger.
    Stage-1 completion comes from the five-role obligation ledger.  The old
    WorkspaceState/channel projection is deliberately not mixed back in.
    """

    event_rows = tuple(
        event.model_dump(mode="json") if hasattr(event, "model_dump") else dict(event)
        for event in events
    )
    readings = _writer_coverage_readings(ledger=None, events=event_rows)
    from .obligation_runtime import close_state, obligation_ledger_from_events

    closing = close_state(obligation_ledger_from_events(event_rows))
    snapshot = readings.get("host_report_snapshot")
    return {
        "schema_version": "netsec.report_writer_context/1",
        "engagement_id": engagement_id,
        "host_report_snapshot": dict(snapshot) if isinstance(snapshot, Mapping) else {},
        "domain_ledger": dict(snapshot.get("counts") or {})
        if isinstance(snapshot, Mapping)
        else {},
        "domain_findings": list(readings.get("domain_findings") or ()),
        "domain_verdicts": list(readings.get("domain_verdicts") or ()),
        "coverage_debt": list(readings.get("domain_coverage_debt") or ()),
        "obligation_close": closing,
    }


def apply_report_narrative(
    report: EngagementReportResponse, narrative: str
) -> EngagementReportResponse:
    """Return a copy of the report with the narrative set and markdown re-rendered."""

    updated = report.model_copy(
        update={"narrative": normalize_narrative_headings(narrative)}
    )
    markdown = _markdown_report(updated)
    return updated.model_copy(
        update={
            "markdown": markdown,
            "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
        }
    )


# Row fields the writer model owns.  Everything else on the row -- the
#: finding id, status, evidence ids, artifact uris, provenance -- is what the
#: platform proved, and stays exactly as it was.
_MODEL_ROW_FIELDS: tuple[tuple[str, str], ...] = (
    ("title", "title"),
    ("class", "category_label"),
    ("cwe", "cwe"),
    ("description", "description"),
    ("reproduction", "repro"),
)


def apply_report_finding_texts(
    report: EngagementReportResponse,
    finding_texts: Mapping[str, Mapping[str, str]] | None,
) -> tuple[EngagementReportResponse, dict[str, int]]:
    """Merge model-written finding text into the rendered rows.

    The model owns the prose: title, displayed class, CWE, severity, description
    and reproduction come from it.  The platform keeps the fallback for anything
    the model did not write, and keeps every machine-owned field untouched, so a
    model sentence can never change what the row *is* (its id, status, evidence).
    """

    texts = {
        str(key): dict(value) for key, value in (finding_texts or {}).items() if value
    }
    applied = {"applied": 0, "unknown": 0, "conflicts": 0}
    if not texts:
        return report, applied
    sections: list[Any] = []
    for section in report.sections:
        if section.section_id != "vulnerability_findings":
            sections.append(section)
            continue
        rows: list[Any] = []
        for item in section.items:
            row = dict(item) if isinstance(item, Mapping) else item
            finding_id = (
                str(row.get("finding_id") or "") if isinstance(row, dict) else ""
            )
            entry = texts.get(finding_id)
            if not entry or not isinstance(row, dict):
                rows.append(row)
                continue
            for source_key, row_key in _MODEL_ROW_FIELDS:
                value = str(entry.get(source_key) or "").strip()
                if value:
                    row[row_key] = value
            severity = str(entry.get("severity") or "").strip().lower()
            if severity in {"critical", "high", "medium", "low", "info"}:
                if severity != str(row.get("risk_level") or "").strip().lower():
                    applied["conflicts"] += 1
                row["risk_level"] = severity
                row["risk_label"] = (
                    _zh_risk_label(severity) if row.get("risk_label") else severity
                )
                row["risk_basis"] = "model"
            row["text_source"] = "model"
            rows.append(row)
            applied["applied"] += 1
        sections.append(section.model_copy(update={"items": tuple(rows)}))
    # model_copy does not revalidate. Keep tuple-backed collection fields so
    # later JSON serialization does not emit Pydantic serializer warnings or
    # leave the in-memory report in a shape the schema does not describe.
    updated = report.model_copy(update={"sections": tuple(sections)})
    if not applied["applied"]:
        return report, applied
    if not str(getattr(report, "markdown", "") or "").strip():
        # Nothing to keep in sync (a caller that has not rendered yet); the row
        # fields are still merged.
        return updated, applied
    markdown = _markdown_report(updated)
    return (
        updated.model_copy(
            update={
                "markdown": markdown,
                "markdown_sha256": hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
            }
        ),
        applied,
    )


#: The scope block's own *values*, in words.  The header map fixed the table's headers (C.70);
#: the values still printed the platform's tokens -- `risk_mode: open_mode` and
#: `quotas: passive_candidates=10000, dns_verification=500…` reached the reader in **both**
#: languages (measured 2026-09-19).  One map, two readers: the report renderer below and the
#: dossier shaper in ``app.py`` (``_readable_scope``), which used to keep a Chinese-only copy.


#: Scanner/template titles that describe an observation, not a proven
# vulnerability.  Measured on the r8 acceptance run: 12 of the 26 finding rows
#: were rows like "Cookies without HttpOnly attribute - Detect",
#: "Wappalyzer Technology Detection" or "Web server disclosure: Apache/2.4.25"
#: that carried evidence but no verdict at all, so they sat in the findings
#: section as "unrated" and made the report look like it had 17 unresolved
#: findings.  They are observations; the deterministic rule below says so
#: explicitly instead of leaving the bucket empty.


#: How many per-class coverage rows the report lists before summarising.


#: The experiment the proof loop actually ran, recorded with its plan and its answer.


_CATEGORY_FAMILIES: dict[str, frozenset[str]] = {
    "auth": frozenset(
        {
            "auth",
            "default_credential",
            "default_credentials",
            "brute_force",
            "credential",
        }
    ),
    "default_credential": frozenset(
        {
            "auth",
            "default_credential",
            "default_credentials",
            "brute_force",
            "credential",
        }
    ),
    "default_credentials": frozenset(
        {
            "auth",
            "default_credential",
            "default_credentials",
            "brute_force",
            "credential",
        }
    ),
    "brute_force": frozenset(
        {"auth", "brute_force", "default_credential", "default_credentials"}
    ),
    "sqli": frozenset({"sqli"}),
    "xss": frozenset({"xss"}),
    "command_injection": frozenset({"command_injection", "rce"}),
    "path_traversal": frozenset({"path_traversal", "lfi", "file_inclusion"}),
    "csrf": frozenset({"csrf"}),
    "file_upload": frozenset({"file_upload", "upload"}),
    "csp": frozenset({"csp"}),
    "open_redirect": frozenset({"open_redirect"}),
    "weak_session": frozenset({"weak_session"}),
    "captcha": frozenset({"captcha"}),
    "autoindex": frozenset(
        {"autoindex", "info_disclosure", "security_misconfiguration"}
    ),
    "info_disclosure": frozenset(
        {
            "info_disclosure",
            "config_backup",
            "autoindex",
            "phpinfo",
            "source_docs",
            "security_misconfiguration",
        }
    ),
    "security_misconfiguration": frozenset(
        {
            "security_misconfiguration",
            "missing_headers",
            "autoindex",
            "setup",
            "setup_unauth",
            "info_disclosure",
        }
    ),
    "access_control": frozenset(
        {"access_control", "setup", "setup_unauth", "security_misconfiguration"}
    ),
}


def _clean_host_validation_summary(raw: str) -> str:
    """Strip node-metadata JSON (thought_summary) from Host validation rows.

    Some tool-loop turns carry the coordinator's reasoning JSON as summary;
    using it verbatim polluted the report with titles like
    '{"thought_summary":"Command primitive verification node..."}'.
    The JSON is often truncated by the runner's bounded summary, so the
    cleanup must also handle malformed JSON and Python-repr dictionaries.
    """
    text = str(raw or "").strip()
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                text = str(
                    parsed.get("thought_summary") or parsed.get("summary") or ""
                ).strip()
        except Exception:
            extracted = _extract_thought_summary_from_broken_json(text)
            if extracted:
                text = extracted
    # Strip a trailing embedded JSON fragment (e.g. ' {"thought_summary": "..."'),
    # which some coordinator summaries append after the prose.
    for marker in (' {"thought_summary"', '\n{"thought_summary"', '{"thought_summary"'):
        cut = text.find(marker)
        if cut > 0:
            text = text[:cut].rstrip()
            break
    return _compact_text(text, 600)


def _extract_thought_summary_from_broken_json(text: str) -> str:
    """Recover thought_summary from truncated JSON or Python-repr dicts.

    The runner stores the model's JSON payload under a bounded summary field;
    deepseek-v4-flash can exceed the cap, which cuts the JSON before the
    closing brace and makes json.loads fail.  A regex over the first
    thought_summary value is still safe because the value itself is escaped.
    """
    for pattern in (
        re.compile(r'"thought_summary"\s*:\s*"((?:[^"\\]|\\.)*)(")?'),
        re.compile(r"'thought_summary'\s*:\s*'((?:[^'\\]|\\.)*)(')?"),
    ):
        match = pattern.search(text)
        if match:
            value = match.group(1)
            # unicode_escape would decode UTF-8 bytes as Latin-1 and corrupt
            # non-ASCII text; json.loads on the quoted value is the correct
            # unescape for both \uXXXX and \n/\" sequences.
            try:
                value = json.loads('"' + value + '"')
            except (json.JSONDecodeError, TypeError):
                pass
            return str(value).strip()
    return ""


def _ref_human_label(ref: str) -> str:
    """Turn 'l4_control:<target>-login-default-credential' into a readable label."""
    label = str(ref or "").strip()
    for prefix in (
        "l5_impact:",
        "l4_control:",
        "command_primitive:",
        "l3_candidate:",
        "accepted_claim:",
        "candidate:",
        "work_order:",
        "finding:",
    ):
        if label.startswith(prefix):
            label = label[len(prefix) :]
            break
    # Never publish an internal identifier as prose.  Measured on r21's report
    # (2026-09-16): titles read "ev tool 9674484c25f5d8d4423c3d80",
    # "evidence://ev tool 08897406ce7df67a334769b7", "asset url
    # 14a7685ad64a9cf7091f", "mission 3bca451ff4bc9aa1626b74bf" -- internal ids
    # with underscores turned into spaces.  A reader learns nothing from them and
    # they make a real finding look like debug output, so an id-shaped label is
    # refused and the caller falls back to a fact the report can state.
    if _looks_like_internal_ref(label):
        return ""
    return label.replace("-", " ").replace("_", " ").strip()[:120]


def _host_validation_poc(summary: str) -> str:
    """Bounded PoC/request snippet from a Host validation summary (fact-only).

    Only lines that actually look like commands/requests are returned; the
    generic node prose is intentionally excluded so report PoC fields do not
    repeat the whole thought_summary text.
    """
    lines = [
        line.strip() for line in summary.splitlines() if _looks_like_command_line(line)
    ]
    if lines:
        return _compact_text(" | ".join(lines), 500)
    return ""


def _host_validation_repro(summary: str) -> str:
    """First command-like line usable as a reproduction step."""
    for line in summary.splitlines():
        stripped = line.strip()
        if _looks_like_command_line(stripped):
            return _compact_text(stripped, 400)
    return ""


def _looks_like_command_line(line: str) -> bool:
    text = str(line or "").strip()
    lowered = text.lower()
    starts = (
        "curl ",
        "sqlmap ",
        "ffuf ",
        "nuclei ",
        "hydra ",
        "wpscan ",
        "nikto ",
        "gobuster ",
        "feroxbuster ",
        "arjun ",
        "katana ",
        "whatweb ",
        "httpx ",
        "python ",
        "python3 ",
        "bash ",
        "echo ",
        "wget ",
        "nmap ",
        "msfconsole ",
        "get ",
        "post ",
        "put ",
        "delete ",
        "head ",
        "options ",
        "http://",
        "https://",
    )
    if lowered.startswith(starts):
        return True
    # Short evidence lines (request pair, readback marker) count even when the
    # summary packs them inline; long prose paragraphs do not.
    if len(text) <= 250 and any(
        token in lowered
        for token in (
            "get ",
            "post ",
            "url=",
            "--data",
            "--cookie",
            "->",
        )  # lab-shape-ok: 结构特征，不含目标路径
    ):
        return True
    return False


def _enrich_host_validation_from_candidates(
    row: dict[str, Any],
    refs: list[str],
    candidate_findings: tuple[Any, ...],
) -> None:
    matched = None
    for ref in refs:
        if not ref:
            continue
        candidate = next(
            (
                item
                for item in candidate_findings
                if (candidate_id := str(getattr(item, "finding_id", "") or ""))
                and (ref == candidate_id or ref.endswith(":" + candidate_id))
            ),
            None,
        )
        if candidate is not None:
            matched = candidate
            break
    if matched is not None:
        row["finding_id"] = str(getattr(matched, "finding_id", "") or "")
        if not str(row.get("title") or "").strip():
            row["title"] = str(getattr(matched, "title", "") or "")
        if not str(row.get("category") or "").strip():
            row["category"] = str(getattr(matched, "category", "") or "")
        # The candidate supplies the *unit*, never the content: the row keeps the
        # CWE and the rating its own producer stated, and only takes the matched
        # candidate's value when the row has none.  Overwriting it here is how a
        # model-written CWE column silently became a platform table lookup.
        if not str(row.get("cwe") or "").strip():
            row["cwe"] = _model_text(matched, "cwe")
        if not str(row.get("risk_level") or "").strip():
            row["risk_level"], row["risk_basis"] = _risk_level_for_finding(
                getattr(matched, "category", ""),
                getattr(matched, "severity_signal", ""),
            )
        if not str(row.get("target") or "").strip():
            row["target"] = str(getattr(matched, "url", "") or "")
        if not str(row.get("param") or "").strip():
            row["param"] = str(getattr(matched, "param", "") or "")
        if not str(row.get("method") or "").strip():
            row["method"] = str(getattr(matched, "method", "") or "")
    else:
        if not str(row.get("finding_id") or "").strip():
            row["finding_id"] = refs[0] if refs else ""
        if not str(row.get("title") or "").strip():
            row["title"] = _ref_human_label(refs[0]) if refs else ""
        row["cwe"] = ""
        # No rating is stated anywhere for this row.  It used to be invented from
        # the proof reference's name ("l5_impact" -> medium), which published a
        # platform rating as if the model had given one; unstated is the honest
        # value, and the report says so.
        row["risk_level"] = str(row.get("risk_level") or "")


# The machine verdict is a claim about what the proof service said, so the
# report must not upgrade a silent or unreachable service into a success.


# A whole-document "Evidence references" section builder used to live here. It
# had no callers: the evidence index is served by the Web evidence browser, and
# the report writer's finding template points at it ("Evidence References:
# <Evidence 1, Evidence 2..., see evidence browser>"). The audit report keeps its
# own host-evidence section because audit output is evidence-centric. Restore
# this builder only if the *test* report document is meant to carry a full index
# itself -- dead code did not provide that either.
