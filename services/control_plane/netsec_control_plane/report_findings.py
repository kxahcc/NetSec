from __future__ import annotations

import ast
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

from netsec_v2_contracts import (
    AgentEvent,
    endpoint_origin,
)


from .class_coverage import normalize_class_name
from .judgement_ledger import (
    CLAIM_KIND_FINDING as LEDGER_KIND_FINDING,
    STATUS_ACCEPTED as LEDGER_STATUS_ACCEPTED,
    is_vulnerability_class,
)
#: All class knowledge (vocabulary, aliases, de-duplication families) comes from
#: one module; the report must not keep its own copy of any of it.
from .class_vocabulary import (
    class_family,
    dedupe_family,
)
from .localization import ResponseLanguage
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
    ReportSection,
    readable_report_payload as readable_report_payload,
)

def _bounded_items(items: list[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    if len(items) <= MAX_REPORT_ITEMS:
        return tuple(items)
    return tuple(
        [
            *items[:MAX_REPORT_ITEMS],
            {
                "truncated": True,
                "omitted_item_count": len(items) - MAX_REPORT_ITEMS,
            },
        ]
    )


def _compact_text(value: str, limit: int) -> str:
    return " ".join(str(value).split())[:limit]


def _strings_from_any(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(
            str(item).strip()
            for item in value
            if str(item).strip() and str(item).strip().lower() != "none"
        )
    text = str(value).strip()
    return (text,) if text and text.lower() != "none" else ()


def _evidence_ids_from_records(value: Any) -> tuple[str, ...]:
    """Extract evidence ids without serializing full EvidenceReference objects."""

    if value is None:
        return ()
    rows = value if isinstance(value, (list, tuple)) else (value,)
    ids: list[str] = []
    for item in rows:
        if isinstance(item, Mapping):
            evidence_id = str(item.get("evidence_id") or item.get("id") or "").strip()
            if evidence_id and evidence_id.lower() != "none":
                ids.append(evidence_id)
            continue
        text = str(item or "").strip()
        if text and text.lower() != "none" and not text.startswith("{"):
            ids.append(text)
    return tuple(dict.fromkeys(ids))


def _apply_proof_record_to_row(row: dict[str, Any], record: Mapping[str, Any] | None) -> None:
    """Carry the producer's proof identity fields into the report row."""

    if record is None:
        row["identity_binding_gap"] = "proof_identity_object_missing"
        return
    row["candidate_ref"] = str(
        record.get("candidate_ref")
        or record.get("channel_ref")
        or record.get("channel_finding_id")
        or record.get("finding_id")
        or ""
    ).strip()
    row["channel_ref"] = str(record.get("channel_id") or record.get("channel_ref") or "").strip()
    row["category"] = str(
        record.get("class")
        or record.get("category")
        or record.get("vulnerability_type")
        or row.get("category")
        or ""
    ).strip()
    row["target"] = str(
        record.get("endpoint")
        or record.get("url")
        or record.get("target")
        or row.get("target")
        or ""
    ).strip()
    row["param"] = str(record.get("parameter") or record.get("param") or row.get("param") or "").strip()
    row["method"] = str(record.get("method") or row.get("method") or "").strip()
    row["identity_binding_gap"] = ""
    record_evidence = str(record.get("evidence_ref") or record.get("evidence_id") or "").strip()
    if record_evidence and record_evidence.lower() != "none":
        row["evidence_refs"] = list(dict.fromkeys((*row.get("evidence_refs", ()), record_evidence)))


def _canonical_vulnerability_identity(row: Mapping[str, Any]) -> str:
    """The one identity for a vulnerability: unit x method x input x class."""

    endpoint = str(row.get("target") or row.get("endpoint") or row.get("url") or "").strip()
    category = normalize_class_name(
        str(row.get("category") or row.get("class") or row.get("vulnerability_class") or "").strip()
    )
    if not endpoint or not category:
        return ""
    from .obligations import channel_key, obligation_id

    return obligation_id(
        channel_key(
            url=endpoint,
            method=str(row.get("method") or "").strip(),
            param=str(row.get("param") or row.get("parameter") or "").strip(),
            location=str(row.get("location") or "").strip(),
            category=category,
        )
    )


def _proof_record_index(events: tuple[Any, ...]) -> dict[str, dict[str, Any]]:
    """Index model-declared proof objects by the ref id they name."""

    records: dict[str, dict[str, Any]] = {}
    for event in events:
        if str(getattr(event, "event_type", "") or "") != "agent_runtime.tool_loop_turn_recorded":
            continue
        payload = getattr(event, "payload", None)
        if not isinstance(payload, Mapping):
            continue
        metadata = payload.get("metadata")
        if not isinstance(metadata, Mapping):
            continue
        declared = metadata.get("declared_claim_objects")
        if not isinstance(declared, list):
            continue
        for raw in declared:
            if not isinstance(raw, Mapping):
                continue
            token = str(
                raw.get("id")
                or raw.get("ref")
                or raw.get("claim_id")
                or raw.get("channel_id")
                or raw.get("finding_id")
                or ""
            ).strip()
            if not token:
                continue
            current = records.setdefault(token, {})
            for key, value in raw.items():
                if value is not None or key not in current:
                    current[key] = value
    return records


def _parse_proof_ref(raw_ref: Any) -> dict[str, str]:
    """Normalize a proof ref that may be a dict, a Python-repr dict string
    (e.g. "{'id': 'command_primitive:...', 'proof_type': 'readback', ...}"),
    or a plain string. Returns clean id/proof_type/note/evidence_ref."""
    if isinstance(raw_ref, dict):
        item = raw_ref
    elif isinstance(raw_ref, str) and raw_ref.strip().startswith("{"):
        try:
            import ast
            parsed = ast.literal_eval(raw_ref)
            item = parsed if isinstance(parsed, dict) else {}
        except Exception:
            item = {}
    else:
        item = {}
    ref = str(raw_ref.get("id") or raw_ref.get("ref") or "").strip() if isinstance(raw_ref, dict) else str(raw_ref).strip()
    if item:
        ref = str(item.get("id") or item.get("ref") or ref).strip()
    return {
        "id": ref,
        "proof_type": str(item.get("proof_type") or "").strip(),
        "note": str(item.get("note") or "").strip(),
        "evidence_ref": str(item.get("evidence_ref") or "").strip(),
        "target": str(item.get("target") or "").strip(),
    }


def _derive_methods_from_notes(notes: list[str]) -> list[str]:
    """Infer HTTP methods from per-ref evidence notes (fact-only)."""
    methods: list[str] = []
    for note in notes:
        upper = str(note or "").upper()
        for method in ("POST", "GET", "PUT", "DELETE", "PATCH"):
            if method in upper and method not in methods:
                methods.append(method)
    return methods


def _bounded_sentences(text: str, limit: int) -> str:
    """Truncate at a sentence boundary instead of cutting mid-sentence."""
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    for sep in ("。", "；", "；", ". ", "\n", " - ", "："):
        cut = text.rfind(sep, 0, limit)
        if cut > limit * 0.45:
            return text[: cut + len(sep)].rstrip() + "……"
    return text[:limit].rstrip() + "……"


def _derive_host_finding_risk(channel: str, category: str) -> str:
    """Risk fallback for host-validated rows without a matched candidate."""
    if channel in {"l5_impact", "l4_control", "command_primitive"}:
        if category in {"command_injection", "sqli", "upload", "lfi"}:
            return "high"
        if category in {"xss", "default_credential", "access_control"}:
            return "medium"
        return "low"
    return "low"


def _derive_host_finding_category(label: str, summary: str = "") -> str:
    """Derive a category token for host validation rows that did not match an
    ASM candidate, so the report never falls back to '其他' for a confirmed
    finding. Only the proof label is used; the turn summary is shared across
    many findings and would misclassify them (e.g. an exec finding whose
    generic summary mentions sqli)."""
    hay = str(label or "").lower()
    for token, category in (
        ("sqli", "sqli"),
        ("sql", "sqli"),
        ("xss", "xss"),
        ("exec", "command_injection"),
        ("command", "command_injection"),
        ("cmd", "command_injection"),
        ("rce", "command_injection"),
        ("upload", "upload"),
        ("lfi", "lfi"),
        ("csrf", "csrf"),
        ("config", "info_disclosure"),
        ("backup", "info_disclosure"),
        ("credential", "default_credential"),
        ("creds", "default_credential"),
        ("password", "default_credential"),
        ("phpinfo", "info_disclosure"),
        ("banner", "info_disclosure"),
        ("version", "info_disclosure"),
        ("autoindex", "info_disclosure"),
        ("directory listing", "info_disclosure"),
        ("header", "security_misconfiguration"),
        ("hsts", "security_misconfiguration"),
        ("csp", "security_misconfiguration"),
        ("plaintext", "security_misconfiguration"),
        ("session", "auth"),
        ("login", "auth"),
        ("setup", "access_control"),
    ):
        if token in hay:
            return category
    return "unverified"


def _finding_section(
    findings: tuple[Any, ...],
    response_language: ResponseLanguage = "en-US",
    host_validation_findings: tuple[dict[str, Any], ...] = (),
) -> ReportSection:
    return ReportSection(
        section_id="web_findings",
        title="Web security findings",
        summary="Non-destructive findings bound to approved targets. Each row carries risk, category/CWE, target and parameter, planned validation method and evidence references; proof-grade conclusions come from the Host proof loop.",
        items=_bounded_items(
            [
                {
                    "finding_id": finding.finding_id,
                    "title": finding.title,
                    "category": finding.category,
                    "cwe": _model_text(finding, "cwe"),
                    "risk_level": _risk_level(finding.severity_signal),
                    "stage_cap": finding.stage_cap,
                    "target": finding.url or "",
                    "param": finding.param or "",
                    "method": finding.method or "",
                    "test_tool": str((finding.validation_plan or {}).get("tool") or ""),
                    "test_command": str((finding.validation_plan or {}).get("command") or ""),
                    "description": _finding_description(finding, response_language),
                    "impact": _model_text(finding, "impact"),
                    "poc": _finding_poc_from_host_validation(finding, host_validation_findings),
                    "repro": str((finding.validation_plan or {}).get("command") or ""),
                    "remediation": _model_text(finding, "remediation"),
                    "evidence_ids": [ref.evidence_id for ref in finding.evidence_refs],
                    "artifact_uris": [ref.artifact_uri for ref in finding.evidence_refs if ref.artifact_uri],
                    "verified_by_host": _candidate_verified_by_host(finding, host_validation_findings),
                    "host_proof_refs": _candidate_host_proof_refs(finding, host_validation_findings),
                }
                for finding in findings
            ]
        ),
    )


def _process_timeline_section(
    events: tuple[AgentEvent, ...],
    *,
    response_language: ResponseLanguage = "en-US",
) -> ReportSection:
    """The audit report's stage timeline.

    The row keys used to be Chinese literals ("推进次数" / "状态分布" …), so an **English**
    audit report carried Chinese table headers and a Chinese status distribution -- the label
    map cannot help with a key that is already a word (measured 2026-09-19).
    """

    zh = response_language == "zh-CN"
    rows: list[dict[str, Any]] = []
    timeline_types = {
        "host_run.started",
        "host_run.completed",
        "host.session.started",
        "host.session.finished",
        "host.agent_turn.completed",
        "host.tool_batch.completed",
    }
    event_stage = {
        "host_run.started": "host_run_start",
        "host_run.completed": "host_run_complete",
        "host.session.started": "host_session_start",
        "host.session.finished": "host_session_complete",
        "host.agent_turn.completed": "host_agent_turn",
        "host.tool_batch.completed": "host_tool_batch",
    }
    for event in events:
        if event.event_type not in timeline_types:
            continue
        payload = event.payload if isinstance(event.payload, dict) else {}
        node = str(
            payload.get("entrypoint")
            or payload.get("target_phase")
            or payload.get("current_phase")
            or event_stage.get(event.event_type)
            or event.event_type
        )
        status = str(
            payload.get("status")
            or (
                "completed"
                if event.event_type
                in {
                    "host.agent_turn.completed",
                    "host.tool_batch.completed",
                    "host.session.finished",
                    "host_run.completed",
                }
                else "running"
            )
        )
        rows.append(
            {
                "node": node,
                "status": status,
                "executed_node_ids": list(_strings_from_any(payload.get("executed_node_ids")))[:12],
                "observed_at": event.created_at.isoformat(),
            }
        )
    if not rows:
        return ReportSection(
            section_id="process_timeline",
            title="执行时间线" if zh else "Process timeline",
            summary=(
                "尚未记录到阶段时间线事件。"
                if zh
                else "No stage timeline events recorded yet."
            ),
        )
    status_labels = (
        {
            "waiting_worker": "等待执行",
            "running": "执行中",
            "completed": "完成",
            "succeeded": "成功",
            "repairing": "修复中",
            "deferred": "延迟",
            "blocked": "受阻",
            "failed": "失败",
        }
        if zh
        else {
            "waiting_worker": "waiting",
            "running": "running",
            "completed": "completed",
            "succeeded": "succeeded",
            "repairing": "repairing",
            "deferred": "deferred",
            "blocked": "blocked",
            "failed": "failed",
        }
    )
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for row in rows:
        node = str(row.get("node") or ("未知阶段" if zh else "Unknown stage"))
        if node not in grouped:
            order.append(node)
            grouped[node] = {"node": node, "count": 0, "statuses": {}, "first": row["observed_at"], "last": row["observed_at"]}
        item = grouped[node]
        item["count"] += 1
        status = str(row.get("status") or "")
        item["statuses"][status] = item["statuses"].get(status, 0) + 1
        if row["observed_at"] < item["first"]:
            item["first"] = row["observed_at"]
        if row["observed_at"] > item["last"]:
            item["last"] = row["observed_at"]
    out: list[dict[str, Any]] = []
    for node in order:
        item = grouped[node]
        statuses = ("；" if zh else "; ").join(
            f"{status_labels.get(k, k)}×{v}" if zh else f"{status_labels.get(k, k)} x{v}"
            for k, v in sorted(item["statuses"].items())
        )
        duration_s = 0
        try:
            from datetime import datetime
            t0 = datetime.fromisoformat(item["first"])
            t1 = datetime.fromisoformat(item["last"])
            duration_s = max(0, int((t1 - t0).total_seconds()))
        except (KeyError, TypeError, ValueError):
            pass
        out.append(
            {
                "stage": node,
                "count": item["count"],
                "statuses": statuses,
                "window": f"{item['first'][11:19]} → {item['last'][11:19]}",
                "duration": (
                    f"{duration_s // 60} 分 {duration_s % 60} 秒"
                    if zh
                    else f"{duration_s // 60}m {duration_s % 60}s"
                ),
            }
        )
    return ReportSection(
        section_id="process_timeline",
        title="执行时间线" if zh else "Process timeline",
        summary=(
            "Host 各阶段推进次数、状态分布与耗时（按节点汇总）。"
            if zh
            else "Host stages with advance count, status distribution and duration (grouped by node)."
        ),
        items=_bounded_items(tuple(out)),
    )


def _vulnerability_findings_section(
    candidate_findings: tuple[Any, ...],
    host_validation_findings: tuple[dict[str, Any], ...],
    response_language: ResponseLanguage = "en-US",
    auth_gated_paths: frozenset[str] = frozenset(),
    experiments: Mapping[str, Mapping[str, Any]] | None = None,
) -> ReportSection:
    zh = response_language == "zh-CN"
    # A finding's identity is (category family, normalised target, channel) --
    # NOT the model-authored title.  The old key included `title` and took the
    # proof stage from `proof_refs[0]`, so a single command-injection channel
    # surfaced as seven separate findings purely because the model reworded the
    # title once per proof ("… rce", "… rce uid33 readback", "… cmd injection").
    # Rows describing the same channel now collapse, and the deepest proof stage
    # reported for that channel wins instead of each stage becoming its own row.
    _stage_depth = {"l3": 1, "candidate": 1, "l4": 2, "command": 3, "l5": 4}

    def _finding_category_family(category: str) -> str:
        # One alias table for the whole system (``class_vocabulary``): this local
        # copy is how "rce" became a command injection in one place only.
        return class_family(category)

    def _normalised_target(target: str) -> str:
        return str(target or "").strip().lower().rstrip("/")

    def _channel_key(row: dict[str, Any]) -> str:
        param = str(row.get("param") or "").strip().lower()
        return f"{_normalised_target(str(row.get('target') or ''))}#{param}"

    best: dict[tuple[str, str, str], tuple[int, dict[str, Any]]] = {}
    order: list[tuple[str, str, str]] = []
    for row in host_validation_findings:
        if str(row.get("status") or "").lower() not in {"completed", "succeeded", "confirmed", "ok"}:
            continue
        if not str(row.get("title") or "").strip():
            continue
        key = (
            _finding_category_family(str(row.get("category") or "")),
            _normalised_target(str(row.get("target") or "")),
            _channel_key(row),
        )
        stage = str((row.get("proof_refs") or [""])[0]).lower().split("/", 1)[0]
        depth = _stage_depth.get(stage, 0)
        if key not in best:
            order.append(key)
            best[key] = (depth, row)
        elif depth > best[key][0]:
            best[key] = (depth, row)
    rows: list[dict[str, Any]] = [
        _host_finding_row(best[key][1], response_language) for key in order
    ]
    for row in rows:
        missing_fields = _missing_model_finding_fields(row)
        if row.get("verified") and missing_fields:
            row["verified"] = False
            row["status"] = "observation"
            row["downgrade_reason"] = "finding_report_fields_missing"
            row["downgrade_reason_label"] = (
                "模型未提供完整的漏洞影响、PoC 或修复说明，按观测记录处理"
            )
    # A candidate whose class+target is already covered by a confirmed host
    # finding is a redundant hypothesis; drop it so the report does not show
    # the same vulnerability twice (confirmed + candidate).
    confirmed_cover: dict[str, list[frozenset[str]]] = {}
    for row in rows:
        if not row.get("verified"):
            continue
        target = _normalized_report_url(str(row.get("target") or ""))
        if target:
            confirmed_cover.setdefault(target, []).append(_category_family(str(row.get("category") or "")))
    # One endpoint instance is one row: the same module described as
    # "X module at /path/", "X (signal confirmed)" and "X readback" used to
    # occupy three rows (the dedupe key was the exact category string plus the
    # raw URL, so a different query string or a reworded category made a new
    # row).  Rows now collapse on `_finding_instance_key` -- (category, endpoint
    # path, parameter), with the origin/title fallback for rows without a target
    # -- so the query string and the model's wording are not identities, while a
    # different parameter or a different endpoint stays its own row.  The merge
    # keeps the best evidence and records how many rows collapsed.
    instance_index: dict[tuple[str, ...], int] = {}
    for finding in candidate_findings:
        url = str(getattr(finding, "url", "") or "")
        normalized = _normalized_report_url(url)
        family = _category_family(str(getattr(finding, "category") or ""))
        if normalized and any(
            family & covered_family and _url_covered_by_confirmed(normalized, covered_url)
            for covered_url, covered_families in confirmed_cover.items()
            for covered_family in covered_families
        ):
            continue
        # "Unauthenticated access" claims that the probe evidence shows are
        # actually auth-gated (301/302) are refuted, not reported as candidates.
        if _is_unauth_access_claim(finding) and auth_gated_paths:
            try:
                path = urlparse(url).path.rstrip("/") or normalized
            except Exception:  # noqa: BLE001 - best-effort
                path = normalized
            if path in auth_gated_paths:
                continue
        row = _candidate_finding_row(
            finding, response_language, host_validation_findings, experiments
        )
        row = _deterministic_observation_verdict(row)
        instance_key = _finding_instance_key(
            url=url,
            category=str(row.get("category") or ""),
            param=str(row.get("param") or ""),
            title=str(row.get("title") or ""),
        )
        existing = instance_index.get(instance_key)
        if existing is None:
            instance_index[instance_key] = len(rows)
            rows.append(row)
            continue
        rows[existing] = _merge_finding_instance_rows(rows[existing], row)
    rows.sort(key=lambda item: -_risk_rank(str(item.get("risk_level") or "info")))
    # The section summary must describe the rows this section lists.  Observation
    # rows are moved into the attack-surface module, so counting them here made the
    # header read "36 finding(s)" next to a 14-row list.
    observation_rows = [item for item in rows if _is_surface_observation(item)]
    finding_rows = [item for item in rows if not _is_surface_observation(item)]
    confirmed = sum(1 for item in finding_rows if item.get("verified"))
    downgraded = [item for item in finding_rows if str(item.get("downgrade_reason") or "")]
    categories = sorted(
        {
            _finding_category_family(str(item.get("category") or ""))
            for item in finding_rows
            if str(item.get("category") or "").strip()
        }
    )
    finding_count = len(finding_rows)
    observation_count = len(observation_rows)
    observation_note_zh = (
        f"\u53e6\u6709 {observation_count} \u6761\u6d4b\u7ed8\u89c2\u6d4b\u8bb0\u5f55\u5728\u653b\u51fb\u9762\u89c2\u6d4b\u6a21\u5757\u3002"
        if observation_count
        else ""
    )
    observation_note_en = (
        f" {observation_count} mapping observation(s) are listed in the attack-surface module."
        if observation_count
        else ""
    )
    return ReportSection(
        section_id="vulnerability_findings",
        title=("\u6f0f\u6d1e\u53d1\u73b0" if zh else "Vulnerability findings"),
        summary=(
            f"\u5171 {finding_count} \u6761\u53d1\u73b0\uff08\u53bb\u91cd\u540e {len(categories)} \u7c7b\uff09\uff0c\u5176\u4e2d {confirmed} \u6761\u5df2\u9a8c\u8bc1"
            + (f"\uff0c{len(downgraded)} \u6761\u56e0\u8bc1\u636e\u4e0d\u8db3\u964d\u7ea7\u4e3a\u5019\u9009\u9879" if downgraded else "\u3002")
            + observation_note_zh
            if zh
            else f"{finding_count} finding(s) across {len(categories)} distinct categories; "
            f"{confirmed} verified by evidence"
            + (f", {len(downgraded)} downgraded to candidate for insufficient evidence." if downgraded else ".")
            + observation_note_en
        ),
        items=_bounded_items(tuple(rows)),
    )


def _auth_gated_url_paths(assessment: Any, events: Iterable[Any]) -> frozenset[str]:
    """Paths observed to require authentication (301/302 on unauth request).

    Used to refute "unauthenticated access" candidates whose claim the probe
    evidence contradicts."""
    paths: set[str] = set()
    try:
        for observation in getattr(getattr(assessment, "web_surface", None), "service_observations", ()) or ():
            if int(getattr(observation, "status_code") or 0) in {301, 302}:
                parsed = urlparse(str(getattr(observation, "url") or ""))
                if parsed.path:
                    paths.add(parsed.path.rstrip("/"))
    except Exception:  # noqa: BLE001 - best-effort
        pass
    line_re = re.compile(r"([\w./-]+)\s+\[Status:\s*(301|302)", re.I)
    for event in events:
        payload = getattr(event, "payload", None)
        if not isinstance(payload, dict):
            continue
        for env in payload.get("tool_result_envelopes") or ():
            if not isinstance(env, dict) or str(env.get("tool_id") or "") != "ffuf_content_discovery":
                continue
            for line in str(env.get("summary") or "").splitlines():
                match = line_re.search(line)
                if match:
                    name = match.group(1).lstrip("/")
                    if name:
                        paths.add("/" + name.rstrip("/"))
    return frozenset(paths)


def _is_unauth_access_claim(finding: Any) -> bool:
    title = str(getattr(finding, "title", "") or "").lower()
    return any(
        token in title
        for token in ("unauthenticated", "without authentication", "no authentication", "publicly accessible", "unauth ")
    )


def _merge_finding_instance_rows(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Collapse two report rows that describe the same endpoint instance.

    Keeps the more heavily evidenced wording and unions the evidence, so
    merging never loses a reference; records how many source rows collapsed so
    the report stays auditable.
    """

    merged = dict(base)
    for key in ("evidence_ids", "artifact_uris", "host_proof_refs"):
        combined = [
            *list(base.get(key) or []),
            *list(extra.get(key) or []),
        ]
        merged[key] = list(dict.fromkeys(str(item) for item in combined))
    if len(extra.get("evidence_ids") or []) > len(base.get("evidence_ids") or []):
        for key in (
            "title",
            "description",
            "poc",
            "repro",
            "test_tool",
            "test_command",
            "param",
            "method",
            "finding_id",
        ):
            if extra.get(key):
                merged[key] = extra[key]
    if _risk_rank(str(extra.get("risk_level") or "info")) > _risk_rank(
        str(base.get("risk_level") or "info")
    ):
        merged["risk_level"] = extra.get("risk_level") or merged.get("risk_level")
        merged["risk_label"] = extra.get("risk_label") or merged.get("risk_label")
    merged["verified"] = bool(base.get("verified") or extra.get("verified"))
    # The level is derived from the merged proof state, not inherited from the
    # base row.  OR-ing ``verified`` while keeping the base ``status`` produced
    # self-contradictory rows (verified=True next to status="candidate"), which
    # the renderer and the writer's fact bundle then read differently.
    if merged["verified"]:
        merged["status"] = "confirmed"
    merged["instance_count"] = int(base.get("instance_count") or 1) + int(
        extra.get("instance_count") or 1
    )
    return merged


def _finding_instance_key(
    *,
    url: str,
    category: str,
    param: str,
    title: str,
) -> tuple[str, ...]:
    """Identity of one finding *instance* for report de-duplication.

    One endpoint (plus parameter) is one instance.  The model's wording is not
    part of the identity, and neither is the query string: "X module at /path/",
    "X (signal confirmed)" and "X readback" all describe /path/.  This is what
    stops a single channel from occupying several report rows.

    A row that carries no target URL usually embeds it in the title (the
    classifier records "server disclosure: Apache/2.4.25: http://host/path");
    that origin identifies the instance, so the same disclosure observed at four
    paths on one host is one row.  When there is no URL at all, the normalised
    title is the only identity available and genuinely different subjects
    ("fingerprint: Apache" vs "fingerprint: Debian") keep their own rows.
    """

    normalized_category = _normalized_report_category(category)
    normalized_param = str(param or "").strip().lower()
    path = ""
    try:
        parsed = urlparse(str(url or "").strip())
        if parsed.scheme and parsed.netloc:
            path = (parsed.path or "/").rstrip("/").lower()
    except Exception:  # noqa: BLE001 - best-effort identity
        path = ""
    if path:
        return (normalized_category, path, normalized_param)
    embedded = _URL_IN_TEXT_RE.search(str(title or ""))
    if embedded:
        origin = endpoint_origin(embedded.group(0))
        if origin:
            return (normalized_category, origin, normalized_param)
    normalized_title = " ".join(re.findall(r"[a-z0-9]+", str(title or "").lower()))
    return (normalized_category, "", normalized_param, normalized_title)


def _normalized_report_category(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>)\]},;]+", re.IGNORECASE)


def _category_family(category: str) -> frozenset[str]:
    """Spellings that count as the same de-duplication family (one source)."""

    return dedupe_family(category)


def _url_covered_by_confirmed(candidate_url: str, confirmed_url: str) -> bool:
    """A confirmed finding covers a candidate when URLs are equal, or the
    confirmed target is the host root and the candidate is a same-host
    subpath (evidence is often bound to the asset root, e.g. default
    credentials on login.php vs the host URL)."""
    if candidate_url == confirmed_url:
        return True
    try:
        candidate_parsed = urlparse(candidate_url if "://" in candidate_url else f"//{candidate_url}")
        confirmed_parsed = urlparse(confirmed_url if "://" in confirmed_url else f"//{confirmed_url}")
        if (
            candidate_parsed.scheme == confirmed_parsed.scheme
            and candidate_parsed.netloc == confirmed_parsed.netloc
            and confirmed_parsed.path in ("", "/")
            and candidate_parsed.path and candidate_parsed.path != "/"
        ):
            return True
    except Exception:  # noqa: BLE001 - best-effort
        pass
    return False


def _normalized_report_url(value: str) -> str:
    """Normalize a finding URL for confirmed/candidate dedupe (host+path)."""
    try:
        parsed = urlparse(str(value or "").strip())
        if parsed.scheme and parsed.netloc:
            return (f"{parsed.scheme}://{parsed.netloc}{parsed.path}").rstrip("/").lower()
    except Exception:  # noqa: BLE001 - best-effort
        pass
    return str(value or "").strip().rstrip("/").lower()


def _downgrade_reason_label(reason: str, response_language: ResponseLanguage) -> str:
    zh, en = _DOWNGRADE_REASON_LABELS.get(
        reason,
        (reason, reason),
    )
    return zh if response_language == "zh-CN" else en


_DOWNGRADE_REASON_LABELS: dict[str, tuple[str, str]] = {
    "confirmed_without_evidence_ref": (
        "缺少目标绑定的证据引用，已降级为候选",
        "no target-bound evidence_ref; downgraded to candidate",
    ),
    "finding_identity_unbound": (
        "缺少稳定的漏洞身份绑定（类别/端点/方法/参数），已降级为候选",
        "no stable vulnerability identity binding (class/endpoint/method/parameter); downgraded to candidate",
    ),
    "evidence_level_below_confirmation": (
        "证据等级不足（仅 L3 候选证明），已降级为候选",
        "evidence level below confirmation (L3 candidate proof only); downgraded to candidate",
    ),
    "ledger_needs_evidence": (
        "判定台账要求补充证据，已降级为候选",
        "the judgement ledger requires more evidence; downgraded to candidate",
    ),
    "ledger_inconclusive": (
        "已尝试但未复现，判定台账记为未决",
        "attempted without reproduction; the judgement ledger recorded it as inconclusive",
    ),
    "ledger_refuted": (
        "存在可复现反例，判定台账已证伪",
        "a reproducible counterexample exists; the judgement ledger refuted it",
    ),
    "ledger_not_attempted": (
        "判定台账记录为未尝试（未执行/预算或授权限制）",
        "the judgement ledger recorded it as not attempted (budget or authorisation)",
    ),
    "observation_not_finding": (
        "台账判定为已确认的观测（攻击面事实），不是漏洞发现",
        "the ledger confirms this as an attack-surface observation, not a vulnerability finding",
    ),
    # C.63b: the reasons that actually occur on a run (r22 counted 8 rows refused for a
    # counterexample and 5 for an unstated class) had no label at all, so the report printed
    # the platform's own code (`record_missing`, `class_unstated`) at the operator.  Every
    # code the ledger, the replay and the self-review gate can write belongs here.
    "record_missing": (
        "判定引用的证据记录在平台侧找不到（记录缺失，不是发现被推翻）",
        "the evidence record the verdict cites is not in the platform's record (our record is "
        "missing; the finding itself was not refuted)",
    ),
    "record_hash_missing": (
        "引用的证据记录没有摘要，无法校验完整性",
        "the cited evidence record carries no digest, so its integrity cannot be checked",
    ),
    "record_integrity_failed": (
        "证据的字节与记录时不一致（产物被改动）",
        "the artifact's bytes no longer match what was recorded",
    ),
    "artifact_not_read": (
        "该判定引用了本次任务没有打开过的证据",
        "the verdict cites evidence this task never opened",
    ),
    "counterexample": (
        "证伪缺少反例：没有说明“如果该类存在，本应出现什么、而它没有出现”",
        "a refutation without the counterexample: what would have appeared if the class were "
        "present, and did not",
    ),
    "class_unstated": (
        "判定没有指明漏洞类别",
        "the verdict names no vulnerability class",
    ),
    "reason_unstated": (
        "判定没有给出依据",
        "the verdict states no reason",
    ),
    "self_review_missing": (
        "确认缺少反假设自审（同一批字节还能怎么解释、是否已排除）",
        "an acceptance without the counter-hypothesis it ruled out",
    ),
    "counter_hypothesis_unresolved": (
        "反假设没有被排除，只能算未决",
        "the counter-hypothesis was not ruled out, so the claim stays unresolved",
    ),
    "insufficient_evidence_shape": (
        "证据形状达不到该类别的证明标准",
        "the evidence shape does not meet the class's burden of proof",
    ),
    "evidence_shape_unstated": (
        "判定没有说明它依据的证据形状",
        "the verdict does not name the evidence shape it rests on",
    ),
    "evidence_shape_unrecognized": (
        "证据形状不在平台可识别的集合里",
        "the evidence shape is not one the platform recognises",
    ),
    "sensitivity_rationale": (
        "暴露/访问类判定没有说明为何该内容不应公开",
        "an exposure or access claim without the basis for why the content is not public",
    ),
    "target_bound_ref": (
        "证据没有绑定到该目标",
        "the evidence is not bound to this target",
    ),
    "baseline_pair": (
        "缺少对照基线（命中旁边没有可比的负样本）",
        "no negative baseline recorded next to the hit",
    ),
    "authenticated_variant": (
        "缺少通过认证后的对照请求",
        "the authenticated variant of the request is missing",
    ),
    "raw_artifact": (
        "缺少原始产物（只有摘要不足以复核）",
        "the raw artifact is missing, so a summary alone cannot be replayed",
    ),
    "platform_judgement": (
        # Report-facing wording.  The model-facing phrasing of the same code lives
        # with the judgement feedback ("decide this row yourself"): this one has to
        # read correctly inside a coverage-gap cell, where it explains why a claim
        # never reached a verdict.
        "没有任何模型为这条结论写过判定（平台只记录了它）",
        "no verdict was ever written for this claim (the platform only recorded it)",
    ),
    "standards_table_unavailable": (
        "证据标准表不可读（平台侧问题，判定被保守留为候选）",
        "the evidence-standard table could not be read (a platform fault; the claim stays a candidate)",
    ),
    "write_forbidden": (
        "该类别不允许写入判定",
        "this class does not permit a written verdict",
    ),
    "authorization": (
        "缺少授权（范围外或需要人工放行）",
        "authorisation is missing (out of scope, or a human gate is required)",
    ),
    "budget": (
        "预算用尽，未能取得证据",
        "the budget ran out before evidence could be obtained",
    ),
    "no_capability": (
        "当前没有能取得该证据的能力",
        "the deployment has no capability that could obtain this evidence",
    ),
    "input_point": (
        "缺少可注入/可控的输入点",
        "no injectable or controllable input point was found",
    ),
    "state_change_readback": (
        "缺少状态变化回读（写操作没有可核对的读回）",
        "no state-change readback: the write has nothing to read back",
    ),
    "counter_identity": (
        "缺少对照身份（未验证另一个身份是否也能看到同样内容）",
        "no counter-identity: whether a different identity sees the same content was not checked",
    ),
    "canary_registration": (
        "缺少带外信标注册（回连没有被平台记录）",
        "no canary registration: the callback was not recorded by the platform",
    ),
    "identity_pair": (
        "缺少身份对照对（两个身份的差异才是证据）",
        "no identity pair: the difference between two identities is what the claim rests on",
    ),
}


def _row_is_class_anchored(row: dict[str, Any]) -> bool:
    """True when the row names a vulnerability class (not just a surface fact).

    Target-neutral: only a real class/category/CWE anchor counts -- which is
    what separates "this is vulnerable" from "this exists".  A raw proof
    reference id is deliberately *not* an anchor: rows built from a proof turn
    without a matched candidate carry the reference id as their finding id and
    must stay out of the findings count.

    The class vocabulary comes from the report's own category references plus a
    short list of real classes that have no CVSS baseline yet.  That is protocol
    vocabulary (allowed by design review 02 §1.1), never target knowledge.
    """

    for key in ("category", "vulnerability_class", "cwe"):
        value = str(row.get(key) or "").strip().lower().replace("-", "_").replace(" ", "_")
        if not value:
            continue
        if is_vulnerability_class(value):
            return True
        _level, basis = _risk_level_for_finding(value, "")
        if basis == "category_reference":
            return True
    return False


def _host_finding_verification(row: dict[str, Any]) -> tuple[bool, str]:
    """Return ``(verified, downgrade_reason)`` for one Host finding row.

    The single judgement ledger is authoritative when it has a record for the
    row's evidence: only ``accepted`` confirms, and every other terminal state
    (needs_evidence / refuted / inconclusive / not_attempted) downgrades the row
    with the ledger's own status as the reason.  The proof-reference **name**
    only remains as a fallback for rows no producer has judged yet; those rows
    are counted in ``legacy_depth_inference_count`` so the fallback can be
    removed once it reads zero on a real run.
    """

    evidence_ids = _clean_evidence_ids(row.get("evidence_refs"))
    if not evidence_ids:
        return False, "confirmed_without_evidence_ref"
    ledger_status = str(row.get("ledger_status") or "")
    if ledger_status:
        if ledger_status == LEDGER_STATUS_ACCEPTED:
            # Findings and observations never share a count: a
            # confirmed fact about the surface ("it is reachable", "it runs
            # technology T") is not a confirmed vulnerability.
            #
            # Only the ledger decides.  The row's own
            # class text used to be enough to promote an accepted *observation*
            # into a confirmed row, which made the report disagree with the
            # ledger: measured r20 (2026-09-16) it published five confirmed
            # findings while the ledger held zero accepted finding claims -- the
            # "unbacked confirmation" the completion gate exists to prevent, and
            # exactly what the hard report/ledger criterion then caught.  A row
            # whose judgement is an observation is downgraded; the upstream fix
            # is for the judgement to carry the class (then it *is* a finding).
            ledger_kind = str(row.get("ledger_claim_kind") or "")
            binding_gap = str(row.get("ledger_binding_gap") or "")
            if binding_gap:
                # the judge accepted it, but the row cannot be pointed at
                # (no target) or re-opened (no evidence).  Publishing it as a
                # confirmed finding is how r22 shipped "2 confirmed" with a
                # confirmed channel that had neither.
                return False, binding_gap
            if ledger_kind == LEDGER_KIND_FINDING:
                return True, ""
            return False, "observation_not_finding"
        return False, f"ledger_{ledger_status}"
    if (
        str(row.get("identity_binding_gap") or "")
        or not str(row.get("target") or "").strip()
        or not str(row.get("category") or "").strip()
        or not str(row.get("method") or "").strip()
        or "param" not in row
        or not str(row.get("finding_id") or "").strip()
    ):
        return False, "finding_identity_unbound"
    stage_source = str(row.get("channel") or (row.get("proof_refs") or [""])[0]).lower()
    stage = re.split(
        r"[:/]",
        stage_source,
        maxsplit=1,
    )[0]
    if (
        _PROOF_STAGE_DEPTH.get(stage, 0) < 2
        and not str(row.get("finding_id") or "").startswith("evidence_signal:")
    ):
        return False, "evidence_level_below_confirmation"
    return True, ""


_PROOF_STAGE_DEPTH = {
    "l3": 1,
    "candidate": 1,
    "l4": 2,
    "command": 3,
    "l5": 4,
    "l4_control": 2,
    "command_primitive": 3,
    "l5_impact": 4,
}


def _host_finding_row(row: dict[str, Any], response_language: ResponseLanguage) -> dict[str, Any]:
    category = str(row.get("category") or "")
    channel = str(row.get("channel") or "")
    tool_map = {
        "l3_candidate": "L3 候选验证",
        "command_primitive": "命令原语验证",
        "l4_control": "L4 控制验证",
        "l5_impact": "L5 影响验证",
    }
    row_risk_level, row_risk_basis = _risk_level_for_finding(category, row.get("risk_level"))
    # The rating and the vector are the producer's to state.  The report used to
    # fall back to a class baseline here -- which is why a validated
    # command-injection row read as ``high`` even when nobody had rated it, and
    # why the CVSS column was a table lookup rather than a measurement (I6.1).
    cvss_score, cvss_vector = _stated_cvss(row)
    # Provenance must be explicit.  A finding produced by the deterministic
    # signal layer has no Host validation channel, so the old default labelled it
    # "Host 验证" -- the report then claimed Host verification for something the
    # Host never validated, which is exactly the two-level ambiguity between the
    # Host report and the project report.
    zh = response_language == "zh-CN"
    signal_confirmed = str(row.get("finding_id") or "").startswith("evidence_signal:")
    if signal_confirmed:
        # The readback layer produces candidates, and a candidate only reaches
        # this confirmed branch when Evidence Judge accepted its evidence.  Say
        # that, instead of claiming the marker auto-confirmed anything.
        provenance = "readback_evidence_accepted"
        provenance_label = (
            "确定性回读 + 证据判定接受" if zh else "Deterministic readback, evidence accepted"
        )
        test_tool = provenance_label
    else:
        provenance = "host_verified"
        provenance_label = "Host 验证" if zh else "Host verified"
        test_tool = tool_map.get(channel, provenance_label)
    description = _report_description(row.get("description") or row.get("summary"))
    if not description or _is_generic_observation(description):
        description = _host_description(row, response_language)
    # P5: a "confirmed" finding without a target-bound evidence ref, or one whose
    # only proof is an L3 candidate, is not a confirmation.  It is downgraded to
    # a candidate and the reason is recorded on the row, so the report can never
    # show a "verified" finding the evidence does not support.
    verified, downgrade_reason = _host_finding_verification(row)
    return {
        "finding_id": str(row.get("finding_id") or ""),
        "title": str(row.get("title") or ""),
        "category": category,
        "category_label": _zh_category_label(category),
        "cwe": str(row.get("cwe") or ""),
        "risk_level": row_risk_level,
        "risk_label": _zh_risk_label(row_risk_level),
        "risk_basis": row_risk_basis,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "target": str(row.get("target") or ""),
        "param": str(row.get("param") or ""),
        "method": str(row.get("method") or ""),
        "description": description,
        "impact": str(row.get("impact") or ""),
        "poc": _report_command(row.get("poc")),
        "repro": _report_command(row.get("repro")),
        "test_tool": test_tool,
        "provenance": provenance,
        "provenance_label": provenance_label,
        "test_command": _report_command(row.get("repro")),
        "remediation": str(row.get("remediation") or ""),
        "evidence_ids": _clean_evidence_ids(row.get("evidence_refs")),
        "artifact_uris": _clean_artifact_uris(row.get("artifact_uris")),
        "evidence_notes": list(dict.fromkeys(str(x) for x in (row.get("evidence_notes") or ()))),
        "evidence_targets": list(dict.fromkeys(str(x) for x in (row.get("evidence_targets") or ()))),
        "evidence_methods": list(dict.fromkeys(str(x) for x in (row.get("evidence_methods") or ()))),
        "verified": verified,
        "status": "confirmed" if verified else "candidate",
        "downgrade_reason": downgrade_reason,
        "downgrade_reason_label": (
            ""
            if not downgrade_reason
            else _downgrade_reason_label(downgrade_reason, response_language)
        ),
        "host_proof_refs": _clean_evidence_ids(row.get("proof_refs")),
    }


def _clean_artifact_uris(value: Any) -> list[str]:
    uris: list[str] = []
    for item in value if isinstance(value, (list, tuple)) else ():
        if isinstance(item, dict):
            uri = str(item.get("artifact_uri") or "").strip()
            if uri:
                uris.append(uri)
            continue
        text = str(item or "").strip()
        if text and text.lower() != "none" and not text.startswith("{") and text not in uris:
            uris.append(text)
    return uris


def _clean_evidence_ids(value: Any) -> list[str]:
    ids: list[str] = []
    for item in _strings_from_any(value):
        for candidate in item.split(","):
            cleaned = candidate.strip()
            if not cleaned or cleaned.lower() in {"none", "null", "undefined", "nan"}:
                continue
            ids.append(cleaned)
    return list(dict.fromkeys(ids))


def _host_description(row: dict[str, Any], response_language: ResponseLanguage) -> str:
    """Human-readable description when the evidence summary is only a tool observation."""
    target = str(row.get("target") or "").strip() or "unknown"
    method = str(row.get("method") or "").strip()
    category = str(row.get("category") or "")
    title = str(row.get("title") or "").strip()
    if response_language == "zh-CN":
        label = _zh_category_label(category)
        if label == category or not label:
            label = title or "安全发现"
        suffix = f"（通过 {method} 验证）" if method else ""
        return f"目标 {target} 存在{label}{suffix}。"
    label = title or category or "Security finding"
    suffix = f" via {method}" if method else ""
    return f"{label} identified on target {target}{suffix}."


def _is_generic_observation(value: str) -> bool:
    """Detect the minimal 'tool observation for target' fallback from workspace evidence."""
    text = str(value or "").strip().lower()
    return bool(text) and (" observation" in text)


def _report_command(value: Any) -> str:
    """Normalize command tuples or legacy stringified lists to a clean one-liner."""
    if isinstance(value, (list, tuple)):
        return " ".join(str(part).strip() for part in value if str(part).strip())[:600]
    text = str(value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = ast.literal_eval(text)
            if isinstance(parsed, (list, tuple)):
                return _report_command(parsed)
        except (SyntaxError, ValueError):
            pass
    return " ".join(text.split())[:600]


def _report_description(value: Any) -> str:
    """Keep raw HTTP/HTML dumps out of report descriptions."""
    text = " ".join(str(value or "").split())
    if not text:
        return ""
    markers = (
        "<!doctype",
        "<html",
        "content-type:",
        "http/1.",
        "http/2",
        "transfer-encoding:",
    )
    # A rich model description often cites one protocol detail in parentheses
    # (for example ``HTTP 200, Content-Type: application/x-trash``).  Dropping
    # the whole description for that single clause erased valid report prose
    # and produced confirmed findings with an empty description.  Remove only
    # raw marker-bearing parentheticals/sentences, then keep the safe prose.
    text = re.sub(
        r"\([^)]*(?:content-type:|http/\d(?:\.\d)?|transfer-encoding:)[^)]*\)",
        "",
        text,
        flags=re.IGNORECASE,
    )
    text = " ".join(text.split())
    lowered = text.lower()
    if any(marker in lowered for marker in markers):
        safe_sentences = [
            sentence
            for sentence in re.split(r"(?<=[.!?。！？])\s+", text)
            if not any(marker in sentence.lower() for marker in markers)
        ]
        text = " ".join(safe_sentences).strip()
    if not text:
        return ""
    return _bounded_sentences(text, 600)


def _model_text(source: Any, field: str) -> str:
    """Read a content field off the row or object that *wrote* it.

    Both shapes reach the report: a judgement/host row is a mapping, an ASM
    candidate is an object.  Neither is a table, and neither is filled in when
    the producer said nothing -- an absent field stays absent so the renderer can
    publish "not stated by the model" instead of a platform guess.
    """

    if isinstance(source, Mapping):
        value = source.get(field)
    else:
        value = getattr(source, field, "")
    return str(value or "").strip()


def _stated_cvss(row: Mapping[str, Any]) -> tuple[float | None, str]:
    """The CVSS this row's own producer stated, as ``(score, vector)``.

    The report used to print a *class -> CVSS* table here, so a finding nobody had
    rated arrived with a rating -- the platform answering a question the model is
    better placed to answer from the evidence it read (I6.1).  What is left is
    plumbing: the model's number and vector when it stated them, and ``(None, "")``
    when it did not, which the renderer publishes as "not stated" rather than
    filling in.
    """

    def _extract_vector(text: str) -> str:
        match = re.search(r"CVSS:3\.1/[A-Za-z0-9:/._-]+", text)
        return match.group(0) if match is not None else ""

    def _extract_score(text: str, vector: str) -> Any:
        without_vector = text.replace(vector, " ") if vector else text
        match = re.search(
            r"(?<![\d.])(10(?:\.0)?|[0-9](?:\.[0-9])?)(?![\d.])",
            without_vector,
        )
        return match.group(1) if match is not None else None

    score: Any = row.get("cvss_score")
    raw_vector = str(row.get("cvss_vector") or "").strip()
    vector = _extract_vector(raw_vector)
    if score is None and raw_vector:
        score = _extract_score(raw_vector, vector)
    raw = row.get("cvss")
    if isinstance(raw, Mapping):
        if score is None:
            score = raw.get("score")
        vector = vector or _extract_vector(str(raw.get("vector") or "").strip())
    elif isinstance(raw, (int, float)) and not isinstance(raw, bool):
        if score is None:
            score = raw
    elif isinstance(raw, str):
        text = raw.strip()
        raw_text_vector = _extract_vector(text)
        vector = vector or raw_text_vector
        if score is None:
            score = _extract_score(text, raw_text_vector)
    if isinstance(score, bool):
        score = None
    if isinstance(score, str):
        text = score.strip()
        score = float(text) if _LOOKS_NUMERIC.match(text) else None
    if isinstance(score, (int, float)):
        score = float(score)
    else:
        score = None
    return score, vector


def _executed_experiment_index(events: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """Normalised target -> the experiment this run actually executed for it.

    The report printed the *candidate* command template as the reproduction step, so a reader
    could not tell "this is what ran" from "this is what somebody would run".  What ran is
    recorded (``agent_runtime.obligation_experiment``: the plan plus the answer it produced),
    so the report cites that, and the template stays where it belongs -- a labelled
    suggestion, not a reproduction.
    """

    index: dict[str, dict[str, Any]] = {}
    for event in events or ():
        event_type = str(
            getattr(event, "event_type", "")
            or (event.get("event_type") if isinstance(event, Mapping) else "")
            or ""
        )
        if event_type != _EXPERIMENT_EVENT_TYPE:
            continue
        payload = (
            getattr(event, "payload", None) if not isinstance(event, Mapping) else event.get("payload")
        )
        if not isinstance(payload, Mapping):
            continue
        plan = payload.get("plan") if isinstance(payload.get("plan"), Mapping) else {}
        observation = payload.get("observation") if isinstance(payload.get("observation"), Mapping) else {}
        url = str(plan.get("url") or payload.get("unit") or "").strip()
        key = _normalized_report_url(url)
        if not key:
            continue
        index[key] = {
            "method": str(plan.get("method") or "").strip().upper(),
            "url": url,
            "status": observation.get("status"),
            "evidence_ref": str(payload.get("evidence_ref") or ""),
            "claim_class": str(payload.get("claim_class") or ""),
        }
    return index


_EXPERIMENT_EVENT_TYPE = "agent_runtime.obligation_experiment"


_LOOKS_NUMERIC = re.compile(r"^\d{1,2}(?:\.\d+)?$")


def _candidate_finding_row(
    finding: Any,
    response_language: ResponseLanguage,
    host_validation_findings: tuple[dict[str, Any], ...],
    experiments: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    category = str(getattr(finding, "category", "") or "")
    risk_level, risk_basis = _risk_level_for_finding(
        category, getattr(finding, "severity_signal", "") or ""
    )
    # What ran beats what somebody would run: the proof loop's own experiment is the
    # reproduction; the mapping table's command is a suggestion, and it is labelled as one.
    plan = getattr(finding, "validation_plan", None) or {}
    executed = (experiments or {}).get(
        _normalized_report_url(str(getattr(finding, "url", "") or ""))
    )
    if executed:
        test_source = "executed"
        # No tool name: what ran is the request itself.  "obligation_experiment" is the
        # platform's own machinery, not a tool an operator can ask for.
        test_tool = ""
        test_command = f"{executed.get('method') or 'GET'} {executed.get('url') or ''}".strip()
    else:
        test_source = "candidate_template" if plan else ""
        test_tool = str(plan.get("tool") or "")
        test_command = ""
    return {
        "finding_id": getattr(finding, "finding_id", "") or "",
        "title": str(getattr(finding, "title", "") or ""),
        "category": category,
        "category_raw": category,
        "category_label": _zh_category_label(category),
        "cwe": _model_text(finding, "cwe"),
        "risk_level": risk_level,
        "risk_label": _zh_risk_label(risk_level),
        "risk_basis": risk_basis,
        "target": str(getattr(finding, "url", "") or ""),
        "param": str(getattr(finding, "param", "") or ""),
        "method": str(getattr(finding, "method", "") or ""),
        "description": _finding_description(finding, response_language),
        "impact": _model_text(finding, "impact"),
        "poc": _finding_poc_from_host_validation(finding, host_validation_findings),
        "repro": test_command,
        "test_tool": test_tool,
        "test_command": test_command,
        # A reader must be able to tell the two apart; the front end labels `test_source`.
        "test_source": test_source,
        "test_suggestion": str(plan.get("command") or ""),
        "test_suggestion_tool": str(plan.get("tool") or ""),
        "test_evidence_ref": str(executed.get("evidence_ref") or "") if executed else "",
        "remediation": _model_text(finding, "remediation"),
        "evidence_ids": [ref.evidence_id for ref in (getattr(finding, "evidence_refs", None) or ())],
        "artifact_uris": [ref.artifact_uri for ref in (getattr(finding, "evidence_refs", None) or ()) if ref.artifact_uri],
        "verified": _candidate_verified_by_host(finding, host_validation_findings),
        "host_proof_refs": _candidate_host_proof_refs(finding, host_validation_findings),
    }


def _finding_poc_from_host_validation(
    finding: Any,
    host_validation_findings: tuple[dict[str, Any], ...],
) -> str:
    """Extract a bounded PoC/request snippet from Host validation summaries that
    cite this candidate.  Empty when no Host proof recorded the request."""
    refs = _candidate_host_proof_refs(finding, host_validation_findings)
    if not refs:
        return ""
    for row in host_validation_findings:
        if not any(r in _strings_from_any(row.get("proof_refs")) for r in refs):
            continue
        summary = str(row.get("summary") or "")
        lines = [
            line.strip()
            for line in summary.splitlines()
            # Structural markers only: an HTTP start line, a method + path, a
            # header, a tool invocation or an explicit parameter assignment.
            # A path *name* is not evidence that a line is a request/PoC.
            if any(
                token in line
                for token in ("GET ", "POST ", "Host:", "Cookie:", "curl ", "sqlmap", "ffuf", "payload", "url=", "--data")
            )
        ]
        if lines:
            return _compact_text(" | ".join(lines), 500)
    return ""


def _candidate_verified_by_host(
    finding: Any,
    host_validation_findings: tuple[dict[str, Any], ...],
) -> bool:
    refs = _candidate_host_proof_refs(finding, host_validation_findings)
    return any("l4_control" in ref or "l5_impact" in ref or "command_primitive" in ref for ref in refs)


def _candidate_host_proof_refs(
    finding: Any,
    host_validation_findings: tuple[dict[str, Any], ...],
) -> list[str]:
    """Return Host proof refs that cite this candidate finding."""
    finding_id = str(getattr(finding, "finding_id", "") or "")
    title = str(getattr(finding, "title", "") or "")
    refs: list[str] = []
    for row in host_validation_findings:
        for ref in _strings_from_any(row.get("proof_refs")):
            if finding_id and (ref == finding_id or ref.endswith(f":{finding_id}") or finding_id in ref):
                refs.append(ref)
            elif title and title in ref:
                refs.append(ref)
    return list(dict.fromkeys(refs))[:8]


def _risk_rank(level: str) -> int:
    # ``unstated`` ranks with ``none``: a row whose severity the model never gave is not
    # evidence of impact, and it must not be pushed up by a platform table (I6.1).  The
    # row says "severity unstated" so a reader can see the gap.
    return {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "info": 1,
        "none": 0,
        "unstated": 0,
    }.get(level, 0)


def _risk_level_for_finding(category: Any, severity_signal: Any) -> tuple[str, str]:
    """Risk band for a finding row plus the basis that produced it.

    Two rules pull in opposite directions, and the honest answer is neither of the
    old ones.  r8/r9 fixed "a candidate command-injection row reads as ``info``
    because the model was quiet" by filling in a *class baseline* -- the platform
    rating the finding.  I6.1 (2026-09-18) says the rating is the model's, stated
    from the evidence it read and re-asked inside the run if it did not, so
    the baseline is gone.  What remains: a stated severity is published as-is
    (``severity_signal``), and an unstated one is published *as unstated*
    (``severity_unstated``) rather than silently downgraded to ``info`` or upgraded
    by a table.
    """

    # ``_risk_level`` defaults to "info", so the raw signal has to be checked first:
    # otherwise "the model said nothing" and "the model rated it info" are the same row.
    if str(severity_signal or "").strip():
        level = str(_risk_level(str(severity_signal or "")) or "").strip().lower()
        if level and level != "none":
            return level, "severity_signal"
    return "unstated", "severity_unstated"


def _risk_level(severity_signal: str) -> str:
    normalized = str(severity_signal or "").lower()
    if normalized in {"critical", "high"} or "critical" in normalized:
        return "critical" if "critical" in normalized else "high"
    if normalized in {"medium", "moderate"}:
        return "medium"
    if normalized in {"low", "info", "informational"}:
        return "low" if normalized == "low" else "info"
    return normalized or "info"


def _deterministic_observation_verdict(row: Mapping[str, Any]) -> dict[str, Any]:
    """Label scanner/technology rows as observations when no proof is bound.

    Only rows that *have no target-bound host proof* are eligible: the moment a
    channel carries L4/L5/command evidence it is a finding and must be judged on
    that evidence, never reclassified by its title.
    """

    status = str(row.get("status") or "").strip().lower()
    if row.get("host_proof_refs") or row.get("verified"):
        return dict(row)
    if status not in {"", "candidate", "observation"}:
        return dict(row)
    title = str(row.get("title") or "").lower()
    if not any(marker in title for marker in _OBSERVATION_TITLE_MARKERS):
        return dict(row)
    updated = dict(row)
    updated["status"] = "observation"
    updated["downgrade_reason"] = "scanner_observation_without_target_bound_proof"
    updated["downgrade_reason_label"] = (
        "扫描器/技术指纹观测（无目标绑定实证），不是漏洞结论"
    )
    return updated


_OBSERVATION_TITLE_MARKERS = (
    " - detect",
    " detection",
    "detection -",
    "fingerprint",
    "potential web exposure signal",
    "login interface",
    "login-interface",
    "readme",
    "disclosure:",
    "autoindex",
    "directory listing",
    "missing security header",
    "cookie",
)


def _missing_model_finding_fields(row: Mapping[str, Any]) -> tuple[str, ...]:
    """Return required finding prose the model did not author.

    A ledger-accepted *coverage* claim (for example the objective's
    ``target_review``) proves that a surface was reviewed; it is not a
    vulnerability.  When such a row reaches the report without the finding
    fields the claim contract requires, publishing it as a confirmed finding
    inflates the result and invents an impact the model never stated.
    """

    return tuple(
        field
        for field in _MODEL_FINDING_REQUIRED_FIELDS
        if not str(row.get(field) or "").strip()
    )


_MODEL_FINDING_REQUIRED_FIELDS = ("impact", "poc", "remediation")


def _is_surface_observation(item: Mapping[str, Any]) -> bool:
    """A row with no verdict and no evidence is a surface observation."""

    status = str(item.get("status") or "").strip().lower()
    if status == "observation":
        # An explicit deterministic verdict ("this is a scanner/technology
        # observation, not a finding") belongs in the observations module too.
        return True
    return not status and not item.get("evidence_ids")


def _finding_description(finding: Any, response_language: ResponseLanguage = "en-US") -> str:
    zh = response_language == "zh-CN"
    target = str(finding.url or "") if getattr(finding, "url", None) else ""
    param = str(finding.param or "") if getattr(finding, "param", None) else ""
    detail = " ".join(str(item) for item in _strings_from_any(getattr(finding, "detail", "") or getattr(finding, "notes", "") or "")).strip()
    if zh:
        text = f"目标 {target or '未知'}上发现了‬{getattr(finding, 'title', '') or '未命名发现'}。"
        if param:
            text += f"参数：{param}。"
        if detail:
            text += f" 详情：{_compact_text(detail, 300)}"
        return text
    text = f"{getattr(finding, 'title', '') or 'Unnamed finding'} on target {target or 'unknown'}."
    if param:
        text += f" Parameter: {param}."
    if detail:
        text += f" Detail: {_compact_text(detail, 300)}"
    return text


