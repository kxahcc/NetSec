from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlparse

from .report_sections import QUOTA_LABELS, RISK_MODE_LABELS


def _report_bounded_sentences(value: Any, limit: int) -> str:
    """Truncate at a sentence boundary instead of cutting mid-sentence."""
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    for sep in ("。", "；", ". ", "\n", " - ", "："):
        cut = text.rfind(sep, 0, limit)
        if cut > limit * 0.45:
            return text[: cut + len(sep)].rstrip() + "……"
    return text[:limit].rstrip() + "……"


_CVSS31_METRICS_RE = re.compile(
    r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/"
    r"C:[NLH]/I:[NLH]/A:[NLH]"
)


def _valid_cvss31_vector(value: str) -> bool:
    """Return True when ``value`` is a legal CVSS 3.1 metric sequence.

    Accepts either ``CVSS:3.1/AV:N/...`` or the bare ``AV:N/...`` form so the
    report writer's commonly emitted variants are both accepted; the metrics
    after the optional version prefix must match the CVSS 3.1 shape exactly.
    """
    text = str(value or "").strip().strip("`*_ ").rstrip("。；;,，")
    if not text:
        return False
    if "CVSS:" in text and "CVSS:3.1/" not in text:
        return False
    # Markdown emphasis and explanatory text around the vector are ordinary
    # model formatting, not a malformed CVSS value.  Extract the metric
    # sequence itself before applying the exact shape check.
    embedded = re.search(
        r"(?:CVSS:3\.1/)?(" + _CVSS31_METRICS_RE.pattern + r")",
        text,
    )
    if embedded is not None:
        text = embedded.group(1)
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    elif text.startswith("CVSS:3.0/"):
        # The report contract asks for CVSS 3.1 specifically; treat 3.0 as
        # invalid so it is corrected rather than silently accepted.
        return False
    return bool(_CVSS31_METRICS_RE.fullmatch(text))


def _report_context_readable(context: dict[str, Any]) -> dict[str, Any]:
    context = context if isinstance(context, dict) else {}
    snapshot = context.get("host_report_snapshot") or {}
    counts = snapshot.get("counts") if isinstance(snapshot, dict) else {}
    closing = context.get("obligation_close") or {}
    summary = closing.get("summary") if isinstance(closing, dict) else {}
    return {
        "目标": str(snapshot.get("host_run_id") or ""),
        "确认发现数": int((counts or {}).get("confirmed_finding_count") or 0),
        "覆盖债务数": int((counts or {}).get("coverage_debt_count") or 0),
        "机制假设数": int((counts or {}).get("mechanism_hypothesis_count") or 0),
        "证明尝试数": int((counts or {}).get("proof_attempt_count") or 0),
        "证据数": int((counts or {}).get("evidence_count") or 0),
        "义务总数": int((summary or {}).get("obligation_total") or 0),
        "未结义务数": int((summary or {}).get("open_obligation_count") or 0),
        "收口就绪": bool(closing.get("ready")) if isinstance(closing, dict) else False,
    }


def _json_dumps_readable(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=1, default=str)


def _readable_scope(scope: Any) -> dict[str, Any]:
    # The dossier used to hand the report writer the raw scope document, so the model echoed its
    # field names into the narrative ("拒绝模式：无（denied_patterns 为空）", "凭据：credential_ref_count
    # = 0").  A field name is not a fact a reader needs; the fact is what the field says.
    if not isinstance(scope, dict):
        return {}
    quotas = scope.get("quotas") if isinstance(scope.get("quotas"), dict) else {}
    # One vocabulary, two readers: the renderer (``reporting._scope_section``) and this dossier
    # shaper used to keep separate copies of the same labels.
    quota_labels = QUOTA_LABELS["zh-CN"]
    risk_modes = RISK_MODE_LABELS["zh-CN"]
    return {
        "项目名": str(scope.get("title") or ""),
        "授权根": list(scope.get("allowed_roots") or ()),
        "风险模式": risk_modes.get(
            str(scope.get("risk_mode") or ""), str(scope.get("risk_mode") or "未设置")
        ),
        "拒绝模式": list(scope.get("denied_patterns") or ()),
        "配额上限": {quota_labels.get(key, key): value for key, value in sorted(quotas.items())},
        "凭据条数": len(scope.get("credential_refs") or ()),
        "证明通道": list(scope.get("proof_channels") or ()),
        "任务目标": str(scope.get("objectives") or ""),
        "补充说明": str(scope.get("roe_notes") or ""),
    }


def _readable_results_dossier(dossier: dict[str, Any]) -> dict[str, Any]:
    def _material_readable(m: dict[str, Any]) -> str:
        parts = []
        for label, key in (
            ("工具", "tool_id"),
            ("方法", "method"),
            ("URL", "url"),
            ("命令", "command"),
            ("摘要", "summary"),
            ("关键事实", "facts"),
        ):
            val = str(m.get(key) or "").strip()
            if val:
                parts.append(f"{label}: {val}")
        return _report_bounded_sentences(" | ".join(parts), 320)

    def _finding_readable(item: dict[str, Any], index: int, *, candidate: bool = False) -> dict[str, Any]:
        status = "已由 Host 验证" if item.get("verified") else "候选"
        if candidate:
            # Candidates are compressed so the full confirmed list always
            # fits inside the bounded prompt context (truncation previously
            # dropped verified findings, producing reports with only two
            # confirmed entries).  Compression must still retain the evidence
            # pointer: dropping it made the writer state that candidates had no
            # evidence even though every row in the API carried evidence ids.
            number_map = dossier.get("evidence_number_map") or {}
            evidence_ids = list(item.get("evidence_ids") or ())[:12]
            numbered = [
                f"证据 {number_map[evidence_id]}"
                for evidence_id in evidence_ids
                if number_map.get(evidence_id)
            ]
            return {
                "序号": index,
                "标题": str(item.get("title") or ""),
                "类别": str(item.get("category_label") or item.get("category") or ""),
                "风险等级": str(item.get("risk_level") or ""),
                "目标": str(item.get("target") or ""),
                "参数": str(item.get("param") or ""),
                "方法": str(item.get("method") or ""),
                "测试方式": str(item.get("test_tool") or ""),
                "证据引用": (
                    "、".join(numbered)
                    if numbered
                    else (
                        "、".join(
                            f"证据 {offset}"
                            for offset in range(1, len(evidence_ids) + 1)
                        )
                        if evidence_ids
                        else "-"
                    )
                ),
                "状态": status,
                "待验证项": _report_bounded_sentences(item.get("verification_summary") or item.get("description") or "", 240),
            }
        target = str(item.get("target") or "").strip()
        method = str(item.get("method") or "").strip()
        param = str(item.get("param") or "").strip()
        notes = list(dict.fromkeys(str(x) for x in (item.get("evidence_notes") or ())))
        targets = list(dict.fromkeys(str(x) for x in (item.get("evidence_targets") or ())))
        methods = list(dict.fromkeys(str(x) for x in (item.get("evidence_methods") or ())))
        if not target and targets:
            target = targets[0]
        if not method:
            method = methods[0] if methods else ""
            if not method:
                for note in notes:
                    upper = note.upper()
                    for m in ("POST", "GET", "PUT", "DELETE", "PATCH"):
                        if m in upper:
                            method = m
                            break
                    if method:
                        break
        evidence_ids = list(item.get("evidence_ids") or ())[:12]
        material_dicts = [
            dict(m) for m in (item.get("evidence_material") or ())
            if isinstance(m, dict) and any(m.get(k) for k in ("tool_id", "method", "url", "command", "summary", "facts"))
        ]
        material = list(dict.fromkeys(_material_readable(m) for m in material_dicts))

        # Backfill target / method from the actual probe material so the
        # report writer never has to fall back to "-".
        if not target:
            for m in material_dicts:
                raw_url = str(m.get("url") or "").strip()
                if raw_url:
                    try:
                        parsed = urlparse(raw_url if "://" in raw_url else f"//{raw_url}")
                        target = f"{parsed.scheme or 'http'}://{parsed.netloc}" if parsed.netloc else raw_url
                    except Exception:  # noqa: BLE001 - best-effort target backfill
                        target = raw_url
                    break
        if not method:
            for m in material_dicts:
                mm = str(m.get("method") or "").strip()
                if mm:
                    method = mm
                    break
        if not param:
            for m in material_dicts:
                mp = str(m.get("param") or "").strip()
                if mp:
                    param = mp
                    break
        if not material:
            for note in notes:
                material.append(_report_bounded_sentences(note, 180))
        if not material:
            material.append(_report_bounded_sentences(item.get("verification_summary") or item.get("description") or "", 300))
        material = material[:5]
        poc = str(item.get("poc") or "").strip()
        repro = str(item.get("repro") or "").strip()
        if not poc or not repro:
            action_tokens = ("POST", "GET", "http", "curl", "sqlmap", "payload", "canary", "=", "&", "?" )
            candidate = None
            for m in material_dicts:
                for key in ("command", "summary", "url"):
                    val = str(m.get(key) or "").strip()
                    if val and any(t in val.upper() or t in val for t in action_tokens):
                        candidate = val
                        break
                if candidate:
                    break
            if not candidate:
                candidate = next((m for m in material if any(t in m.upper() or t in m for t in action_tokens)), None)
            if not candidate:
                candidate = material[0] if material else ""
            if not poc:
                poc = candidate
            if not repro:
                repro = candidate
        number_map = dossier.get("evidence_number_map") or {}
        numbered = [
            f"证据 {number_map[eid]}"
            for eid in evidence_ids
            if number_map.get(eid)
        ]
        evidence_refs_readable = (
            "、".join(numbered)
            if numbered
            else "、".join(f"证据 {i}" for i in range(1, len(evidence_ids) + 1))
        )
        if evidence_refs_readable:
            evidence_refs_readable += "（详见证据浏览器）"
        else:
            evidence_refs_readable = "-"
        return {
            "序号": index,
            "标题": str(item.get("title") or ""),
            "类别": str(item.get("category_label") or item.get("category") or ""),
            "CWE": str(item.get("cwe") or ""),
            "原始风险等级": str(item.get("risk_level") or ""),
            "已声明的风险等级": str(item.get("risk_level") or "未声明"),
            "已声明的 CVSS": (
                f"{item.get('cvss_score')}（{item.get('cvss_vector')}）"
                if item.get("cvss_score") is not None
                else "未声明"
            ),
            "目标": target or "-",
            "参数": param or "-",
            "方法": method or "-",
            "状态": status,
            "现有描述": _report_bounded_sentences(item.get("description") or "", 300),
            "影响": _report_bounded_sentences(item.get("impact") or "", 260),
            "现有 PoC": _report_bounded_sentences(poc, 260),
            "现有复现": _report_bounded_sentences(repro, 260),
            "测试方式": str(item.get("test_tool") or ""),
            "验证摘要": _report_bounded_sentences(item.get("verification_summary") or "", 360),
            "证据引用（可读）": evidence_refs_readable,
            "证据素材": material,
            "修复建议": _report_bounded_sentences(item.get("remediation") or "", 300),
        }

    # Pass each confirmed finding individually with its full fields
    # (evidence ids, target, param, method). Class-level merging produced
    # generic titles like "其他（目标）" and dropped evidence refs.
    verified_findings = dossier.get("verified_findings") or []
    confirmed = [
        _finding_readable(item, index)
        for index, item in enumerate(verified_findings, start=1)
    ]
    candidates = [
        _finding_readable(item, index, candidate=True)
        for index, item in enumerate(dossier.get("candidate_findings", []), start=1)
    ]

    def _risk_counts(items: list[dict[str, Any]]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in items:
            level = str(item.get("原始风险等级") or item.get("风险") or "info").lower()
            counts[level] = counts.get(level, 0) + 1
        return counts
    judgements: list[dict[str, Any] | str] = []
    evidence_number_map = dossier.get("evidence_number_map") or {}
    for row in dossier.get("judgement_rows", []):
        summary = str(row.get("summary") or "")
        if any(token in summary for token in ("机器裁决", "Machine verdict", "Benchmark proof submission", "判定提交")):
            judgements.append(summary[:400])
            continue
        status = str(row.get("status") or "").strip().lower()
        if status not in {
            "accepted",
            "refuted",
            "inconclusive",
            "needs_evidence",
            "not_attempted",
        }:
            continue
        evidence_numbers = [
            evidence_number_map[evidence_id]
            for evidence_id in (row.get("proof_refs") or ())
            if evidence_number_map.get(evidence_id)
        ]
        judgements.append(
            {
                "判定": {
                    "accepted": "接受",
                    "refuted": "否定",
                    "inconclusive": "证据不足",
                    "needs_evidence": "需要补充证据",
                    "not_attempted": "未尝试",
                }[status],
                "类别": str(
                    row.get("category")
                    or row.get("claim_kind")
                    or ""
                ),
                "目标": str(row.get("target") or ""),
                "证据": (
                    "、".join(f"证据 {number}" for number in evidence_numbers)
                    if evidence_numbers
                    else "-"
                ),
                "理由": _report_bounded_sentences(summary, 360),
            }
        )
    return {
        "项目名": dossier.get("project_name", ""),
        "确认发现数": dossier.get("confirmed_count", 0),
        "候选发现数": len(candidates),
        "最高风险": dossier.get("highest_risk", "none"),
        "目标": dossier.get("targets", []),
        # Labelled, not the raw document: whatever key names survive here are what the model
        # tends to quote back into the narrative (C.50).
        "授权范围": _readable_scope(dossier.get("scope")),
        "证明通道": dossier.get("proof_channels", []),
        "提交次数": len(dossier.get("submission_rows", [])),
        "已确认漏洞": confirmed,
        "候选发现与观察": candidates,
        "风险统计": {
            "已确认": _risk_counts(confirmed),
            "候选": _risk_counts(candidates),
        },
        "判定反馈": judgements,
        "执行完整性与目标影响": [
            {
                "运行": str(item.get("run_id") or ""),
                "Host 终态": str(item.get("host_terminal_status") or ""),
                "失败归属": str(item.get("failure_owner") or ""),
                "失败原因": str(item.get("terminal_reason") or ""),
                "安全分类": str(item.get("security_classification") or ""),
                "目标可用性结论": str(item.get("target_availability_conclusion") or ""),
                "目标影响 finding": list(item.get("target_impact_finding_ids") or []),
                "报告边界": str(item.get("reporting_note") or ""),
            }
            for item in (dossier.get("execution_integrity_rows") or [])
            if isinstance(item, dict)
        ],
        "执行时间线": list(dossier.get("timeline_rows") or [])[:30],
        "报告事实": _report_context_readable(dossier.get("report_context") or {}),
    }


def _readable_audit_dossier(dossier: dict[str, Any]) -> dict[str, Any]:
    metrics = dossier.get("audit_metrics", {})
    stats = dossier.get("aggregated_stats", {})
    stage_stats = dossier.get("stage_stats") or []
    timeline = dossier.get("timeline_rows") or []
    host_runs = dossier.get("host_run_rows") or []
    evidence_rows = dossier.get("evidence_rows") or []
    agent_actions = dossier.get("agent_action_rows") or []
    return {
        "项目名": dossier.get("project_name", ""),
        "基础指标": {
            "目标数": int(metrics.get("asset_count") or 0),
            "确认发现数": int(dossier.get("confirmed_count") or 0),
            "候选发现数": int(dossier.get("candidate_count") or 0),
            "证据数": int(metrics.get("evidence_ref_count") or 0),
            "Host 运行数": int(metrics.get("host_run_count") or 0),
            "运行状态": (
                f"完成 {int(metrics.get('completed_host_run_count') or 0)} / "
                f"失败 {int(metrics.get('failed_host_run_count') or 0)} / "
                f"暂停 {int(metrics.get('paused_host_run_count') or 0)} / "
                f"取消 {int(metrics.get('cancelled_host_run_count') or 0)}"
            ),
        },
        "模型与成本": {
            "统计口径": (
                "模型调用、Token、缓存、耗时与成本来自报告生成开始前的运行账本；"
                "不包含随后撰写本报告自身产生的模型调用。"
            ),
            "模型调用数": int(stats.get("model_call_count") or 0),
            "完成调用": int(stats.get("completed_calls") or 0),
            "失败调用": int(stats.get("failed_calls") or 0),
            "工具调用数": int(stats.get("tool_call_count") or 0),
            "Token 总量": int(stats.get("total_tokens") or 0),
            "提示 Token": int(
                stats.get("prompt_tokens")
                or (
                    int(stats.get("cached_prompt_tokens") or 0)
                    + int(stats.get("uncached_prompt_tokens") or 0)
                )
            ),
            "完成 Token": int(stats.get("completion_tokens") or 0),
            "缓存命中 Token": int(stats.get("cached_prompt_tokens") or 0),
            "未命中 Token": int(stats.get("uncached_prompt_tokens") or 0),
            "缓存命中率": f"{float(stats.get('cache_hit_rate') or 0) * 100:.1f}%",
            "累计耗时毫秒": int(stats.get("duration_ms") or 0),
            "估算成本（USD）": round(float(stats.get("estimated_cost_usd") or 0.0), 6),
        },
        "分阶段模型与工具统计": [
            {
                "阶段": str(item.get("stage") or item.get("stage_id") or ""),
                "模型调用": int(item.get("model_call_count") or 0),
                "完成": int(item.get("completed_calls") or 0),
                "失败": int(item.get("failed_calls") or 0),
                "Token": int(item.get("total_tokens") or 0),
                "缓存命中": int(item.get("cached_prompt_tokens") or 0),
                "工具调用": int(item.get("tool_call_count") or 0),
                "耗时毫秒": int(item.get("duration_ms") or 0),
                "估算成本（USD）": round(float(item.get("estimated_cost_usd") or 0.0), 6),
            }
            for item in stage_stats
        ],
        "执行时间线（按阶段汇总）": [
            {
                "阶段": str(item.get("阶段") or item.get("stage") or item.get("node") or ""),
                "推进次数": int(item.get("推进次数") or item.get("count") or 0),
                "状态分布": str(item.get("状态分布") or item.get("statuses") or ""),
                "起止": str(item.get("起止") or item.get("window") or ""),
                "耗时": str(item.get("耗时") or item.get("duration") or ""),
            }
            for item in timeline
        ],
        "Host 运行记录": [
            {
                "run_id": str(item.get("run_id") or ""),
                "状态": str(item.get("status") or ""),
                "目标": str(item.get("target") or ""),
                "Token 总量": int(item.get("llm_total_tokens") or 0),
                "缓存命中 Token": int(item.get("llm_cached_prompt_tokens") or 0),
                "缓存命中率": f"{float(item.get('llm_cache_hit_rate') or 0) * 100:.1f}%",
                "执行入口": str(item.get("graph_entrypoint") or ""),
                "证据同步数": int(item.get("evidence_sync_count") or 0),
                "结束说明": _report_bounded_sentences(
                    item.get("last_message") or "",
                    500,
                ),
            }
            for item in host_runs
        ],
        "证据与产物": [
            {
                "run_id": str(item.get("run_id") or ""),
                "证据引用数": int(item.get("evidence_ref_count") or 0),
                "产物数": int(item.get("artifact_count") or 0),
                "检查点数": int(item.get("checkpoint_count") or 0),
                "快照正常": bool(item.get("snapshot_ok")),
                "最新摘要": _report_bounded_sentences(item.get("latest_recap_headline") or "", 200),
            }
            for item in evidence_rows
        ],
        "Agent 动作": [
            {
                "类型": str(item.get("action_type") or ""),
                "状态": str(item.get("status") or ""),
                "风险": str(item.get("risk") or ""),
                "建议操作": _report_bounded_sentences(item.get("operator_action") or "", 200),
            }
            for item in agent_actions
        ],
        "审计事件数": int(metrics.get("event_count") or 0),
        "报告事实": _report_context_readable(
            dossier.get("report_context") or {},
        ),
    }


def _report_section_body(markdown: str, heading: str) -> str:
    """Text between ``heading`` and the next heading of the same/higher level."""

    index = markdown.find(heading)
    if index < 0:
        return ""
    rest = markdown[index + len(heading) :]
    # The report's own sub-sections are `### ...`, so only an `#`/`##` heading
    # ends this section -- cutting at `###` would drop every finding entry.
    match = re.search(r"^#{1,2}\s", rest, re.MULTILINE)
    return rest[: match.start()] if match else rest


def _count_finding_entries(section: str) -> int:
    """Finding entries in a section: one per ``#### <n>. Title`` (or bare number).

    Sub-section headings such as ``### 已确认漏洞`` sit between the section
    heading and its entries and must not be counted as findings, otherwise a
    dropped entry could be masked by an extra heading.
    """

    level4 = len(re.findall(r"(?m)^####\s+\S", section))
    numbered = len(re.findall(r"(?m)^\s*(?:\*\*)?\d+[.、)]\s*\S", section))
    return max(level4, numbered)


def _count_listed_items(section: str) -> int:
    """Rows of a section's table, or its bullet/numbered lines, whichever is more."""

    table_rows = 0
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = stripped.strip("|").replace("|", "")
        if cells.strip() and set(cells.strip()) <= set("-: "):
            continue  # header separator
        table_rows += 1
    # the first counted row is the table header
    table_rows = max(0, table_rows - 1)
    bullets = len(re.findall(r"(?m)^\s*[-*+]\s+\S", section))
    numbered = len(re.findall(r"(?m)^\s*\d+[.、)]\s+\S", section))
    return max(table_rows, bullets, numbered)


def _coverage_gaps(
    markdown: str,
    *,
    findings_heading: str,
    observations_heading: str,
    expected_findings: int,
    expected_observations: int,
) -> str:
    """What the prose is missing, as a sentence for the retry feedback.

    Deliberately **count-based, not title-based**: the writer is explicitly
    allowed to rewrite titles professionally, so matching title text would
    reject correct reports (measured: it rejected every attempt and forced the
    deterministic fallback).  The format is contractual instead -- one entry per
    finding, one row per observation -- and the counts are compared against the
    fact bundle, which catches both omission and merging while staying
    independent of wording.
    """

    problems: list[str] = []
    if expected_findings:
        entries = _count_finding_entries(_report_section_body(markdown, findings_heading))
        if entries < expected_findings:
            problems.append(
                f"漏洞发现章节只有 {entries} 条条目，事实上下文中为 {expected_findings} 条"
                "（每条发现必须有独立编号条目，不得合并或省略）"
            )
    if expected_observations:
        items = _count_listed_items(_report_section_body(markdown, observations_heading))
        if items < expected_observations:
            problems.append(
                f"攻击面观测章节只有 {items} 条记录，事实上下文中为 {expected_observations} 条"
                "（每条观测必须单独列出）"
            )
    return "；".join(problems)


def _report_semantic_gaps(
    markdown: str,
    *,
    confirmed_total: int,
    has_operator_objective: bool,
    has_poc: bool,
    has_timeline: bool,
) -> tuple[str, ...]:
    """Detect contradictions that section/count validation cannot see."""

    lowered = str(markdown or "").casefold()
    # Candidate entries must state that they are not yet verified.  That is a
    # local statement about the candidate, not a denial that confirmed findings
    # exist elsewhere in the report.  Keep candidate observations out of the
    # whole-report confirmation-denial scan while retaining the scan for the
    # executive summary, scope and confirmed-entry sections.
    lowered_for_confirmation = re.sub(
        r"(?ims)^###\s*(?:候选发现与观察|Candidate Findings(?:\s*&\s*Observations)?)\s*$"
        r".*?(?=^##\s+|\Z)",
        "",
        lowered,
    )
    # A remediation table may legitimately say that a *candidate* has no PoC;
    # that is a section-local fact, not a denial of the confirmed findings'
    # PoCs. Whole-report denials elsewhere still fail the guard.
    lowered_for_poc = re.sub(
        r"(?ms)^##\s*(?:修复建议汇总|Remediation Summary)\s*$.*?(?=^##\s+|\Z)",
        "",
        lowered,
    )
    problems: list[str] = []

    def _matches(*patterns: str) -> bool:
        return any(re.search(pattern, lowered) is not None for pattern in patterns)

    confirmed_patterns = (
        r"(?:没有|无|不存在|未发现|未确认|未识别|未提供|未包含|不包含|不声明)[^。；\n]{0,20}"
        r"(?:已确认|确认的)[^。；\n]{0,20}(?:漏洞|结论|发现|结果|finding|conclusion)",
        r"(?:已确认|确认的)[^。；\n]{0,20}(?:漏洞|结论|发现|结果)"
        r"[^。；\n]{0,20}(?:为0|为零|不存在|没有|无)",
        r"(?:本节|本范围|本报告)[^。；\n]{0,32}"
        r"(?:不声明|不包含|没有|未提供|不存在)[^。；\n]{0,24}"
        r"(?:确认结果|确认结论|已确认|漏洞发现)",
        r"no confirmed (?:finding|conclusion|vulnerabilit)",
        r"zero confirmed (?:finding|conclusion|vulnerabilit)",
    )
    matched_confirmation_denial = next(
        (
            match
            for pattern in confirmed_patterns
            if (match := re.search(pattern, lowered_for_confirmation))
        ),
        None,
    )
    if confirmed_total > 0 and matched_confirmation_denial is not None:
        problems.append(
            f"事实上下文包含 {confirmed_total} 条已确认发现，但报告正文声称零确认或没有确认结论"
            f"（原文：{matched_confirmation_denial.group(0)[:160]}）"
        )
    if has_operator_objective and _matches(
        r"(?:未提供|缺少|没有(?:提供)?)(?:单独的)?"
        r"(?:项目任务目标|项目目标|operator objective)",
        r"(?<!单)(?:任务目标|测试目标)[^。；\n]{0,20}(?:为空|缺失|未提供|不存在)",
        r"(?:项目目标|项目任务目标|operator objective)[^。；\n]{0,24}"
        r"(?:为空|缺失|未提供|不存在|没有)",
        r"no task objective was provided",
        r"task objective was (?:not provided|missing|empty)",
    ):
        problems.append("事实上下文已经包含 operator_objective，但报告声称任务目标缺失")
    if has_poc and any(
        re.search(pattern, lowered_for_poc) is not None
        for pattern in (
            r"(?:本报告|全文|报告正文|事实上下文)[^。；\n]{0,24}"
            r"(?:未提供|没有|不包含|缺少)[^。；\n]{0,20}(?:poc|概念验证)",
            r"(?:未提供|没有|无)[^。；\n]{0,24}(?:外部)?证明通道"
            r"[^。；\n]{0,35}(?:不展示|不推断|没有|不含)[^。；\n]{0,16}"
            r"(?:poc|概念验证|利用链)",
            r"no poc was provided",
            r"poc was (?:not provided|omitted|missing)",
            r"(?:this report|the report|the factual context) (?:does not|did not) "
            r"(?:provide|include|contain) (?:any )?poc",
        )
    ):
        problems.append("事实上下文已经包含已确认发现的 PoC 资料，但报告声称未提供 PoC")
    if has_timeline and _matches(
        r"(?:项目|全局|本报告|报告正文|本次评估)[^。；\n]{0,24}"
        r"(?:未提供|没有|缺少|不包含)[^。；\n]{0,20}(?:执行)?时间线",
        r"未提供(?:执行)?时间线",
        r"timeline was not provided",
        r"no timeline was provided",
    ):
        problems.append("事实上下文已经包含执行时间线，但报告声称时间线缺失")
    if confirmed_total > 0 and _matches(
        r"(?:本报告|报告|本文|报告正文)[^。；\n]{0,24}"
        r"(?:不|未)[^。；\n]{0,12}(?:自行)?(?:赋值|评分|评级|评定)"
    ):
        problems.append("报告自行给出了风险/CVSS 字段，却又声称报告不自行评级")
    return tuple(problems)


_REPORT_WRITER_STABLE_RULES = (
    "Use only the supplied factual context. Do not invent unsupported findings, evidence, "
    "PoCs, timelines, or metrics. When report-specific instructions require a risk/CVSS "
    "assessment for a confirmed finding, derive it from the cited evidence and label it as "
    "the report's assessment; never claim the report does not assess risk.\n"
    "Never expose internal identifiers such as finding_id, evidence_id, task_id, engagement_id, "
    "report_id, mission_id, conversation_id, artifact paths, or platform field names.\n"
    "Every conclusion must remain within the stated report scope. If a fact is absent, say that "
    "it was not provided instead of guessing.\n"
    "Write complete Markdown and preserve every supplied finding and observation required by "
    "the report-specific instructions that follow.\n\n"
    "Report integrity rules:\n"
    "1. Separate observations, hypotheses, candidates, and confirmed conclusions. An observation "
    "is something seen; a candidate is a possibility; a confirmed conclusion requires the "
    "evidence cited by the factual context.\n"
    "2. Never promote a technology fingerprint, reachable page, directory, login form, WAF "
    "reading, or unverified input point into a vulnerability conclusion by itself.\n"
    "3. When a finding is confirmed, state its class, target endpoint, parameter when relevant, "
    "HTTP method, impact, reproduction essentials, and evidence references in the report's own "
    "language. Use '-' only when the factual context genuinely does not supply a value.\n"
    "4. Use readable evidence numbering when the report-specific instructions request it. Never "
    "print raw evidence ids, artifact paths, hashes, task ids, or internal references.\n"
    "5. Explain uncertainty honestly. If coverage, authorization, tool failure, budget, or an "
    "operator gate limited the assessment, say what was not tested and why.\n"
    "6. Do not claim an entire target is safe when the report only covers the stated scope or "
    "when open items remain. A zero-confirmed result means no confirmed conclusion in that "
    "scope, not proof of absence.\n"
    "7. Prefer compact professional tables for observations, statistics, timelines, and tool "
    "usage. Avoid raw JSON, log dumps, internal enum values, and field names.\n"
    "8. Keep remediation operational and specific to the demonstrated issue. Do not invent "
    "compensating controls that the factual context does not support.\n"
    "9. Maintain the requested report language throughout, while preserving established "
    "technical abbreviations such as SQLi, XSS, RCE, CWE, CVSS, PoC, HTTP, and URL.\n"
    "10. Finish the complete document in one response. Do not ask the operator for information "
    "that is already present in the factual context.\n\n"
    "Quality and reconciliation rules:\n"
    "11. The executive summary must answer what was tested, what was confirmed, what remains "
    "uncertain, and what the operator should do next. It should not merely repeat section "
    "headings.\n"
    "12. Distinguish technical impact from business impact. A database version readback, command "
    "output, authenticated page access, file read, upload, or state change is evidence of a "
    "different impact; describe the demonstrated effect rather than the most dramatic possible "
    "outcome.\n"
    "13. A vulnerability class is not established by a tool name, URL path, module name, or "
    "banner alone. The report may state a candidate only when the factual context supports it.\n"
    "14. When the context supplies model, token, cache, cost, duration, or tool statistics, "
    "reconcile the numbers without reinterpreting them. If two readings measure different "
    "scopes, keep them separate instead of forcing them to agree.\n"
    "15. Timelines must preserve causality: preparation, execution, observation, judgement, "
    "repair, and reporting are different stages. Do not move an event earlier just to make the "
    "story smoother.\n"
    "16. Tables should expose the fields a reader needs to act: stage or observation, target, "
    "parameter or unit, method, result, evidence reference, and next step where applicable.\n"
    "17. Use risk language consistently with the supplied rating or CVSS basis. If a confirmed "
    "finding has no pre-existing rating, derive one from demonstrated evidence exactly where the "
    "report-specific instructions require it, and present it as the report's assessment; never "
    "silently assign a platform default or claim the report does not rate.\n"
    "18. Do not turn defensive recommendations into a claim that the issue was exploited "
    "destructively. Recommendations follow from demonstrated evidence and likely impact.\n"
    "19. If the context names skipped, deferred, failed, or untested work, preserve that "
    "limitation in the relevant section and in the executive summary when it affects coverage.\n"
    "20. Before finishing, check that every required section exists, every required finding and "
    "observation is present, no internal identifier leaked, and no unsupported conclusion was "
    "added."
)


class _ReportWriterOutputExhausted(RuntimeError):
    """The provider used the full completion budget before finishing a section."""


_REPORT_WRITER_RESULTS_HEADINGS = {
    "zh-CN": {
        "执行摘要": "执行摘要",
        "范围与授权": "范围与授权",
        "测试方法与限制": "测试方法与限制",
        "判定反馈": "判定反馈",
        "执行完整性与目标影响": "执行完整性与目标影响",
        "攻击面观测": "攻击面观测",
        "漏洞发现": "漏洞发现",
        "修复建议汇总": "修复建议汇总",
    },
    "en-US": {
        "执行摘要": "Executive Summary",
        "范围与授权": "Scope & Authorization",
        "测试方法与限制": "Testing Approach & Limitations",
        "判定反馈": "Judgement Feedback",
        "执行完整性与目标影响": "Execution Integrity & Target Impact",
        "Execution Integrity & Target Impact": "Execution Integrity & Target Impact",
        "攻击面观测": "Attack-Surface Observations",
        "漏洞发现": "Vulnerability Findings",
        "修复建议汇总": "Remediation Summary",
    },
}


_REPORT_WRITER_AUDIT_HEADINGS = {
    "zh-CN": {
        "过程概述": "过程概述",
        "执行时间线": "执行时间线",
        "模型与成本": "模型与成本",
        "工具调用统计": "工具调用统计",
        "证据与产物": "证据与产物",
        "Host 运行记录": "Host 运行记录",
        "Agent 动作与审计事件": "Agent 动作与审计事件",
    },
    "en-US": {
        "过程概述": "Process Overview",
        "执行时间线": "Execution Timeline",
        "模型与成本": "Model & Cost",
        "工具调用统计": "Tool Usage Statistics",
        "证据与产物": "Evidence & Artifacts",
        "Host 运行记录": "Host Run Records",
        "Agent 动作与审计事件": "Agent Actions & Audit Events",
    },
}


def _report_writer_required_headings(
    kind: str,
    response_language: str,
    *,
    include_execution_integrity: bool,
) -> list[str]:
    language = "zh-CN" if response_language == "zh-CN" else "en-US"
    headings = (
        _REPORT_WRITER_RESULTS_HEADINGS[language]
        if kind == "results"
        else _REPORT_WRITER_AUDIT_HEADINGS[language]
    )
    keys = (
        (
            "执行摘要",
            "范围与授权",
            "测试方法与限制",
            "判定反馈",
            *(
                ("执行完整性与目标影响",)
                if include_execution_integrity
                else ()
            ),
            "攻击面观测",
            "漏洞发现",
            "修复建议汇总",
        )
        if kind == "results"
        else tuple(headings)
    )
    return [f"## {headings[key]}" for key in keys]


REPORT_WRITER_CONFIRMED_FINDING_BATCH = 2


REPORT_WRITER_CANDIDATE_FINDING_BATCH = 4


_REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"netsec://[^\s\]\)\}>]*", "受控资源"),
    (r"\bev_tool_[A-Za-z0-9_:.-]*", "证据资料"),
    (r"\bevidence_[A-Za-z0-9_:.-]*", "证据资料"),
    (r"\beng_[A-Za-z0-9_-]*", "本项目"),
    (r"\breportdoc_[A-Za-z0-9_-]*", "报告"),
    (r"\brpt_[A-Za-z0-9_-]*", "报告"),
    (r"\bmission_[A-Za-z0-9_-]*", "任务"),
    (r"\btask\.[A-Za-z0-9_.:-]*", "任务"),
    (r"\bhost_stage(?:_[A-Za-z0-9_-]*)?", "测试阶段"),
    (r"\b(?:finding_id|task_id|conversation_id|tool_id|proof_refs|evidence_refs|execution_envelope|thought_summary|confirmed_finding_count|candidate_finding_count)\b", "内部字段"),
)


def _sanitize_report_internal_identifiers(markdown: str) -> str:
    """Remove internal identifiers without discarding model-authored content.

    The writer prompt forbids internal ids, but a provider can still copy one
    into otherwise valid prose. Rejecting the whole report made R113 end with
    ``report_writer_model_body_missing`` after a long successful generation.
    This bounded scrub preserves the document while enforcing the same output
    contract before validation.
    """

    sanitized = str(markdown or "")
    for pattern, replacement in _REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS:
        sanitized = re.sub(pattern, replacement, sanitized, flags=re.IGNORECASE)
    # A model may emit an empty status label immediately before a populated
    # judgement table ("没有判定：已确认 14 条结论"). The semantic guard reads
    # that prefix as a zero-confirmation denial even though the same clause
    # states the authoritative count. Normalize the label without dropping the
    # evidence-backed table or forcing another expensive report generation.
    sanitized = re.sub(
        r"(?:没有|暂无)判定(?=\s*[:：])",
        "判定记录",
        sanitized,
    )
    return sanitized


def _report_writer_json_object(raw: str) -> dict[str, Any]:
    """Decode the first complete JSON object emitted by a report component.

    Measured in R133: the model returned a valid JSON object followed by a
    second object/explanation, and ``json.loads`` rejected the otherwise usable
    first component with ``Extra data``. Component validation still checks the
    extracted body and facts, so accepting the first complete object is safer
    than discarding the whole report section.
    """

    text = str(raw or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
    start = text.find("{")
    if start < 0:
        raise ValueError("模型没有返回约定的 JSON 对象")
    try:
        payload, _end = json.JSONDecoder().raw_decode(text[start:])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"模型返回的 JSON 无法解析：{exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("模型返回的 JSON 顶层必须是对象")
    return payload


def _report_writer_full_markdown(
    provider: Any,
    dossier: dict[str, Any],
    kind: str,
    response_language: str = "zh-CN",
    *,
    usage_sink: Any = None,
    provider_name: str = "",
    model_name: str = "",
    output_token_limit: int = 16384,
) -> str:
    """One-shot mature report generation by the Report Writer Agent.

    The agent gets a role/system prompt (report schema + writing rules) and
    a complete factual dossier. It writes the FULL report markdown itself,
    including the per-finding entries. The system only runs lightweight
    feedback validation:
      1. required sections exist,
      2. no internal identifiers leak,
      3. cited evidence ids are real (no fabrication),
      4. if the agent self-reports coverage, it must match the facts.
    Missing/fabricated items are fed back to the agent; no fragile title
    counting or regex item counting is used.
    """
    evidence_set = {str(item) for item in (dossier.get("evidence_ids") or ()) if str(item)}
    confirmed_total = len(dossier.get("verified_findings") or [])
    candidate_total = len(dossier.get("candidate_findings") or [])
    observation_total = len(dossier.get("observations") or ())
    has_operator_objective = bool(str(dossier.get("operator_objective") or "").strip())
    has_poc = bool(dossier.get("poc_available"))
    has_timeline = bool(dossier.get("timeline_available"))
    has_execution_integrity = bool(dossier.get("execution_integrity_rows"))
    zh = response_language == "zh-CN"
    stable_system = (
        "You are a senior authorized security-testing report writer. Write in "
        + ("Simplified Chinese" if zh else "English")
        + "."
    )

    if kind == "results":
        findings_heading = "## 漏洞发现"
        observations_heading = "## 攻击面观测"
        system = (
            "你是资深渗透测试报告撰写者。请基于提供的事实上下文，一次性输出一份完整、专业、面向"
            "业务/运维读者的中文测试结果报告（Markdown）。\n"
            "第一行必须是 `# <项目名> 测试报告`，随后依次包含：\n"
            "## 执行摘要\n## 范围与授权\n## 测试方法与限制\n## 判定反馈\n"
            "## 攻击面观测\n## 漏洞发现\n## 修复建议汇总\n\n"
            "### 范围与授权章节要求\n"
            "必须写明本报告的范围（“项目范围”还是“这一任务的单任务范围”），并说明确认级结论属于哪个范围；"
            f"事实上下文已经给出 operator_objective 和 {confirmed_total} 条已确认发现。若 confirmed_total 大于 0，"
            "必须明确写出这些确认结论属于本项目范围，绝不能写成“未提供任务目标”或“本范围没有已确认结论”；"
            "也不得用“背景信息未包含确认结论”“本节不声明确认结果”“未展示 PoC”等同义改写否认"
            "事实上下文已经给出的目标、确认发现或 PoC；只有 confirmed_total 为 0 时才可写"
            "“本范围内没有已确认结论”。\n\n"
            "### 攻击面观测章节要求\n"
            f"事实上下文中共有 {observation_total} 条攻击面观测（technology fingerprint、接口/目录存在性等）。"
            "这一节**必须逐条写入**（表格：观测 | 类别 | 目标 | 参数 | 说明 | 下一步），"
            "并在开头一句话说明「这些是观测，不是漏洞结论，未绑定证据」；"
            "如果事实上下文里观测数为 0，写「本范围没有需要单独记录的观测」而不是省略该章节。\n\n"
            "### 漏洞发现章节要求\n"
            "在 `## 漏洞发现` 下用 `### 已确认漏洞` 与 `### 候选发现与观察` 组织。"
            f"事实上下文中共有 {confirmed_total} 条已确认发现、{candidate_total} 条未确认发现"
            "（候选，或已绑定证据但尚未定级），必须全部写入，"
            "不得合并、省略或降级。每条发现请包含完整字段：\n"
                # The level is written in the report's own language: the enum is the
                # platform's internal vocabulary, and requiring it in the prompt is how a
                # finished Chinese report came to carry a "critical/high/medium/low/info"
                # risk table and the sentence "最高风险为 none。"
                "```\n#### <序号>. <标题>\n- **风险等级**：<严重/高/中/低/信息>\n- **CVSS 3.1**：<分数>（<向量>；这是你依据证据与影响自己给出的评分。事实上下文里若该行已有你先前声明的 cvss_score / cvss_vector 与风险等级，就沿用它；若标为“未声明”，依据证据补上，不要凭空编造。风险等级应与 CVSS 一致：严重≥9.0 / 高≥7.0 / 中≥4.0 / 低≥0.1 / 其余为信息）\n"
            "- **类别**：<类别中文>\n- **CWE**：CWE-xxx\n- **目标**：<URL>\n"
            "- **参数**：<参数或 ->\n- **方法**：<GET/POST/...>\n"
            "- **影响/描述**：<2-4 句专业中文说明，基于事实>\n- **PoC**：<请求/命令要点>\n"
            "- **复现步骤**：<可执行步骤>\n- **测试方式**：<工具/验证级别>\n"
            "- **证据引用**：<证据 1、证据 2…，详见证据浏览器；无则为 ->\n- **修复建议**：<面向运维的中文建议>\n```\n"
            "标题可改写得更专业，但不得改变发现本身。发现标题必须使用中文命名（可保留 SQLi、XSS、CWE、RCE 等专业缩写），不要照抄英文内部标题；证据引用必须使用可读编号（证据 1、证据 2…），"
            "禁止写 ev_tool_/evidence_ 等内部 id。PoC 与复现步骤必须基于“证据素材”写出可执行要点"
            "（如请求方法、URL、参数、关键标记），禁止写“未提供”，除非素材确实不足；"
            "目标/参数/方法使用事实字段与证据素材，缺失时才写“-”。PoC/复现中已能确定参数名时（例如命令中的 ip=、URL 查询中的 id=、name=），参数栏必须填写该参数名，不得写“-”\n"
            "输出末尾添加一行 HTML 注释自报覆盖：`<!-- coverage: confirmed=<已写入条数> candidate=<已写入条数> -->`。\n\n"
            "### 写作规则\n"
            "- 以简体中文为主，保留 CWE、PoC、HTTP 方法等约定英文术语；\n"
            "- 只能使用提供的事实；可以润色影响描述与修复建议，但不得编造漏洞、风险等级、PoC 或证据；\n"
            "- 禁止出现内部标识符：finding_id、evidence_id、task_id、eng_、host_stage、reportdoc_、"
            "mission_、conversation_id、rpt_、tool_id、cve_lookup、proof_refs、evidence_refs 等；\n"
            "- 禁止出现平台字段名与代号：risk_mode、denied_patterns、credential_ref_count、"
            "passive_candidates、dns_verification、http_probe、port_scan、deep_test_targets、"
            "auto_approve_candidates、open_mode、safe_mode 等一律改写为中文说法"
            "（例如“风险模式：完全放开模式”“未设置拒绝模式”“凭据：0 条”“被动候选资产上限 10000”）；"
            "事实上下文里没给出名字的东西，就写“未提供/未记录”，不要打印字段名；\n"
            "- 执行摘要需包含风险统计（严重/高/中/低/信息）与最重要的结论；"
            "风险等级一律用中文写（严重/高/中/低/信息），不要写 critical/high/medium/low/info；\n"
            "- 事实未给出 CVSS 时，必须依据已确认影响给出你的评分，并明确这是报告中的评估值；"
            "不得写成“报告不自行评级”或“报告不赋值”；\n"
            "- 覆盖读数（工作台状态里的「未结义务数」「主机运行跳过节点数」等）是事实，必须如实"
            "写进执行摘要与「测试方法与限制」：有未结义务或有被跳过的节点时，**不得**写成"
            "「本次评估已全部完成」「不存在仍在排队或中断的评估任务」，而应写明哪些范围没有测、"
            "以及原因（例如验证节点未执行、证据不足以定级）；确认为 0 时同样要说明这是"
            "「已测范围内没有已确认结论」，不要写成整个目标已经安全；\n"
            "- 判定反馈：配置了外部证明通道则说明提交记录与判定结果；未配置时写明“未配置外部证明通道”，"
            "同时必须按事实上下文完整写出 Host/Judge 的 accepted、refuted 等判定、证据与原因，"
            "不得把“没有外部证明通道”写成“没有判定记录”。"
            + (
                "\n### 执行完整性与目标影响要求\n"
                "事实上下文中的「执行完整性与目标影响」是权威运维事实。必须写明 Host 终态、"
                "失败归属和具体失败原因；Agent、runtime、tool、provider 或 parser 的失败不得"
                "改写成目标漏洞。只有目标影响 finding 列表中带证据绑定的条目才能作为核心安全发现；"
                "若存在目标不可用或完整性影响 finding，即使 Host 随后失败也必须完整写入漏洞发现，"
                "并说明已验证的目标影响。"
                if has_execution_integrity
                else ""
            )
        )
        user = "完整事实上下文（请据此生成完整测试结果报告，不要遗漏任何发现）：\n" + _json_dumps_readable(_readable_results_dossier(dossier))
        required = _report_writer_required_headings(
            kind,
            response_language,
            include_execution_integrity=has_execution_integrity,
        )
        if not zh:
            findings_heading = "## Vulnerability Findings"
            observations_heading = "## Attack-Surface Observations"
            system = (
                "You are a senior penetration-test report writer. Based on the factual context, "
                "write one complete, professional, business/operations-facing English test report (Markdown).\n"
                "The first line must be `# <project name> Test Report`, followed by:\n"
                "## Executive Summary\n## Scope & Authorization\n## Testing Approach & Limitations\n"
                "## Judgement Feedback\n## Attack-Surface Observations\n## Vulnerability Findings\n## Remediation Summary\n\n"
                "### Scope & Authorization requirements\n"
                "State whether this report covers the project scope or a single mission scope, and where the "
                f"confirmed conclusions live. The factual context supplies operator_objective and {confirmed_total} "
                "confirmed finding(s). When confirmed_total is greater than zero, never say the objective or "
                "confirmed conclusions were not provided. Do not use paraphrases such as 'the background "
                "contains no confirmed conclusions', 'this section declares no confirmations', or 'the PoC is "
                "not shown' to deny supplied facts. Only a zero-confirmed report may state that this scope has "
                "no confirmed conclusion.\n\n"
                "### Attack-Surface Observations requirements\n"
                f"The factual context contains {observation_total} attack-surface observation(s) "
                "(technology fingerprints, interface/directory existence, and so on). "
                "Write every one of them in that section (table: Observation | Category | Target | Parameter | Note | Next step), "
                "and open the section with one sentence stating that these are observations, not findings, and carry no evidence. "
                "If the factual context contains no observation, write \"No observations to record for this scope\" "
                "instead of omitting the section.\n\n"
                "### Vulnerability Findings requirements\n"
                "Under `## Vulnerability Findings`, use `### Confirmed Findings` and `### Candidate Findings & Observations`. "
                f"The factual context contains {confirmed_total} confirmed finding(s) and {candidate_total} unconfirmed finding(s) "
                "(candidates, or rows that carry evidence but no verdict yet); "
                "include ALL of them; do not merge, omit, or downgrade. Each finding must include these fields:\n"
                "```\n#### <No>. <Title>\n- **Risk Level**: <critical/high/medium/low/info>\n- **CVSS 3.1**: <score> (<vector>; this is your own rating from the evidence and the demonstrated impact. If the factual context already carries a cvss_score / cvss_vector and Risk Level you stated earlier, keep them; if it says \"not stated\", fill it in from the evidence and do not invent beyond it. The Risk Level must match CVSS: critical>=9.0 / high>=7.0 / medium>=4.0 / low>=0.1 / else info)\n"
                "- **Category**: <category in English>\n- **CWE**: CWE-xxx\n- **Target**: <URL>\n"
                "- **Parameter**: <parameter or ->\n- **Method**: <GET/POST/...>\n"
                "- **Impact/Description**: <2-4 professional English sentences based on facts>\n- **PoC**: <request/command essentials>\n"
                "- **Reproduction Steps**: <executable steps>\n- **Testing Method**: <tool/validation level>\n"
                "- **Evidence References**: <Evidence 1, Evidence 2..., see evidence browser; use - if none>\n- **Remediation**: <operations-facing English recommendation>\n```\n"
                "Titles may be rewritten professionally but must not change the finding itself. "
                "Evidence references must use readable numbers (Evidence 1, Evidence 2...), never internal ids such as ev_tool_/evidence_. "
                "PoC and reproduction steps must be based on the evidence material (request method, URL, parameter, key markers); "
                "do not write \"Not provided\" unless the material really is insufficient. "
                "Target/Parameter/Method must use the factual fields and evidence material; only write \"-\" when genuinely missing. "
                "When the parameter name is determinable from the PoC/reproduction (for example ip= in a command, id= or name= in a URL query), "
                "the Parameter field must contain that name, not \"-\".\n"
                "End the output with an HTML coverage comment: `<!-- coverage: confirmed=<written count> candidate=<written count> -->`.\n\n"
                "### Writing rules\n"
                "- Write in English; keep conventional terms such as CWE, PoC, HTTP methods;\n"
                "- Use only the provided facts; you may polish impact and remediation wording but must not invent findings, risk levels, PoC, or evidence;\n"
                "- Never expose internal identifiers: finding_id, evidence_id, task_id, eng_, host_stage, reportdoc_, mission_, conversation_id, rpt_, tool_id, cve_lookup, proof_refs, evidence_refs, etc.;\n"
                "- The executive summary must include risk statistics (critical/high/medium/low/info) and the most important conclusions;\n"
                "- Judgement feedback: if an external proof channel is configured, describe submissions and judgements; otherwise state \"No external proof channel configured\", while still reporting every Host/Judge accepted/refuted verdict, its evidence and reason from the factual context. Never turn the absence of an external channel into a claim that there are no judgements."
                + (
                    "\n### Execution Integrity and Target Impact requirements\n"
                    "The execution-integrity rows are authoritative operational facts. State the Host "
                    "terminal status, failure owner and exact failure reason. Agent, runtime, tool, "
                    "provider or parser failures must not be rewritten as target vulnerabilities. Only "
                    "evidence-bound target-impact findings may be presented as core security findings; "
                    "if target availability or integrity was affected, report it even when the Host "
                    "later failed.\n"
                    if has_execution_integrity
                    else ""
                )
            )
            user = "Complete factual context (generate the full test report from it, do not omit any finding):\n" + _json_dumps_readable(_readable_results_dossier(dossier))
    else:
        findings_heading = ""
        observations_heading = ""
        system = (
            "你是安全评估平台的过程审计报告撰写者。请基于提供的过程事实，一次性输出一份完整、人类可读的"
            "中文过程审计报告（Markdown）。\n"
            "第一行必须是 `# <项目名> 过程审计报告`，随后依次包含：\n"
            "## 过程概述\n## 执行时间线\n## 模型与成本\n## 工具调用统计\n"
            "## 证据与产物\n## Host 运行记录\n## Agent 动作与审计事件\n\n"
            "### 格式要求\n"
            "- 过程概述：用一段中文说明目标、范围、Host 运行结果、模型/工具/token 总量、证据与审计规模；\n"
            "- 执行时间线：按“阶段汇总”事实逐条列出（阶段、推进次数、状态分布、耗时），不要暴露内部节点 id；\n"
            "- 模型与成本、工具调用统计：用 Markdown 表格呈现（阶段、模型调用、完成/失败、Token、缓存命中、工具调用）；\n"
            "- 必须原样说明“统计口径”，尤其要写明统计不包含撰写报告自身的调用，"
            "不得把这一范围差异误写成数据缺失；\n"
            "- 如事实中有 tool_activity_rows，按工具名称列出调用次数、状态和证据数；只有该列表为空时才可写“未提供工具级明细”；\n"
            "- 证据与产物、Host 运行记录：用可读表格/列表；Agent 动作用简短列表；\n"
            "- 只能使用提供的事实，不得编造指标；不得出现日志式堆砌或原始 JSON。\n"
            "- 禁止出现内部标识符：task_id、eng_、host_stage、reportdoc_、mission_、conversation_id、rpt_、artifact 绝对路径等。"
        )
        user = "完整过程事实（请据此生成完整过程审计报告）：\n" + _json_dumps_readable(_readable_audit_dossier(dossier))
        required = _report_writer_required_headings(
            kind,
            response_language,
            include_execution_integrity=False,
        )
        if not zh:
            system = (
                "You are a security assessment platform audit report writer. Based on the process facts, "
                "write one complete, human-readable English process audit report (Markdown).\n"
                "The first line must be `# <project name> Process Audit Report`, followed by:\n"
                "## Process Overview\n## Execution Timeline\n## Model & Cost\n## Tool Usage Statistics\n"
                "## Evidence & Artifacts\n## Host Run Records\n## Agent Actions & Audit Events\n\n"
                "Only use the provided process facts; do not invent statistics, timelines, evidence, or actions. "
                "If tool_activity_rows is present, summarize each tool's calls, status and evidence count; "
                "only say tool-level detail is unavailable when that list is empty. "
                "Never expose internal identifiers: task_id, eng_, host_stage, reportdoc_, mission_, conversation_id, rpt_, artifact absolute paths, etc."
            )
            user = "Complete process facts (generate the full process audit report from it):\n" + _json_dumps_readable(_readable_audit_dossier(dossier))

    forbidden = (
        "finding_id", "task_id", "host_stage", "eng_", "reportdoc_", "mission_",
        "conversation_id", "rpt_", "cve_lookup", "tool_id", "proof_refs",
        "evidence_refs", "confirmed_finding_count", "candidate_finding_count",
        "thought_summary", "execution_envelope",
    )

    def _validate(markdown: str) -> None:
        import re as _re
        if not markdown:
            raise ValueError("报告为空，请重新生成完整报告")
        for section in required:
            if section not in markdown:
                raise ValueError(f"缺少必需章节 {section}，请补全后重新输出完整报告")
        for token in forbidden:
            if token in markdown:
                raise ValueError(f"报告中泄露内部标识符：{token}，请移除后重新输出")
        cited = set(_re.findall(r"ev_tool_[A-Za-z0-9_]+", markdown))
        cited.update(_re.findall(r"evidence_[A-Za-z0-9_]+", markdown))
        fake = sorted(cid for cid in cited if cid not in evidence_set)
        if fake:
            raise ValueError(
                "报告引用了不存在于事实上下文的证据 id：" + "、".join(fake[:8]) +
                "，请只使用“证据引用”字段中的 id"
            )
        if kind == "results":
            m = _re.search(
                r"<!--\s*coverage:\s*confirmed=(\d+)\s+candidate=(\d+)\s*-->",
                markdown,
            )
            # The self-report is *required*, not optional: it is the only
            # machine-checkable statement the writer makes about completeness,
            # and a report without it cannot be checked at all.
            if not m:
                raise ValueError(
                    "报告末尾缺少自报覆盖注释 `<!-- coverage: confirmed=N candidate=M -->`，"
                    "请补上后重新输出完整报告"
                )
            if int(m.group(1)) != confirmed_total or int(m.group(2)) != candidate_total:
                raise ValueError(
                    f"自报覆盖与实际不符：事实为已确认 {confirmed_total}、候选 {candidate_total}，"
                    f"报告自报已确认 {m.group(1)}、候选 {m.group(2)}，请补全后重新输出完整报告"
                )
            # Per-item coverage: the totals can agree while an individual row is
            # missing (the writer merges two entries and adds a filler one), so
            # the number of entries is checked against the fact bundle.
            gaps = _coverage_gaps(
                markdown,
                findings_heading=findings_heading,
                observations_heading=observations_heading,
                expected_findings=confirmed_total + candidate_total,
                expected_observations=observation_total,
            )
            if gaps:
                raise ValueError(gaps + "。请补全后重新输出完整报告")
            semantic_gaps = _report_semantic_gaps(
                markdown,
                confirmed_total=confirmed_total,
                has_operator_objective=has_operator_objective,
                has_poc=has_poc,
                has_timeline=has_timeline,
            )
            if semantic_gaps:
                raise ValueError(
                    "；".join(semantic_gaps) + "。请按事实修正后重新输出完整报告"
                )
        # CVSS 3.1 sanity check: every rendered score must be a number in
        # [0, 10]; reject out-of-range scores so the report stays coherent.
        for _score_text in _re.findall(r"CVSS[^:：]*[:：]\s*(\d+(?:\.\d+)?)\s*[（(]", markdown):
            try:
                _score = float(_score_text)
            except ValueError:
                continue
            if _score < 0.0 or _score > 10.0:
                raise ValueError(
                    f"CVSS 分数越界：{_score_text}，应在 0.0-10.0 之间，请修正后重新输出完整报告"
                )
        # CVSS 3.1 vector shape check: the metric sequence must be legal so an
        # internally inconsistent vector (e.g. a 3.0 vector or a malformed
        # metric) is fed back for correction instead of silently accepted.
        for _vector_text in _re.findall(
            r"CVSS[^:：]*[:：]\s*\d+(?:\.\d+)?\s*[（(]\s*`?(CVSS:3\.1/[^;；`()）]*)",
            markdown,
        ):
            _vector_text = _vector_text.strip()
            if _vector_text and not _valid_cvss31_vector(_vector_text):
                raise ValueError(
                    f"CVSS 向量不合法：{_vector_text}，应为 "
                    "CVSS:3.1/AV:[N/A/L/P]/AC:[L/H]/PR:[N/L/H]/UI:[N/R]/S:[U/C]/C:[N/L/H]/I:[N/L/H]/A:[N/L/H]"
                )

    def _call_writer(messages: list[dict[str, Any]]) -> str:
        """Call one bounded writer turn and account for it exactly once."""

        started = time.perf_counter()
        stream_call = getattr(provider, "chat_stream", None)
        stream_usage: dict[str, int] = {}
        stream_recovery = False
        measured_completion_tokens = 0
        if not callable(stream_call):
            result = provider.chat(messages, temperature=0.1)
        else:
            chunks: list[str] = []
            usage: dict[str, int] = {}
            result: Any = None
            for chunk in stream_call(messages, temperature=0.1):
                if getattr(chunk, "content", ""):
                    chunks.append(str(chunk.content))
                chunk_usage = getattr(chunk, "usage", None)
                if isinstance(chunk_usage, dict):
                    usage.update(chunk_usage)
                chunk_result = getattr(chunk, "result", None)
                if chunk_result is not None:
                    result = chunk_result
                if getattr(chunk, "done", False) and result is not None:
                    break
            stream_usage = dict(usage)
            if result is None:
                streamed_content = "".join(chunks).strip()
                if not streamed_content:
                    # Some OpenAI-compatible reasoning streams can finish with
                    # reasoning deltas and no assistant-content delta. A second
                    # stream attempt repeats the same token burn. Recover through
                    # the provider's non-stream completion, which may expose the
                    # final body that streaming omitted.
                    stream_recovery = True
                    result = provider.chat(messages, temperature=0.1)
                else:
                    result = SimpleNamespace(
                        raw={},
                        message={"content": streamed_content},
                        tool_calls=(),
                        usage=stream_usage,
                    )
        call_usage = dict(getattr(result, "usage", None) or {})
        fallback_usage = (
            dict(call_usage)
            if stream_recovery and isinstance(call_usage, dict)
            else {}
        )
        if stream_recovery:
            call_usage = {
                key: int(stream_usage.get(key) or 0)
                + int(fallback_usage.get(key) or 0)
                for key in set(stream_usage) | set(fallback_usage)
                if isinstance(
                    stream_usage.get(key, fallback_usage.get(key)),
                    (int, float),
                )
                and not isinstance(
                    stream_usage.get(key, fallback_usage.get(key)),
                    bool,
                )
            }
        measured_completion_tokens = max(
            int(stream_usage.get("completion_tokens") or 0),
            int(fallback_usage.get("completion_tokens") or 0),
            int(call_usage.get("completion_tokens") or 0)
            if not stream_recovery
            else 0,
        )
        if usage_sink is not None:
            usage_sink(
                {
                    "purpose": "report_writer",
                    "worker_kind": "report_writer",
                    "provider": provider_name,
                    "model": model_name,
                    "usage": call_usage,
                    "duration_ms": max(0, round((time.perf_counter() - started) * 1000)),
                    "report_kind": kind,
                    "stream_recovery": stream_recovery,
                }
            )
        if (
            output_token_limit > 0
            and measured_completion_tokens >= output_token_limit
        ):
            raise _ReportWriterOutputExhausted(
                "completion budget exhausted "
                f"({measured_completion_tokens}/{output_token_limit})"
            )
        return _sanitize_report_internal_identifiers(
            str((result.message or {}).get("content") or "").strip()
        )

    def _json_body(raw: str) -> dict[str, Any]:
        return _report_writer_json_object(raw)

    def _check_fragment(text: str, *, label: str) -> str:
        body = str(text or "").strip()
        if not body:
            raise ValueError(f"{label}为空")
        if zh and len(re.findall(r"[\u4e00-\u9fff]", body)) < 12:
            raise ValueError(
                f"{label}必须使用简体中文叙述；英文事实字段需要转写，"
                "不能把英文草案直接当作报告正文"
            )
        if re.search(r"(?m)^#{1,2}\s", body):
            raise ValueError(f"{label}不应重复输出一级/二级章节标题")
        for token in forbidden:
            if token in body:
                raise ValueError(f"{label}泄露内部标识符 {token}")
        return body

    def _component(
        *,
        label: str,
        instructions: str,
        facts: dict[str, Any],
        validator: Any,
        attempts: int = 2,
    ) -> Any:
        feedback = ""
        last_error = ""
        for _attempt in range(max(1, attempts)):
            prompt = (
                f"只完成报告的“{label}”部分。{instructions}\n"
                + (
                    "本报告响应语言为简体中文。事实字段、草案或工具摘要中的英文"
                    "必须转写为中文叙述；技术缩写、URL、命令和协议字段可保留英文。\n"
                    if zh
                    else ""
                )
                +
                "只使用下列事实，不得补造漏洞、风险、证据、时间或指标。\n"
                "不要输出一级或二级 Markdown 章节标题；这些标题由平台按结构装配。\n\n"
                f"事实：\n{_json_dumps_readable(facts)}"
            )
            if feedback:
                prompt += f"\n\n上一轮输出不合格：{feedback}\n请只修正该部分。"
            try:
                raw = _call_writer(
                    [
                        {"role": "system", "content": stable_system},
                        {"role": "user", "content": _REPORT_WRITER_STABLE_RULES},
                        {"role": "user", "content": prompt},
                    ]
                )
                return validator(raw)
            except _ReportWriterOutputExhausted as exc:
                # A completion cap is a format failure, not a reason to throw
                # away the other bounded calls already in flight. Retry the
                # same component with an explicit compression instruction.
                last_error = f"{type(exc).__name__}: {exc}"
                feedback = (
                    "上一轮达到输出上限。压缩为最终内容：删除重复解释、长引文和"
                    "分析过程，但保留全部必需字段与事实。"
                )
            except Exception as exc:  # noqa: BLE001 - bounded schema feedback
                last_error = f"{type(exc).__name__}: {exc}"
                feedback = last_error
        raise ValueError(f"{label}连续 {attempts} 次未通过：{last_error}")

    def _validate_narrative_text(label: str, body: str) -> str:
        truth_lock: list[str] = []
        if confirmed_total > 0:
            truth_lock.append(
                f"已确认发现共 {confirmed_total} 条，任何章节都不得改写成 0 条或“没有确认结论”。"
            )
        if has_operator_objective:
            truth_lock.append(
                "项目 operator objective 已提供；可以把单任务范围描述为未细化，"
                "但不得改写成项目任务目标缺失。"
            )
        if has_poc:
            truth_lock.append(
                "已确认发现包含 PoC 资料；不得写成全报告没有 PoC 或未提供 PoC。"
            )
        if has_timeline:
            truth_lock.append(
                "执行时间线事实已提供；不得写成时间线缺失。"
            )
        body = _check_fragment(body, label=label)
        semantic_gaps = _report_semantic_gaps(
            body,
            confirmed_total=confirmed_total,
            has_operator_objective=(
                has_operator_objective
                and label in {"执行摘要", "范围与授权", "测试方法与限制"}
            ),
            has_poc=(
                has_poc
                and label in {"执行摘要", "测试方法与限制"}
            ),
            has_timeline=(has_timeline and label == "测试方法与限制"),
        )
        if semantic_gaps:
            raise ValueError("；".join(semantic_gaps))
        return body

    def _narrative_body(label: str, instructions: str, facts: dict[str, Any]) -> str:
        truth_lock: list[str] = []
        if confirmed_total > 0:
            truth_lock.append(
                f"已确认发现共 {confirmed_total} 条，任何章节都不得改写成 0 条或“没有确认结论”。"
            )
        if has_operator_objective:
            truth_lock.append(
                "项目 operator objective 已提供；可以把单任务范围描述为未细化，"
                "但不得改写成项目任务目标缺失。"
            )
        if has_poc:
            truth_lock.append(
                "已确认发现包含 PoC 资料；不得写成全报告没有 PoC 或未提供 PoC。"
            )
        if has_timeline:
            truth_lock.append("执行时间线事实已提供；不得写成时间线缺失。")

        def _validate_narrative(raw: str) -> str:
            payload = _json_body(raw)
            return _validate_narrative_text(
                label,
                str(payload.get("body") or ""),
            )

        return _component(
            label=label,
            instructions=(
                instructions
                + (
                    "\n\n硬性事实锁定：\n- " + "\n- ".join(truth_lock)
                    if truth_lock
                    else ""
                )
                + ' 正文控制在 1600 个中文字符以内。返回 JSON：'
                '{"body":"该章节的 Markdown 正文，不包含章节标题"}。'
            ),
            facts=facts,
            validator=_validate_narrative,
            attempts=3,
        )

    def _narrative_bodies(
        sections: list[tuple[str, str, dict[str, Any]]],
    ) -> dict[str, str]:
        """Generate all narrative sections in one cacheable structured call."""

        if len(sections) == 1:
            label, instructions, facts = sections[0]
            return {label: _narrative_body(label, instructions, facts)}
        labels = [label for label, _instructions, _facts in sections]
        truth_lock: list[str] = []
        if confirmed_total > 0:
            truth_lock.append(
                f"已确认发现共 {confirmed_total} 条，任何章节都不得改写成 0 条或“没有确认结论”。"
            )
        if has_operator_objective:
            truth_lock.append(
                "项目 operator objective 已提供；不得改写成项目任务目标缺失。"
            )
        if has_poc:
            truth_lock.append("已确认发现包含 PoC 资料；不得写成未提供 PoC。")
        if has_timeline:
            truth_lock.append("执行时间线事实已提供；不得写成时间线缺失。")

        def _validate(raw: str) -> dict[str, str]:
            payload = _json_body(raw)
            raw_bodies = payload.get("bodies")
            if not isinstance(raw_bodies, Mapping):
                raise ValueError("叙述批次缺少 bodies 对象")
            missing = [label for label in labels if label not in raw_bodies]
            if missing:
                raise ValueError("叙述批次缺少章节：" + "、".join(missing))
            return {
                label: _validate_narrative_text(
                    label,
                    str(raw_bodies.get(label) or ""),
                )
                for label in labels
            }

        section_facts = {
            label: {
                "写作要求": instructions,
                "事实": facts,
            }
            for label, instructions, facts in sections
        }
        return _component(
            label="全部叙述章节",
            instructions=(
                "一次性完成以下所有章节的正文："
                + "、".join(labels)
                + "。各章节相互独立，不得遗漏或合并。"
                "不要输出任何一级/二级 Markdown 标题。"
                "返回 JSON：{\"bodies\":{"
                + ",".join(json.dumps(label, ensure_ascii=False) + ":\"...\"" for label in labels)
                + "}}。每个正文控制在 1600 个中文字符以内。"
                + (
                    "\n\n硬性事实锁定：\n- " + "\n- ".join(truth_lock)
                    if truth_lock
                    else ""
                )
            ),
            facts=section_facts,
            validator=_validate,
            attempts=2,
        )

    def _parallel_ordered(
        items: list[Any],
        worker: Any,
        *,
        max_workers: int = 3,
    ) -> list[Any]:
        """Run independent report sections concurrently and keep assembly order."""

        if len(items) <= 1:
            return [worker(item) for item in items]
        with ThreadPoolExecutor(
            max_workers=min(max(1, max_workers), len(items)),
            thread_name_prefix=f"report-{kind}-sections",
        ) as pool:
            return list(pool.map(worker, items))

    def _finding_entries(
        label: str,
        rows: list[dict[str, Any]],
        *,
        start_number: int,
        verified: bool,
    ) -> str:
        def _validate_entries(raw: str) -> str:
            body = _check_fragment(raw, label=label)
            entries = [
                item.strip()
                for item in re.split(r"(?m)(?=^####\s+)", body)
                if item.strip()
            ]
            if len(entries) != len(rows):
                raise ValueError(
                    f"需要恰好 {len(rows)} 条 `####` 条目，实际为 {len(entries)} 条"
                )
            rendered: list[str] = []
            for offset, entry in enumerate(entries):
                required_fields = (
                    "风险等级", "CVSS 3.1", "类别", "CWE", "目标", "参数",
                    "方法", "影响/描述", "PoC", "复现步骤", "测试方式",
                    "证据引用", "修复建议",
                )
                missing = [field for field in required_fields if f"**{field}**" not in entry]
                if missing:
                    raise ValueError(
                        "发现条目缺少字段：" + "、".join(missing)
                    )
                first_line, _, remainder = entry.partition("\n")
                title = re.sub(r"^####\s+\S+\s*", "", first_line).strip()
                if not title:
                    raise ValueError("发现标题不能为空")
                if verified:
                    semantic_gaps = _report_semantic_gaps(
                        entry,
                        confirmed_total=confirmed_total,
                        has_operator_objective=False,
                        has_poc=False,
                        has_timeline=False,
                    )
                    if semantic_gaps:
                        raise ValueError(
                            "；".join(semantic_gaps)
                            + "。该条目已经输出风险/CVSS，不能同时声称报告不自行评级"
                        )
                    cvss_line = re.search(
                        r"^- \*\*CVSS 3\.1\*\*[：:]\s*(.+)$",
                        entry,
                        flags=re.MULTILINE,
                    )
                    cvss_value = (
                        cvss_line.group(1).strip().strip("`")
                        if cvss_line is not None
                        else ""
                    )
                    if not re.search(
                        r"^\d+(?:\.\d+)?\s*[（(]\s*`?CVSS:3\.1/",
                        cvss_value,
                    ):
                        score_match = re.match(
                            r"^\s*(\d+(?:\.\d+)?)\s*[;；,，]?\s*",
                            cvss_value,
                        )
                        vector_only_match = re.search(
                            r"(?:CVSS:3\.1/)?"
                            r"(AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/"
                            r"C:[NLH]/I:[NLH]/A:[NLH])",
                            cvss_value,
                        )
                        if score_match is not None and vector_only_match is not None:
                            normalized_vector = (
                                "CVSS:3.1/" + vector_only_match.group(1)
                            )
                            if _valid_cvss31_vector(normalized_vector):
                                cvss_value = (
                                    f"{score_match.group(1)}（{normalized_vector}）"
                                )
                                entry = re.sub(
                                    r"^- \*\*CVSS 3\.1\*\*[：:]\s*.+$",
                                    f"- **CVSS 3.1**：{cvss_value}",
                                    entry,
                                    count=1,
                                    flags=re.MULTILINE,
                                )
                                _normalized_first_line, _, remainder = (
                                    entry.partition("\n")
                                )
                    if not re.search(
                        r"^\d+(?:\.\d+)?\s*[（(]\s*`?CVSS:3\.1/",
                        cvss_value,
                    ):
                        raise ValueError(
                            "确认发现的 **CVSS 3.1** 字段必须写成 "
                            "`7.5 (CVSS:3.1/AV:N/...)`；括号内不能写风险等级"
                            f"（当前为：{cvss_value or '<empty>'}）"
                        )
                    vector_match = re.search(
                        r"CVSS:3\.1/[A-Za-z0-9:/._-]+", cvss_value
                    )
                    vector = vector_match.group(0) if vector_match is not None else ""
                    if not _valid_cvss31_vector(vector):
                        raise ValueError(
                            "确认发现的 CVSS 3.1 向量必须包含完整基础指标序列 "
                            "AV/AC/PR/UI/S/C/I/A，并且每项取值合法；"
                            f"当前为：{vector or '<empty>'}"
                        )
                rendered.append(
                    f"#### {start_number + offset}. {title}\n{remainder.strip()}"
                )
            return "\n\n".join(rendered)

        return _component(
            label=label,
            instructions=(
                "逐条撰写发现条目，只输出 Markdown，不要 JSON，不要重复章节标题。"
                "不要输出分析过程，只输出最终条目。"
                "每条必须以 `#### <序号>. <标题>` 开头，并依次包含："
                "- **风险等级**、- **CVSS 3.1**、- **类别**、- **CWE**、"
                "- **目标**、- **参数**、- **方法**、- **影响/描述**、"
                "- **PoC**、- **复现步骤**、- **测试方式**、"
                "- **证据引用**、- **修复建议**。"
                "只能使用给定事实；证据引用保留可读编号；不写内部 id，"
                "不把候选写成已确认。每个发现条目控制在 900 个中文字符以内；"
                "各字段只保留读者需要的事实，PoC 与复现步骤不得重复粘贴同一长输出。"
                + (
                    f"必须与输入逐条对应且恰好 {len(rows)} 条；"
                    "这些是已确认发现，必须依据已记录影响给出数值 CVSS、CVSS 3.1 "
                    "向量和匹配的风险等级；向量必须完整包含 "
                    "AV:N|A|L|P、AC:L|H、PR:N|L|H、UI:N|R、S:U|C、C/I/A:N|L|H，"
                    "不得遗漏 S 等基础指标；不得用“未声明”代替评分。"
                    if verified
                    else
                    f"必须与输入逐条对应且恰好 {len(rows)} 条；"
                    '这些是候选，risk_level 可写“未定级”，cvss_score 可写“未评分”，'
                    "不得提升为已确认。"
                )
            ),
            facts={"待写发现": rows},
            validator=_validate_entries,
            attempts=3 if verified else 2,
        )

    def _batched_markdown() -> str:
        readable = _readable_results_dossier(dossier) if kind == "results" else _readable_audit_dossier(dossier)
        if kind == "results":
            confirmed_rows = list(readable.get("已确认漏洞") or ())
            candidate_rows = list(readable.get("候选发现与观察") or ())
            # Observations are read directly from the dossier in a stable,
            # reader-facing shape; they are not vulnerability rows.
            observation_rows = [
                {
                    "observation": item.get("observation") or "",
                    "category": item.get("category") or "",
                    "target": item.get("target") or "",
                    "parameter": item.get("parameter") or "",
                    "note": item.get("verdict") or "",
                    "next_step": item.get("next_step") or "",
                }
                for item in (dossier.get("observations") or ())
            ]
            def _confirmed_batch(offset: int) -> str:
                end = min(
                    offset + REPORT_WRITER_CONFIRMED_FINDING_BATCH,
                    len(confirmed_rows),
                )
                return _finding_entries(
                    f"已确认漏洞 {offset + 1}-{end}",
                    confirmed_rows[
                        offset : offset + REPORT_WRITER_CONFIRMED_FINDING_BATCH
                    ],
                    start_number=offset + 1,
                    verified=True,
                )

            def _candidate_batch(offset: int) -> str:
                end = min(
                    offset + REPORT_WRITER_CANDIDATE_FINDING_BATCH,
                    len(candidate_rows),
                )
                return _finding_entries(
                    f"候选发现 {offset + 1}-{end}",
                    candidate_rows[
                        offset : offset + REPORT_WRITER_CANDIDATE_FINDING_BATCH
                    ],
                    start_number=len(confirmed_rows) + offset + 1,
                    verified=False,
                )

            confirmed_markdown = _parallel_ordered(
                list(
                    range(
                        0,
                        len(confirmed_rows),
                        REPORT_WRITER_CONFIRMED_FINDING_BATCH,
                    )
                ),
                _confirmed_batch,
            )
            candidate_markdown = _parallel_ordered(
                list(
                    range(
                        0,
                        len(candidate_rows),
                        REPORT_WRITER_CANDIDATE_FINDING_BATCH,
                    )
                ),
                _candidate_batch,
            )

            def _entry_reading(markdown: str, label: str) -> list[str]:
                values: list[str] = []
                for block in (
                    item.strip()
                    for item in re.split(r"(?m)(?=^####\s+)", markdown)
                    if item.strip()
                ):
                    match = re.search(
                        rf"^- \*\*{re.escape(label)}\*\*[：:]\s*(.+)$",
                        block,
                        flags=re.MULTILINE,
                    )
                    if match:
                        values.append(match.group(1).strip().strip("`"))
                return values

            confirmed_risks = _entry_reading(
                "\n\n".join(confirmed_markdown),
                "风险等级",
            )
            candidate_risks = _entry_reading(
                "\n\n".join(candidate_markdown),
                "风险等级",
            )
            confirmed_cvss = _entry_reading(
                "\n\n".join(confirmed_markdown),
                "CVSS 3.1",
            )

            def _risk_key(value: str) -> str:
                lowered = str(value or "").strip().lower()
                if lowered.startswith(("严重", "critical")):
                    return "严重"
                if lowered.startswith(("高", "high")):
                    return "高"
                if lowered.startswith(("中", "medium")):
                    return "中"
                if lowered.startswith(("低", "low")):
                    return "低"
                if lowered.startswith(("信息", "info", "未定级")):
                    return "信息"
                return "未定级"

            risk_counts: dict[str, int] = {}
            for value in (*confirmed_risks, *candidate_risks):
                key = _risk_key(value)
                risk_counts[key] = risk_counts.get(key, 0) + 1
            highest_generated_risk = next(
                (
                    level
                    for level in ("严重", "高", "中", "低", "信息")
                    if risk_counts.get(level)
                ),
                "未定级",
            )
            summary_confirmed = [
                {
                    **row,
                    "报告条目风险等级": (
                        confirmed_risks[index]
                        if index < len(confirmed_risks)
                        else "未定级"
                    ),
                    "报告条目CVSS": (
                        confirmed_cvss[index]
                        if index < len(confirmed_cvss)
                        else "未评分"
                    ),
                }
                for index, row in enumerate(confirmed_rows)
            ]
            # Every narrative producer is validated against the *whole* report,
            # so a section that is allowed to mention confirmation scope must
            # receive the confirmation facts it is asked not to deny. The
            # previous scope/method prompts got only target and proof-channel
            # fields; the model then correctly said it had no confirmed facts,
            # and the global guard (also correctly) rejected the assembly.
            results_truth_brief = {
                "项目任务目标": str(
                    (readable.get("授权范围") or {}).get("任务目标") or ""
                ),
                "确认发现数": confirmed_total,
                "候选发现数": candidate_total,
                "已确认漏洞概要": [
                    {
                        key: row.get(key)
                        for key in ("标题", "类别", "目标", "参数", "方法")
                    }
                    for row in summary_confirmed
                ],
                "PoC状态": (
                    "已提供已确认发现的 PoC 资料"
                    if any(str(row.get("PoC") or "").strip() for row in confirmed_rows)
                    else "未提供已确认发现的 PoC 资料"
                ),
                "执行时间线": readable.get("执行时间线") or [],
            }
            sections: list[tuple[str, str, dict[str, Any]]] = [
                (
                    "执行摘要",
                    "写执行摘要，说明测了什么、确认了哪些具体问题、仍不确定什么以及下一步。"
                    "必须概括下面提供的已确认发现概要（类别、目标、参数、影响），"
                    "不得声称这些事实未提供。风险统计必须使用下面“报告条目风险统计”，"
                    "不得把原始结构化字段为空误写成整份报告未评级。",
                    {
                        key: readable.get(key)
                        for key in ("项目名", "确认发现数", "候选发现数", "目标", "证明通道", "工作台状态")
                    }
                    | {
                        "报告条目风险统计": risk_counts,
                        "报告条目最高风险": highest_generated_risk,
                        "已确认发现概要": [
                            {
                                key: row.get(key)
                                for key in (
                                    "标题", "类别", "目标", "参数", "方法",
                                    "影响", "现有描述", "验证摘要",
                                    "报告条目风险等级", "报告条目CVSS",
                                )
                            }
                            for row in summary_confirmed
                        ],
                        "候选发现概要": [
                            {
                                key: row.get(key)
                                for key in ("标题", "类别", "目标", "待验证项")
                            }
                            for row in candidate_rows
                        ],
                    },
                ),
                (
                    "范围与授权",
                    "准确说明项目范围或单任务范围、授权边界和确认结论所属范围。",
                    {key: readable.get(key) for key in ("项目名", "目标", "授权范围", "证明通道")},
                ),
                (
                    "测试方法与限制",
                    "概括侦察、交接、Host 验证、证据判定与报告流程；如实保留未结、跳过、失败和未测试范围。",
                    {
                        key: readable.get(key)
                        for key in ("项目名", "目标", "证明通道", "工作台状态")
                    },
                ),
                (
                    "判定反馈",
                    "按事实写出 Judge/Host 接受、否定、证据不足和未尝试的判定；没有外部证明通道时如实说明，但不能误写成没有判定。",
                    {key: readable.get(key) for key in ("判定反馈", "证明通道", "提交次数")},
                ),
                *(
                    (
                        (
                            "执行完整性与目标影响"
                            if zh
                            else "Execution Integrity & Target Impact",
                            "写明 Host 终态、失败归属和精确原因；内部运行时失败不得写成目标漏洞；"
                            "只有列出的 target-impact findings 才能作为已验证影响。",
                            {
                                "执行完整性与目标影响": readable.get(
                                    "执行完整性与目标影响"
                                )
                                or []
                            },
                        ),
                    )
                    if has_execution_integrity
                    else ()
                ),
                (
                    "修复建议汇总",
                    "按已确认问题给出面向运维的修复优先级和验证建议；候选只能作为待验证方向。",
                    {
                        "已确认概要": [
                            {key: row.get(key) for key in ("标题", "类别", "目标", "修复建议")}
                            for row in confirmed_rows
                        ],
                        "候选概要": [
                            {key: row.get(key) for key in ("标题", "类别", "目标", "待验证项")}
                            for row in candidate_rows
                        ],
                    },
                ),
            ]
            # Every narrative producer is checked against the whole document,
            # so every producer receives the same project-level truth brief.
            # Giving those facts only to two sections let another section make
            # a globally contradictory statement that the whole-report guard
            # correctly rejected.
            sections = [
                (
                    name,
                    instructions,
                    {**results_truth_brief, **facts},
                )
                for name, instructions, facts in sections
            ]
            bodies = _narrative_bodies(list(sections))
            results_heading_map = _REPORT_WRITER_RESULTS_HEADINGS[
                "zh-CN" if zh else "en-US"
            ]
            observation_lines = [
                "| "
                + " | ".join(
                    str(row.get(key) or "-")
                    .replace("|", "\\|")
                    .replace("\n", " ")
                    .strip()
                    for key in (
                        "observation",
                        "category",
                        "target",
                        "parameter",
                        "note",
                        "next_step",
                    )
                )
                + " |"
                for row in observation_rows
            ]
            project = str(dossier.get("project_name") or readable.get("项目名") or "安全评估项目").strip()
            title_suffix = "测试报告" if zh else "Test Report"
            pieces = [f"# {project} {title_suffix}", ""]
            for heading, _instructions, _facts in sections:
                pieces.extend(
                    [
                        f"## {results_heading_map[heading]}",
                        bodies[heading].strip(),
                        "",
                    ]
                )
                if heading == "测试方法与限制":
                    pieces.extend(
                        [
                            f"## {observations_heading.removeprefix('## ').strip()}",
                            "以下内容是攻击面观测，不是漏洞结论。",
                            "",
                            "| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |",
                            "| --- | --- | --- | --- | --- | --- |",
                            *observation_lines,
                            "",
                            f"## {findings_heading.removeprefix('## ').strip()}",
                            ("### 已确认漏洞" if zh else "### Confirmed Findings"),
                            "",
                            ("\n\n".join(confirmed_markdown) if confirmed_markdown else ("本范围内没有已确认结论。" if zh else "No confirmed findings in this scope.")),
                            "",
                            ("### 候选发现与观察" if zh else "### Candidate Findings & Observations"),
                            "",
                            ("\n\n".join(candidate_markdown) if candidate_markdown else ("本范围没有需要单独记录的候选发现。" if zh else "No candidate findings to record for this scope.")),
                            "",
                        ]
                    )
            pieces.append(f"<!-- coverage: confirmed={confirmed_total} candidate={candidate_total} -->")
            return "\n".join(pieces).strip()

        # Audit reports have no row-coverage contract, but each required section
        # is still generated in its own bounded call from only its facts.
        audit_facts = readable
        audit_sections = [
            ("过程概述", "概括目标、范围、Host 结果、模型/工具/Token 总量、证据和审计规模。", {
                key: audit_facts.get(key) for key in ("项目名", "基础指标", "模型与成本", "工作台状态")
            }),
            ("执行时间线", "按阶段汇总事实写时间线，不补造事件。", {
                "执行时间线（按阶段汇总）": audit_facts.get("执行时间线（按阶段汇总）") or []
            }),
            ("模型与成本", "用表格呈现分阶段模型调用、完成/失败、Token、缓存命中、耗时和估算成本；缺失价格时明确为 0 或未定价。", {
                "模型与成本": audit_facts.get("模型与成本") or {},
                "分阶段模型与工具统计": audit_facts.get("分阶段模型与工具统计") or [],
            }),
            ("工具调用统计", "用表格呈现工具调用统计及可用的阶段读表。", {
                "模型与成本": audit_facts.get("模型与成本") or {},
                "分阶段模型与工具统计": audit_facts.get("分阶段模型与工具统计") or [],
            }),
            ("证据与产物", "用可读表格呈现证据和产物读数。", {
                "证据与产物": audit_facts.get("证据与产物") or []
            }),
            ("Host 运行记录", "用可读表格呈现 Host 运行、状态和证据同步。", {
                "Host 运行记录": audit_facts.get("Host 运行记录") or []
            }),
            ("Agent 动作与审计事件", "概括 Agent 动作和审计事件规模，不暴露内部 id。", {
                "Agent 动作": audit_facts.get("Agent 动作") or [],
                "审计事件数": audit_facts.get("审计事件数") or 0,
            }),
        ]
        project = str(dossier.get("project_name") or audit_facts.get("项目名") or "安全评估项目").strip()
        title_suffix = "过程审计报告" if zh else "Process Audit Report"
        audit_heading_map = _REPORT_WRITER_AUDIT_HEADINGS[
            "zh-CN" if zh else "en-US"
        ]
        pieces = [f"# {project} {title_suffix}", ""]
        audit_bodies = _narrative_bodies(list(audit_sections))
        for heading, _instructions, _facts in audit_sections:
            body = audit_bodies[heading]
            pieces.extend([f"## {audit_heading_map[heading]}", body, ""])
        return "\n".join(pieces).strip()

    complexity = confirmed_total + candidate_total + observation_total
    last_error = ""
    markdown = ""
    # Large reports are always composed from bounded calls.  The former
    # one-shot path reliably ended exactly at the 16K completion cap and then
    # retried the same impossible request three times.
    if confirmed_total > 1 or complexity > 4 or len(user) > 20000:
        try:
            markdown = _sanitize_report_internal_identifiers(_batched_markdown())
            _validate(markdown)
            print(
                f"[report-writer] {kind} OK batched md_chars={len(markdown)} "
                f"complexity={complexity}",
                flush=True,
            )
            return markdown
        except Exception as exc:  # noqa: BLE001 - preserve the bounded fallback path
            last_error = f"分段生成失败：{type(exc).__name__}: {exc}"
            print(f"[report-writer] {kind} {last_error}", flush=True)
            # The batched path is already the bounded strategy.  Falling back
            # to the old whole-document request after it fails repeats the
            # same impossible generation and burns another full output budget.
            raise ValueError(last_error) from exc

    for attempt in range(3):
        effective_user = user
        if len(effective_user) > 90000:
            effective_user = effective_user[:90000]
        if last_error:
            effective_user += "\n\n上一轮未通过校验：" + last_error + "。请修正后重新输出完整报告。"
        messages = [
            {"role": "system", "content": stable_system},
            {"role": "user", "content": _REPORT_WRITER_STABLE_RULES},
            {"role": "user", "content": f"{system}\n\n{effective_user}"},
        ]
        try:
            markdown = _call_writer(messages)
        except _ReportWriterOutputExhausted as exc:
            # Repeating an oversized request wastes the same budget again.
            # Switch immediately to bounded section/row generation.
            last_error = f"整篇生成触发输出预算：{exc}"
            try:
                markdown = _sanitize_report_internal_identifiers(_batched_markdown())
                _validate(markdown)
                print(
                    f"[report-writer] {kind} OK recovered-batched md_chars={len(markdown)}",
                    flush=True,
                )
                return markdown
            except Exception as batch_exc:  # noqa: BLE001
                last_error += f"；分段恢复失败：{type(batch_exc).__name__}: {batch_exc}"
            break
        except Exception as exc:  # noqa: BLE001 - provider failure is retried
            last_error = f"模型调用失败：{type(exc).__name__}: {exc}"
            continue
        try:
            _validate(markdown)
            print(
                f"[report-writer] {kind} OK attempt={attempt} md_chars={len(markdown)}",
                flush=True,
            )
            return markdown
        except ValueError as exc:  # noqa: BLE001 - feedback loop
            last_error = str(exc)
    if markdown:
        print(
            f"[report-writer] {kind} generation failed after retries: {last_error}; "
            f"head: {markdown[:160]!r}",
            flush=True,
        )
    raise ValueError(f"report generation failed after retries: {last_error}")


__all__ = [
    "REPORT_WRITER_CANDIDATE_FINDING_BATCH",
    "REPORT_WRITER_CONFIRMED_FINDING_BATCH",
    "_CVSS31_METRICS_RE",
    "_REPORT_WRITER_AUDIT_HEADINGS",
    "_REPORT_WRITER_INTERNAL_IDENTIFIER_PATTERNS",
    "_REPORT_WRITER_RESULTS_HEADINGS",
    "_REPORT_WRITER_STABLE_RULES",
    "_ReportWriterOutputExhausted",
    "_count_finding_entries",
    "_count_listed_items",
    "_coverage_gaps",
    "_json_dumps_readable",
    "_readable_audit_dossier",
    "_readable_results_dossier",
    "_readable_scope",
    "_report_bounded_sentences",
    "_report_context_readable",
    "_report_section_body",
    "_report_semantic_gaps",
    "_report_writer_full_markdown",
    "_report_writer_json_object",
    "_report_writer_required_headings",
    "_sanitize_report_internal_identifiers",
    "_valid_cvss31_vector",
]
