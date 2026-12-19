from __future__ import annotations

import re
from typing import Any, Mapping

from .localization import ResponseLanguage
from .reporting_models import EngagementReportResponse, ReportSection
from .class_vocabulary import CLASS_ALIASES, class_alias, is_known_class
_ZH_RISK_LABELS = {
    "critical": "严重",
    "high": "高",
    "medium": "中",
    "low": "低",
    "info": "信息",
    "none": "无",
    # The model never stated a severity (it is asked, and re-asked, inside the run):
    # saying so beats printing a rating the platform invented.
    "unstated": "未声明",
}

_ZH_CATEGORY_LABELS = {
    "sqli": "SQL 注入",
    "xss": "跨站脚本",
    "dom_xss": "跨站脚本",
    "stored_xss": "跨站脚本",
    "reflected_xss": "跨站脚本",
    "rce": "命令注入/远程代码执行",
    "command_injection": "命令注入/远程代码执行",
    "os_command_injection": "命令注入/远程代码执行",
    "lfi": "文件包含/路径穿越",
    "path_traversal": "文件包含/路径穿越",
    "ssrf": "服务端请求伪造",
    "xxe": "XML 外部实体",
    "ssti": "模板注入",
    "idor": "越权访问",
    "jwt": "JWT 缺陷",
    "jwt_none": "JWT 缺陷",
    "deserialization": "反序列化",
    "known_cve": "已知 CVE",
    "default_credentials": "默认口令",
    "file_upload": "文件上传",
    "upload": "文件上传",
    "file_inclusion": "文件包含",
    "csrf": "跨站请求伪造",
    "auth": "认证/弱口令",
    "brute_force": "暴力破解",
    "weak_session": "弱会话",
    "dos": "拒绝服务/可用性影响",
    "integrity_impact": "完整性破坏",
    "captcha": "验证码绕过",
    "csp": "CSP 绕过",
    "open_redirect": "开放重定向",
    "info_disclosure": "信息泄露",
    "information_disclosure": "信息泄露",
    "sensitive_data_exposure": "敏感信息泄露",
    "exposure_of_sensitive_information": "敏感信息泄露",
    "exposed_config": "敏感信息泄露",
    "insecure_file_storage_directory_listing": "不安全文件目录列举",
    "exposure_of_administrative_interface": "管理界面暴露",
    "security_misconfiguration": "安全配置",
    "misconfiguration": "安全配置",
    "access_control": "访问控制",
    "login-interface": "登录入口",
    "api-endpoint": "API 端点",
    "content_discovery": "内容发现",
}

_INTERNAL_REF_PREFIXES = (
    "ev_",
    "evt_",
    "ev tool",
    "evidence://",
    "evidence_",
    "toolenv_",
    "web_access:",
    "web_existence:",
    "asset url ",
    "asset_url_",
    "mission ",
    "mission_",
    "claim_",
    "reportdoc_",
    "session.",
    "host_stage.",
    "asm-depth",
    "operator.",
)

def _md_cell(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        text = ", ".join(str(item) for item in value) or "-"
    elif isinstance(value, dict):
        text = ", ".join(f"{key}={val}" for key, val in value.items()) or "-"
    elif value is None:
        text = "-"
    else:
        text = str(value)
    return text.replace("|", "\\|").replace("\n", " ")[:240]


def _markdown_table(
    headers: list[str],
    rows: tuple[dict[str, Any], ...],
    *,
    language: str = "en-US",
) -> str:
    # A table header is read by the operator, so a field name never becomes one: the report's
    # appendix printed `snapshot_id | allowed_roots | risk_mode | ... | scope_note` at the
    # reader (measured on r22's report.md: 28 distinct snake_case headers).  The label map is
    # the one place that turns a field into words.
    labels = _FIELD_LABELS_ZH if language == "zh-CN" else _FIELD_LABELS
    header = "| " + " | ".join(_md_cell(labels.get(item, item)) for item in headers) + " |"
    divider = "| " + " | ".join("---" for _ in headers) + " |"
    body = [
        "| " + " | ".join(_md_cell(row.get(header_name, "-")) for header_name in headers) + " |"
        for row in rows
    ]
    return "\n".join([header, divider, *body])


_EVIDENCE_INDEX_HEADERS = ("Reference", "Platform reference", "Artifact", "编号", "平台标识", "产物路径")


_FIELD_LABELS_ZH: dict[str, str] = {
    "snapshot_id": "授权快照",
    "allowed_roots": "授权目标",
    "risk_mode": "风险模式",
    "denied_patterns": "排除模式",
    "quotas": "配额",
    "credential_ref_count": "凭据条数",
    "credential_refs": "凭据条数",
    "created_at": "创建时间",
    "scope_note": "范围说明",
    "asset_id": "资产引用",
    "asset_type": "资产类型",
    "value": "目标",
    "status": "状态",
    "ownership": "归属",
    "ownership_confidence": "归属置信度",
    "web_coverage": "Web 覆盖",
    "risk_flags": "风险标记",
    "sources": "来源",
    "source_count": "来源条数",
    "assessed_asset_ids": "已评估资产",
    "urls": "URL",
    "observed_paths": "观测到的路径",
    "api_endpoints": "接口端点",
    "admin_interfaces": "管理入口",
    "login_interfaces": "登录入口",
    "upload_endpoints": "上传端点",
    "exposure_signals": "暴露信号",
    "technologies": "技术栈",
    "services": "服务",
    "ports": "端口",
    "evidence_ids": "证据引用",
    "next_step": "下一步",
    "verdict": "判定",
    "category": "类别",
    "target": "目标",
    "parameter": "参数",
    "method": "方法",
    "channel": "渠道",
    "class": "类别",
    "reason": "理由",
    "missing": "缺口",
    "accepted_claims": "已接受结论",
    "confirmed_finding_count": "确认发现",
    "candidate_finding_count": "候选发现",
    "channel_level_confirmed_count": "确认渠道",
    "channel_level_candidate_count": "候选渠道",
    "highest_risk_level": "最高风险",
    "highest_candidate_risk_level": "候选最高风险",
    "stage1_asm_completed": "测绘阶段已完成",
    "stage2_host_started": "主机阶段已启动",
    "mission_id": "任务引用",
    "mission_type": "任务类型",
    "report_status": "报告状态",
    "report_id": "报告引用",
    "report_revision": "版本",
    "host_model_usage_by_role": "Host 各角色模型用量",
    "host_agent_model_call_count": "主机深测智能体模型调用",
    "host_agent_prompt_tokens": "主机深测智能体提示词 token",
    "host_agent_cached_prompt_tokens": "主机深测智能体命中缓存 token",
    "host_agent_uncached_prompt_tokens": "主机深测智能体未命中缓存 token",
    "host_agent_cache_hit_ratio": "主机深测智能体缓存命中率",
    "evidence_judge_model_call_count": "Evidence Judge 模型调用",
    "evidence_judge_prompt_tokens": "Evidence Judge 提示词 token",
    "evidence_judge_cached_prompt_tokens": "Evidence Judge 命中缓存 token",
    "evidence_judge_uncached_prompt_tokens": "Evidence Judge 未命中缓存 token",
    "evidence_judge_cache_hit_ratio": "Evidence Judge 缓存命中率",
    "title": "标题",
    "type": "类型",
    "cdn": "CDN",
    "waf": "WAF",
    "claims": "结论条数",
    "detail": "细节",
    "driver": "驱动方",
    "endpoint": "端点",
    "metric": "指标",
    "observation": "观测",
    "priority": "优先级",
    "recommendation": "建议",
    "sample": "样本",
    "units": "单位",
    "actor": "操作者",
    "artifact_count": "工件数",
    "available": "可用",
    "cached_prompt_tokens": "命中缓存的提示词 token",
    "checkpoint_count": "检查点数",
    "completed_calls": "成功调用",
    "event_id": "事件引用",
    "event_type": "事件",
    "evidence_ref_count": "证据引用数",
    "domain_surface_fact_count": "规范表面事实数",
    "domain_mechanism_hypothesis_count": "规范机制假设数",
    "domain_proof_attempt_count": "规范证明尝试数",
    "domain_evidence_count": "规范证据数",
    "domain_verdict_count": "规范判定数",
    "domain_finding_count": "规范发现数",
    "domain_coverage_debt_count": "规范覆盖债务数",
    "domain_ledger_finding_agreement": "规范账本与报告发现一致",
    "execution_requested": "已请求执行",
    "failed_calls": "失败调用",
    "llm_budget_remaining_tokens": "预算剩余 token",
    "llm_budget_status": "预算状态",
    "llm_last_route": "最近模型路线",
    "llm_total_tokens": "总 token",
    "manifest_hash": "清单摘要",
    "mode": "模式",
    "model_call_count": "模型调用",
    "path": "路径",
    "phase": "阶段",
    "raw_artifact_count": "原始工件数",
    "run_id": "运行引用",
    "runtime_model": "工具运行时形态",
    "snapshot_ok": "快照是否正常",
    "snapshot_path": "快照路径",
    "stage": "阶段",
    "support_artifact_count": "支撑工件数",
    "sync_id": "同步引用",
    "tool_call_count": "工具调用",
    "total_tokens": "总 token",
    "uncached_prompt_tokens": "未命中缓存的提示词 token",
    "count": "推进次数",
    "statuses": "状态分布",
    "window": "起止",
    "duration": "耗时",
    "bootstrap_tool_count": "引导工具数",
    "registered_native_tool_count": "原生适配器数",
    "gated_native_tool_count": "受限工具数",
    "external_mcp_tool_count": "外部 MCP 工具数",
    "warnings": "告警",
    "observation_row_count": "观测行数",
    "unrated_row_count": "未评级行数",
}


_FIELD_LABELS: dict[str, str] = {
    "snapshot_id": "Authorization snapshot",
    "allowed_roots": "Authorized targets",
    "risk_mode": "Risk mode",
    "denied_patterns": "Denied patterns",
    "quotas": "Quotas",
    "credential_ref_count": "Credential references",
    "credential_refs": "Credential references",
    "created_at": "Created",
    "scope_note": "Scope note",
    "asset_id": "Asset reference",
    "asset_type": "Asset type",
    "value": "Target",
    "status": "Status",
    "ownership": "Ownership",
    "ownership_confidence": "Ownership confidence",
    "web_coverage": "Web coverage",
    "risk_flags": "Risk flags",
    "sources": "Sources",
    "source_count": "Source count",
    "assessed_asset_ids": "Assessed assets",
    "urls": "URLs",
    "observed_paths": "Observed paths",
    "api_endpoints": "API endpoints",
    "admin_interfaces": "Admin interfaces",
    "login_interfaces": "Login interfaces",
    "upload_endpoints": "Upload endpoints",
    "exposure_signals": "Exposure signals",
    "technologies": "Technologies",
    "services": "Services",
    "ports": "Ports",
    "evidence_ids": "Evidence references",
    "next_step": "Next step",
    "verdict": "Verdict",
    "category": "Category",
    "target": "Target",
    "parameter": "Parameter",
    "method": "Method",
    "channel": "Channel",
    "class": "Class",
    "reason": "Reason",
    "missing": "Missing",
    "accepted_claims": "Accepted claims",
    "confirmed_finding_count": "Confirmed findings",
    "candidate_finding_count": "Candidate findings",
    "channel_level_confirmed_count": "Confirmed channels",
    "channel_level_candidate_count": "Candidate channels",
    "highest_risk_level": "Highest risk",
    "highest_candidate_risk_level": "Highest candidate risk",
    "stage1_asm_completed": "Stage 1 mapping complete",
    "stage2_host_started": "Stage 2 host started",
    "mission_id": "Mission reference",
    "mission_type": "Mission type",
    "report_status": "Report status",
    "report_id": "Report reference",
    "report_revision": "Revision",
    # The rest of the keys the sections actually carry.  They are single words, so the guard
    # that failed on an underscore could not see them: `title` / `type` / `cdn` / `waf` /
    # `claims` / `metric` … were still printed as headers in **both** languages (measured
    # 2026-09-19: 14 such headers on r22's live report).
    "title": "Title",
    "type": "Type",
    "cdn": "CDN",
    "waf": "WAF",
    "claims": "Claims",
    "detail": "Detail",
    "driver": "Driver",
    "endpoint": "Endpoint",
    "metric": "Metric",
    "observation": "Observation",
    "priority": "Priority",
    "recommendation": "Recommendation",
    "sample": "Sample",
    "units": "Units",
    # The audit report's own columns.  Measured 2026-09-19: 31 of them were still field names
    # (`llm_total_tokens`, `cached_prompt_tokens`, `snapshot_ok`, `sync_id`, …) in both
    # languages, because the C.70/C.76 guard only ever rendered the *results* report.
    "actor": "Actor",
    "artifact_count": "Artifacts",
    "available": "Available",
    "cached_prompt_tokens": "Cached prompt tokens",
    "checkpoint_count": "Checkpoints",
    "completed_calls": "Completed calls",
    "event_id": "Event reference",
    "event_type": "Event",
    "evidence_ref_count": "Evidence references",
    "domain_surface_fact_count": "Canonical surface facts",
    "domain_mechanism_hypothesis_count": "Canonical mechanism hypotheses",
    "domain_proof_attempt_count": "Canonical proof attempts",
    "domain_evidence_count": "Canonical evidence records",
    "domain_verdict_count": "Canonical verdicts",
    "domain_finding_count": "Canonical findings",
    "domain_coverage_debt_count": "Canonical coverage debt",
    "domain_ledger_finding_agreement": "Canonical/report finding agreement",
    "execution_requested": "Execution requested",
    "failed_calls": "Failed calls",
    "llm_budget_remaining_tokens": "Budget remaining",
    "llm_budget_status": "Budget status",
    "llm_last_route": "Last model route",
    "llm_total_tokens": "Total tokens",
    "manifest_hash": "Manifest hash",
    "mode": "Mode",
    "model_call_count": "Model calls",
    "host_model_usage_by_role": "Host model usage by role",
    "host_agent_model_call_count": "Host Agent model calls",
    "host_agent_prompt_tokens": "Host Agent prompt tokens",
    "host_agent_cached_prompt_tokens": "Host Agent cached prompt tokens",
    "host_agent_uncached_prompt_tokens": "Host Agent uncached prompt tokens",
    "host_agent_cache_hit_ratio": "Host Agent cache hit ratio",
    "evidence_judge_model_call_count": "Evidence Judge model calls",
    "evidence_judge_prompt_tokens": "Evidence Judge prompt tokens",
    "evidence_judge_cached_prompt_tokens": "Evidence Judge cached prompt tokens",
    "evidence_judge_uncached_prompt_tokens": "Evidence Judge uncached prompt tokens",
    "evidence_judge_cache_hit_ratio": "Evidence Judge cache hit ratio",
    "path": "Path",
    "phase": "Phase",
    "raw_artifact_count": "Raw artifacts",
    "run_id": "Run reference",
    # Not the LLM: this is the tool-runtime flavour (`native_with_optional_external_mcp`).
    "runtime_model": "Tool runtime",
    "snapshot_ok": "Snapshot ok",
    "snapshot_path": "Snapshot path",
    "stage": "Stage",
    "support_artifact_count": "Support artifacts",
    "sync_id": "Sync reference",
    "tool_call_count": "Tool calls",
    "total_tokens": "Total tokens",
    "uncached_prompt_tokens": "Uncached prompt tokens",
    "count": "Advances",
    "statuses": "Status distribution",
    "window": "Start/End",
    "duration": "Duration",
    "bootstrap_tool_count": "Bootstrap tools",
    "registered_native_tool_count": "Native adapters",
    "gated_native_tool_count": "Gated tools",
    "external_mcp_tool_count": "External MCP tools",
    "warnings": "Warnings",
    "observation_row_count": "Observation rows",
    "unrated_row_count": "Unrated rows",
}


def _section_keys(items: tuple[dict[str, Any], ...]) -> list[str]:
    keys: list[str] = []
    for item in items:
        for key in item:
            if key not in keys:
                keys.append(key)
        if len(keys) >= 8:
            break
    return keys[:8]


def _markdown_section(
    section: ReportSection,
    *,
    response_language: ResponseLanguage = "en-US",
    evidence_number_map: Mapping[str, int] | None = None,
) -> list[str]:
    lines = [
        f"## {section.title}",
        "",
        section.summary,
        "",
    ]
    if not section.items:
        lines.extend(["暂无记录。", ""] if response_language == "zh-CN" else ["No items recorded.", ""])
        return lines
    if section.section_id == "vulnerability_findings":
        return _markdown_findings_blocks(
            section,
            response_language=response_language,
            evidence_number_map=evidence_number_map,
        )
    if section.section_id == "execution_integrity":
        zh = response_language == "zh-CN"
        for row in section.items:
            impact_ids = ", ".join(str(item) for item in row.get("target_impact_finding_ids") or ())
            lines.extend(
                [
                    f"- {'运行引用' if zh else 'Run'}: `{row.get('run_id', '')}`",
                    f"- {'Host 终态' if zh else 'Host terminal'}: `{row.get('host_terminal_status', '')}`",
                    f"- {'失败归属' if zh else 'Failure owner'}: `{row.get('failure_owner', '')}`",
                    f"- {'失败原因' if zh else 'Terminal reason'}: {row.get('terminal_reason', '')}",
                    f"- {'安全分类' if zh else 'Security classification'}: `{row.get('security_classification', '')}`",
                    f"- {'目标可用性结论' if zh else 'Target availability conclusion'}: `{row.get('target_availability_conclusion', '')}`",
                    f"- {'目标影响 finding' if zh else 'Target-impact findings'}: {impact_ids or '0'}",
                    f"- {'报告边界' if zh else 'Reporting boundary'}: {row.get('reporting_note', '')}",
                    "",
                ]
            )
        return lines
    if section.section_id == "summary" and response_language == "zh-CN" and section.items:
        row = section.items[0]
        lines.extend([
            f"- 确认发现：{row.get('confirmed_finding_count', 0)} 项",
            f"- 候选发现：{row.get('candidate_finding_count', 0)} 项",
            # The fact pack is read by the report writer, which writes Chinese here: handing
            # it the enum's raw token is how a finished report came to say "最高风险为 none。"
            f"- 最高风险等级：{_zh_risk_label(str(row.get('highest_risk_level') or 'none'))}",
            f"- 目标影响 finding：{row.get('target_impact_finding_count', 0)} 项",
            f"- Stage 1 ASM 已完成：{'是' if row.get('stage1_asm_completed') else '否'}",
            f"- Stage 2 Host 已启动：{'是' if row.get('stage2_host_started') else '否'}",
            "",
        ])
        return lines
    keys = _section_keys(section.items)
    lines.append(_markdown_table(keys, section.items, language=response_language))
    lines.append("")
    return lines


def _markdown_findings_blocks(
    section: ReportSection,
    *,
    response_language: ResponseLanguage = "en-US",
    evidence_number_map: Mapping[str, int] | None = None,
) -> list[str]:
    zh = response_language == "zh-CN"
    lines: list[str] = []
    # The number space is the platform's, not this section's.  Numbering the section's own
    # citations here is what let "Evidence 3" in the writer's prose mean a different entry in
    # this document's own index; the map now arrives with the report (see
    # ``build_engagement_report``), and the platform's own identifier lives only in the index.
    number_of = dict(evidence_number_map or {}) or _evidence_numbering(section)

    def _numbered_evidence(value: Any, *, zh: bool) -> str:
        ids = [str(part) for part in (value or ()) if str(part).strip()]
        numbered = [
            (f"证据 {number_of[i]}" if zh else f"Evidence {number_of[i]}")
            if i in number_of
            else i
            for i in ids
        ]
        return "、".join(numbered) if zh else ", ".join(numbered)

    for item in section.items:
        # Never publish an internal identifier as a heading: r21's report had
        # titles like "ev tool 9674484c25f5d8d4423c3d80" and
        # "asset url 14a7685ad64a9cf7091f" because ``finding_id`` was the last
        # fallback.  A row without a readable title is titled by what it is and
        # where it is, and only then falls back to a neutral placeholder.
        raw_title = str(item.get("title") or "").strip()
        if raw_title and _looks_like_internal_ref(raw_title):
            raw_title = ""
        title = raw_title or str(item.get("category_label") or "").strip()
        if not title:
            target = str(item.get("target") or "").strip()
            title = (
                f"未命名发现 · {target}"
                if zh and target
                else ("Unnamed finding" + (f" · {target}" if target else ""))
            )
        risk = str(item.get("risk_label") or item.get("risk_level") or "")
        # The label first, then the platform's own table for the class the row keys on --
        # never the bare token on a Chinese screen.
        category = str(item.get("category_label") or "").strip() or _category_label(
            str(item.get("category") or ""), zh=zh
        )
        cwe = str(item.get("cwe") or "")
        cvss_score = item.get("cvss_score")
        cvss_vector = str(item.get("cvss_vector") or "")
        verified = bool(item.get("verified"))
        lines.extend([
            f"### {title}",
            "",
        ])
        if zh:
            status = "已验证" if verified else "候选"
            lines.append(f"- 风险等级：{risk}  |  状态：{status}")
            if cvss_score is not None:
                lines.append(f"- CVSS 3.1：{cvss_score}（{cvss_vector}）")
            else:
                # A rating nobody stated is published as unstated.  The platform
                # used to fill this in from a class table (I6.1).
                lines.append("- CVSS 3.1：未由模型声明（本 run 内已重问）")
            if cwe:
                lines.append(f"- 类别/CWE：{category} / {cwe}")
            elif category:
                # No mapping from the model (it was asked inside the run): say that,
                # instead of printing a table's guess or the word "unknown".
                lines.append(f"- 类别/CWE：{category} / CWE 未由模型声明（本 run 内已重问）")
            if item.get("target"):
                lines.append(f"- 目标：{item.get('target')}{' (' + str(item.get('method') or '') + ')' if item.get('method') else ''}")
            if item.get("param"):
                lines.append(f"- 参数：{item.get('param')}")
            if item.get("impact"):
                lines.append(f"- 影响：{item.get('impact')}")
            else:
                lines.append("- 影响：未由模型声明（本 run 内已重问）")
            # the writer model's description is the row's prose; publishing it
            # is the point of the change (it was stored but never rendered).
            description = str(item.get("description") or "").strip()
            if description and description != str(item.get("impact") or "").strip():
                lines.append(f"- 说明：{description}")
            # A reproduction is what ran; a suggestion is a template nobody has run yet, and
            # the two must not read the same (C.62c).  Rows that did run carry `repro`; a
            # candidate carries `test_suggestion`, labelled as a suggestion.
            if item.get("repro"):
                label = "复现步骤（已执行）" if item.get("test_source") == "executed" else "复现步骤"
                lines.append(f"- {label}：`{item.get('repro')}`")
            elif item.get("test_suggestion"):
                lines.append(f"- 复现建议（未执行）：`{item.get('test_suggestion')}`")
            if item.get("poc"):
                lines.append(f"- PoC：`{item.get('poc')}`")
            if item.get("test_tool") or item.get("test_command"):
                lines.append(f"- 测试方式：{item.get('test_tool') or ''}{' — ' + str(item.get('test_command')) if item.get('test_command') else ''}")
            if item.get("evidence_ids"):
                lines.append(f"- 证据：{_numbered_evidence(list(item.get('evidence_ids'))[:8], zh=True)}")
            if item.get("remediation"):
                lines.append(f"- 修复建议：{item.get('remediation')}")
            else:
                lines.append("- 修复建议：未由模型声明（本 run 内已重问）")
        else:
            status = "verified" if verified else "candidate"
            lines.append(f"- Risk: {risk} | Status: {status}")
            if cvss_score is not None:
                lines.append(f"- CVSS 3.1: {cvss_score} ({cvss_vector})")
            else:
                lines.append("- CVSS 3.1: not stated by the model (re-asked inside this run)")
            if cwe:
                lines.append(f"- Category/CWE: {category} / {cwe}")
            elif category:
                # No mapping from the model (it was asked inside the run): say that,
                # instead of printing a table's guess or the word "unknown".
                lines.append(
                    f"- Category/CWE: {category} / CWE not stated by the model "
                    "(re-asked inside this run)"
                )
            if item.get("target"):
                lines.append(f"- Target: {item.get('target')}{' (' + str(item.get('method') or '') + ')' if item.get('method') else ''}")
            if item.get("param"):
                lines.append(f"- Parameter: {item.get('param')}")
            if item.get("impact"):
                lines.append(f"- Impact: {item.get('impact')}")
            else:
                lines.append("- Impact: not stated by the model (re-asked inside this run)")
            description = str(item.get("description") or "").strip()
            if description and description != str(item.get("impact") or "").strip():
                lines.append(f"- Details: {description}")
            if item.get("repro"):
                label = (
                    "Reproduction (executed)"
                    if item.get("test_source") == "executed"
                    else "Reproduction"
                )
                lines.append(f"- {label}: `{item.get('repro')}`")
            elif item.get("test_suggestion"):
                lines.append(f"- Suggested reproduction (not executed): `{item.get('test_suggestion')}`")
            if item.get("poc"):
                lines.append(f"- PoC: `{item.get('poc')}`")
            if item.get("test_tool") or item.get("test_command"):
                lines.append(f"- Test method: {item.get('test_tool') or ''}{' - ' + str(item.get('test_command')) if item.get('test_command') else ''}")
            if item.get("evidence_ids"):
                lines.append(f"- Evidence: {_numbered_evidence(list(item.get('evidence_ids'))[:8], zh=False)}")
            if item.get("remediation"):
                lines.append(f"- Remediation: {item.get('remediation')}")
            else:
                lines.append("- Remediation: not stated by the model (re-asked inside this run)")
        lines.append("")
    return lines


def _report_model_label(metrics: dict[str, Any]) -> str:
    """Which model wrote this report, in the reader's line.

    The line used to print ``provider/model`` (``deepseek_official/deepseek-flash``): the
    provider half is machine vocabulary -- the console maps it to a display name
    (``product/model-route.ts``) and the report's metrics keep the id for an audit -- and a
    Chinese report is not the place to read an internal token.  When no model is recorded the
    provider's own token is de-underscored, the same fallback the console uses.
    """

    provider = str(metrics.get("model_provider") or "").strip()
    model = str(metrics.get("model") or "").strip()
    return model or provider.replace("_", " ")


def _with_evidence_index(
    lines: list[str], report: EngagementReportResponse
) -> list[str]:
    """Number every evidence citation once, and keep the platform reference in an appendix.

    The findings section numbered its own citations while the remediation and asset sections
    printed the raw 90-character platform id at the reader (r22: 13 + 3 occurrences).  One
    number space for the whole document, and the platform's identifier lives in the index --
    which is the only place a reader needs it, next to the artifact it names.
    """

    text = "\n".join(lines)
    # The number space is the platform's, and it travels with the report: the writer was handed
    # this map and the web evidence browser shows it, so the document reuses it instead of
    # inventing a second order.  Only a record written before the field existed falls back to
    # numbering the sections' own citations.
    number_of: dict[str, int] = dict(getattr(report, "evidence_number_map", None) or {})
    if not number_of:
        for section in report.sections:
            number_of.update(_evidence_numbering(section))
    # Only the platform's own evidence is numbered, and only it is listed.  An id-shaped token
    # the map does not know is not evidence -- it is a citation nobody can resolve -- so it stays
    # as it was written in the body and never enters the index.  (Measured 2026-09-19: every
    # results report cited ``…_nuclei``, an id the nuclei parser invented before `3fee2d48`; it
    # was given a fresh number and published as an index row, i.e. the index vouched for it.)
    if not number_of:
        return lines
    zh = report.response_language == "zh-CN"
    # Numbering remains global (the writer and browser share it), but the
    # appendix must only materialize citations the document actually uses.
    # Listing the complete engagement map produced hundreds of irrelevant rows
    # on a nine-finding report and made the Markdown view thousands of DOM
    # nodes. Unused evidence remains available in the paginated browser.
    cited_tokens = {
        match.group(0)
        for match in _EVIDENCE_TOKEN_RE.finditer(text)
        if match.group(0) in number_of
    }
    for section in report.sections:
        for item in section.items:
            cited_tokens.update(
                str(evidence_id)
                for evidence_id in (item.get("evidence_ids") or ())
                if str(evidence_id) in number_of
            )
    order = [token for token in number_of if token in cited_tokens]
    text = _EVIDENCE_TOKEN_RE.sub(
        lambda match: (
            (f"证据 {number_of[match.group(0)]}" if zh else f"Evidence {number_of[match.group(0)]}")
            if match.group(0) in number_of
            else (
                # An id the platform cannot resolve is a *named gap*, not a thing to
                # print: the reader cannot open it, and a 90-character platform id in
                # the body is an internal term in a user-facing document.  It stays
                # visible as a gap -- silence would be worse than the raw id.
                "证据未找到（该引用不在本次运行的证据记录中）"
                if zh
                else "evidence not found (this reference is not in the run's evidence record)"
            )
        ),
        text,
    )
    artifact_by_id: dict[str, str] = {}
    for section in report.sections:
        for item in section.items:
            ids = [str(entry) for entry in (item.get("evidence_ids") or ())]
            uris = [str(entry) for entry in (item.get("artifact_uris") or ())]
            if ids and len(ids) == len(uris):
                for evidence_id, uri in zip(ids, uris):
                    if evidence_id and uri:
                        artifact_by_id.setdefault(evidence_id, uri)
    headers = ["编号", "平台标识", "产物路径"] if zh else ["Reference", "Platform reference", "Artifact"]
    rows = tuple(
        {
            headers[0]: f"证据 {number_of[token]}" if zh else f"Evidence {number_of[token]}",
            headers[1]: f"`{token}`",
            headers[2]: artifact_by_id.get(token) or "-",
        }
        for token in order
    )
    if rows:
        text = (
            text.rstrip()
            + "\n\n"
            + ("## 证据索引" if zh else "## Evidence index")
            + "\n\n"
            + _markdown_table(headers, rows, language=report.response_language)
            + "\n"
        )
    return text.split("\n")


def _evidence_numbering(section: ReportSection) -> dict[str, int]:
    """Evidence id -> number, in the order the section cites them.

    One reader for the number space: the findings section numbers its citations with it, and
    the report-level index reuses the same map for every other section.
    """

    numbering: dict[str, int] = {}
    for item in section.items:
        for evidence_id in item.get("evidence_ids") or ():
            key = str(evidence_id)
            if key and key not in numbering:
                numbering[key] = len(numbering) + 1
    return numbering


_EVIDENCE_TOKEN_RE = re.compile(
    r"\b(?:evidence_[a-z0-9_]*[0-9a-f]{16,}[a-z0-9_]*|ev_tool_[0-9a-f]{8,})\b"
)


def _markdown_report(report: EngagementReportResponse) -> str:
    zh = report.response_language == "zh-CN"
    lines = [
        f"# {report.title}",
        "",
        f"{'报告 ID' if zh else 'Report ID'}: `{report.report_id}`",
        "",
        f"{'生成时间' if zh else 'Generated at'}: `{report.generated_at.isoformat()}`",
        "",
        f"{'来源 SHA-256' if zh else 'Source SHA-256'}: `{report.source_sha256}`",
        "",
    ]
    model_label = _report_model_label(report.metrics)
    if model_label:
        lines.extend(
            [
                f"{'生成模型' if zh else 'Model'}: `{model_label}`",
                "",
            ]
        )
    if report.is_partial:
        # Decision 7: a snapshot taken while the engagement is still open is a
        # partial report, and it says so in the document itself -- in the .md,
        # the .pdf and the CSV exports that share this markdown.
        lines.extend(
            [
                (
                    f"> **部分报告（未完成）** — 本快照覆盖 {report.covered_event_count} 条事件；"
                    f"原因：{report.partial_reason or 'run 尚未结束'}。"
                    "提高预算并恢复后会从断点继续，届时请以新版本为准。"
                    if zh
                    else f"> **Partial report (not final)** — this snapshot covers "
                    f"{report.covered_event_count} event(s); reason: "
                    f"{report.partial_reason or 'the run has not finished'}. "
                    "Raising the budget and resuming continues from the breakpoint; "
                    "supersede this version when it does."
                ),
                "",
            ]
        )
    deduped_categories = int(report.metrics.get("deduped_category_count") or 0)
    if deduped_categories:
        lines.extend(
            [
                f"{'去重后类别数' if zh else 'Distinct categories after dedup'}: "
                f"`{deduped_categories}`",
                "",
            ]
        )
    downgraded = int(report.metrics.get("downgraded_finding_count") or 0)
    if downgraded:
        lines.extend(
            [
                f"{'因证据不足降级的发现' if zh else 'Findings downgraded for insufficient evidence'}: "
                f"`{downgraded}`",
                "",
            ]
        )
    lines.extend(
        [
        "## 执行摘要" if zh else "## Executive summary",
        "",
        report.executive_summary,
        "",
        *(
            [
                ("## 漏洞总述" if zh else "## Vulnerability overview")
                if report.report_kind != "audit"
                else ("## 过程概述" if zh else "## Process overview"),
                "",
                report.narrative,
                "",
            ]
            if report.narrative
            else []
        ),
        "## 安全边界" if zh else "## Safety boundary",
        "",
        *[f"- {item}" for item in report.safety_boundary],
        "",
        ]
    )
    for section in report.sections:
        lines.extend(
            _markdown_section(
                section,
                response_language=report.response_language,
                evidence_number_map=getattr(report, "evidence_number_map", None),
            )
        )
    return "\n".join(_with_evidence_index(lines, report)).rstrip() + "\n"


def _looks_like_internal_ref(value: str) -> bool:
    """True when a string is a platform identifier rather than a description."""

    text = str(value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if any(lowered.startswith(prefix) for prefix in _INTERNAL_REF_PREFIXES):
        return True
    # A long hex/uuid-ish blob with no spaces is an id, not a title.
    compact = lowered.replace("-", "").replace("_", "")
    if " " not in text and len(compact) >= 16 and all(ch in "0123456789abcdef" for ch in compact):
        return True
    return False


def _category_label(category: str, *, zh: bool) -> str:
    """The reader's label for a row's class, from the platform's own table.

    The readout rows that reach ``_markdown_findings_blocks`` do not all carry a
    ``category_label``: the assessment's candidate findings carry the class the ledger
    keys on, and printing that token put ``command_injection`` and ``login-interface`` on
    a Chinese report screen (measured on r30, 2026-09-22).  One table decides the label,
    so the report and the console name the same class the same way.
    """

    key = str(category or "").strip()
    if not key:
        return ""
    if zh:
        if key == "authentication_required":
            return "需要认证"
        return _zh_category_label(key)
    normalized = key.lower().replace("-", "_").replace(" ", "_")
    if normalized == "authentication_required":
        return normalized
    if is_known_class(normalized):
        return (class_alias(normalized) or normalized).replace("_", " ")
    return "Unclassified"


def _zh_category_label(category: str) -> str:
    key = str(category or "").strip()
    if key in _ZH_CATEGORY_LABELS:
        return _ZH_CATEGORY_LABELS[key]
    normalized = key.lower().replace("-", "_").replace(" ", "_")
    if normalized in _ZH_CATEGORY_LABELS:
        return _ZH_CATEGORY_LABELS[normalized]
    # Only a *spelling variant of a class name* is translated here
    # (``upload`` -> ``file_upload`` -> 文件上传).  A CWE id is deliberately not:
    # it gives the row a risk baseline (``class_alias`` does that elsewhere) but
    # the label stays honest about the fact that no class name was declared
    # (``cwe_284`` -> 未分类), which is what the r11 live report required.
    spelling = CLASS_ALIASES.get(normalized, "")
    if spelling in _ZH_CATEGORY_LABELS:
        return _ZH_CATEGORY_LABELS[spelling]
    if is_known_class(normalized):
        return class_alias(normalized).replace("_", " ") or "其他"
    # Not a class at all: a tool/template id ("readme-md"), a CWE number
    # ("cwe_284") or free text.  Printing it as the category label made the
    # report look like it carried classes the platform does not know; the raw
    # value stays on the row as ``category_raw`` and the label says what it is.
    return "未分类"


def _zh_risk_label(level: str) -> str:
    return _ZH_RISK_LABELS.get(str(level or "").lower(), str(level or ""))


REPORT_HEADER_WORDS: frozenset[str] = frozenset(
    (*_FIELD_LABELS.values(), *_FIELD_LABELS_ZH.values(), *_EVIDENCE_INDEX_HEADERS)
)


