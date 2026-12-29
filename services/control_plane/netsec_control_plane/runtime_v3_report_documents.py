"""Compose user-facing, domain-profiled run and dossier reports."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping

from agent.runtime.text_safety import (
    normalize_technical_text,
    readable_excerpt,
    safe_url,
)
from agent.verification.evidence_redaction import redact_evidence_text

from .runtime_v3_report_models import (
    CoverageReportBlock,
    LimitationsReportBlock,
    ProjectDossierView,
    ProjectScopeReportBlock,
    ReportDocumentView,
    ReportProfile,
    RunReportDetailView,
    RunSummaryReportBlock,
)


REPORT_LANGUAGES: tuple[Literal["zh-CN", "en-US"], ...] = ("zh-CN", "en-US")
MAX_WORKSPACE_REPORT_BYTES = 96 * 1024
MAX_WORKSPACE_REPORT_FILES = 64

_FENCED_CODE = re.compile(
    r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$",
)
_DISPLAY_MATH = re.compile(r"\$\$[\s\S]{1,4000}?\$\$")
_INLINE_MATH = re.compile(
    r"(?<![\\$])\$(?!\$)(?=[^$\n]*[\\^_{}=])[^$\n]{1,1000}?(?<![\\$])\$(?!\$)"
)
_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_ENTITY_REFERENCE = re.compile(
    r"(?i)\b(evidence|observation|obs|artifact|claim|verdict|finding|approval|report|"
    r"run|task|session|workspace|operation|projcfg|mat|ws|v3)-"
    r"(?:(?=[A-Za-z0-9_.:-]*\d)[A-Za-z0-9][A-Za-z0-9_.:-]{5,}|"
    r"[A-Za-z0-9][A-Za-z0-9_.:-]{19,})\b"
)
_UNDERSCORE_ENTITY_REFERENCE = re.compile(
    r"(?i)\b(?:ws|mat|projcfg|scope|proj|operation)_[A-Za-z0-9]{8,}\b"
)
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"
)
_LONG_HEX = re.compile(
    r"(?<![A-Za-z0-9])[0-9a-fA-F]{40,64}(?![A-Za-z0-9])"
)
_CANDIDATE_FLAG = re.compile(
    r"(?i)\b(?:flag|ctf|picoctf|htb)\{[^}\r\n]{1,256}\}"
)
_LABELLED_HASH_VALUE = re.compile(
    r"(?i)\b(content[_ -]?sha-?256|source[_ -]?sha-?256|projection[_ -]?(?:sha-?256|hash)|"
    r"sha-?256|hash|digest)\s*[:=]\s*[`'\"]?[0-9a-fA-F]{40,64}[`'\"]?"
)
_WORKSPACE_PATH = re.compile(
    r"(?:workspace://[^\s`)>,\]]+|(?:[A-Za-z]:\\|/)[^\s`)>,\]]*"
    r"runtime-v3-workspaces[^\s`)>,\]]*)"
)
_META_LINE = re.compile(
    r"(?i)^\s*(?:[-*]\s*)?(?:\*\*)?(?:"
    r"project[\s_-]+id|run[\s_-]+id|task[\s_-]+id|session[\s_-]+id|"
    r"work[\s_-]+session[\s_-]+id|finding[\s_-]+id|verdict[\s_-]+id|"
    r"evidence[\s_-]+id|observation[\s_-]+id|artifact[\s_-]+id|"
    r"approval[\s_-]+id|report[\s_-]+id|config[\s_-]+snapshot|"
    r"source[\s_-]+revision|content[\s_-]+sha-?256|source[\s_-]+sha-?256|"
    r"projection[\s_-]+(?:sha-?256|hash)|report[\s_-]+(?:sha-?256|hash)|"
    r"finding[\s_-]+(?:sha-?256|hash)|result[\s_-]+sha-?256|"
    r"evidence[\s_-]+hash|artifact[\s_-]+sha-?256|"
    r"项目\s*id|运行\s*id|任务\s*id|会话\s*id|报告\s*id|发现\s*id|"
    r"证据\s*id|观察\s*id|产物\s*id|审批\s*id|配置快照|来源版本|"
    r"内容\s*sha-?256|来源\s*sha-?256|投影\s*(?:sha-?256|哈希)|"
    r"报告\s*(?:sha-?256|哈希)|结果\s*sha-?256|证据哈希|产物\s*sha-?256"
    r")(?:\*\*)?\s*[:：].*$"
)


@dataclass(frozen=True)
class ModelAuthoredReport:
    language: Literal["zh-CN", "en-US"]
    filename: str
    title: str
    markdown: str
    sanitized: bool = False


def report_profile_for_task_type(
    task_type: str,
    *,
    delivery_mode: str = "",
) -> ReportProfile:
    normalized = str(task_type or "").strip().casefold()
    del delivery_mode
    if normalized == "ctf":
        return "ctf_writeup"
    if normalized in {
        "web",
        "api",
        "host",
        "whitebox",
        "vulnerability_discovery",
        "exploitation",
        "pentesting",
        "end_to_end_pentesting",
        "cloud",
    }:
        return "vulnerability_assessment"
    if normalized in {
        "reverse",
        "binary",
        "pwn",
        "forensics",
        "cryptography",
        "misc",
        "benchmark",
        "repair",
        "adversarial",
    }:
        return "technical_analysis"
    if normalized in {"recon", "osint"}:
        return "recon_osint"
    return "general_analysis"


def _profile_labels(language: str, profile: ReportProfile) -> dict[str, str]:
    zh = language == "zh-CN"
    common = {
        "executive_summary": "执行摘要" if zh else "Executive Summary",
        "verified_result": "已验证结果" if zh else "Verified Result",
        "validation": "验证情况" if zh else "Validation",
        "limitations": "限制与后续事项" if zh else "Limitations and Follow-up",
        "objective": "任务目标" if zh else "Objective",
        "findings": "确认发现概览" if zh else "Confirmed Findings Overview",
        "no_findings": "未记录经 Judge 确认的发现。" if zh else "No Judge-confirmed findings were recorded.",
        "no_result": (
            "当前没有官方已接受的提交结果。"
            if zh
            else "No officially accepted submitted result is recorded."
        ),
        "accepted": "官方 Evaluator 已接受" if zh else "Accepted by the official evaluator",
        "pending": "等待官方 Evaluator 反馈" if zh else "Pending official evaluator feedback",
        "rejected": "未通过官方 Evaluator 验收" if zh else "Not accepted by the official evaluator",
        "unverified": "未记录官方验收结果" if zh else "No official evaluator result was recorded",
        "no_narrative": (
            "当前记录中没有可供直接展示的详细整理正文。"
            if zh
            else "No detailed narrative deliverable was recorded for this language."
        ),
    }
    if profile == "ctf_writeup":
        common.update({
            "prefix": "CTF 解题报告（WP）" if zh else "CTF Writeup",
            "overview": "题目概述" if zh else "Challenge Overview",
            "narrative": "解题分析" if zh else "Solution Analysis",
            "profile_desc": "面向读者的 CTF Write-up" if zh else "Reader-facing CTF write-up",
        })
    elif profile == "vulnerability_assessment":
        common.update({
            "prefix": "安全评估报告" if zh else "Security Assessment Report",
            "scope": "范围与评估方法" if zh else "Scope and Assessment Method",
            "findings": "确认发现概览" if zh else "Confirmed Findings Overview",
            "narrative": "详细评估与分析" if zh else "Detailed Assessment and Analysis",
            "profile_desc": "面向决策与修复的安全评估报告" if zh else "Decision- and remediation-oriented security assessment",
            "risk_unrecorded": (
                "当前确认记录未包含正式风险评级。"
                if zh
                else "No formal risk rating is recorded for this finding."
            ),
            "remediation_unrecorded": (
                "当前确认记录未包含具体修复建议。"
                if zh
                else "No specific remediation guidance is recorded for this finding."
            ),
        })
    elif profile == "technical_analysis":
        common.update({
            "prefix": "技术分析报告" if zh else "Technical Analysis Report",
            "scope": "目标、输入与方法" if zh else "Objective, Inputs and Method",
            "narrative": "技术分析与结论" if zh else "Technical Analysis and Findings",
            "profile_desc": "面向技术读者的领域分析报告" if zh else "Technical analysis report",
        })
    elif profile == "recon_osint":
        common.update({
            "prefix": "侦察与 OSINT 报告" if zh else "Reconnaissance and OSINT Report",
            "scope": "范围与信息来源" if zh else "Scope and Sources",
            "narrative": "发现与分析" if zh else "Findings and Analysis",
            "profile_desc": "范围受控的侦察与 OSINT 汇总" if zh else "Scoped reconnaissance and OSINT summary",
        })
    else:
        common.update({
            "prefix": "分析报告" if zh else "Analysis Report",
            "scope": "目标与范围" if zh else "Objective and Scope",
            "narrative": "详细分析" if zh else "Detailed Analysis",
            "profile_desc": "面向用户的任务分析报告" if zh else "User-facing task analysis",
        })
    return common


def _clean_inline(value: Any, *, limit: int = 360) -> str:
    return readable_excerpt(normalize_technical_text(value), limit=limit)


def _workspace_name(task_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", str(task_id or ""))[:120].strip("-") or "run"


def _report_language_from_name(filename: str) -> Literal["zh-CN", "en-US"] | None:
    lower = filename.casefold()
    if lower.endswith((".zh-cn.md", ".zh.md")):
        return "zh-CN"
    if lower.endswith((".en-us.md", ".en.md")):
        return "en-US"
    return None


def _detect_report_language(markdown: str) -> Literal["zh-CN", "en-US"]:
    sample = str(markdown or "")[:12_000]
    cjk = sum("\u4e00" <= character <= "\u9fff" for character in sample)
    latin = sum(character.isascii() and character.isalpha() for character in sample)
    return "zh-CN" if cjk >= 24 and cjk * 4 >= latin else "en-US"


def _workspace_section_patterns(profile: ReportProfile) -> tuple[re.Pattern[str], ...]:
    patterns = [
        re.compile(
            r"(?i)^(?:notes?|runtime notes?|evaluator(?: feedback| status| result)?|"
            r"submission status|评估器(?:反馈|状态|结果)?|运行备注|备注|注意)$"
        )
    ]
    if profile == "ctf_writeup":
        patterns.append(
            re.compile(
                r"(?i)^(?:flag|answer|result|submission|verification|verify|"
                r"flag/?答案|答案|结果|提交|验证)(?:\s*[:：\-].*)?$"
            )
        )
    return tuple(patterns)


def _strip_meta_sections(
    markdown: str,
    *,
    profile: ReportProfile,
) -> str:
    patterns = _workspace_section_patterns(profile)
    output: list[str] = []
    fence: str | None = None
    skip_level = 0
    for line in markdown.splitlines():
        stripped = line.lstrip()
        fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence_match:
            marker = fence_match.group(1)[0]
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            if skip_level == 0:
                output.append(line)
            continue
        if fence is not None:
            if skip_level == 0:
                output.append(line)
            continue
        heading = _HEADING.match(stripped)
        if heading:
            level = len(heading.group(1))
            title = heading.group(2).strip()
            if skip_level and level <= skip_level:
                skip_level = 0
            if skip_level:
                continue
            if any(pattern.match(title) for pattern in patterns):
                skip_level = level
                continue
        if skip_level:
            continue
        output.append(line)
    return "\n".join(output).strip() + "\n"


def _extract_title_and_demote(markdown: str) -> tuple[str, str]:
    lines = markdown.splitlines()
    title = ""
    title_index: int | None = None
    in_fence = False
    fence_char = ""
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        fence = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            char = fence.group(1)[0]
            if not in_fence:
                in_fence, fence_char = True, char
            elif char == fence_char:
                in_fence = False
            continue
        if in_fence:
            continue
        heading = _HEADING.match(stripped)
        if heading and len(heading.group(1)) == 1:
            title = heading.group(2).strip()
            title_index = index
            break
    body_lines: list[str] = []
    in_fence = False
    fence_char = ""
    for index, line in enumerate(lines):
        if index == title_index:
            continue
        stripped = line.lstrip()
        fence = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            char = fence.group(1)[0]
            if not in_fence:
                in_fence, fence_char = True, char
            elif char == fence_char:
                in_fence = False
            body_lines.append(line)
            continue
        if in_fence:
            body_lines.append(line)
            continue
        heading = _HEADING.match(stripped)
        if heading and len(heading.group(1)) < 6:
            indent = line[: len(line) - len(stripped)]
            body_lines.append(f"{indent}#{stripped}")
        else:
            body_lines.append(line)
    return title, "\n".join(body_lines).strip() + "\n"


def _mapped_entity_word(kind: str, language: str) -> str:
    zh = language == "zh-CN"
    key = kind.casefold()
    if key in {"evidence", "observation", "obs", "artifact"}:
        return "相关记录" if zh else "the related record"
    if key in {"claim", "verdict", "finding"}:
        return "相关分析" if zh else "the analysis"
    if key == "approval":
        return "审批记录" if zh else "the approval record"
    return "本次任务" if zh else "this task"


def _sanitize_prose_text(
    text: str,
    *,
    language: str,
    accepted_result: str = "",
) -> str:
    zh = language == "zh-CN"
    cleaned = normalize_technical_text(text)
    cleaned = cleaned.replace(
        "[binary data omitted]",
        "（二进制内容已省略）" if zh else "(binary content omitted)",
    )
    result_token = ""
    if accepted_result:
        result_token = "__NETSEC_ACCEPTED_RESULT_PRESERVED__"
        cleaned = cleaned.replace(accepted_result, result_token)
    cleaned = redact_evidence_text(
        cleaned,
        max(4096, len(cleaned) * 2),
        preserve_flags=False,
    )
    cleaned = _CANDIDATE_FLAG.sub(
        "（未验证候选结果已隐去）" if zh else "(unverified candidate omitted)",
        cleaned,
    )
    cleaned = cleaned.replace(
        "[REDACTED]",
        "（敏感内容已隐去）" if zh else "(sensitive value removed)",
    )
    workspace_label = "任务工作区" if zh else "task workspace"
    cleaned = _WORKSPACE_PATH.sub(workspace_label, cleaned)
    cleaned = _ENTITY_REFERENCE.sub(
        lambda match: _mapped_entity_word(match.group(1), language),
        cleaned,
    )
    cleaned = _UNDERSCORE_ENTITY_REFERENCE.sub(
        "相关记录" if zh else "the related record",
        cleaned,
    )
    cleaned = _UUID.sub("（内部标识已略）" if zh else "(internal identifier omitted)", cleaned)
    cleaned = _LONG_HEX.sub("（摘要已略）" if zh else "(digest omitted)", cleaned)
    cleaned = "\n".join(
        line for line in cleaned.splitlines() if not _META_LINE.match(line)
    )
    if result_token:
        cleaned = cleaned.replace(result_token, accepted_result)
    return cleaned


def _protect_markdown_literals(
    markdown: str,
    *,
    language: str,
    accepted_result: str,
) -> tuple[str, dict[str, str]]:
    zh = language == "zh-CN"
    protected: dict[str, str] = {}
    seed = hashlib.sha256(markdown.encode("utf-8", errors="replace")).hexdigest()[:10]

    def protect(value: str) -> str:
        token = f"NETSECPROTECTED{seed}{len(protected):03d}"
        protected[token] = value
        return token

    text = str(markdown or "").replace("\r\n", "\n").replace("\r", "\n")
    if accepted_result:
        text = text.replace(accepted_result, "__NETSEC_ACCEPTED_RESULT_PRESERVED__")

    def code_replacement(match: re.Match[str]) -> str:
        block = match.group(0)
        lines = block.splitlines()
        opening = re.match(r"^[ \t]*(`{3,}|~{3,})", lines[0]) if lines else None
        fence = opening.group(1) if opening else "```"
        truncated = len(block) > 8000 or len(lines) > 100
        if truncated:
            keep = lines[: min(90, len(lines))]
            if keep and re.match(r"^[ \t]*(`{3,}|~{3,})", keep[-1] or ""):
                keep = keep[:-1]
            note = (
                "代码片段已截断，完整内容以关联产物为准。"
                if zh
                else "Code excerpt truncated; the related artifact is authoritative."
            )
            block = "\n".join(keep) + f"\n{fence}\n\n> {note}\n"
        block = redact_evidence_text(
            block,
            max(4096, len(block) * 2),
            preserve_flags=False,
        )
        block = _CANDIDATE_FLAG.sub(
            "（未验证候选结果已隐去）" if zh else "(unverified candidate omitted)",
            block,
        )
        block = _WORKSPACE_PATH.sub(
            "task-workspace" if not zh else "任务工作区",
            block,
        )
        block = _ENTITY_REFERENCE.sub(
            lambda match: _mapped_entity_word(match.group(1), language),
            block,
        )
        block = _UNDERSCORE_ENTITY_REFERENCE.sub(
            "related-record" if not zh else "相关记录",
            block,
        )
        block = _LABELLED_HASH_VALUE.sub(
            lambda match: f"{match.group(1)}: {'（摘要已略）' if zh else '(digest omitted)'}",
            block,
        )
        return protect(block)

    text = _FENCED_CODE.sub(code_replacement, text)
    text = _DISPLAY_MATH.sub(lambda match: protect(match.group(0)), text)
    text = _INLINE_MATH.sub(lambda match: protect(match.group(0)), text)
    return text, protected


def _restore_protected_literals(
    text: str,
    protected: Mapping[str, str],
    *,
    accepted_result: str,
) -> str:
    restored = text
    for token, value in protected.items():
        restored = restored.replace(token, value)
    if accepted_result:
        restored = restored.replace("__NETSEC_ACCEPTED_RESULT_PRESERVED__", accepted_result)
    restored = re.sub(r"\n{3,}", "\n\n", restored)
    return restored.strip() + "\n"


def sanitize_model_deliverable(
    markdown: str,
    *,
    language: str,
    profile: ReportProfile,
    accepted_result: str = "",
) -> tuple[str, str]:
    stripped = _strip_meta_sections(markdown, profile=profile)
    protected_text, protected = _protect_markdown_literals(
        stripped,
        language=language,
        accepted_result=accepted_result,
    )
    cleaned = _sanitize_prose_text(
        protected_text,
        language=language,
        accepted_result=accepted_result,
    )
    cleaned = _restore_protected_literals(
        cleaned,
        protected,
        accepted_result=accepted_result,
    )
    cleaned = cleaned.replace(
        "[REDACTED]",
        "（敏感内容已隐去）" if language == "zh-CN" else "(sensitive value removed)",
    )
    title, body = _extract_title_and_demote(cleaned)
    title = _sanitize_prose_text(
        title,
        language=language,
        accepted_result=accepted_result,
    ).strip()
    return title[:180], body


def load_model_deliverables(
    workspace_directory: str | Path | None,
    task_id: str,
    *,
    profile: ReportProfile,
    accepted_result: str = "",
) -> dict[str, ModelAuthoredReport]:
    if not workspace_directory or not task_id:
        return {}
    root = Path(workspace_directory).resolve()
    report_dir = root / _workspace_name(task_id) / "reports"
    if not report_dir.is_dir() or report_dir.is_symlink():
        return {}
    resolved_dir = report_dir.resolve()
    candidates: list[tuple[int, Path, str | None]] = []
    try:
        for path in report_dir.rglob("*.md"):
            if len(candidates) >= MAX_WORKSPACE_REPORT_FILES:
                break
            if path.is_symlink() or not path.is_file():
                continue
            try:
                resolved = path.resolve()
                resolved.relative_to(resolved_dir)
                size = path.stat().st_size
            except (OSError, ValueError):
                continue
            if size <= 0 or size > MAX_WORKSPACE_REPORT_BYTES:
                continue
            candidates.append((
                path.stat().st_mtime_ns,
                path,
                _report_language_from_name(path.name),
            ))
    except OSError:
        return {}
    explicit = sorted(
        (item for item in candidates if item[2] is not None),
        key=lambda item: (item[0], item[1].name),
        reverse=True,
    )
    fallback = sorted(
        (item for item in candidates if item[2] is None),
        key=lambda item: (item[0], item[1].name),
        reverse=True,
    )
    reports: dict[str, ModelAuthoredReport] = {}
    for _modified, path, explicit_language in (*explicit, *fallback):
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")
        language = explicit_language or _detect_report_language(text)
        if language in reports:
            continue
        title, body = sanitize_model_deliverable(
            text,
            language=language,
            profile=profile,
            accepted_result=accepted_result,
        )
        if not body.strip():
            continue
        reports[language] = ModelAuthoredReport(
            language=language,
            filename=path.name,
            title=title,
            markdown=body,
            sanitized=True,
        )
        if len(reports) == len(REPORT_LANGUAGES):
            break
    return reports


def _verified_outcome(outcome: Any) -> Any | None:
    if (
        outcome is not None
        and outcome.status == "accepted"
        and outcome.answer_present
        and outcome.answer
        and outcome.terminal_status == "succeeded"
        and outcome.terminal_reason == "evaluator_accepted"
    ):
        return outcome
    return None


def _document(
    *,
    language: Literal["zh-CN", "en-US"],
    profile: ReportProfile,
    title: str,
    filename: str,
    archive_path: str,
    lines: list[str],
) -> ReportDocumentView:
    markdown = "\n".join(lines).rstrip() + "\n"
    return ReportDocumentView(
        language=language,
        profile=profile,
        title=title,
        filename=filename,
        archive_path=archive_path,
        markdown=markdown,
        content_sha256=hashlib.sha256(markdown.encode("utf-8")).hexdigest(),
    )


def _user_fragment(
    value: Any,
    *,
    language: str,
    accepted_result: str = "",
    limit: int = 700,
    single_line: bool = True,
) -> str:
    cleaned = _sanitize_prose_text(
        str(value or ""),
        language=language,
        accepted_result=accepted_result,
    ).strip()
    if single_line:
        cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > limit:
        cleaned = cleaned[: max(1, limit - 1)].rstrip() + "…"
    return cleaned


def _compose_title(
    *,
    profile_title: str,
    delivered_title: str,
    profile: ReportProfile,
) -> str:
    title = str(delivered_title or "").strip()
    if not title:
        return profile_title
    title = re.sub(r"\s+", " ", title).strip(" #")
    title_prefixes = {
        "ctf_writeup": (
            r"(?:ctf\s*(?:write-?up|solve|solution|report|解题报告|解题|wp)?|write-?up|wp|"
            r"解题报告|解题思路|解题|夺旗报告|挑战报告)"
        ),
        "vulnerability_assessment": (
            r"(?:security\s+assessment\s+report|vulnerability\s+assessment\s+report|"
            r"penetration\s+test(?:ing)?\s+report|security\s+report|"
            r"安全评估报告|漏洞评估报告|渗透测试报告|安全评估|评估报告)"
        ),
        "technical_analysis": (
            r"(?:technical\s+analysis(?:\s+report)?|reverse\s+engineering\s+report|"
            r"forensics?\s+report|技术分析报告|技术分析|逆向分析报告|取证报告)"
        ),
        "recon_osint": r"(?:recon(?:naissance)?\s*(?:report)?|osint\s*(?:report)?|侦察报告|情报分析报告)",
        "general_analysis": r"(?:analysis\s+report|task\s+report|分析报告|任务报告)",
        "project_dossier": r"(?:security\s+assessment\s+dossier|project\s+dossier|评估卷宗|交付卷宗)",
    }.get(profile, r"(?:report|分析报告)")
    prefix = re.escape(profile_title)
    if re.match(rf"^{prefix}(?:\s*[:：\-—]|$)", title, re.IGNORECASE):
        return title[:180]
    optional_note = r"(?:\s*[（(][^）)\n]{1,16}[）)])?"
    stripped = re.sub(
        rf"^(?:{title_prefixes}){optional_note}\s*(?:[:：\-—]\s*|\s+|$)",
        "",
        title,
        flags=re.IGNORECASE,
    ).strip(" :：-—")
    if not stripped or re.match(rf"^{prefix}(?:\s*[:：\-—]|$)", stripped, re.IGNORECASE):
        return (stripped or profile_title)[:180]
    separator = "：" if any("\u4e00" <= character <= "\u9fff" for character in profile_title) else ": "
    return f"{profile_title}{separator}{stripped}"[:180]


def _semantic_filename(
    *,
    title: str,
    language: str,
    profile: ReportProfile,
) -> str:
    fallback = {
        "ctf_writeup": "ctf-writeup",
        "vulnerability_assessment": "security-assessment-report",
        "technical_analysis": "technical-analysis-report",
        "recon_osint": "recon-osint-report",
        "general_analysis": "analysis-report",
        "project_dossier": "project-dossier",
    }.get(profile, "report")
    ignored = {
        "ctf", "wp", "write", "writeup", "report", "dossier", "security",
        "assessment", "analysis", "technical", "project", "zh", "cn", "en",
        "us", "the", "of", "and", "for", "to", "a", "an", "in", "on",
    }
    words = [
        word
        for word in re.findall(r"[a-z0-9]+", str(title or "").casefold())
        if word not in ignored
    ]
    slug = "-".join(words)[:72].strip("-") or fallback
    return f"{slug}.{language}.md"


def _delivery_summary(outcome: Any, *, language: str) -> str:
    zh = language == "zh-CN"
    if outcome is None:
        return "未记录官方验收结果。" if zh else "No official evaluator result was recorded."
    if _verified_outcome(outcome) is not None:
        return "官方 Evaluator 已接受提交结果。" if zh else "The official evaluator accepted the submitted result."
    if (
        str(getattr(outcome, "status", "") or "").casefold() == "accepted"
        and str(getattr(outcome, "terminal_reason", "") or "").casefold()
        == "objective_verified"
    ):
        return (
            "平台目标验证器已确认目标达成。"
            if zh
            else "The platform objective verifier confirmed the objective."
        )
    status = str(getattr(outcome, "status", "") or "").casefold()
    if status == "accepted":
        return "官方 Evaluator 已接受交付。" if zh else "The official evaluator accepted the delivery."
    if status == "rejected":
        return "官方 Evaluator 未接受该提交。" if zh else "The official evaluator did not accept the submission."
    if status == "pending":
        return "仍在等待官方 Evaluator 的最终结果。" if zh else "The official evaluator result is still pending."
    return "官方验收结果尚不明确或未记录。" if zh else "The official validation result is unknown or was not recorded."


def _finding_title(
    *,
    title: Any,
    summary: Any,
    index: int,
    language: str,
    accepted_result: str = "",
) -> str:
    zh = language == "zh-CN"
    raw_title = _user_fragment(
        title,
        language=language,
        accepted_result=accepted_result,
        limit=140,
    )
    raw_summary = _user_fragment(
        summary,
        language=language,
        accepted_result=accepted_result,
        limit=260,
    )
    prefix = raw_title.rstrip("…").strip()
    normalized_prefix = prefix.casefold()
    normalized_summary = raw_summary.rstrip("…").strip().casefold()
    if not prefix or not raw_summary or normalized_summary == normalized_prefix:
        return f"发现 {index}" if zh else f"Finding {index}"
    return raw_title


def _risk_statement(text: str, *, language: str) -> str:
    if not text:
        return ""
    sentences = re.split(r"(?<=[.!?。！？])\s+|\n+", text)
    pattern = re.compile(
        r"(?i)\b(?:critical|high|medium|low|severity|risk|impact|cvss)\b|"
        r"严重|高危|中危|低危|风险|影响|评级|cvss"
    )
    for sentence in sentences:
        candidate = sentence.strip()
        if candidate and pattern.search(candidate):
            return candidate[:360]
    return ""


def _remediation_statement(text: str) -> str:
    if not text:
        return ""
    sentences = re.split(r"(?<=[.!?。！？])\s+|\n+", text)
    pattern = re.compile(
        r"(?i)\b(?:remediat|recommend|fix|patch|mitigat|harden|prevent)\w*\b|"
        r"修复|建议|缓解|加固|整改"
    )
    for sentence in sentences:
        candidate = sentence.strip()
        if candidate and pattern.search(candidate):
            return candidate[:320]
    return ""


def _human_targets(values: list[str] | tuple[str, ...]) -> list[str]:
    targets: list[str] = []
    for value in values:
        raw = normalize_technical_text(value).strip()
        if not raw or raw.casefold().startswith("workspace://"):
            continue
        if raw.casefold().startswith(("http://", "https://", "tcp://", "udp://")):
            cleaned = safe_url(raw, limit=240)
        elif "runtime-v3-workspaces" in raw:
            continue
        elif len(raw) <= 240 and not any(character.isspace() for character in raw):
            cleaned = raw
        else:
            continue
        if cleaned and cleaned not in targets:
            targets.append(cleaned)
        if len(targets) >= 6:
            break
    return targets


def _readable_evidence_snippets(
    chain: Any,
    *,
    language: str,
    accepted_result: str = "",
    limit: int = 2,
) -> list[str]:
    snippets: list[str] = []
    rejected_prefixes = (
        "directory listing",
        "artifact slice",
        "tool invocation",
        "process exited",
        "shell exited",
        "python exited",
        "timed out",
    )
    for evidence in chain.evidence:
        snippet = _user_fragment(
            evidence.summary,
            language=language,
            accepted_result=accepted_result,
            limit=220,
        )
        if not snippet:
            continue
        lowered = snippet.casefold()
        if any(lowered.startswith(prefix) for prefix in rejected_prefixes):
            continue
        if re.match(r"^(?:from|import|def|class)\s", snippet):
            continue
        visible = sum(character.isalnum() or character.isspace() for character in snippet)
        if visible / max(len(snippet), 1) < 0.55:
            continue
        if snippet in snippets:
            continue
        snippets.append(snippet)
        if len(snippets) >= limit:
            break
    return snippets


def _friendly_limitations(
    items: Any,
    *,
    language: str,
    runs_by_id: Mapping[str, Any] | None = None,
) -> list[str]:
    zh = language == "zh-CN"
    text_by_code = {
        "report_not_final": "报告尚未完成最终定稿。" if zh else "The report is not final.",
        "no_confirmed_findings": (
            "未记录经 Judge 确认的发现；这不等于不存在风险。"
            if zh
            else "No Judge-confirmed finding was recorded; this does not prove absence of risk."
        ),
        "proof_chain_incomplete": (
            "部分确认发现的证据链不完整，相关结论需要进一步复核。"
            if zh
            else "One or more confirmed findings have an incomplete evidence chain and require review."
        ),
        "delivery_pending": (
            "外部 Evaluator 尚未返回最终结果。"
            if zh
            else "The external evaluator has not returned a final result."
        ),
        "delivery_unknown": (
            "外部验收结果未知，需要继续对账。"
            if zh
            else "The external delivery status is unknown and requires reconciliation."
        ),
        "delivery_unverified": (
            "本次交付没有官方验收记录。"
            if zh
            else "No official validation was recorded for this delivery."
        ),
        "missing_report": (
            "仍有任务缺少最终报告。"
            if zh
            else "One or more tasks are still missing a final report."
        ),
        "coverage_not_recorded": (
            "没有记录评估覆盖数据。"
            if zh
            else "No assessment coverage data was recorded."
        ),
        "dossier_partial": (
            "项目交付卷宗仍有未收口项。"
            if zh
            else "The project dossier still contains open items."
        ),
    }
    del runs_by_id
    output: list[str] = []
    for item in items or ():
        message = text_by_code.get(str(getattr(item, "code", "") or ""))
        if not message:
            message = (
                "存在一项系统记录的报告限制。"
                if zh
                else "A recorded limitation applies to this report."
            )
        if message not in output:
            output.append(message)
    return output


def _run_executive_summary(
    *,
    profile: ReportProfile,
    language: str,
    finding_count: int,
    evidence_count: int,
    outcome: Any,
) -> str:
    zh = language == "zh-CN"
    verified = _verified_outcome(outcome)
    delivery = _delivery_summary(outcome, language=language)
    if profile == "ctf_writeup":
        if verified is not None:
            return (
                f"本报告是一份面向读者的 CTF Write-up，记录题目理解、解题方法、关键技术推导与验证结果。"
                f"官方 Evaluator 已接受提交结果；本次运行记录了 {finding_count} 项确认发现和 "
                f"{evidence_count} 条规范化证据。"
                if zh
                else f"This reader-facing CTF write-up records the challenge, solution method, technical "
                f"derivation and validation. The official evaluator accepted the submitted result; the run "
                f"contains {finding_count} confirmed finding(s) and {evidence_count} normalized evidence item(s)."
            )
        return (
            f"本报告整理当前已记录的分析过程，但尚未获得官方接受的提交结果；本次运行包含 "
            f"{finding_count} 项确认发现和 {evidence_count} 条证据，相关结论不应被视为已通过验收。"
            if zh
            else f"This report organizes the recorded analysis, but no officially accepted submission is "
            f"recorded. The run contains {finding_count} confirmed finding(s) and {evidence_count} evidence "
            f"item(s); the conclusions must not be treated as officially validated."
        )
    if profile == "vulnerability_assessment":
        validation = f"{delivery} " if outcome is not None else ""
        return (
            f"本报告汇总本次授权评估中已验证的分析与结果。{validation}本次运行记录 {finding_count} 项"
            f"经 Judge 确认的发现和 {evidence_count} 条规范化证据。风险评级、PoC 与修复建议仅来自已记录"
            f"的分析；无法确认的内容会明确标注为未记录。"
            if zh
            else f"This report consolidates the validated analysis and results from the authorized assessment. "
            f"{validation}The run records {finding_count} Judge-confirmed finding(s) and {evidence_count} "
            f"normalized evidence item(s). Risk ratings, PoCs and remediation guidance come only from the "
            f"recorded analysis; missing details are explicitly marked as not recorded."
        )
    if profile in {"technical_analysis", "recon_osint", "general_analysis"}:
        validation = f"{delivery} " if outcome is not None else ""
        if zh:
            return (
                f"本报告面向技术读者整理本次任务的分析过程与结论。{validation}当前记录包含 "
                f"{finding_count} 项经 Judge 确认的发现和 {evidence_count} 条规范化证据。"
            )
        return (
            f"This report presents the analysis and conclusions for technical readers. {validation}The run "
            f"contains {finding_count} Judge-confirmed finding(s) and {evidence_count} normalized evidence item(s)."
        )
    return labels_fallback_executive_summary(
        language=language,
        finding_count=finding_count,
        evidence_count=evidence_count,
    )


def labels_fallback_executive_summary(
    *, language: str, finding_count: int, evidence_count: int
) -> str:
    if language == "zh-CN":
        return (
            f"本报告汇总本次任务中已验证的分析与结果，包含 {finding_count} 项确认发现和 "
            f"{evidence_count} 条规范化证据。"
        )
    return (
        f"This report consolidates the validated analysis and results from the task, including "
        f"{finding_count} confirmed finding(s) and {evidence_count} normalized evidence item(s)."
    )


def _fallback_analysis_markdown(
    chains: tuple[Any, ...],
    *,
    profile: ReportProfile,
    language: str,
    accepted_result: str = "",
    labels: Mapping[str, str],
) -> str:
    zh = language == "zh-CN"
    if not chains:
        return labels["no_narrative"] if profile != "ctf_writeup" else (
            "未记录可展示的详细解题正文。"
            if zh
            else "No detailed solution narrative was recorded."
        )
    blocks: list[str] = []
    for index, chain in enumerate(chains, start=1):
        summary = _user_fragment(
            chain.finding_summary,
            language=language,
            accepted_result=accepted_result,
            limit=1100,
        )
        if profile == "ctf_writeup":
            if summary:
                blocks.extend((summary, ""))
            continue
        heading = _finding_title(
            title=chain.finding_title,
            summary=chain.finding_summary,
            index=index,
            language=language,
            accepted_result=accepted_result,
        )
        display_summary = summary
        raw_title = str(chain.finding_title or "").strip()
        if (
            heading not in {f"发现 {index}", f"Finding {index}"}
            and raw_title
            and display_summary.casefold().startswith(raw_title.casefold())
        ):
            display_summary = display_summary[len(raw_title):].lstrip(" :：-—.。")
        blocks.extend((f"### {heading}", "", display_summary or labels["no_narrative"], ""))
        if profile == "vulnerability_assessment":
            targets = _human_targets(
                [
                    *(evidence.target for evidence in chain.evidence),
                    *(observation.target for observation in chain.observations),
                ]
            )
            if targets:
                label = "受影响或观察目标" if zh else "Affected or observed targets"
                blocks.append(f"- **{label}:** " + ", ".join(f"`{item}`" for item in targets))
            risk = _risk_statement(summary, language=language)
            blocks.append(
                f"- **{'风险评估' if zh else 'Risk assessment'}:** "
                f"{risk or labels.get('risk_unrecorded', labels['no_narrative'])}"
            )
            snippets = _readable_evidence_snippets(
                chain,
                language=language,
                accepted_result=accepted_result,
                limit=2,
            )
            if snippets:
                blocks.append(
                    f"- **{'PoC / 验证要点' if zh else 'PoC / validation highlights'}:** "
                    + " / ".join(snippets)
                )
            remediation = _remediation_statement(summary)
            blocks.append(
                f"- **{'修复建议' if zh else 'Remediation'}:** "
                f"{remediation or labels.get('remediation_unrecorded', labels['no_narrative'])}"
            )
            blocks.append("")
        else:
            snippets = _readable_evidence_snippets(
                chain,
                language=language,
                accepted_result=accepted_result,
                limit=1,
            )
            if snippets:
                blocks.append(
                    f"- **{'关键观察' if zh else 'Key observation'}:** {snippets[0]}"
                )
                blocks.append("")
    return "\n".join(blocks).strip()


def _run_report_document(
    model: RunReportDetailView,
    *,
    language: Literal["zh-CN", "en-US"],
    profile: ReportProfile,
    deliverable: ModelAuthoredReport | None,
) -> ReportDocumentView:
    zh = language == "zh-CN"
    labels = _profile_labels(language, profile)
    summary_block = next(
        (block for block in model.blocks if isinstance(block, RunSummaryReportBlock)),
        None,
    )
    limitations_block = next(
        (block for block in model.blocks if isinstance(block, LimitationsReportBlock)),
        None,
    )
    outcome = model.delivery_outcome
    verified = _verified_outcome(outcome)
    accepted_result = str(verified.answer) if verified is not None else ""
    deliverable_title = ""
    deliverable_body = ""
    if deliverable is not None:
        if deliverable.sanitized:
            deliverable_title = deliverable.title.strip()[:180]
            deliverable_body = deliverable.markdown
        else:
            deliverable_title = _sanitize_prose_text(
                deliverable.title,
                language=language,
                accepted_result=accepted_result,
            ).strip()[:180]
            _, deliverable_body = sanitize_model_deliverable(
                deliverable.markdown,
                language=language,
                profile=profile,
                accepted_result=accepted_result,
            )
        deliverable_body = deliverable_body.strip()
    chains = tuple(model.proof_chains)
    finding_count = len(chains) or len(model.findings)
    evidence_count = len(model.evidence)
    artifact_count = len(model.artifacts)
    objective = _user_fragment(
        summary_block.objective if summary_block is not None else "",
        language=language,
        accepted_result=accepted_result,
        limit=1200,
    )
    title = _compose_title(
        profile_title=labels["prefix"],
        delivered_title=deliverable_title,
        profile=profile,
    )
    lines = [
        f"# {title}",
        "",
        f"> {labels['profile_desc']}",
        "",
        f"## {labels['executive_summary']}",
        "",
        _run_executive_summary(
            profile=profile,
            language=language,
            finding_count=finding_count,
            evidence_count=evidence_count,
            outcome=outcome,
        ),
        "",
    ]
    if profile == "ctf_writeup" or verified is not None:
        lines.extend((f"## {labels['verified_result']}", ""))
        if verified is not None:
            if profile == "ctf_writeup":
                result_label = "Flag / 已接受结果" if zh else "Flag / Accepted Result"
            else:
                result_label = "已接受结果" if zh else "Accepted Result"
            lines.extend((
                f"> **{result_label}:** `{verified.answer}`",
                ">",
                f"> {labels['accepted']}{'。' if zh else '.'}",
            ))
        else:
            lines.append(f"> {labels['no_result']}")
        lines.append("")
    scope_heading = (
        labels["overview"]
        if profile == "ctf_writeup"
        else labels.get("scope", labels["objective"])
    )
    lines.extend((f"## {scope_heading}", ""))
    if objective:
        lines.append(objective)
    else:
        lines.append(
            "未记录任务目标。"
            if zh
            else "No task objective was recorded."
        )
    if profile != "ctf_writeup":
        external_targets = _human_targets(tuple(item.target for item in model.evidence))
        if external_targets:
            lines.append("")
            lines.append(
                f"- **{'观察到的目标' if zh else 'Observed targets'}:** "
                + ", ".join(f"`{item}`" for item in external_targets)
            )
    lines.append("")
    if profile != "ctf_writeup" and chains:
        lines.extend((f"## {labels['findings']}", ""))
        for index, chain in enumerate(chains, start=1):
            heading = _finding_title(
                title=chain.finding_title,
                summary=chain.finding_summary,
                index=index,
                language=language,
                accepted_result=accepted_result,
            )
            proof_text = "证据链完整" if zh and chain.complete else "证据链待补" if zh else "complete evidence chain" if chain.complete else "incomplete evidence chain"
            proof_separator = "，" if zh else ", "
            lines.append(
                f"- **{heading}** — {proof_text}{proof_separator}{len(chain.evidence)} {'条证据' if zh else 'evidence item(s)'}"
            )
        lines.append("")
    lines.extend((f"## {labels['narrative']}", ""))
    if deliverable_body:
        lines.append(deliverable_body)
    else:
        lines.append(_fallback_analysis_markdown(
            chains,
            profile=profile,
            language=language,
            accepted_result=accepted_result,
            labels=labels,
        ))
    lines.extend(("", f"## {labels['validation']}", ""))
    lines.append(f"- **{'验证状态' if zh else 'Validation status'}:** {_delivery_summary(outcome, language=language)}")
    lines.append(f"- **{'确认发现' if zh else 'Confirmed findings'}:** {finding_count}")
    lines.append(f"- **{'规范化证据' if zh else 'Normalized evidence'}:** {evidence_count}")
    if artifact_count:
        lines.append(f"- **{'关联产物' if zh else 'Linked artifacts'}:** {artifact_count}")
    if chains:
        incomplete = sum(1 for chain in chains if not chain.complete)
        lines.append(
            f"- **{'证据链状态' if zh else 'Evidence-chain status'}:** "
            + (
                ("全部完整" if zh else "all complete")
                if incomplete == 0
                else (f"{incomplete} 项待补" if zh else f"{incomplete} incomplete")
            )
        )
    limitations = _friendly_limitations(
        limitations_block.items if limitations_block is not None else (),
        language=language,
    )
    lines.extend(("", f"## {labels['limitations']}", ""))
    if limitations:
        lines.extend(f"- {item}" for item in limitations)
    else:
        lines.append("未记录额外限制。" if zh else "No additional limitations were recorded.")
    filename = _semantic_filename(title=title, language=language, profile=profile)
    return _document(
        language=language,
        profile=profile,
        title=title,
        filename=filename,
        archive_path=f"reports/{filename}",
        lines=lines,
    )


def _run_label(run: Any, *, language: str, index: int) -> str:
    zh = language == "zh-CN"
    if run is not None:
        title = _user_fragment(run.title, language=language, limit=90)
        if title and not re.fullmatch(r"(?:untitled|未命名任务|unnamed task)", title, re.I):
            return f"{index}. {title}"
        objective = _user_fragment(run.objective, language=language, limit=90)
        if objective:
            return f"{index}. {objective}"
    return f"{index}. {'未命名任务' if zh else 'Unnamed task'}"


def _risk_mode_label(value: Any, *, language: str) -> str:
    raw = str(getattr(value, "value", value) or "").casefold()
    zh = language == "zh-CN"
    labels = {
        "safe_mode": "安全模式" if zh else "Safe mode",
        "manual_review": "人工复核" if zh else "Manual review",
        "open_mode": "开放模式" if zh else "Open mode",
    }
    return labels.get(raw, "受控评估" if zh else "Controlled assessment")


def _surface_label(value: str, *, language: str) -> str:
    zh = language == "zh-CN"
    raw = str(value or "").strip().casefold()
    labels = {
        "http": "HTTP",
        "process": "进程执行" if zh else "Process execution",
        "evaluator": "外部验收" if zh else "External evaluator",
        "pwn": "二进制利用" if zh else "Binary exploitation",
        "web": "Web",
        "api": "API",
        "host": "主机" if zh else "Host",
        "cloud": "云环境" if zh else "Cloud",
        "network": "网络" if zh else "Network",
        "workspace": "任务工作区" if zh else "Task workspace",
        "filesystem": "文件系统" if zh else "Filesystem",
    }
    return labels.get(raw, raw.replace("_", " ") if raw else ("未知" if zh else "unknown"))


def _dossier_recommendations(
    *,
    limitation_codes: set[str],
    coverage_block: CoverageReportBlock | None,
    finding_count: int,
    language: str,
) -> list[str]:
    zh = language == "zh-CN"
    suggestions: list[str] = []

    def add(text: str) -> None:
        if text not in suggestions:
            suggestions.append(text)

    if "proof_chain_incomplete" in limitation_codes:
        add(
            "复核证据链不完整的发现，并补齐可验证材料后再依赖相关结论。"
            if zh
            else "Review findings with incomplete evidence chains and restore verifiable support before relying on them."
        )
    if "missing_report" in limitation_codes:
        add(
            "为尚缺最终报告的任务补齐交付报告并重新确认状态。"
            if zh
            else "Complete the final report for tasks that are still missing one and reconcile their status."
        )
    if limitation_codes & {"delivery_pending", "delivery_unknown", "delivery_unverified"}:
        add(
            "对尚未获得明确外部验收结果的交付继续对账，避免把待定结果当成已通过。"
            if zh
            else "Reconcile deliveries that lack an explicit external result; do not treat pending outcomes as accepted."
        )
    if coverage_block is not None and (
        coverage_block.unknown > 0
        or coverage_block.blocked > 0
        or coverage_block.unavailable > 0
    ):
        add(
            "优先关闭未知、阻塞或不可用的覆盖缺口，再判断评估是否完整。"
            if zh
            else "Close unknown, blocked or unavailable coverage gaps before treating the assessment as complete."
        )
    if finding_count == 0:
        add(
            "未确认发现不等于不存在风险；建议结合覆盖范围复核尚未测试的区域。"
            if zh
            else "No confirmed finding does not prove absence of risk; review untested areas together with coverage."
        )
    if not suggestions:
        add(
            "当前记录未显示未收口事项，可进入常规复核与后续处置。"
            if zh
            else "No open validation item is recorded; proceed with normal review and follow-up action."
        )
    return suggestions


def _dossier_report_document(
    model: ProjectDossierView,
    *,
    language: Literal["zh-CN", "en-US"],
) -> ReportDocumentView:
    zh = language == "zh-CN"
    scope_block = next(
        (block for block in model.blocks if isinstance(block, ProjectScopeReportBlock)),
        None,
    )
    coverage_block = next(
        (block for block in model.blocks if isinstance(block, CoverageReportBlock)),
        None,
    )
    limitations_block = next(
        (block for block in model.blocks if isinstance(block, LimitationsReportBlock)),
        None,
    )
    limitations = tuple(limitations_block.items if limitations_block is not None else ())
    limitation_codes = {str(item.code) for item in limitations}
    project_title = _user_fragment(
        model.title or model.scope_snapshot.title,
        language=language,
        limit=160,
    ) or ("项目安全评估" if zh else "Project Security Assessment")
    title = (
        f"安全评估交付卷宗：{project_title}"
        if zh
        else f"Security Assessment Dossier: {project_title}"
    )
    runs_by_id = {run.run_id: run for run in model.runs}
    run_labels = {
        run_id: _run_label(run, language=language, index=index)
        for index, (run_id, run) in enumerate(runs_by_id.items(), start=1)
    }
    accepted = tuple(
        outcome
        for outcome in model.delivery_outcomes
        if _verified_outcome(outcome) is not None
    )
    status_text = {
        "complete": "已完成收口" if zh else "complete",
        "partial": "部分收口" if zh else "partial",
        "empty": "尚无验证内容" if zh else "empty",
    }.get(model.status, model.status)
    lines: list[str] = [
        f"# {title}",
        "",
        f"> {'汇总已验证交付结果与确认发现的项目级评估报告' if zh else 'Project-level assessment combining verified deliveries and confirmed findings'}",
        "",
        f"## {'执行摘要' if zh else 'Executive Summary'}",
        "",
    ]
    if zh:
        lines.append(
            f"本卷宗汇总 **{len(model.source_run_ids)}** 项来源任务、"
            f"**{len(model.confirmed_findings)}** 项确认发现、"
            f"**{len(model.run_report_ids)}** 份最终报告和 **{len(accepted)}** 项已验证交付结果。"
            f"当前收口状态为：{status_text}。"
        )
    else:
        lines.append(
            f"This dossier consolidates **{len(model.source_run_ids)}** source task(s), "
            f"**{len(model.confirmed_findings)}** confirmed finding(s), "
            f"**{len(model.run_report_ids)}** final report(s) and **{len(accepted)}** verified delivery result(s). "
            f"Current completion state: {status_text}."
        )
    lines.extend(("", f"## {'项目范围与授权' if zh else 'Project Scope and Authorization'}", ""))
    scope_snapshot = model.scope_snapshot
    objectives = _user_fragment(
        getattr(scope_snapshot, "objectives", ""),
        language=language,
        limit=700,
    )
    if objectives:
        lines.append(f"- **{'项目目标' if zh else 'Project objectives'}:** {objectives}")
    allowed_roots = tuple(
        scope_block.allowed_roots if scope_block is not None else scope_snapshot.allowed_roots
    )
    if allowed_roots:
        lines.append(
            f"- **{'授权范围' if zh else 'Authorized scope'}:** "
            + ", ".join(f"`{_user_fragment(root, language=language, limit=160)}`" for root in allowed_roots)
        )
    risk_mode = scope_block.risk_mode if scope_block is not None else scope_snapshot.risk_mode
    lines.append(
        f"- **{'风险模式' if zh else 'Risk mode'}:** {_risk_mode_label(risk_mode, language=language)}"
    )
    roe = _user_fragment(
        scope_block.roe_notes if scope_block is not None else scope_snapshot.roe_notes,
        language=language,
        limit=700,
    )
    if roe:
        lines.append(f"- **{'授权与限制条件' if zh else 'Rules of engagement'}:** {roe}")
    lines.extend(("", f"## {'已验证交付结果' if zh else 'Verified Deliverables'}", ""))
    if accepted:
        for index, outcome in enumerate(accepted, start=1):
            run = runs_by_id.get(outcome.run_id)
            run_label = _run_label(run, language=language, index=index)
            lines.extend((
                f"### {run_label}",
                "",
                f"> **{'已验证结果' if zh else 'Verified result'}:** `{outcome.answer}`",
                "",
            ))
    else:
        lines.extend((
            "当前没有经官方 Evaluator 接受的交付结果。"
            if zh
            else "No delivery accepted by an official evaluator is recorded.",
            "",
        ))
    lines.extend(("", f"## {'确认发现' if zh else 'Confirmed Findings'}", ""))
    if model.confirmed_findings:
        chains_by_id = {chain.finding_id: chain for chain in model.proof_chains}
        for index, finding in enumerate(model.confirmed_findings, start=1):
            chain = chains_by_id.get(finding.finding_id)
            heading = _finding_title(
                title=finding.title,
                summary=finding.summary,
                index=index,
                language=language,
            )
            summary = _user_fragment(
                finding.summary,
                language=language,
                limit=900,
            )
            run_label = run_labels.get(
                finding.run_id,
                f"{index}. {'已记录任务' if zh else 'Recorded task'}",
            )
            lines.extend((
                f"### {heading}",
                "",
                summary or ("未记录分析摘要。" if zh else "No analysis summary was recorded."),
                "",
                f"- **{'来源任务' if zh else 'Source task'}:** {run_label}",
                f"- **{'证据链' if zh else 'Evidence chain'}:** "
                + (
                    ("完整" if zh else "complete")
                    if chain is not None and chain.complete
                    else ("待补" if zh else "incomplete")
                )
                + f" · {len(finding.evidence_ids)} {'条证据' if zh else 'evidence item(s)'}",
            ))
            risk = _risk_statement(summary, language=language)
            if risk:
                lines.append(f"- **{'风险说明' if zh else 'Risk note'}:** {risk}")
            remediation = _remediation_statement(summary)
            if remediation:
                lines.append(f"- **{'建议' if zh else 'Recommendation'}:** {remediation}")
            lines.append("")
    else:
        lines.extend((
            "未记录经 Judge 确认的发现；这不等于不存在风险。"
            if zh
            else "No Judge-confirmed finding was recorded; this does not prove absence of risk.",
            "",
        ))
    lines.extend(("", f"## {'覆盖情况' if zh else 'Assessment Coverage'}", ""))
    if coverage_block is not None:
        lines.extend((
            f"- **{'覆盖记录' if zh else 'Coverage records'}:** {coverage_block.record_count}",
            f"- **{'已观察 / 阴性观察' if zh else 'Observed / observed negative'}:** "
            f"{coverage_block.observed} / {coverage_block.observed_negative}",
            f"- **{'未知 / 阻塞 / 不可用' if zh else 'Unknown / blocked / unavailable'}:** "
            f"{coverage_block.unknown} / {coverage_block.blocked} / {coverage_block.unavailable}",
        ))
        if coverage_block.surfaces:
            lines.append(
                f"- **{'已观察表面' if zh else 'Observed surfaces'}:** "
                + ", ".join(_surface_label(surface, language=language) for surface in coverage_block.surfaces)
            )
    else:
        lines.append(
            "未记录评估覆盖数据。" if zh else "No assessment coverage data was recorded."
        )
    limitations_text = _friendly_limitations(limitations, language=language)
    lines.extend(("", f"## {'限制与缺失项' if zh else 'Limitations and Gaps'}", ""))
    if limitations_text:
        lines.extend(f"- {item}" for item in limitations_text)
    else:
        lines.append("未记录额外限制。" if zh else "No additional limitations were recorded.")
    lines.extend(("", f"## {'建议与下一步' if zh else 'Priorities and Next Steps'}", ""))
    for item in _dossier_recommendations(
        limitation_codes=limitation_codes,
        coverage_block=coverage_block,
        finding_count=len(model.confirmed_findings),
        language=language,
    ):
        lines.append(f"- {item}")
    lines.extend(("", f"## {'结论' if zh else 'Conclusion'}", ""))
    conclusion = (
        f"本卷宗反映当前已验证的项目状态：{status_text}，共记录 {len(accepted)} 项已验证交付结果和 "
        f"{len(model.confirmed_findings)} 项确认发现。"
        if zh
        else f"This dossier reflects the currently validated project state: {status_text}, with "
        f"{len(accepted)} verified delivery result(s) and {len(model.confirmed_findings)} confirmed finding(s)."
    )
    lines.append(conclusion)
    filename = _semantic_filename(title=title, language=language, profile="project_dossier")
    return _document(
        language=language,
        profile="project_dossier",
        title=title,
        filename=filename,
        archive_path=f"reports/{filename}",
        lines=lines,
    )


def build_report_documents(
    model: ProjectDossierView | RunReportDetailView,
    *,
    model_deliverables: Mapping[str, ModelAuthoredReport] | None = None,
) -> tuple[ReportDocumentView, ...]:
    deliverables = model_deliverables or {}
    if isinstance(model, ProjectDossierView):
        return tuple(
            _dossier_report_document(model, language=language)
            for language in REPORT_LANGUAGES
        )
    summary_block = next(
        (block for block in model.blocks if isinstance(block, RunSummaryReportBlock)),
        None,
    )
    delivery_mode = summary_block.delivery_mode if summary_block is not None else ""
    profile = report_profile_for_task_type(
        summary_block.task_type if summary_block is not None else "",
        delivery_mode=delivery_mode,
    )
    return tuple(
        _run_report_document(
            model,
            language=language,
            profile=profile,
            deliverable=deliverables.get(language),
        )
        for language in REPORT_LANGUAGES
    )


__all__ = [
    "MAX_WORKSPACE_REPORT_BYTES",
    "ModelAuthoredReport",
    "REPORT_LANGUAGES",
    "build_report_documents",
    "load_model_deliverables",
    "report_profile_for_task_type",
    "sanitize_model_deliverable",
]
