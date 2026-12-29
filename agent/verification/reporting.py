from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Sequence

from netsec_runtime_v3_contracts import (
    EvidenceRecord,
    Finding,
    Observation,
    ReportView,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from agent.verification.evidence_redaction import redact_evidence_text
from agent.runtime.text_safety import readable_excerpt


def _redact(value: object, limit: int = 4000) -> str:
    text = str(value or "")
    return redact_evidence_text(
        text,
        max(limit, len(text) * 2),
        preserve_flags=True,
    )


def _presentation(value: object, limit: int = 360) -> str:
    return readable_excerpt(
        _redact(value, max(limit * 4, 4000)),
        limit=limit,
    )


_ZH_STATUS_LABELS = {
    "planned": "计划中",
    "running": "运行中",
    "paused": "已暂停",
    "succeeded": "已完成",
    "partial": "部分完成",
    "failed": "失败",
    "cancelled": "已取消",
}

_ZH_TERMINATION_LABELS = {
    "objective_verified": "目标已验证",
    "evaluator_accepted": "Evaluator 已接受",
    "model_finished": "模型已结束",
    "budget_exhausted": "预算已耗尽",
    "policy_blocked": "策略已阻止",
    "provider_failed": "模型供应商失败",
    "platform_failed": "平台失败",
    "deadline_exceeded": "超过执行时限",
    "model_protocol_failed": "模型协议失败",
    "tool_failed": "工具失败",
    "cancelled": "已取消",
    "awaiting_user": "等待用户",
    "awaiting_approval": "等待审批",
    "evaluator_pending": "等待 Evaluator",
    "evaluator_rejected": "Evaluator 已拒绝",
    "verification_pending": "等待验证",
    "cleanup_unverified": "清理尚未验证",
}


def _effective_report_language(task: TaskSpec) -> str:
    configured = str(task.response_language or "auto").strip()
    if configured in {"zh-CN", "en-US"}:
        return configured
    return "zh-CN" if any("\u4e00" <= char <= "\u9fff" for char in task.objective) else "en-US"


def _report_copy(language: str) -> dict[str, str]:
    if language == "zh-CN":
        return {
            "title": "运行",
            "objective": "目标",
            "status": "状态",
            "termination": "终止原因",
            "findings": "确认发现",
            "evidence": "证据",
            "aliases": "别名",
            "verdicts": "判定",
            "target": "目标",
            "no_findings": "未记录已确认的发现。",
            "observations": "观察记录",
            "no_evidence": "未记录规范化证据。",
            "no_observations": "未记录观察。",
        }
    return {
        "title": "Run",
        "objective": "Objective",
        "status": "Status",
        "termination": "Termination",
        "findings": "Findings",
        "evidence": "Evidence",
        "aliases": "Aliases",
        "verdicts": "Verdicts",
        "target": "target",
        "no_findings": "No accepted findings were recorded.",
        "observations": "Observations",
        "no_evidence": "No normalized evidence was recorded.",
        "no_observations": "No observations were recorded.",
    }


class RuntimeReportBuilder:
    """Build an auditable deterministic fallback without inventing findings."""

    def build(
        self,
        *,
        run_id: str,
        task: TaskSpec,
        status: RunStatus,
        reason: TerminationReason,
        observations: Sequence[Observation],
        evidence_records: Sequence[EvidenceRecord] = (),
        findings: Sequence[Finding] = (),
        accepted_result: str = "",
        accepted_result_source: str = "",
        accepted_result_sequence: int = 0,
        source_event_ids: Sequence[str] = (),
        source_revision: int = 0,
        source_sha256: str = "",
    ) -> ReportView:
        provenance = tuple(
            dict.fromkeys(
                (
                    *(item.observation_id for item in observations),
                    *(item.evidence_id for item in evidence_records),
                    *(
                        value
                        for finding in findings
                        for value in (*finding.aliases, *finding.verdict_ids)
                    ),
                    *(item.finding_id for item in findings),
                )
            )
        )
        language = _effective_report_language(task)
        copy = _report_copy(language)
        status_label = (
            f"{_ZH_STATUS_LABELS.get(status.value, status.value)}（{status.value}）"
            if language == "zh-CN"
            else status.value
        )
        termination_label = (
            f"{_ZH_TERMINATION_LABELS.get(reason.value, reason.value)}（{reason.value}）"
            if language == "zh-CN"
            else reason.value
        )
        lines = [
            f"# {copy['title']} {run_id}",
            "",
            f"{copy['objective']}: {_redact(task.objective, 4000)}",
            f"{copy['status']}: {status_label}",
            f"{copy['termination']}: {termination_label}",
            "",
        ]
        verified_result = ""
        if (
            status == RunStatus.SUCCEEDED
            and reason == TerminationReason.EVALUATOR_ACCEPTED
            and str(accepted_result or "").strip()
        ):
            verified_result = _redact(accepted_result, 4000)
        if verified_result:
            lines.append(
                f"## {'已验证结果' if language == 'zh-CN' else 'Verified result'}"
            )
            lines.append(
                f"- {'来源' if language == 'zh-CN' else 'Source'}: "
                f"{accepted_result_source or 'evaluator_accepted'}"
            )
            if accepted_result_sequence:
                lines.append(
                    f"- {'终态序号' if language == 'zh-CN' else 'Terminal sequence'}: "
                    f"{accepted_result_sequence}"
                )
            lines.extend((
                f"- {'结果' if language == 'zh-CN' else 'Result'}: `{verified_result}`",
                "",
            ))
        lines.append(f"## {copy['findings']}")
        if findings:
            for finding in findings:
                lines.append(f"### {finding.finding_id}")
                if finding.verified_result:
                    lines.append(
                        f"- {'已验证结果' if language == 'zh-CN' else 'Verified result'}: "
                        f"`{finding.verified_result[:16000]}`"
                    )
                lines.extend(
                    (
                        _presentation(finding.summary, 1200),
                        f"{copy['evidence']}: " + ", ".join(finding.evidence_refs),
                        f"{copy['aliases']}: " + ", ".join(finding.aliases),
                        f"{copy['verdicts']}: " + ", ".join(finding.verdict_ids),
                        "",
                    )
                )
        else:
            lines.extend((copy["no_findings"], ""))
        lines.extend((f"## {copy['evidence']}",))
        if evidence_records:
            for item in evidence_records:
                lines.append(
                    f"- {item.evidence_id} [{item.kind}] {copy['target']}={_redact(item.target, 2048)}: "
                    f"{_presentation(item.summary, 360)}"
                )
        else:
            lines.append(copy["no_evidence"])
        lines.extend(("", f"## {copy['observations']}"))
        if not observations:
            lines.append(copy["no_observations"])
        for item in observations:
            lines.append(
                f"- {item.observation_id} [{item.kind}/{item.status}/"
                f"{item.trust_level}]: {_presentation(item.summary, 360)}"
            )
        generated_at = datetime.now(timezone.utc)
        report_payload = {
            "report_id": f"report-{run_id}",
            "status": "final",
            "markdown": "\n".join(lines),
            "provenance_ids": provenance,
            "source_event_ids": tuple(source_event_ids),
            "source_revision": source_revision,
            "source_sha256": source_sha256,
            "generated_at": generated_at.isoformat(),
        }
        content_sha256 = hashlib.sha256(
            json.dumps(
                report_payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return ReportView(
            report_id=f"report-{run_id}",
            status="final",
            markdown="\n".join(lines),
            provenance_ids=provenance,
            source_event_ids=tuple(source_event_ids),
            source_revision=source_revision,
            source_sha256=source_sha256,
            content_sha256=content_sha256,
            generated_at=generated_at,
        )
