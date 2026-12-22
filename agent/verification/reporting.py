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


def _redact(value: object, limit: int = 4000) -> str:
    text = str(value or "")
    return redact_evidence_text(text, max(limit, len(text) * 2))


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
        lines = [
            f"# Run {run_id}",
            "",
            f"Objective: {_redact(task.objective, 4000)}",
            f"Status: {status.value}",
            f"Termination: {reason.value}",
            "",
            "## Findings",
        ]
        if findings:
            for finding in findings:
                lines.extend(
                    (
                        f"### {finding.finding_id}",
                        _redact(finding.summary, 2000),
                        "Evidence: " + ", ".join(finding.evidence_refs),
                        "Aliases: " + ", ".join(finding.aliases),
                        "Verdicts: " + ", ".join(finding.verdict_ids),
                        "",
                    )
                )
        else:
            lines.extend(("No accepted findings were recorded.", ""))
        lines.extend(("## Evidence",))
        if evidence_records:
            for item in evidence_records:
                lines.append(
                    f"- {item.evidence_id} [{item.kind}] target={_redact(item.target, 2048)}: "
                    f"{_redact(item.summary, 2000)}"
                )
        else:
            lines.append("No normalized evidence was recorded.")
        lines.extend(("", "## Observations"))
        if not observations:
            lines.append("No observations were recorded.")
        for item in observations:
            lines.append(
                f"- {item.observation_id} [{item.kind}/{item.status}/"
                f"{item.trust_level}]: {_redact(item.summary, 2000)}"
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
