from __future__ import annotations

from datetime import datetime, timezone
from typing import Sequence

from netsec_runtime_v3_contracts import (
    Observation,
    ReportView,
    RunStatus,
    TaskSpec,
    TerminationReason,
)

from .context import _redact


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
    ) -> ReportView:
        provenance = tuple(item.observation_id for item in observations)
        lines = [
            f"# Run {run_id}",
            "",
            f"Objective: {_redact(task.objective)}",
            f"Status: {status.value}",
            f"Termination: {reason.value}",
            "",
            "## Observations",
        ]
        if not observations:
            lines.append("No observations were recorded.")
        for item in observations:
            lines.append(
                f"- {item.observation_id} [{item.kind}/{item.status}/"
                f"{item.trust_level}]: {_redact(item.summary)}"
            )
        return ReportView(
            report_id=f"report-{run_id}",
            status="final",
            markdown="\n".join(lines),
            provenance_ids=provenance,
            generated_at=datetime.now(timezone.utc),
        )
