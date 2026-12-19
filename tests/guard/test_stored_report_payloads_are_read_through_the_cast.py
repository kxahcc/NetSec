"""A stored report is only ever validated through the cast that drops retired fields.

`GET /report` and `POST /reports:draft` both answered 500 on r22/r25 because a field retired from
the model (``ReportSection.group``) is still present in snapshots written before that, and the
model forbids extras.  Fixing the two readers that existed is not enough: the next reader to
validate a stored payload would reintroduce the outage.  So this pins the shape -- every call
that validates a report payload goes through ``readable_report_payload``.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE = REPO_ROOT / "services" / "control_plane" / "netsec_control_plane"
CALL = re.compile(r"EngagementReportResponse\.model_validate\(([^)]*)\)")
WRAPPED = "readable_report_payload("


def test_every_report_reader_drops_retired_fields() -> None:
    raw_calls: list[str] = []
    wrapped = 0
    for path in sorted(PACKAGE.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        for match in CALL.finditer(source):
            argument = match.group(1).strip()
            if argument.startswith(WRAPPED):
                wrapped += 1
            else:
                raw_calls.append(f"{path.name}: model_validate({argument})")

    assert wrapped >= 2, (
        f"only {wrapped} report reader(s) go through readable_report_payload; the guard is vacuous "
        "or a reader moved"
    )
    assert raw_calls == [], (
        "these readers validate a stored report payload without dropping retired fields; a snapshot "
        "written before the field was retired will fail validation and take the report surface down: "
        + " | ".join(raw_calls)
    )

