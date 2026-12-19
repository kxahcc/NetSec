"""Report export artefacts: the raw Markdown and the findings CSV.

The console renders one report; the operator may need to hand that report to a
third party.  Both exports are therefore derived from the *same*
``EngagementReportResponse`` the console shows -- one source of truth, so a
downloaded file can never disagree with the screen:

* **Markdown** is the canonical narrative document (byte-identical to the
  stored revision, hash reported in the response headers).  A report whose body
  the model has not written yet has no markdown at all, and the export says so
  (:func:`missing_narrative_notice`) instead of assembling a document the
  platform wrote.
* **CSV** is the machine-readable handoff: one row per **confirmed** finding by
  default (candidates and pure surface observations are excluded), with the
  evidence ids, the verdict provenance and the remediation so the row is
  actionable outside the platform.

The CSV is written with a UTF-8 BOM and CRLF line endings so Excel opens the
Chinese/English content without a manual import step, and it never carries a
comment header -- consumers must be able to parse it with a plain CSV reader.
"""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any, Literal, Mapping

FindingsLevel = Literal["confirmed", "candidate", "all"]

#: Stable column order.  Changing it is a breaking change for downstream
#: ingestion, so new fields are appended rather than inserted.
FINDINGS_CSV_COLUMNS: tuple[str, ...] = (
    "finding_id",
    "status",
    "title",
    "category",
    "category_label",
    "cwe",
    "risk_level",
    "cvss_score",
    "cvss_vector",
    "target",
    "param",
    "method",
    "verified",
    "provenance",
    "evidence_count",
    "evidence_ids",
    "poc",
    "test_command",
    "remediation",
    "description",
)

#: Fields whose embedded newlines are collapsed: a tracker import shows these in
#: a single cell, and a raw multi-line cell there is unreadable.  ``poc`` is the
#: exception -- a proof is a snippet, and quoting keeps it valid CSV.
_SINGLE_LINE_FIELDS = frozenset(FINDINGS_CSV_COLUMNS) - {"poc"}


def _findings_section(report: Any) -> Any | None:
    for section in getattr(report, "sections", ()) or ():
        if getattr(section, "section_id", "") == "vulnerability_findings":
            return section
    return None


def finding_rows(report: Any) -> tuple[Mapping[str, Any], ...]:
    """The deduplicated finding rows of a report (empty when it has none)."""

    section = _findings_section(report)
    if section is None:
        return ()
    return tuple(item for item in (getattr(section, "items", ()) or ()) if isinstance(item, Mapping))


def row_status(row: Mapping[str, Any]) -> str:
    """The row's verdict, using the same rule as the report's own counts.

    An explicit ``status`` wins (the report writer sets confirmed/candidate);
    otherwise a row whose proof state says it was verified is ``confirmed`` --
    the writer's own fact bundle splits confirmed/candidate on that flag, so a
    row the platform verified cannot be a candidate on one surface and "unrated"
    on another.  Otherwise a row carrying evidence is ``unrated`` (evidenced but
    the level was never adjudicated) and a row with neither is a surface
    ``observation``.
    """

    explicit = str(row.get("status") or "").strip().lower()
    if explicit:
        return explicit
    if row.get("verified"):
        return "confirmed"
    if row.get("evidence_ids"):
        return "unrated"
    return "observation"


def findings_for_level(report: Any, level: FindingsLevel = "confirmed") -> tuple[Mapping[str, Any], ...]:
    rows = finding_rows(report)
    if level == "all":
        return rows
    return tuple(row for row in rows if row_status(row) == level)


def export_consistency(report: Any) -> dict[str, Any]:
    """Do the four exports describe the same rows the report shows?

    Review 07 (P6): markdown, the confirmed CSV, the full CSV and the PDF must
    agree with the findings section.  They all read ``finding_rows``/``findings_for_level``
    today, so this check is cheap -- and it is what makes a future divergence
    (a second counting path) fail loudly instead of shipping two different
    totals in two files.
    """

    rows = finding_rows(report)
    confirmed = findings_for_level(report, "confirmed")

    def _csv_data_rows(level: FindingsLevel) -> int:
        text = findings_csv(report, level=level)
        lines = [line for line in text.splitlines() if line.strip()]
        return max(0, len(lines) - 1)  # the first line is the header

    statuses = [row_status(row) for row in rows]
    return {
        "section_row_count": len(rows),
        "confirmed_row_count": len(confirmed),
        "all_csv_data_row_count": _csv_data_rows("all"),
        "confirmed_csv_data_row_count": _csv_data_rows("confirmed"),
        "observation_row_count": sum(1 for status in statuses if status == "observation"),
        "unrated_row_count": sum(1 for status in statuses if status == "unrated"),
        "consistent": (
            _csv_data_rows("all") == len(rows)
            and _csv_data_rows("confirmed") == len(confirmed)
        ),
    }


def _text(value: Any, *, single_line: bool) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        text = ";".join(str(item) for item in value if str(item).strip())
    elif isinstance(value, Mapping):
        text = ";".join(f"{key}={item}" for key, item in value.items())
    else:
        text = str(value)
    if single_line:
        text = " ".join(text.split())
    return text


def _row_value(row: Mapping[str, Any], column: str) -> str:
    if column == "status":
        return row_status(row)
    if column == "cvss_score":
        return _text(row.get("cvss_score"), single_line=True)
    if column == "cvss_vector":
        return _text(row.get("cvss_vector"), single_line=True)
    if column == "provenance":
        return _text(row.get("provenance_label") or row.get("provenance"), single_line=True)
    if column == "evidence_count":
        return str(len(row.get("evidence_ids") or ()))
    if column == "evidence_ids":
        return _text(row.get("evidence_ids"), single_line=True)
    if column == "verified":
        return "true" if row.get("verified") else "false"
    return _text(row.get(column), single_line=column in _SINGLE_LINE_FIELDS)


def findings_csv(report: Any, *, level: FindingsLevel = "confirmed") -> str:
    """Render the report's findings as CSV text (UTF-8 BOM, CRLF endings)."""

    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow(FINDINGS_CSV_COLUMNS)
    for row in findings_for_level(report, level):
        writer.writerow([_row_value(row, column) for column in FINDINGS_CSV_COLUMNS])
    return buffer.getvalue()


def _token(value: Any, *, limit: int = 80) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value or "")).strip("_")
    return cleaned[:limit]


def export_filename(report: Any, *, extension: str, level: FindingsLevel | None = None) -> str:
    """A stable, human-sortable file name for an export.

    ``<engagement>-<level>-r<revision>-<lifecycle>[-<findings-level>].ext``
    keeps two exports of the same engagement distinguishable, which the old
    print-only flow could not express at all.
    """

    generated_at = getattr(report, "generated_at", None)
    stamp = (generated_at or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y%m%d")
    parts = [
        _token(getattr(report, "engagement_id", "") or "engagement"),
        _token(getattr(report, "report_level", "") or "report"),
        f"r{int(getattr(report, 'revision', 0) or 0)}",
        _token(getattr(report, "lifecycle_status", "") or "draft"),
    ]
    if level:
        parts.append(level)
    parts.append(stamp)
    return f"{'-'.join(part for part in parts if part)}.{extension.lstrip('.')}"


def markdown_export(report: Any, *, fallback: str = "") -> str:
    """The report's markdown, or the deterministic rendering when it has none."""

    markdown = str(getattr(report, "markdown", "") or "")
    if markdown.strip():
        return markdown
    return str(fallback or "")


def missing_narrative_notice(report: Any, *, language: str = "en-US") -> str:
    """What the export says when there is no model-authored report to deliver.

    The export used to fabricate a document from the report's sections
    (``_sections_markdown_fallback``), which made a platform-assembled file the deliverable --
    while the operator's decision (2026-09-19) is that **the report is what the model wrote**:
    "肯定得是模型生成的要有意义，就不该有平台自己静态拼接渲染报告".  The platform's job is to
    feed the model the facts and check the result, so when no model body exists the file says
    exactly that -- with the counts it does have -- instead of authoring one.
    """

    metrics = getattr(report, "metrics", None)
    metrics = metrics if isinstance(metrics, Mapping) else {}
    partial = bool(getattr(report, "is_partial", False))
    partial_reason = str(getattr(report, "partial_reason", "") or "")

    def _count(key: str) -> int:
        try:
            return int(metrics.get(key) or 0)
        except (TypeError, ValueError):
            return 0

    if str(language or "").lower().startswith("zh"):
        return "\n".join(
            (
                "# 报告尚未生成",
                "",
                "本次运行还没有**模型撰写的报告正文**，因此目前没有可交付的报告文件。",
                "",
                f"- 平台已有的读数：已确认 {_count('confirmed_finding_count')} 条、"
                f"候选 {_count('candidate_finding_count')} 条、"
                f"观测 {_count('observation_row_count')} 条。",
                *(
                    [f"- 本次运行尚未结束：{partial_reason or '报告只覆盖到目前为止的记录'}。"]
                    if partial
                    else []
                ),
                "- 这些读数和分节在控制台的「报告与证据」页可以看到；那是**机器视图**，不是交付物。",
                "- 报告正文由模型撰写并归档后，这里导出的才是交付物。",
            )
        )
    return "\n".join(
        (
            "# No report yet",
            "",
            "This run has no **model-authored report body** yet, so there is no deliverable to download.",
            "",
            f"- What the platform has: {_count('confirmed_finding_count')} confirmed, "
            f"{_count('candidate_finding_count')} candidate, "
            f"{_count('observation_row_count')} observation row(s).",
            *(
                [f"- The run has not finished: {partial_reason or 'this report covers only the record so far'}."]
                if partial
                else []
            ),
            "- Those readings and sections are visible on the console's Reports page; they are a "
            "**machine view**, not the deliverable.",
            "- The deliverable exists once the model has written and archived the report body.",
        )
    )
