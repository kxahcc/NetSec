"""Who wrote each content field of a finding row (I6.1).

The report is the model's document: the class, the CWE it maps to, how severe the
finding is, what it means, how it should be fixed and how it was reproduced are the
model's words about evidence it read.  The platform used to write five of those columns
from its own tables, which made "the platform wrote it" and "the model wrote it" look
identical in the delivered file -- and made "unknown CWE" a category and a class
baseline a rating.

This module turns authorship into a reading: for each content field, how many rows
carried a value the model stated, how many said nothing (published as unstated), and
how many the platform authored.  The last number is the defect and it is meant to be
zero; a row that said nothing is *not* the same as a row the platform filled in.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

#: The fields a finding row publishes as content.  Protocol fields (ids, targets,
#: methods, evidence references) are deliberately absent: those are the platform's.
CONTENT_FIELDS: tuple[str, ...] = (
    "title",
    "category",
    "cwe",
    "severity",
    "cvss",
    "description",
    "impact",
    "remediation",
    "poc",
)

#: How a row's field reads.  ``model`` = the producer stated it; ``unstated`` = the
#: producer said nothing and the report says so; ``platform`` = the platform authored
#: it, which no content field may be.
AUTHOR_MODEL = "model"
AUTHOR_UNSTATED = "unstated"
AUTHOR_PLATFORM = "platform"


def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return True
    if isinstance(value, Mapping):
        return bool(value)
    text = str(value).strip()
    return bool(text) and text.lower() not in {"none", "null", "unknown", "n/a", "-"}


def _row_authors(row: Mapping[str, Any]) -> dict[str, str]:
    authors: dict[str, str] = {}
    for field in CONTENT_FIELDS:
        if field == "cwe":
            value = row.get("cwe")
        elif field == "severity":
            value = row.get("severity") or row.get("risk_level")
        elif field == "cvss":
            value = row.get("cvss") if row.get("cvss") is not None else row.get("cvss_score")
        elif field == "category":
            value = row.get("category") or row.get("category_label")
        else:
            value = row.get(field)
        authors[field] = AUTHOR_MODEL if _present(value) else AUTHOR_UNSTATED
    # A rating published as "unstated" is still the model's silence, not the
    # platform's value; the same goes for a row whose CWE column is empty.
    if str(row.get("risk_basis") or "") == "severity_unstated":
        authors["severity"] = AUTHOR_UNSTATED
    return authors


def summarize_report_field_authorship(
    items: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Per-field authorship over the finding rows of one report."""

    readout: dict[str, Any] = {
        field: {AUTHOR_MODEL: 0, AUTHOR_UNSTATED: 0, AUTHOR_PLATFORM: 0}
        for field in CONTENT_FIELDS
    }
    for item in items:
        if not isinstance(item, Mapping):
            continue
        authors = _row_authors(item)
        for field, author in authors.items():
            readout[field][author] = readout[field].get(author, 0) + 1
    readout["row_count"] = sum(1 for item in items if isinstance(item, Mapping))
    readout["report_fields_from_platform_count"] = sum(
        readout[field][AUTHOR_PLATFORM] for field in CONTENT_FIELDS
    )
    return readout
