"""Intel provenance and approval policy (design review 06 §4.5).

Two facts decide what an intelligence entry may be used for:

* ``source_type`` -- where it came from: this system's own runs
  (``run_generated``), the operator (``user_imported``), or a third-party
  service (``external_api``);
* ``approval_state`` -- ``draft`` / ``candidate`` / ``approved`` / ``rejected``.

Policy: **only an approved entry may be used as methodology** (it may guide how
a test is performed).  Everything else -- including approved external data --
may at most produce a *candidate* finding.  This is the same principle as the
judgement ledger: external or unvetted text never becomes a conclusion.

The module is pure so the rule can be enforced and tested at every render site
(``evidence_learning.suggested_learning_summary`` is one), and the readings make
violations visible instead of silent.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

INTEL_POLICY_SCHEMA_VERSION = "netsec.intel_policy/1"

SOURCE_RUN_GENERATED = "run_generated"
SOURCE_USER_IMPORTED = "user_imported"
SOURCE_EXTERNAL_API = "external_api"
SOURCE_UNKNOWN = "unknown"

APPROVAL_APPROVED = "approved"
APPROVAL_REJECTED = "rejected"
APPROVAL_DRAFT = "draft"

_RUN_GENERATED_HINTS = ("evidence_distill", "auto", "probe_spec", "distilled", "run")
_USER_HINTS = ("operator", "manual", "import", "user")
_EXTERNAL_HINTS = ("mcp", "external", "api", "osv", "nvd", "cve_intel", "online")


def source_type_of(entry: Mapping[str, Any]) -> str:
    declared = str(entry.get("source_type") or "").strip().lower()
    if declared in {SOURCE_RUN_GENERATED, SOURCE_USER_IMPORTED, SOURCE_EXTERNAL_API}:
        return declared
    source = str(entry.get("source") or "").strip().lower()
    if not source:
        return SOURCE_UNKNOWN
    if any(hint in source for hint in _EXTERNAL_HINTS):
        return SOURCE_EXTERNAL_API
    if any(hint in source for hint in _USER_HINTS):
        return SOURCE_USER_IMPORTED
    if any(hint in source for hint in _RUN_GENERATED_HINTS):
        return SOURCE_RUN_GENERATED
    return SOURCE_UNKNOWN


def approval_state_of(entry: Mapping[str, Any]) -> str:
    state = str(entry.get("approval_state") or entry.get("status") or "").strip().lower()
    if state in {APPROVAL_APPROVED, APPROVAL_REJECTED}:
        return state
    return APPROVAL_DRAFT if state else APPROVAL_DRAFT


def can_be_methodology(entry: Mapping[str, Any]) -> bool:
    """May this entry guide *how* a test is performed?

    Approval is required, and **third-party provenance is disqualifying**: an
    approved external row may produce candidates but never methodology.  A row
    whose provenance was not recorded is allowed (legacy entries predate the
    field) but counted as an unknown-provenance approval so the gap stays
    visible instead of being silently trusted or silently dropped.
    """

    if approval_state_of(entry) != APPROVAL_APPROVED:
        return False
    return source_type_of(entry) != SOURCE_EXTERNAL_API


def can_produce_candidate(entry: Mapping[str, Any]) -> bool:
    """May this entry contribute to a *candidate* finding?"""

    return approval_state_of(entry) != APPROVAL_REJECTED


def summarize_intel(entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Counts by provenance/approval plus the violations that must stay at zero."""

    rows = list(entries)
    by_source: dict[str, int] = {}
    by_state: dict[str, int] = {}
    violations: list[str] = []
    for entry in rows:
        source = source_type_of(entry)
        state = approval_state_of(entry)
        by_source[source] = by_source.get(source, 0) + 1
        by_state[state] = by_state.get(state, 0) + 1
        if state != APPROVAL_APPROVED and bool(entry.get("used_as_methodology")):
            violations.append(str(entry.get("entry_id") or entry.get("payload_class") or "<unnamed>"))
    return {
        "schema_version": INTEL_POLICY_SCHEMA_VERSION,
        "entry_count": len(rows),
        "by_source_type": dict(sorted(by_source.items())),
        "by_approval_state": dict(sorted(by_state.items())),
        "methodology_eligible_count": sum(1 for entry in rows if can_be_methodology(entry)),
        "unknown_provenance_approved_count": sum(
            1
            for entry in rows
            if source_type_of(entry) == SOURCE_UNKNOWN
            and approval_state_of(entry) == APPROVAL_APPROVED
        ),
        "unapproved_methodology_violations": violations,
        "unapproved_methodology_violation_count": len(violations),
    }
