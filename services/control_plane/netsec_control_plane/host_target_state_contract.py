"""Persistence-boundary invariants for the persistent Host target state."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_v2_contracts import ContractViolation, OBLIGATION_TERMINAL_STATUSES


TERMINAL_HOST_TARGET_STATUSES = frozenset(
    {
        "finished",
        "failed",
        "cancelled",
        "budget_exhausted",
        "contract_repair_exhausted",
    }
)
_TERMINAL_RECONCILIATION_STATUSES = frozenset(
    {
        "budget_exhausted",
        "contract_repair_exhausted",
        "failed",
        "cancelled",
    }
)
RECOVERABLE_TERMINAL_HOST_TARGET_STATUSES = frozenset(
    {
        "finished",
        "budget_exhausted",
        "contract_repair_exhausted",
        "failed",
    }
)
_HOST_TARGET_RECOVERY_AUTHORITY = "operator_checkpoint_resume"
_IDENTITY_FIELDS = (
    "engagement_id",
    "host_run_id",
    "target",
    "scope_snapshot_id",
    "mission_id",
)


def host_target_state_revision(state: Mapping[str, Any]) -> int:
    """Return the monotonic revision represented by one Host target state."""

    raw = state.get("revision")
    if raw in (None, ""):
        raw = state.get("turn_index")
    try:
        return max(0, int(raw or 0))
    except (TypeError, ValueError):
        return 0


def _is_worker_terminal_reconciliation(
    old: Mapping[str, Any],
    new: Mapping[str, Any],
    *,
    old_terminal: str,
    new_terminal: str,
    old_revision: int,
    new_revision: int,
) -> bool:
    """Allow the one-way downgrade produced by the worker's final audit.

    The graph can persist an optimistic ``finished`` checkpoint before the
    worker checks settlement completeness.  ``reconcile_host_terminal_outcome``
    may then downgrade that same revision to a more conservative terminal
    status.  This is not terminal revival and must remain explicitly marked;
    all other terminal rewrites stay prohibited.
    """

    if old_terminal != "finished" or new_terminal not in _TERMINAL_RECONCILIATION_STATUSES:
        return False
    if old_revision != new_revision:
        return False
    budget = new.get("budget")
    if not isinstance(budget, Mapping):
        return False
    return (
        str(budget.get("completion_state_reconciled_from") or "").strip().lower()
        == "finished"
        and str(budget.get("completion_state_reconciliation") or "").strip()
        == "worker_terminal_outcome_overrides_host_state"
    )


def _is_explicit_checkpoint_recovery(
    old: Mapping[str, Any],
    new: Mapping[str, Any],
    *,
    old_terminal: str,
    new_terminal: str,
    old_revision: int,
    new_revision: int,
) -> bool:
    """Allow one operator-authorized checkpoint to reopen a recoverable Host state.

    A resumed Host run is still the same execution identity and must continue at
    the same target revision. The reopen is accepted only when the reset state
    carries the exact old terminal identity and the checkpoint selected by the
    resume API. Finished, cancelled, revision-advancing and unmarked writes
    remain immutable.
    """

    if old_terminal not in RECOVERABLE_TERMINAL_HOST_TARGET_STATUSES:
        return False
    if new_terminal or new_revision != old_revision:
        return False
    budget = new.get("budget")
    if not isinstance(budget, Mapping):
        return False
    recovery = budget.get("terminal_recovery")
    if not isinstance(recovery, Mapping):
        return False
    if old_terminal == "finished" and not bool(recovery.get("finished_partial")):
        # A normal completed run remains immutable. Only a worker-audited
        # truthful partial finish can be explicitly resumed by the operator.
        return False
    if old_terminal == "finished":
        old_budget = old.get("budget")
        old_budget = old_budget if isinstance(old_budget, Mapping) else {}
        if not (
            str(old_budget.get("completion_mode") or "").strip().lower()
            == "truthful_partial_finish"
            or bool(old_budget.get("terminal_guard_finished_partial"))
        ):
            return False
    try:
        recovered_revision = int(recovery.get("from_revision"))
    except (TypeError, ValueError):
        return False
    return (
        str(recovery.get("authority") or "").strip()
        == _HOST_TARGET_RECOVERY_AUTHORITY
        and str(recovery.get("from_terminal_status") or "").strip().lower()
        == old_terminal
        and isinstance(recovery.get("finished_partial"), bool | type(None))
        and recovered_revision == old_revision
        and bool(str(recovery.get("checkpoint_id") or "").strip())
    )


def validate_host_target_state_transition(
    existing: Mapping[str, Any] | None,
    incoming: Mapping[str, Any],
) -> None:
    """Reject stale, identity-drifting and terminal-state-rewriting writes."""

    if not isinstance(incoming, Mapping):
        raise ContractViolation("host target state must be an object")
    if existing is None:
        return
    old = dict(existing)
    new = dict(incoming)
    for field in _IDENTITY_FIELDS:
        old_value = str(old.get(field) or "")
        new_value = str(new.get(field) or "")
        if old_value and new_value and old_value != new_value:
            raise ContractViolation(
                f"host target state identity changed for {field}: "
                f"{old_value!r} -> {new_value!r}"
            )

    old_revision = host_target_state_revision(old)
    new_revision = host_target_state_revision(new)
    if new_revision < old_revision:
        raise ContractViolation(
            "host target state revision regressed: "
            f"{old_revision} -> {new_revision}"
        )

    old_terminal = str(old.get("terminal_status") or "").strip().lower()
    new_terminal = str(new.get("terminal_status") or "").strip().lower()
    if old_terminal in TERMINAL_HOST_TARGET_STATUSES:
        same_terminal_checkpoint = (
            new_terminal == old_terminal
            and new_revision == old_revision
        )
        worker_reconciliation = _is_worker_terminal_reconciliation(
            old,
            new,
            old_terminal=old_terminal,
            new_terminal=new_terminal,
            old_revision=old_revision,
            new_revision=new_revision,
        )
        checkpoint_recovery = _is_explicit_checkpoint_recovery(
            old,
            new,
            old_terminal=old_terminal,
            new_terminal=new_terminal,
            old_revision=old_revision,
            new_revision=new_revision,
        )
        if (
            not same_terminal_checkpoint
            and not worker_reconciliation
            and not checkpoint_recovery
        ):
            raise ContractViolation(
                "terminal host target state is immutable: "
                f"{old_terminal}@{old_revision} -> "
                f"{new_terminal or 'nonterminal'}@{new_revision}"
            )

    old_evidence = {
        str(item)
        for item in old.get("evidence_refs") or ()
        if str(item).strip()
    }
    new_evidence = {
        str(item)
        for item in new.get("evidence_refs") or ()
        if str(item).strip()
    }
    missing_evidence = old_evidence - new_evidence
    if missing_evidence:
        raise ContractViolation(
            "host target state dropped evidence references: "
            + ",".join(sorted(missing_evidence)[:8])
        )

    old_obligations = old.get("obligations")
    new_obligations = new.get("obligations")
    if isinstance(old_obligations, Mapping) and isinstance(new_obligations, Mapping):
        for obligation_id, old_row in old_obligations.items():
            if not isinstance(old_row, Mapping):
                continue
            old_status = str(old_row.get("status") or "").strip().lower()
            if old_status not in OBLIGATION_TERMINAL_STATUSES:
                continue
            new_row = new_obligations.get(obligation_id)
            new_status = (
                str(new_row.get("status") or "").strip().lower()
                if isinstance(new_row, Mapping)
                else ""
            )
            if new_status != old_status:
                raise ContractViolation(
                    "terminal obligation state changed at persistence boundary: "
                    f"{obligation_id} {old_status} -> {new_status or 'missing'}"
                )


__all__ = [
    "RECOVERABLE_TERMINAL_HOST_TARGET_STATUSES",
    "TERMINAL_HOST_TARGET_STATUSES",
    "host_target_state_revision",
    "validate_host_target_state_transition",
]
