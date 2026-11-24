"""Persistence-boundary invariants for the persistent Host target state."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from netsec_v2_contracts import ContractViolation


TERMINAL_HOST_TARGET_STATUSES = frozenset(
    {
        "finished",
        "failed",
        "cancelled",
        "budget_exhausted",
        "contract_repair_exhausted",
    }
)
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
        if new_terminal != old_terminal or new_revision != old_revision:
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
        terminal = {"accepted", "refuted", "inconclusive", "not_attempted", "closed"}
        for obligation_id, old_row in old_obligations.items():
            if not isinstance(old_row, Mapping):
                continue
            old_status = str(old_row.get("status") or "").strip().lower()
            if old_status not in terminal:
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
    "TERMINAL_HOST_TARGET_STATUSES",
    "host_target_state_revision",
    "validate_host_target_state_transition",
]
