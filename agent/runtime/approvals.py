from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Callable


@dataclass(frozen=True)
class ApprovalDecision:
    approval_id: str
    status: str
    reason: str = ""
    scope_hash: str = ""
    expires_at: datetime | None = None
    source: str = "operator"


@dataclass(frozen=True)
class _ApprovalRecord:
    approval_id: str
    action_hash: str
    target: str
    risk: str
    scope_hash: str
    status: str
    expires_at: datetime
    source: str = "operator"


class InMemoryApprovalGate:
    """Approval controller for one process; decisions bind action/target/risk."""

    def __init__(
        self,
        *,
        auto_approve: bool = False,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._decisions: dict[str, _ApprovalRecord] = {}
        self.auto_approve = bool(auto_approve)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = RLock()

    @staticmethod
    def approval_id(action_hash: str, target: str, risk: str, scope_hash: str = "") -> str:
        digest = hashlib.sha256(
            f"{action_hash}|{target}|{risk}|{scope_hash}".encode("utf-8")
        ).hexdigest()
        return f"approval-{digest[:24]}"

    def request(
        self,
        *,
        action_hash: str,
        target: str,
        risk: str,
        scope_hash: str = "",
        ttl_seconds: int = 900,
        policy_approved: bool = False,
        operator_required: bool = False,
    ) -> ApprovalDecision:
        approval_id = self.approval_id(action_hash, target, risk, scope_hash)
        now = self._clock()
        approved_by_policy = (
            self.auto_approve or policy_approved
        ) and not operator_required
        source = "platform_policy" if approved_by_policy else "operator"
        with self._lock:
            stored = self._decisions.get(approval_id)
            if stored is None:
                stored = _ApprovalRecord(
                    approval_id=approval_id,
                    action_hash=action_hash,
                    target=target,
                    risk=risk,
                    scope_hash=scope_hash,
                    status="approved" if approved_by_policy else "pending",
                    expires_at=now + timedelta(seconds=max(1, ttl_seconds)),
                    source=source,
                )
            elif (
                stored.action_hash != action_hash
                or stored.target != target
                or stored.risk != risk
                or stored.scope_hash != scope_hash
            ):
                raise ValueError(
                    f"approval identity conflict: {approval_id}"
                )
            if (
                stored.status in {"pending", "approved"}
                and stored.expires_at <= now
            ):
                stored = _ApprovalRecord(
                    **{
                        **stored.__dict__,
                        "status": "expired",
                    }
                )
            self._decisions[approval_id] = stored
        return self._decision(stored)

    def _decision(self, record: _ApprovalRecord) -> ApprovalDecision:
        return ApprovalDecision(
            approval_id=record.approval_id,
            status=record.status,
            reason=(
                ""
                if record.status == "approved"
                else "operator approval expired"
                if record.status == "expired"
                else "operator rejected the action"
                if record.status == "rejected"
                else "operator approval required"
            ),
            scope_hash=record.scope_hash,
            expires_at=record.expires_at,
            source=(
                record.source if record.status == "approved" else "operator"
            ),
        )

    def decide(self, approval_id: str, *, approved: bool) -> ApprovalDecision:
        with self._lock:
            record = self._decisions.get(approval_id)
            if record is None:
                raise ValueError(f"unknown approval: {approval_id}")
            now = self._clock()
            if record.status in {"rejected", "expired"}:
                status = record.status
            elif record.expires_at <= now:
                status = "expired"
            else:
                status = "approved" if approved else "rejected"
            record = _ApprovalRecord(
                **{
                    **record.__dict__,
                    "status": status,
                }
            )
            self._decisions[approval_id] = record
        return self._decision(record)

    def restore(
        self,
        approval_id: str,
        status: str,
        *,
        action_hash: str = "",
        target: str = "",
        risk: str = "",
        scope_hash: str = "",
        expires_at: datetime | None = None,
        source: str = "",
    ) -> None:
        if status not in {"pending", "approved", "rejected", "expired"}:
            return
        with self._lock:
            existing = self._decisions.get(approval_id)
            effective_expiry = (
                expires_at
                or (existing.expires_at if existing is not None else None)
            )
            if effective_expiry is None:
                return
            if (
                status in {"pending", "approved"}
                and effective_expiry <= self._clock()
            ):
                status = "expired"
            self._decisions[approval_id] = _ApprovalRecord(
                approval_id=approval_id,
                action_hash=action_hash
                or (existing.action_hash if existing is not None else ""),
                target=target or (existing.target if existing is not None else ""),
                risk=risk or (existing.risk if existing is not None else ""),
                scope_hash=scope_hash
                or (existing.scope_hash if existing is not None else ""),
                status=status,
                expires_at=effective_expiry,
                source=(
                    source
                    or (existing.source if existing is not None else "operator")
                ),
            )
