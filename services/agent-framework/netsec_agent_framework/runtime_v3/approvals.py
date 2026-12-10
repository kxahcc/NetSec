from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock


@dataclass(frozen=True)
class ApprovalDecision:
    approval_id: str
    status: str
    reason: str = ""
    scope_hash: str = ""
    expires_at: datetime | None = None
    source: str = "operator"


class InMemoryApprovalGate:
    """Approval controller for one process; decisions bind action/target/risk."""

    def __init__(self, *, auto_approve: bool = False) -> None:
        self._decisions: dict[str, tuple[str, datetime | None]] = {}
        self.auto_approve = bool(auto_approve)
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
    ) -> ApprovalDecision:
        approval_id = self.approval_id(action_hash, target, risk, scope_hash)
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=max(1, ttl_seconds))
        with self._lock:
            stored = self._decisions.get(approval_id)
            status = stored[0] if stored else (
                "approved" if self.auto_approve else "pending"
            )
            effective_expiry = stored[1] if stored and stored[1] else expires_at
            if status != "approved" and effective_expiry <= datetime.now(timezone.utc):
                status = "expired"
        return ApprovalDecision(
            approval_id=approval_id,
            status=status,
            reason=(
                ""
                if status == "approved"
                else "operator approval expired"
                if status == "expired"
                else "operator rejected the action"
                if status == "rejected"
                else "operator approval required"
            ),
            scope_hash=scope_hash,
            expires_at=effective_expiry,
            source=(
                "platform_policy"
                if stored is None and self.auto_approve and status == "approved"
                else "operator"
            ),
        )

    def decide(self, approval_id: str, *, approved: bool) -> ApprovalDecision:
        status = "approved" if approved else "rejected"
        with self._lock:
            self._decisions[approval_id] = (status, None)
        return ApprovalDecision(
            approval_id=approval_id,
            status=status,
            source="operator",
        )

    def restore(self, approval_id: str, status: str) -> None:
        if status not in {"approved", "rejected", "expired"}:
            return
        with self._lock:
            self._decisions[approval_id] = (status, None)
