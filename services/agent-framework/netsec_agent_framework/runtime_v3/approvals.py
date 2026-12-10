from __future__ import annotations

import hashlib
from dataclasses import dataclass
from threading import RLock


@dataclass(frozen=True)
class ApprovalDecision:
    approval_id: str
    status: str
    reason: str = ""


class InMemoryApprovalGate:
    """Approval controller for one process; decisions bind action/target/risk."""

    def __init__(self) -> None:
        self._decisions: dict[str, str] = {}
        self._lock = RLock()

    @staticmethod
    def approval_id(action_hash: str, target: str, risk: str) -> str:
        digest = hashlib.sha256(
            f"{action_hash}|{target}|{risk}".encode("utf-8")
        ).hexdigest()
        return f"approval-{digest[:24]}"

    def request(self, *, action_hash: str, target: str, risk: str) -> ApprovalDecision:
        approval_id = self.approval_id(action_hash, target, risk)
        with self._lock:
            status = self._decisions.get(approval_id, "pending")
        return ApprovalDecision(
            approval_id=approval_id,
            status=status,
            reason="" if status == "approved" else "operator approval required",
        )

    def decide(self, approval_id: str, *, approved: bool) -> ApprovalDecision:
        status = "approved" if approved else "rejected"
        with self._lock:
            self._decisions[approval_id] = status
        return ApprovalDecision(approval_id=approval_id, status=status)

    def restore(self, approval_id: str, status: str) -> None:
        if status not in {"approved", "rejected", "expired"}:
            return
        with self._lock:
            self._decisions[approval_id] = status
