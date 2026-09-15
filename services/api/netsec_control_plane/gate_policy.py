"""Data-driven gate policy primitives (V2-C-5).

These are pure policy objects and decisions.  They do not replace the legacy
``host_high_risk_gate`` / ``operator_gate`` nodes or RoE enforcement; they give
those nodes one small, configurable decision function instead of scattered
``if risk_mode == ...`` branches.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

SAFE_MODE = "safe_mode"
MANUAL_REVIEW = "manual_review"
OPEN_MODE = "open_mode"

RISK_MODES = (SAFE_MODE, MANUAL_REVIEW, OPEN_MODE)


def normalize_risk_mode(value: Any, default: str = MANUAL_REVIEW) -> str:
    mode = str(value or default).strip().lower()
    return mode if mode in RISK_MODES else default


@dataclass(frozen=True)
class RiskPolicy:
    risk_mode: str = MANUAL_REVIEW
    destructive_max_score: int = 4
    allow_authenticated: bool = True
    allow_canary: bool = True
    allow_oob: bool = True

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "RiskPolicy":
        source = dict(value or {})
        return cls(
            risk_mode=normalize_risk_mode(source.get("risk_mode")),
            destructive_max_score=int(source.get("destructive_max_score") or 4),
            allow_authenticated=bool(source.get("allow_authenticated", True)),
            allow_canary=bool(source.get("allow_canary", True)),
            allow_oob=bool(source.get("allow_oob", True)),
        )


@dataclass(frozen=True)
class BudgetPolicy:
    max_turns: int | None = None
    max_total_turns: int | None = None
    max_tokens: int | None = None
    max_wall_seconds: float | None = None
    max_tool_wall_clock_seconds: float | None = None
    ttl_seconds: int | None = None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "BudgetPolicy":
        source = dict(value or {})
        return cls(
            max_turns=_optional_int(source.get("max_turns")),
            max_total_turns=_optional_int(source.get("max_total_turns")),
            max_tokens=_optional_int(source.get("max_tokens")),
            max_wall_seconds=_optional_float(source.get("max_wall_clock_seconds") or source.get("max_wall_seconds")),
            max_tool_wall_clock_seconds=_optional_float(source.get("max_tool_wall_clock_seconds")),
            ttl_seconds=_optional_int(source.get("ttl_seconds")),
        )


@dataclass(frozen=True)
class GatePolicy:
    human_gate_actions: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "high_risk_action",
                "destructive_action",
                "target_switch",
                "benchmark_submission",
                "oob_callback",
            }
        )
    )
    open_mode_auto_approve: bool = True
    default_timeout_seconds: int = 600

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> "GatePolicy":
        source = dict(value or {})
        actions = source.get("human_gate_actions") or ()
        return cls(
            human_gate_actions=frozenset(str(item).strip().lower() for item in actions if str(item).strip()),
            open_mode_auto_approve=bool(source.get("open_mode_auto_approve", True)),
            default_timeout_seconds=int(source.get("default_timeout_seconds") or 600),
        )


@dataclass(frozen=True)
class GateDecision:
    status: str
    summary: str
    next_action: str
    blockers: tuple[str, ...] = ()
    requires_user_confirmation: bool = False
    pending_gate_ids: tuple[str, ...] = ()
    resolved_gate_ids: tuple[str, ...] = ()
    failure_category: str = ""


def _optional_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def action_requires_human_gate(action_kind: str, policy: GatePolicy) -> bool:
    normalized = str(action_kind or "").strip().lower()
    return normalized in policy.human_gate_actions


def decide_host_high_risk_gate(
    *,
    risk_mode: str,
    has_command_primitive_refs: bool,
    gate_approved: bool,
    risk_policy: RiskPolicy | None = None,
    gate_policy: GatePolicy | None = None,
    ledger_accepted_deep_claim: bool = False,
) -> GateDecision:
    mode = normalize_risk_mode(risk_mode)
    risk_policy = risk_policy or RiskPolicy(risk_mode=mode)
    gate_policy = gate_policy or GatePolicy()

    # Design review 01 §4.2: the gate is satisfied by *accepted evidence*, not
    # by the model declaring proof references.  A model-declared ref is a
    # proposal; until the judgement ledger holds an accepted claim at
    # Command-Primitive depth or deeper, the high-risk action still needs
    # approval (manual mode) or the open-mode auto-approval below.
    if ledger_accepted_deep_claim:
        return GateDecision(
            status="completed",
            summary=(
                "High-risk gate is already satisfied by an accepted judgement at "
                "Command-Primitive depth or deeper."
            ),
            next_action="Continue to Command Primitive/L4/L5 evidence calibration.",
            resolved_gate_ids=("host_high_risk_action",),
        )

    if mode == OPEN_MODE and gate_policy.open_mode_auto_approve:
        return GateDecision(
            status="completed",
            summary="Open mode does not require an additional high-risk Host action gate inside the approved scope.",
            next_action="Continue to Command Primitive verification; success still requires callback/readback/session proof.",
            resolved_gate_ids=("host_high_risk_action",),
        )

    if gate_approved:
        return GateDecision(
            status="completed",
            summary=(
                "High-risk Host action gate was approved for this coordinator run."
                + (
                    " (The model also proposed Command Primitive refs, but declared refs do not"
                    " satisfy the gate on their own.)"
                    if has_command_primitive_refs
                    else ""
                )
            ),
            next_action="Continue to Command Primitive verification; the Host runtime must still produce proof evidence before success is claimed.",
            resolved_gate_ids=("host_high_risk_action",),
        )

    if mode == MANUAL_REVIEW:
        return GateDecision(
            status="waiting_user",
            summary="High-risk Host action proposal is waiting for operator decision.",
            next_action="Approve, modify, reject or fork the proposed Host action before execution.",
            blockers=("host_high_risk_action_requires_operator_decision",),
            requires_user_confirmation=True,
            pending_gate_ids=("host_high_risk_action",),
            failure_category="operator_gate",
        )

    if mode == OPEN_MODE:
        # Auto-approval is switched off for this run: the action is not
        # forbidden, it needs a decision.  Reporting this as a safe-mode block
        # would point the operator at the wrong remedy (self-audit E-5).
        return GateDecision(
            status="waiting_user",
            summary=(
                "Open mode has automatic high-risk approval disabled for this run; "
                "the proposed Host action is waiting for an operator decision."
            ),
            next_action="Approve or reject the proposed Host action, or re-enable automatic approval for this run.",
            blockers=("host_high_risk_action_requires_operator_decision",),
            requires_user_confirmation=True,
            pending_gate_ids=("host_high_risk_action",),
            failure_category="operator_gate",
        )

    return GateDecision(
        status="blocked",
        summary="High-risk Host action is outside safe_mode execution.",
        next_action="Switch the task to manual_review or open_mode only if this target and action are authorized.",
        blockers=("host_high_risk_action_blocked_by_safe_mode",),
        failure_category="risk_mode_block",
    )
