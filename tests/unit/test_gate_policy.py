from netsec_control_plane.gate_policy import (
    BudgetPolicy,
    GatePolicy,
    RiskPolicy,
    action_requires_human_gate,
    decide_host_high_risk_gate,
    normalize_risk_mode,
)


def test_normalize_risk_mode_accepts_aliases():
    assert normalize_risk_mode("open_mode") == "open_mode"
    assert normalize_risk_mode("unknown") == "manual_review"


def test_risk_policy_from_mapping():
    policy = RiskPolicy.from_mapping({
        "risk_mode": "manual_review",
        "destructive_max_score": 2,
        "allow_authenticated": False,
        "allow_canary": False,
        "allow_oob": False,
    })
    assert policy.risk_mode == "manual_review"
    assert policy.destructive_max_score == 2
    assert policy.allow_authenticated is False
    assert policy.allow_canary is False
    assert policy.allow_oob is False


def test_host_high_risk_gate_open_mode_auto_approves():
    decision = decide_host_high_risk_gate(
        risk_mode="open_mode",
        has_command_primitive_refs=False,
        gate_approved=False,
    )
    assert decision.status == "completed"
    assert "host_high_risk_action" in decision.resolved_gate_ids


def test_host_high_risk_gate_manual_review_waits_for_user():
    decision = decide_host_high_risk_gate(
        risk_mode="manual_review",
        has_command_primitive_refs=False,
        gate_approved=False,
    )
    assert decision.status == "waiting_user"
    assert decision.requires_user_confirmation is True
    assert decision.pending_gate_ids == ("host_high_risk_action",)


def test_host_high_risk_gate_safe_mode_blocks():
    decision = decide_host_high_risk_gate(
        risk_mode="safe_mode",
        has_command_primitive_refs=False,
        gate_approved=False,
    )
    assert decision.status == "blocked"
    assert decision.failure_category == "risk_mode_block"


def test_declared_refs_alone_do_not_satisfy_the_high_risk_gate():
    """Design review 01 §4.2: routing follows accepted evidence, not the model
    declaring a Command-Primitive reference."""

    decision = decide_host_high_risk_gate(
        risk_mode="manual_review",
        has_command_primitive_refs=True,
        gate_approved=False,
    )
    assert decision.status == "waiting_user"

    # An accepted judgement at Command-Primitive depth (or deeper) does satisfy it.
    satisfied = decide_host_high_risk_gate(
        risk_mode="manual_review",
        has_command_primitive_refs=False,
        gate_approved=False,
        ledger_accepted_deep_claim=True,
    )
    assert satisfied.status == "completed"
    assert "host_high_risk_action" in satisfied.resolved_gate_ids


def test_open_mode_without_auto_approval_asks_the_operator():
    """Self-audit E-5: open mode with auto-approval off is a decision, not a
    safe-mode block -- reporting it as a block points at the wrong remedy."""

    decision = decide_host_high_risk_gate(
        risk_mode="open_mode",
        has_command_primitive_refs=False,
        gate_approved=False,
        gate_policy=GatePolicy(open_mode_auto_approve=False),
    )
    assert decision.status == "waiting_user"
    assert decision.failure_category == "operator_gate"
    assert decision.requires_user_confirmation is True


def test_budget_policy_from_mapping():
    policy = BudgetPolicy.from_mapping({
        "max_turns": 5,
        "max_total_turns": 20,
        "max_tokens": 100000,
        "max_wall_clock_seconds": 600,
        "max_tool_wall_clock_seconds": 300,
        "ttl_seconds": 900,
    })
    assert policy.max_turns == 5
    assert policy.max_total_turns == 20
    assert policy.max_tokens == 100000
    assert policy.max_wall_seconds == 600.0
    assert policy.max_tool_wall_clock_seconds == 300.0
    assert policy.ttl_seconds == 900


def test_action_requires_human_gate():
    policy = GatePolicy()
    assert action_requires_human_gate("destructive_action", policy) is True
    assert action_requires_human_gate("read_only_probe", policy) is False
