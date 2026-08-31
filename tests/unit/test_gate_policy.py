from netsec_control_plane.gate_policy import (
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


def test_action_requires_human_gate():
    policy = GatePolicy()
    assert action_requires_human_gate("destructive_action", policy) is True
    assert action_requires_human_gate("read_only_probe", policy) is False
