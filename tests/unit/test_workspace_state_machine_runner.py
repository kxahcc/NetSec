from netsec_control_plane.workspace_state import CONFIRMED
from netsec_control_plane.workspace_state_machine_runner import WorkspaceStateMachineRunner, build_initial_state


DEFS = {
    "legal_phase_transitions": {
        "recon": ["hypothesis", "validation", "reporting"],
        "hypothesis": ["validation", "reporting"],
        "validation": ["reporting"],
        "reporting": ["finalize"],
        "finalize": [],
    },
    "coverage_depths": {"standard": {"default": "l4_control", "command_injection": "l5_impact"}},
    "default_coverage_depth": "standard",
}


def test_build_initial_state_seeds_candidate_channels():
    state = build_initial_state(
        "eng_1",
        DEFS,
        coverage_depth="standard",
        candidate_refs=["candidate:sql-module-sqli", "work_order:wo-xss-reflected"],
    )
    assert state.phase == "recon"
    assert state.channels["candidate:sql-module-sqli"].status == "candidate"
    assert state.channels["candidate:sql-module-sqli"].category == "sqli"
    assert state.channels["candidate:sql-module-sqli"].required_depth == "l4_control"


def test_build_initial_state_seeds_attack_channels_with_targets():
    state = build_initial_state(
        "eng_1",
        DEFS,
        coverage_depth="standard",
        seeded_channels=[{"finding_id": "candidate:observed-setup", "category": "access_control", "url": "/setup.php", "source": "observed_surface"}],
    )
    channel = state.channels["candidate:observed-setup"]
    assert channel.category == "access_control"
    assert channel.target == "/setup.php"


def test_runner_finalizes_after_model_confirms_channels():
    runner = WorkspaceStateMachineRunner(DEFS)
    state = build_initial_state("eng_1", DEFS, candidate_refs=["candidate:sqli"])
    calls = {"n": 0}

    def llm(snapshot, current_state):
        calls["n"] += 1
        if calls["n"] == 1:
            return {
                "decision": "continue",
                "channel_updates": [
                    {"channel_id": "candidate:sqli", "status": "confirmed", "validation_depth": "l4_control", "evidence_refs": ["ev_1"]}
                ],
                "next_phase_hint": "reporting",
            }
        return {"decision": "finalize"}

    outcome = runner.run(state, llm_callback=llm)
    assert outcome.finalized is True
    assert outcome.state.phase == "finalize"
    assert outcome.state.channels["candidate:sqli"].status == CONFIRMED
    assert outcome.turns == 2


def test_runner_does_not_finalize_incomplete_state():
    runner = WorkspaceStateMachineRunner(DEFS)
    state = build_initial_state("eng_1", DEFS, candidate_refs=["candidate:sqli"])

    def llm(snapshot, current_state):
        return {"decision": "finalize"}

    outcome = runner.run(state, llm_callback=llm, max_turns=2)
    assert outcome.finalized is False
    assert outcome.blockers and outcome.blockers[0]["channel_id"] == "candidate:sqli"


def test_runner_records_tool_envelopes_as_evidence():
    runner = WorkspaceStateMachineRunner(DEFS)
    state = build_initial_state("eng_1", DEFS, candidate_refs=["candidate:sqli"])
    calls = {"n": 0}

    def llm(snapshot, current_state):
        calls["n"] += 1
        if calls["n"] == 1:
            return {
                "decision": "continue",
                "actions": ["curl"],
                "next_phase_hint": "reporting",
            }
        return {
            "decision": "finalize",
            "channel_updates": [
                {"channel_id": "candidate:sqli", "status": "confirmed", "validation_depth": "l4_control", "evidence_refs": ["ev_1"]}
            ],
        }

    def tools(actions, current_state):
        return [{"evidence_id": "ev_1", "tool_id": "curl", "summary": "ok"}]

    outcome = runner.run(state, llm_callback=llm, tool_callback=tools, max_turns=2)
    assert outcome.finalized is True
    assert "ev_1" in outcome.state.evidence
    assert outcome.state.channels["candidate:sqli"].status == CONFIRMED
