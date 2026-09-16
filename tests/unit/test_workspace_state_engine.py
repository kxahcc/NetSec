from netsec_control_plane.workspace_state import (
    CONFIRMED,
    VALIDATION_EVIDENCE_ONLY,
    VALIDATION_L4_CONTROL,
    VALIDATION_L5_IMPACT,
    Channel,
    WorkspaceState,
)
from netsec_control_plane.workspace_state_engine import (
    apply_model_turn,
    build_workspace_state_from_events,
    channel_terminal_states,
    check_completion,
    evaluate_state,
    legal_next_phases,
    required_depth_for,
    workspace_completion_advisory,
    workspace_completion_advisory_from_state,
)


DEFS = {
    "legal_phase_transitions": {
        "recon": ["hypothesis", "validation", "reporting"],
        "hypothesis": ["validation", "reporting"],
        "validation": ["reporting"],
        "reporting": ["finalize"],
        "finalize": [],
    },
    "coverage_depths": {
        "standard": {"default": "l4_control", "command_injection": "l5_impact"},
        "quick": {"default": "evidence_only"},
    },
    "default_coverage_depth": "standard",
}


def _state():
    return WorkspaceState(
        engagement_id="eng_1",
        phase="validation",
        coverage_depth="standard",
        channels={
            "sqli": Channel(channel_id="sqli", category="sqli"),
            "rce": Channel(channel_id="rce", category="command_injection"),
        },
    )


def test_legal_next_phases():
    assert legal_next_phases(DEFS, "recon") == ("hypothesis", "validation", "reporting")
    assert legal_next_phases(DEFS, "finalize") == ()


def test_required_depth_for():
    assert required_depth_for(DEFS, "standard", "sqli") == "l4_control"
    assert required_depth_for(DEFS, "standard", "command_injection") == "l5_impact"
    assert required_depth_for(DEFS, "quick", "sqli") == "evidence_only"


def test_check_completion_requires_depth_and_terminal_status():
    state = _state()
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert {blocker["channel_id"] for blocker in blockers} == {"sqli", "rce"}

    state.channels["sqli"].status = CONFIRMED
    state.channels["sqli"].validation_depth = VALIDATION_L4_CONTROL
    state.channels["rce"].status = CONFIRMED
    state.channels["rce"].validation_depth = VALIDATION_L5_IMPACT
    # Depth + status is not enough: a confirmation has to name the evidence it
    # rests on.  The terminal-state reading has always refused a bare
    # ``confirmed`` ("confirmed_without_evidence_ref"); the gate used to accept
    # it, which is one fact with two criteria.
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert {blocker["channel_id"] for blocker in blockers} == {"sqli", "rce"}

    state.channels["sqli"].evidence_refs = ["ev_sqli"]
    state.channels["rce"].evidence_refs = ["ev_rce"]
    ready, blockers = check_completion(state, DEFS)
    assert ready is True and blockers == ()


def test_check_completion_blocks_empty_attack_surface():
    from netsec_control_plane.workspace_state import WorkspaceState

    ready, blockers = check_completion(WorkspaceState(engagement_id="eng_empty"), DEFS)
    assert ready is False
    assert any(blocker["channel_id"] == "coverage_empty" for blocker in blockers)


def test_check_completion_requires_evidence_for_refuted_channel():
    from netsec_control_plane.workspace_state import Channel, WorkspaceState, REFUTED

    state = WorkspaceState(engagement_id="eng_refute_no_evidence")
    state.channels["sqli"] = Channel(channel_id="sqli", category="sqli", status=REFUTED)
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert blockers[0]["channel_id"] == "sqli"

    state.channels["sqli"].evidence_refs = ["ev:negative"]
    ready, blockers = check_completion(state, DEFS)
    assert ready is True and blockers == ()


def test_evaluate_state_returns_constrained_decision_space():
    state = _state()
    snap = evaluate_state(state, DEFS)
    assert snap.phase == "validation"
    assert snap.legal_next_phases == ("reporting",)
    assert len(snap.unadjudicated_channels) == 2


def test_apply_model_turn_confirms_channel_with_depth():
    state = _state()
    new_state, errors, journal = apply_model_turn(
        state,
        {
            "decision": "continue",
            "channel_updates": [
                {
                    "channel_id": "sqli",
                    "status": "confirmed",
                    "validation_depth": "l4_control",
                    "evidence_refs": ["ev_1"],
                }
            ],
            "next_phase_hint": "reporting",
        },
        DEFS,
    )
    assert errors == ()
    assert new_state.channels["sqli"].status == CONFIRMED
    assert new_state.channels["sqli"].validation_depth == VALIDATION_L4_CONTROL
    assert new_state.phase == "reporting"
    assert journal[0]["entity_id"] == "sqli"


def test_apply_model_turn_rejects_unknown_update_field():
    state = _state()
    new_state, errors, _ = apply_model_turn(
        state,
        {
            "decision": "continue",
            "channel_updates": [{"channel_id": "sqli", "status": "confirmed", "bogus": 1}],
        },
        DEFS,
    )
    assert errors
    assert new_state.channels["sqli"].status != CONFIRMED


def test_apply_model_turn_does_not_mutate_input():
    state = _state()
    original_status = state.channels["sqli"].status
    apply_model_turn(
        state,
        {
            "decision": "continue",
            "channel_updates": [
                {"channel_id": "sqli", "status": "confirmed", "evidence_refs": ["ev_1"]}
            ],
        },
        DEFS,
    )
    assert state.channels["sqli"].status == original_status


def test_build_workspace_state_from_events_folds_workspace_events():
    state = build_workspace_state_from_events("eng_1", [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:sqli", "status": "candidate", "validation_depth": "evidence_only"}},
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:sqli", "status": "confirmed", "validation_depth": "l4_control", "evidence_refs": ["ev_1"]}},
    ])
    assert state.channels["candidate:sqli"].status == CONFIRMED


def test_build_workspace_state_from_events_projects_tool_envelopes_and_judgements():
    state = build_workspace_state_from_events("eng_1", [
        {
            "event_type": "agent_runtime.tool_loop_turn_recorded",
            "payload": {
                "tool_result_envelopes": [{
                    "envelope_id": "toolenv_1",
                    "tool_id": "curl_http_probe",
                    "summary": "HTTP/1.1 200 OK\n<html>",
                    "result_preview": "Login page returned 200",
                    "command": ["curl", "-i", "http://t/login.php"],
                    "request_arguments": {"url": "http://t/login.php", "method": "GET"},
                }],
                "metadata": {
                    "evidence_judgements": [
                        {"evidence_id": "toolenv_1", "level": "l4_control", "status": "accepted"},
                    ]
                },
            },
        },
    ])
    assert "toolenv_1" in state.evidence
    assert state.evidence["toolenv_1"]["summary"] == "Login page returned 200"
    assert state.evidence["toolenv_1"]["command"] == "curl -i http://t/login.php"
    assert state.evidence["toolenv_1"]["judgement"]["status"] == "confirmed"
    assert state.evidence["toolenv_1"]["judgement"]["validation_depth"] == "l4_control"
    assert any(entry.get("source") == "evidence_judgement_projection" for entry in state.journal)


def test_workspace_completion_advisory_blocks_model_phantom_channel():
    advisory = workspace_completion_advisory(
        "eng_phantom",
        [
            {
                "event_type": "agent_runtime.host_stage_node_executed",
                "payload": {
                    "attack_channels": [
                        {"source": "l3_candidate", "category": "sqli"},
                    ],
                },
            }
        ],
        DEFS,
    )
    assert advisory["ready"] is False
    assert any(
        blocker.get("channel_id") == "model_channel_without_identity"
        for blocker in advisory["blockers"]
    )


def test_workspace_completion_advisory_is_read_only_view():
    advisory = workspace_completion_advisory("eng_1", [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:sqli", "status": "candidate"}},
    ], DEFS)
    assert advisory["ready"] is False
    assert advisory["phase"] == "recon"
    assert advisory["blockers"]


def test_workspace_completion_advisory_from_state_matches_event_form():
    events = [
        {"event_type": "workspace.channel_updated", "payload": {"channel_id": "candidate:sqli", "status": "candidate"}},
    ]
    from netsec_control_plane.workspace_state_engine import build_workspace_state_from_events

    state = build_workspace_state_from_events("eng_1", events)
    from_state = workspace_completion_advisory_from_state(state, DEFS)
    from_events = workspace_completion_advisory("eng_1", events, DEFS)
    assert from_state == from_events
    assert from_state["ready"] is False


def test_validate_model_next_accepts_only_legal_transitions():
    from netsec_control_plane.workspace_state_engine import validate_model_next

    legal = ("hypothesis", "validation", "reporting")
    assert validate_model_next("validation", legal_next=legal, fallback="reporting") == (
        "validation",
        "legal_transition_accepted",
    )
    assert validate_model_next("finalize", legal_next=legal, fallback="reporting") == (
        "reporting",
        "illegal_transition_rejected",
    )
    assert validate_model_next("", legal_next=legal, fallback="reporting") == (
        "reporting",
        "empty_proposal_fallback",
    )


def test_channel_source_kind_and_registration_problems():
    from netsec_control_plane.workspace_state_engine import (
        channel_registration_problems,
        channel_source_kind,
    )

    assert channel_source_kind({"source": "stage1_handoff"}) == "deterministic"
    assert channel_source_kind({"source": "module_index_enum"}) == "deterministic"
    assert channel_source_kind({"source": "l2_work_order"}) == "model_registered"
    assert channel_source_kind({"source": "l3_candidate"}) == "model_registered"
    assert channel_source_kind({"source": "unknown_model_source"}) == "model_registered"
    assert channel_source_kind({}) == "model_registered"

    assert channel_registration_problems(
        [
            {"source": "stage1_handoff", "finding_id": "c1"},  # deterministic, exempt
            {"source": "l3_candidate", "finding_id": "c3"},  # candidate id is the registration ref
            {"source": "l3_candidate"},  # true phantom: no id/title/url
        ]
    ) == ("model_channel_without_identity",)


def test_resolve_model_route_respects_switch_and_legal_transitions():
    from netsec_control_plane.workspace_state_engine import resolve_model_route

    legal = ("hypothesis", "validation", "reporting")
    # Switch off (default): deterministic route always wins, proposal ignored.
    assert resolve_model_route(
        model_routing_enabled=False,
        deterministic_next="reporting",
        legal_next=legal,
        model_proposal="validation",
    ) == ("reporting", "deterministic_routing")

    # Switch on: legal proposal accepted.
    assert resolve_model_route(
        model_routing_enabled=True,
        deterministic_next="reporting",
        legal_next=legal,
        model_proposal="validation",
    ) == ("validation", "legal_transition_accepted")

    # Switch on: illegal proposal falls back to deterministic.
    assert resolve_model_route(
        model_routing_enabled=True,
        deterministic_next="reporting",
        legal_next=legal,
        model_proposal="finalize",
    ) == ("reporting", "illegal_transition_rejected")


def test_build_workspace_state_projects_evidence_bound_refutations_from_metadata():
    from netsec_control_plane.workspace_state_engine import build_workspace_state_from_events

    state = build_workspace_state_from_events(
        "eng_refute",
        [
            {
                "event_type": "agent_runtime.host_stage_node_executed",
                "payload": {
                    "attack_channels": [{"finding_id": "candidate.sqli.1", "category": "sqli"}],
                    "metadata": {
                        "channel_verdicts": [
                            {
                                "channel_finding_id": "candidate.sqli.1",
                                "verdict": "refuted",
                                "evidence_ref": "ev:negative",
                                "attempted_alternatives": ["sqlmap_safe_probe"],
                            }
                        ]
                    },
                },
            },
        ],
    )
    channel = state.channels.get("candidate.sqli.1")
    assert channel is not None
    assert channel.status == "refuted"
def test_channel_terminal_states_classify_every_open_channel() -> None:
    """P2 invariant: no channel may stay in "found it" limbo.

    The 2026-09-13 run ended with 32 candidate channels against 11 evidence
    refs; the report could not say which channel had which verdict.  Every
    channel now resolves to confirmed / refuted / unresolved(+reason).
    """

    from netsec_control_plane.workspace_state import REFUTED

    state = WorkspaceState(
        engagement_id="eng_terminal",
        phase="validation",
        coverage_depth="standard",
        channels={
            "confirmed_ok": Channel(
                channel_id="confirmed_ok",
                category="sqli",
                status=CONFIRMED,
                validation_depth=VALIDATION_L4_CONTROL,
                evidence_refs=["ev:sqli-1"],
            ),
            "confirmed_no_evidence": Channel(
                channel_id="confirmed_no_evidence",
                category="sqli",
                status=CONFIRMED,
                validation_depth=VALIDATION_L4_CONTROL,
            ),
            "refuted_ok": Channel(
                channel_id="refuted_ok",
                category="xss",
                status=REFUTED,
                validation_depth=VALIDATION_L4_CONTROL,
                evidence_refs=["ev:xss-negative"],
            ),
            "still_candidate": Channel(channel_id="still_candidate", category="sqli"),
            "too_shallow": Channel(
                channel_id="too_shallow",
                category="command_injection",
                status=CONFIRMED,
                validation_depth=VALIDATION_L4_CONTROL,
                evidence_refs=["ev:rce-1"],
            ),
        },
    )

    report = channel_terminal_states(state, DEFS)
    by_id = {row["channel_id"]: row for row in report["channels"]}

    assert by_id["confirmed_ok"]["terminal_state"] == "confirmed"
    assert by_id["confirmed_ok"]["terminal_reason"] == ""
    assert by_id["refuted_ok"]["terminal_state"] == "refuted"
    assert by_id["confirmed_no_evidence"]["terminal_state"] == "unresolved"
    assert by_id["confirmed_no_evidence"]["terminal_reason"] == "confirmed_without_evidence_ref"
    assert by_id["still_candidate"]["terminal_state"] == "unresolved"
    assert by_id["still_candidate"]["terminal_reason"].startswith("channel_status candidate")
    assert "below required l4_control" in by_id["still_candidate"]["terminal_reason"]
    assert by_id["too_shallow"]["terminal_state"] == "unresolved"
    assert "below required l5_impact" in by_id["too_shallow"]["terminal_reason"]

    assert report["channel_count"] == 5
    assert (report["confirmed"], report["refuted"], report["unresolved"]) == (1, 1, 3)
    assert report["missing_terminal_state_count"] == 0
    assert report["terminal_without_evidence"] == []
    # Every channel carries a verdict or a reason, never neither.
    assert all(row["terminal_state"] for row in report["channels"])
    assert all(
        row["terminal_state"] != "unresolved" or row["terminal_reason"]
        for row in report["channels"]
    )


def test_completion_advisory_carries_terminal_states() -> None:
    state = _state()
    advisory = workspace_completion_advisory_from_state(state, DEFS)
    terminal = advisory["channel_terminal_states"]
    assert terminal["channel_count"] == 2
    assert terminal["unresolved"] == 2
    assert terminal["missing_terminal_state_count"] == 0
    assert {row["channel_id"] for row in terminal["channels"]} == {"sqli", "rce"}


def test_recorded_channel_rows_keep_the_class() -> None:
    """r12 (2026-09-16): the recorded event dropped the channel class, so audit,
    report and console all saw ``channel_without_class 7/7`` and repair routing
    had nothing to route on.  The projection knew the class all along.
    """

    from netsec_control_plane.app import _recorded_channel_terminal_rows

    terminal = {
        "channels": [
            {
                "channel_id": "WO-01-login-interface",
                "category": "login_interface",
                "target": "http://h/login.php",
                "terminal_state": "unresolved",
                "terminal_reason": "registered_unjudged: platform_judgement",
                "validation_depth": "none",
                "required_depth": "l3",
                "ledger_status": "not_attempted",
                "ledger_record_missing": False,
                "evidence_ref": "",
                "unexpected_key": "dropped",
            }
        ]
    }

    rows = _recorded_channel_terminal_rows(terminal)
    assert len(rows) == 1
    assert rows[0]["category"] == "login_interface"
    assert rows[0]["required_depth"] == "l3"
    assert "unexpected_key" not in rows[0]


def test_an_unclassified_channel_is_not_held_to_a_class_specific_depth() -> None:
    """r12/r13 (2026-09-16): every registered channel was ``unclassified`` and
    inherited the profile default (``l4_control``) -- a demand no web-led lane
    can satisfy, so no channel could ever close.  The class gap is a
    *classification* gap: it must not become the strictest requirement, and it
    must not by itself become a confirmation either.

    Review 02 §4.2 says what an unknown class gets: the *generic* standard.  So
    the floor is ``evidence_only`` (never the profile default), and a channel
    that reaches a terminal state on target-bound evidence is allowed to close --
    with the missing label still counted (``channels_without_class``) instead of
    silently losing the finding.  Confirmation never comes from the lower floor:
    it comes from the evidence, which is why a bare ``confirmed`` still fails.
    """

    state = WorkspaceState(
        engagement_id="eng_1",
        phase="validation",
        coverage_depth="standard",
        channels={"wo_unknown": Channel(channel_id="wo_unknown", category="unclassified")},
    )

    terminal = channel_terminal_states(state, DEFS)["channels"][0]
    assert terminal["required_depth"] == "evidence_only", (
        "no *class-specific* demand can be justified; the generic floor is the "
        "weakest one, never the profile default"
    )
    assert terminal["terminal_state"] == "unresolved"
    assert channel_terminal_states(state, DEFS)["channels_without_class"] == 1

    # The completion gate has to say the same thing, otherwise it accepts a run
    # the report still calls unresolved.
    ready, blockers = check_completion(state, DEFS)
    assert ready is False
    assert [row["reason"] for row in blockers] == ["class_unknown"]

    channel = state.channels["wo_unknown"]
    channel.status = CONFIRMED
    # A confirmation must at least reach the generic floor; the *shape* of the
    # evidence (not the missing label) is what sets that.
    channel.validation_depth = "none"
    channel.evidence_refs = ("ev_1",)
    terminal = channel_terminal_states(state, DEFS)["channels"][0]
    assert terminal["terminal_state"] == "unresolved", (
        "evidence without any declared depth is still below the generic floor"
    )

    channel.validation_depth = VALIDATION_EVIDENCE_ONLY
    channel.evidence_refs = ("ev_1",)
    terminal = channel_terminal_states(state, DEFS)["channels"][0]
    assert terminal["terminal_state"] == "confirmed", (
        "the evidence decides the channel; the label gap is counted, not fatal"
    )
    assert terminal["terminal_reason"] == "class_unknown_generic_standard"
    ready, blockers = check_completion(state, DEFS)
    assert ready is True and blockers == (), (
        "the gate and the terminal-state reading must agree"
    )

    # ...and the lower floor still cannot manufacture a verdict.
    channel.evidence_refs = ()
    terminal = channel_terminal_states(state, DEFS)["channels"][0]
    assert terminal["terminal_state"] == "unresolved"
    assert terminal["terminal_reason"] == "confirmed_without_evidence_ref"
    ready, blockers = check_completion(state, DEFS)
    assert ready is False


def test_the_shipped_depth_table_does_not_escalate_an_unknown_class() -> None:
    """The shipped config is what production reads (r12/r13: ``standard.default``
    applied to ``unclassified`` and demanded ``l4_control``, a depth no web-led
    lane can produce).  Known classes keep their designed depths.
    """

    from pathlib import Path

    from netsec_control_plane.workspace_state_engine import load_definitions

    definitions = load_definitions(
        Path(__file__).resolve().parents[2] / "configs" / "host-state-machine.yaml"
    )
    for profile in ("quick", "standard", "full"):
        assert required_depth_for(definitions, profile, "unclassified") == "evidence_only"
    assert required_depth_for(definitions, "standard", "command_injection") == "l5_impact"
    assert required_depth_for(definitions, "standard", "upload") == "l5_impact"
    assert required_depth_for(definitions, "standard", "sqli") == "l4_control"
